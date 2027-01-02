//! Writes FortiOS configuration text and the equivalent CLI commands.

use super::build_firewall;
use super::config::{Node, Vendor, ROOT};
use super::edit::{find_rule, Editor};
use super::edit_pf::editable;
use super::edit_values::{number, Position, Values, WITH_PORTS};
use super::fortios::{Blocks, Kind};
use super::ir::*;
use super::pf::is_digits;
use super::sets::{parse_address, parse_ports, Interval};
use crate::dict::Dict;
use crate::fail;
use crate::json::Json;
use crate::obj;
use crate::py;
use crate::re;
use std::collections::{BTreeSet, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

const MANAGEMENT: &[&str] = &[
    "ping", "https", "ssh", "http", "telnet", "snmp", "fgfm", "radius-acct", "probe-response", "fabric", "ftm", "speed-test",
];
const POLICIES: &str = "firewall policy";
const OLD_IPV6: &str = "firewall policy6";
const ADDRESSES: &str = "firewall address";
const SERVICES: &str = "firewall service custom";
const GLOBAL: &str = "system global";
const TRANSPORTS: [&str; 3] = ["tcp", "udp", "sctp"];

/// Statements to write. None removes the statement.
type Settings = Dict<Option<String>>;
type Lines = Vec<String>;

pub struct FortigateEditor {
    model: Firewall,
    commands: Lines,
}

fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}
fn quoted<'s>(names: impl IntoIterator<Item = &'s str>) -> String {
    names.into_iter().map(quote).collect::<Vec<_>>().join(" ")
}
fn label(name: &str) -> String {
    if is_digits(name) { name.into() } else { quote(name) }
}
fn indented(lines: &[String]) -> impl Iterator<Item = String> + '_ {
    lines.iter().map(|line| format!("    {}", line))
}

fn ip_number(protocol: &str) -> Option<&'static str> {
    Some(match protocol {
        "esp" => "50",
        "ah" => "51",
        "gre" => "47",
        "igmp" => "2",
        _ => return None,
    })
}

/// FortiOS rejects these characters in names and comments.
fn safe(text: &str) -> py::Result<()> {
    if text.contains(['<', '>', '(', ')', '#', '"', '\'']) {
        fail!("description: FortiOS does not accept the characters < > ( ) # \" ' here.");
    }
    Ok(())
}
fn comment(text: &str) -> py::Result<Lines> {
    safe(text)?;
    Ok(if text.is_empty() { vec![] } else { vec![format!("set comment {}", quote(text))] })
}

/// What defines an address object: one network, or a range when the addresses are not one.
fn address_lines((space, low, high): Interval) -> Lines {
    let written = |value: u128| if space == 6 { Ipv6Addr::from(value).to_string() } else { Ipv4Addr::from(value as u32).to_string() };
    let hosts = high - low;
    if low & hosts != 0 || hosts & hosts.wrapping_add(1) != 0 {
        return vec!["set type iprange".into(), format!("set start-ip {}", written(low)), format!("set end-ip {}", written(high))];
    }
    vec![if space == 6 {
        format!("set ip6 {}/{}", written(low), hosts.leading_zeros())
    } else {
        format!("set subnet {} {}", written(low), Ipv4Addr::from(!(hosts as u32)))
    }]
}

/// The section for objects of an IP version: IPv6 has its own.
fn store(section: &'static str, version: u8) -> String {
    if version == 6 { format!("{}6", section) } else { section.into() }
}
fn version_of(alias: &Alias) -> u8 {
    if alias.store.ends_with('6') { 6 } else { 4 }
}

fn port_lines(values: &[String]) -> py::Result<Lines> {
    if values.iter().any(|v| parse_ports(v).is_none()) {
        fail!("A FortiGate port alias holds port numbers and ranges only.");
    }
    let ports = values.join(" ");
    Ok(vec![format!("set tcp-portrange {}", ports), format!("set udp-portrange {}", ports)])
}

/// Statements for the options that only exist on FortiGate.
fn options(fields: &Json) -> Settings {
    let mut settings = Settings::default();
    if let Some(nat) = fields.get("nat") {
        settings.insert("nat", nat.truthy().then(|| "enable".into()));
    }
    match fields.get("ips_sensor").and_then(Json::as_str) {
        None => {}
        Some("") => settings.insert("ips-sensor", None),
        Some(sensor) => {
            put(&mut settings, "utm-status", "enable");
            put(&mut settings, "ips-sensor", quote(sensor));
        }
    }
    settings
}

fn put(settings: &mut Settings, name: &str, value: impl Into<String>) {
    settings.insert(name, Some(value.into()));
}

impl FortigateEditor {
    pub fn new(path: &str, data: &[u8], vdom: &str) -> py::Result<FortigateEditor> {
        editable(data)?;
        Ok(FortigateEditor { model: build_firewall(path, data.to_vec(), Vendor::FortiGate, vdom)?, commands: vec![] })
    }

    fn b(&self) -> &Blocks {
        self.model.config.forti()
    }
    fn vdom(&self) -> &str {
        self.model.config.vdom()
    }
    fn source(&self) -> &str {
        &self.model.config.text
    }
    fn newline(&self) -> &'static str {
        if self.source().contains("\r\n") { "\r\n" } else { "\n" }
    }
    fn values(&self) -> Values<'_> {
        Values::new(&self.model)
    }

    fn splice(&mut self, mut edits: Vec<(usize, usize, String)>) -> py::Result<()> {
        let config = &self.model.config;
        let mut text = config.text.clone();
        edits.sort_by(|a, b| b.cmp(a));
        for (start, end, replacement) in edits {
            text.replace_range(start..end, &replacement);
        }
        let mut data = if config.data.starts_with(b"\xef\xbb\xbf") { b"\xef\xbb\xbf".to_vec() } else { vec![] };
        data.extend(text.into_bytes());
        self.model = build_firewall(&config.path, data, Vendor::FortiGate, self.vdom())?;
        Ok(())
    }

    fn text_of(&self, lines: &[String], depth: usize) -> String {
        lines.iter().map(|line| format!("{}{}{}", "    ".repeat(depth), line, self.newline())).collect()
    }

    /// Record the CLI commands that make the same change on a running unit.
    fn emit(&mut self, section: &str, lines: &[String], scope: Option<Node>) {
        let mut body = vec![format!("config {}", section)];
        body.extend(indented(lines));
        body.push("end".into());
        if let Some(scope) = scope.map(|s| &self.b()[s]) {
            if scope.kind == Kind::Edit {
                body.splice(0..0, ["config vdom".into(), format!("edit {}", quote(&scope.name))]);
                body.push("end".into());
            } else if scope.name == "global" {
                body.insert(0, "config global".into());
                body.push("end".into());
            }
        }
        self.commands.push(body.join("\n"));
    }

    fn scope(&self, shared: bool) -> Node {
        let b = self.b();
        let scopes = b.scopes();
        if shared {
            return scopes.into_iter().find(|s| b.name(*s) == "global").unwrap_or(ROOT);
        }
        let policies = b.sections(POLICIES).first().and_then(|s| b[*s].parent);
        // A backup names every VDOM first and configures it later.
        let mut best = ROOT;
        let rank = |node: Node| (b[node].kind == Kind::Edit, b.name(node) != "global", b[node].children.len());
        for scope in scopes {
            if rank(scope) > rank(best) {
                best = scope;
            }
        }
        policies.unwrap_or(best)
    }

    /// The section with this name, created if it does not exist.
    fn section(&mut self, name: &str, shared: bool) -> py::Result<Node> {
        let b = self.b();
        let mut best: Option<Node> = None;
        for section in b.sections(name) {
            if best.is_none_or(|n| b[section].children.len() > b[n].children.len()) {
                best = Some(section);
            }
        }
        if let Some(section) = best {
            return Ok(section);
        }
        let scope = &b[self.scope(shared)];
        let unfinished = scope.kind == Kind::Root && !self.source().is_empty() && !self.source().ends_with('\n');
        let lead = if unfinished { self.newline() } else { "" };
        let text = format!("{}{}", lead, self.text_of(&[format!("config {}", name), "end".into()], 0));
        self.splice(vec![(scope.close, scope.close, text)])?;
        Ok(self.b().sections(name)[0])
    }

    fn add_entry(&mut self, section: &str, name: &str, lines: &[String], before: Option<Node>, after: Option<Node>) -> py::Result<()> {
        let node = self.section(section, false)?;
        let block = &self.b()[node];
        let edit = [format!("edit {}", label(name))];
        let next = ["next".to_string()];
        let text = self.text_of(&edit, 1) + &self.text_of(lines, 2) + &self.text_of(&next, 1);
        let place = match (before, after) {
            (Some(before), _) => self.b()[before].start,
            (None, Some(after)) => self.b()[after].end,
            _ => block.close,
        };
        let parent = block.parent;
        let body: Lines = edit.into_iter().chain(indented(lines)).chain(next).collect();
        self.emit(section, &body, parent);
        self.splice(vec![(place, place, text)])
    }

    /// Set or unset statements of one block.
    fn change(&mut self, node: Node, settings: &Settings, section: &str) -> py::Result<()> {
        let b = self.b();
        let block = &b[node];
        let line = &self.source()[block.start..];
        let indent = format!("{}    ", &line[..line.len() - line.trim_start_matches([' ', '\t']).len()]);
        let (mut edits, mut commands, mut fresh) = (Vec::new(), Vec::new(), String::new());
        for (name, value) in settings.iter() {
            commands.push(value.as_ref().map_or_else(|| format!("unset {}", name), |v| format!("set {} {}", name, v)));
            let mut line = value.as_ref().map_or_else(String::new, |v| format!("{}set {} {}{}", indent, name, v, self.newline()));
            match block.settings.get(name) {
                None => fresh += &line,
                Some(present) => edits.extend(present.spans.iter().map(|(start, end)| (*start, *end, std::mem::take(&mut line)))),
            }
        }
        if !fresh.is_empty() {
            let place = block.children.first().map_or(block.close, |c| b[*c].start);
            edits.push((place, place, fresh));
        }
        if block.kind == Kind::Edit {
            let scope = block.parent.and_then(|p| b[p].parent);
            let mut body = vec![format!("edit {}", label(&block.name))];
            body.extend(indented(&commands));
            body.push("next".into());
            self.emit(section, &body, scope);
        } else {
            let scope = block.parent;
            self.emit(section, &commands, scope);
        }
        self.splice(edits)
    }

    fn remove(&mut self, section: &str, node: Node) -> py::Result<()> {
        let block = &self.b()[node];
        let (start, end) = (block.start, block.end);
        let scope = block.parent.and_then(|p| self.b()[p].parent);
        let command = format!("delete {}", label(&block.name));
        self.emit(section, &[command], scope);
        self.splice(vec![(start, end, String::new())])
    }

    fn free_name(&self, name: &str) -> String {
        let aliases = self.model.aliases.values().map(|a| a.name.to_lowercase());
        let used: HashSet<String> = aliases.chain(self.model.forwards.iter().map(|f| f.id.to_lowercase())).collect();
        let mut candidate = py::head(name, 79).to_string();
        let mut number = 2;
        while used.contains(&candidate.to_lowercase()) {
            candidate = format!("{}-{}", py::head(name, 75), number);
            number += 1;
        }
        candidate
    }

    /// Name of an address object equal to a literal or an interface network, created if missing.
    fn address_object(&mut self, text: &str, version: u8) -> py::Result<String> {
        let item = self.model.interface(text);
        let wanted = match item {
            Some(item) => Some(if version == 6 { &item.network6 } else { &item.network }.clone()),
            None => parse_address(text),
        };
        let Some(wanted) = wanted.filter(|w| !w.certain.is_empty() && w.unknown.is_empty()) else {
            fail!("The IPv{} network of \"{}\" is not in the export; use an address object.", version, text);
        };
        let section = store(ADDRESSES, version);
        for alias in self.model.aliases.values().filter(|a| a.store == section) {
            let plain = matches!(alias.type_.as_str(), "ipmask" | "ipprefix" | "iprange" | "interface-subnet");
            if plain && alias.name.to_lowercase() != "all" {
                let probe = alias.values.first().and_then(|v| parse_address(v));
                if probe.is_some_and(|p| p.certain == wanted.certain) {
                    return Ok(alias.name.clone());
                }
            }
        }
        let host = wanted.certain[0].1 == wanted.certain[0].2;
        let name = match item {
            Some(item) => format!("{}-{}", store("net", version), item.name),
            None => format!("{}-{}", if host { "host".into() } else { store("net", version) }, text.replace(['/', ':'], "_")),
        };
        let name = self.free_name(&name);
        self.add_entry(&section, &name, &address_lines(wanted.certain[0]), None, None)?;
        Ok(name)
    }

    fn address_settings(&mut self, settings: &mut Settings, side: &'static str, spec: &str, versions: Versions) -> py::Result<()> {
        [4, 6].into_iter().filter(|v| versions.has(*v)).try_for_each(|version| self.address_setting(settings, side, spec, version))
    }

    fn address_setting(&mut self, settings: &mut Settings, side: &'static str, spec: &str, version: u8) -> py::Result<()> {
        let body = spec.trim_start_matches('!');
        if spec.starts_with('!') && version == 6 {
            fail!("Negated addresses are not supported in IPv6 policies. Add a separate policy for the exception.");
        }
        let name = if body == ANY {
            "all".into()
        } else if self.model.aliases.contains(body) || self.model.forwards.iter().any(|f| f.id == body) {
            self.of_version(body, version)?
        } else {
            self.address_object(body, version)?
        };
        put(settings, &store(side, version), quote(&name));
        if spec.starts_with('!') {
            put(settings, &format!("{}-negate", side), "enable");
        }
        Ok(())
    }

    /// The FortiOS name of an object, checked against the IP version of the policy.
    fn of_version(&self, name: &str, version: u8) -> py::Result<String> {
        let second = format!("ipv6:{}", name);
        let found: Vec<&Alias> = [name, &second].into_iter().filter_map(|key| self.model.aliases.get(key)).collect();
        let Some(first) = found.first() else {
            if version == 6 {
                fail!("\"{}\" is a published IPv4 address and cannot be used in an IPv6 policy.", name);
            }
            return Ok(name.into());
        };
        if !found.iter().any(|alias| version_of(alias) == version) {
            fail!("\"{}\" is an IPv{} object, but the policy is for IPv{}.", name, 10 - version, version);
        }
        Ok(first.name.clone())
    }

    fn service_object(&mut self, protocol: &str, port: &str, versions: Versions) -> py::Result<String> {
        if protocol == ANY {
            return Ok("ALL".into());
        }
        if !port.is_empty() && self.model.aliases.contains(port) {
            return Ok(port.into());
        }
        let range = if port.is_empty() { "1-65535" } else { port };
        let ported = !port.is_empty() || WITH_PORTS.contains(&protocol);
        let wanted: Vec<(&str, String)> = if ported { protocol.split('/').map(|name| (name, range.into())).collect() } else { vec![] };
        if protocol == "icmp" && versions == Versions::BOTH {
            fail!("ICMP differs between IPv4 and IPv6. Add one policy for each version.");
        }
        let ping = if versions.v4 { "ICMP" } else { "ICMP6" };
        let b = self.b();
        for node in b.all(SERVICES) {
            let kind = b.get_or(node, "protocol", "TCP/UDP/SCTP").to_uppercase();
            let free = b.get(node, "fqdn").is_empty() && matches!(b.get(node, "iprange").as_str(), "" | "0.0.0.0");
            let own: Vec<(&str, String)> =
                TRANSPORTS.iter().map(|n| (*n, b.get(node, &format!("{}-portrange", n)))).filter(|(_, v)| !v.is_empty()).collect();
            let same = (!wanted.is_empty() && kind == "TCP/UDP/SCTP" && free && own == wanted)
                || (protocol == "icmp" && kind == ping && !b[node].settings.contains("icmptype"))
                || (kind == "IP" && ip_number(protocol).is_some_and(|n| b.get(node, "protocol-number") == n));
            if same {
                return Ok(b.name(node).into());
            }
        }
        let suffix = if port.is_empty() { String::new() } else { format!("-{}", port) };
        let shown = if protocol == "icmp" { ping.to_lowercase() } else { protocol.replace('/', "-") };
        let name = self.free_name(&format!("svc-{}{}", shown, suffix));
        let lines = if !wanted.is_empty() {
            wanted.iter().map(|(n, range)| format!("set {}-portrange {}", n, range)).collect()
        } else if let Some(number) = ip_number(protocol) {
            vec!["set protocol IP".into(), format!("set protocol-number {}", number)]
        } else {
            vec![format!("set protocol {}", ping)]
        };
        self.add_entry(SERVICES, &name, &lines, None, None)?;
        Ok(name)
    }

    fn check_service(&self, protocol: &str, port: &str) -> py::Result<()> {
        let Some(alias) = self.model.aliases.get(port).filter(|a| a.type_ == "service") else { return Ok(()) };
        let used: BTreeSet<&str> = alias.values.iter().filter_map(|v| v.split_once('/')).map(|(n, _)| n).collect();
        let allowed = |name: &&str| if protocol == "tcp/udp" { matches!(*name, "tcp" | "udp") } else { *name == protocol };
        if !used.iter().all(allowed) {
            fail!("Service \"{}\" uses {}, not {}.", port, used.into_iter().collect::<Vec<_>>().join("/"), protocol);
        }
        Ok(())
    }

    /// The name and the comment that hold a description.
    fn labels(&self, text: &str, own: &str) -> py::Result<(Option<String>, Option<String>)> {
        safe(text)?;
        let name = py::rstrip(py::head(text, 35));
        let others = self.model.rules.iter().filter(|r| r.id != own);
        let taken = others.filter_map(|r| r.node).any(|n| self.b().get(n, "name") == name);
        let label = (!name.is_empty() && !taken).then(|| quote(name));
        Ok((label, (name != text || taken).then(|| quote(text))))
    }

    /// The policies that can be edited.
    fn policies(&self) -> Vec<&Rule> {
        self.model.rules.iter().filter(|r| r.node.is_some_and(|n| !self.is_old(n))).collect()
    }
    fn is_old(&self, node: Node) -> bool {
        self.b()[node].parent.is_some_and(|section| self.b().name(section) == OLD_IPV6)
    }

    fn anchor(&self, position: &Position) -> py::Result<(Option<&Rule>, bool)> {
        let rules = self.policies();
        Ok(match position {
            Position::Before(id) => (Some(self.rule(id)?), true),
            Position::After(id) => (Some(self.rule(id)?), false),
            Position::First => (rules.first().copied(), !rules.is_empty()),
            Position::Last => (rules.last().copied(), false),
        })
    }

    fn ordered(&self) -> py::Result<()> {
        if self.b().sections(POLICIES).iter().any(|s| !self.b()[*s].moves.is_empty()) {
            fail!("This file contains move statements. Export the current configuration and edit that instead.");
        }
        Ok(())
    }

    fn move_command(&mut self, id: &str, other: &str, before: bool) {
        let scope = self.scope(false);
        self.emit(POLICIES, &[format!("move {} {} {}", id, if before { "before" } else { "after" }, other)], Some(scope));
    }

    fn alias(&self, name: &str) -> py::Result<&Alias> {
        match self.model.aliases.get(name) {
            Some(alias) => Ok(alias),
            None => fail!("No alias named \"{}\".", name),
        }
    }

    /// The IP version shared by all members of an address alias.
    fn version(&self, values: &[String]) -> py::Result<u8> {
        let mut versions = BTreeSet::new();
        for value in values {
            versions.insert(match (self.model.aliases.get(value), parse_address(value)) {
                (Some(alias), _) => version_of(alias),
                (None, Some(parsed)) => parsed.certain[0].0,
                (None, None) => fail!("values: \"{}\" is not an IP address or network.", value),
            });
        }
        match versions.pop_first() {
            Some(version) if versions.is_empty() => Ok(version),
            _ => fail!("values: an address alias holds one IP version. Create one alias for each version."),
        }
    }

    /// The network in a literal of an IP version.
    fn literal(&self, value: &str, version: u8) -> py::Result<Interval> {
        self.values().literal(value, "values", if version == 6 { "ipv6" } else { "ipv4" }, false)?;
        Ok(parse_address(value).map_or((version, 0, 0), |p| p.certain[0]))
    }

    /// The member list of a group. Literal addresses become objects.
    fn members(&mut self, values: &[String], version: u8) -> py::Result<String> {
        let mut names: Vec<String> = Vec::new();
        for value in values {
            let name = if self.model.aliases.contains(value) {
                self.of_version(value, version)?
            } else {
                self.literal(value, version)?;
                self.address_object(value, version)?
            };
            if !names.contains(&name) {
                names.push(name);
            }
        }
        Ok(quoted(names.iter().map(String::as_str)))
    }

    fn set_one(&mut self, section: &str, name: &str, value: &str) -> py::Result<()> {
        let node = self.section(section, true)?;
        let mut settings = Settings::default();
        put(&mut settings, name, value);
        self.change(node, &settings, section)
    }

    fn node_of(&self, id: &str) -> py::Result<Node> {
        Ok(self.rule(id)?.node.unwrap_or(ROOT))
    }
}

impl Editor for FortigateEditor {
    fn model(&self) -> &Firewall {
        &self.model
    }
    fn commands(&self) -> &[String] {
        &self.commands
    }
    fn rule(&self, id: &str) -> py::Result<&Rule> {
        let rule = find_rule(&self.model, id)?;
        if rule.node.is_some_and(|n| self.is_old(n)) {
            fail!("Policies in the old policy6 section cannot be edited. Upgrade FortiOS or change them on the unit.");
        }
        Ok(rule)
    }

    fn add_rule(&mut self, spec: &Json, position: &Position) -> py::Result<String> {
        self.ordered()?;
        let s = |key: &str| spec.str_at(key);
        if s("direction") != "in" {
            fail!("FortiGate policies have no direction; use interface and to_interface.");
        }
        self.check_service(s("protocol"), s("port"))?;
        let (mut addresses, pass) = (Settings::default(), s("action") == PASS);
        let versions = match s("ip_version") {
            "ipv4" => Versions::V4,
            "ipv6" => Versions { v4: false, v6: true },
            _ => Versions::BOTH,
        };
        self.address_settings(&mut addresses, "srcaddr", s("source"), versions)?;
        self.address_settings(&mut addresses, "dstaddr", s("destination"), versions)?;
        let service = self.service_object(s("protocol"), s("port"), versions)?;
        let (name, comments) = if s("description").is_empty() { (None, None) } else { self.labels(s("description"), "")? };
        let mut settings = Settings::default();
        name.into_iter().for_each(|name| put(&mut settings, "name", name));
        put(&mut settings, "srcintf", quoted(s("interface").split(',')));
        put(&mut settings, "dstintf", quoted(s("to_interface").split(',')));
        put(&mut settings, "action", if pass { "accept" } else { "deny" });
        addresses.iter().for_each(|(key, value)| settings.insert(key, value.clone()));
        put(&mut settings, "schedule", quote("always"));
        put(&mut settings, "service", quote(&service));
        put(&mut settings, "logtraffic", if spec.at("log").truthy() { "all" } else if pass { "utm" } else { "disable" });
        options(spec).iter().filter(|(_, value)| value.is_some()).for_each(|(key, value)| settings.insert(key, value.clone()));
        comments.into_iter().for_each(|text| put(&mut settings, "comments", text));
        if !spec.at("enabled").truthy() {
            put(&mut settings, "status", "disable");
        }
        let last = self.policies().iter().filter_map(|r| number(&r.id)).max().unwrap_or(0);
        let id = (last + 1).to_string();
        let (neighbour, before) = self.anchor(position)?;
        let node = neighbour.and_then(|n| n.node);
        // At the end no "move" command is needed.
        let end = self.policies().last().map(|r| r.node);
        let other = neighbour.filter(|n| before || Some(n.node) != end).map(|n| n.id.clone());
        let lines: Lines = settings.iter().map(|(k, v)| format!("set {} {}", k, v.as_deref().unwrap_or(""))).collect();
        self.add_entry(POLICIES, &id, &lines, node.filter(|_| before), node.filter(|_| !before))?;
        if let Some(other) = other {
            self.move_command(&id, &other, before);
        }
        Ok(id)
    }

    fn update_rule(&mut self, id: &str, changes: &Json) -> py::Result<String> {
        let Rule { protocol: own_protocol, port: own_port, versions, .. } = self.rule(id)?.clone();
        let given = |key: &str| changes.get(key).and_then(Json::as_str);
        let mut settings = Settings::default();
        for (key, tag) in [("interface", "srcintf"), ("to_interface", "dstintf")] {
            if let Some(names) = given(key) {
                put(&mut settings, tag, quoted(names.split(',')));
            }
        }
        for (key, tag) in [("source", "srcaddr"), ("destination", "dstaddr")] {
            let Some(spec) = given(key) else { continue };
            let negate = format!("{}-negate", tag);
            if self.b().get(self.node_of(id)?, &negate) == "enable" {
                settings.insert(&negate, None);
            }
            self.address_settings(&mut settings, tag, spec, versions)?;
        }
        if given("protocol").is_some() || given("port").is_some() {
            let protocol = given("protocol").unwrap_or(&own_protocol);
            let keep = given("protocol").is_none() || self.model.aliases.contains(&own_port);
            let port = given("port").unwrap_or(if keep { &own_port } else { "" });
            if !WITH_PORTS.contains(&protocol) && given("port").is_some() && !port.is_empty() {
                fail!("Give protocol and port together to change the service of this policy.");
            }
            self.check_service(protocol, port)?;
            let service = self.service_object(protocol, port, versions)?;
            put(&mut settings, "service", quote(&service));
        }
        options(changes).iter().for_each(|(key, value)| settings.insert(key, value.clone()));
        if let Some(action) = given("action") {
            put(&mut settings, "action", if action == PASS { "accept" } else { "deny" });
        }
        if let Some(log) = changes.get("log") {
            put(&mut settings, "logtraffic", if log.truthy() { "all" } else { "disable" });
        }
        if let Some(enabled) = changes.get("enabled") {
            settings.insert("status", if enabled.truthy() { None } else { Some("disable".into()) });
        }
        if let Some(description) = given("description") {
            let (name, comments) = self.labels(description, id)?;
            name.into_iter().for_each(|name| put(&mut settings, "name", name));
            comments.into_iter().for_each(|text| put(&mut settings, "comments", text));
        }
        self.change(self.node_of(id)?, &settings, POLICIES)?;
        Ok(id.into())
    }

    fn delete_rule(&mut self, id: &str) -> py::Result<()> {
        self.remove(POLICIES, self.node_of(id)?)
    }

    fn move_rule(&mut self, id: &str, position: &Position) -> py::Result<String> {
        self.ordered()?;
        let node = self.node_of(id)?;
        let (neighbour, before) = self.anchor(position)?;
        let Some(neighbour) = neighbour.filter(|n| n.node != Some(node)) else { return Ok(id.into()) };
        let (other, anchor) = (neighbour.id.clone(), &self.b()[neighbour.node.unwrap_or(ROOT)]);
        let place = if before { anchor.start } else { anchor.end };
        let (start, end) = (self.b()[node].start, self.b()[node].end);
        let raw = self.source()[start..end].to_string();
        self.move_command(id, &other, before);
        self.splice(vec![(start, end, String::new()), (place, place, raw)])?;
        Ok(id.into())
    }

    fn add_alias(&mut self, name: &str, kind: &str, values: &[String], description: &str) -> py::Result<()> {
        let comment = comment(description)?;
        if kind == "port" {
            return self.add_entry(SERVICES, name, &[port_lines(values)?, comment].concat(), None, None);
        }
        let version = self.version(values)?;
        if let ([value], false) = (values, self.model.aliases.contains(&values[0])) {
            let lines = address_lines(self.literal(value, version)?);
            return self.add_entry(&store(ADDRESSES, version), name, &[lines, comment].concat(), None, None);
        }
        let members = format!("set member {}", self.members(values, version)?);
        self.add_entry(&store("firewall addrgrp", version), name, &[vec![members], comment].concat(), None, None)
    }

    fn update_alias(&mut self, name: &str, values: Option<&[String]>, description: Option<&str>) -> py::Result<()> {
        let alias = self.alias(name)?;
        let (type_, section, node, version) = (alias.type_.clone(), alias.store, alias.node, version_of(alias));
        let mut settings = Settings::default();
        match (values, type_.as_str()) {
            (None, _) => {}
            (Some(values), "group") => {
                let members = self.members(values, version)?;
                put(&mut settings, "member", members);
            }
            (Some([value]), "ipmask" | "ipprefix") => {
                let line = address_lines(self.literal(value, version)?).remove(0);
                let (name, value) = line.trim_start_matches("set ").split_once(' ').unwrap_or_default();
                put(&mut settings, name, value);
            }
            (Some(values), "service") => {
                port_lines(values)?;
                for name in TRANSPORTS.iter().map(|n| format!("{}-portrange", n)).filter(|n| !self.b().get(node, n).is_empty()) {
                    put(&mut settings, &name, values.join(" "));
                }
            }
            _ => fail!("\"{}\" is a single address object. Create an alias with several values instead.", name),
        }
        if let Some(description) = description {
            comment(description)?;
            put(&mut settings, "comment", quote(description));
        }
        self.change(self.alias(name)?.node, &settings, section)
    }

    fn delete_alias(&mut self, name: &str) -> py::Result<()> {
        let alias = self.alias(name)?;
        self.remove(alias.store, alias.node)
    }

    fn add_forward(&mut self, spec: &Json) -> py::Result<String> {
        let s = |key: &str| spec.str_at(key);
        let interface = s("interface");
        let mut external = s("external").to_string();
        if external.is_empty() || external == interface || external.strip_suffix("ip") == Some(interface) {
            let host = self.model.interface(interface).and_then(|i| i.ip_set.certain.first().copied());
            external = match host {
                Some((4, low, _)) => Ipv4Addr::from(low as u32).to_string(),
                _ => "0.0.0.0".into(),
            };
        } else {
            self.values().literal(&external, "external", "ipv4", true)?;
        }
        for key in ["external_port", "local_port"] {
            if parse_ports(s(key)).is_none() {
                fail!("{} must be a port number or range on FortiGate.", key);
            }
        }
        let words = re!(r"[^A-Za-z0-9._-]+").sub(s("description"), |_| "-".into()).trim_matches('-').to_lowercase();
        let words = if words.is_empty() { format!("{}-{}", s("protocol"), s("external_port")) } else { words };
        let name = if s("name").is_empty() { self.free_name(&format!("vip-{}", words)) } else { s("name").into() };
        let mut lines = vec![
            format!("set extip {}", external),
            format!("set mappedip {}", quote(s("target"))),
            format!("set extintf {}", quote(interface)),
            "set portforward enable".into(),
            format!("set protocol {}", s("protocol")),
            format!("set extport {}", s("external_port")),
            format!("set mappedport {}", s("local_port")),
        ];
        lines.extend(comment(s("description"))?);
        if !spec.at("enabled").truthy() {
            lines.push("set status disable".into());
        }
        self.add_entry("firewall vip", &name, &lines, None, None)?;
        if spec.at("filter_rule").truthy() {
            let rule = obj! {
                "action" => PASS,
                "ip_version" => "ipv4",
                "interface" => interface,
                "to_interface" => s("to_interface"),
                "direction" => "in",
                "protocol" => s("protocol"),
                "source" => s("source"),
                "destination" => &name,
                "port" => s("local_port"),
                "log" => true,
                "enabled" => spec.at("enabled"),
                "description" => if s("description").is_empty() { &name } else { s("description") },
            };
            self.add_rule(&rule, &Position::Last)?;
        }
        Ok(name)
    }

    fn update_forward(&mut self, id: &str, changes: &Json) -> py::Result<String> {
        let node = self.forward(id)?.node;
        let given = |key: &str| changes.get(key).and_then(Json::as_str);
        if given("source").is_some() {
            fail!("On FortiGate the allowed source belongs to the policy that uses the VIP; update that rule.");
        }
        let mut settings = Settings::default();
        for (key, tag) in [("external_port", "extport"), ("local_port", "mappedport"), ("protocol", "protocol")] {
            if let Some(value) = given(key) {
                put(&mut settings, tag, value);
            }
        }
        if let Some(external) = given("external") {
            put(&mut settings, "extip", self.values().literal(external, "external", "ipv4", true)?);
        }
        for (key, tag) in [("target", "mappedip"), ("interface", "extintf")] {
            if let Some(value) = given(key) {
                put(&mut settings, tag, quote(value));
            }
        }
        if let Some(description) = given("description") {
            comment(description)?;
            put(&mut settings, "comment", quote(description));
        }
        if let Some(enabled) = changes.get("enabled") {
            settings.insert("status", if enabled.truthy() { None } else { Some("disable".into()) });
        }
        self.change(node, &settings, "firewall vip")?;
        Ok(id.into())
    }

    fn delete_forward(&mut self, id: &str) -> py::Result<()> {
        let used: Vec<&str> = self.model.rules.iter().filter(|r| r.forwards.iter().any(|f| f == id)).map(|r| r.id.as_str()).collect();
        if !used.is_empty() {
            fail!("The VIP is used by rule {}; delete or change that first.", used.join(", rule "));
        }
        self.remove("firewall vip", self.forward(id)?.node)
    }

    fn set_webgui(&mut self, field: &str, value: &str) -> py::Result<()> {
        if field != "protocol" {
            return self.set_one(GLOBAL, "admin-sport", value);
        }
        if value != "https" {
            fail!("Cleartext administration is not offered for FortiGate.");
        }
        self.set_one(GLOBAL, "admin-https-redirect", "enable")
    }

    fn set_ssh_enabled(&mut self, _: bool) -> py::Result<()> {
        fail!("On FortiGate SSH is enabled per interface; use interface.management.")
    }

    fn set_ssh_port(&mut self, value: &str) -> py::Result<()> {
        self.set_one(GLOBAL, "admin-ssh-port", value)
    }

    fn set_ntp(&mut self, servers: &[String]) -> py::Result<()> {
        const NTP: &str = "system ntp";
        let node = self.section(NTP, true)?;
        let mut lines = vec!["config ntpserver".to_string()];
        for (index, server) in servers.iter().enumerate() {
            lines.extend([format!("    edit {}", index + 1), format!("        set server {}", quote(server)), "    next".into()]);
        }
        lines.push("end".into());
        let b = self.b();
        let nested = b[node].children.iter().find(|c| b.name(**c) == "ntpserver").map(|c| (b[*c].start, b[*c].end));
        let (start, end) = nested.unwrap_or((b[node].close, b[node].close));
        let scope = b[node].parent;
        let text = self.text_of(&lines, 1);
        self.emit(NTP, &lines, scope);
        self.splice(vec![(start, end, text)])?;
        let mut settings = Settings::default();
        put(&mut settings, "ntpsync", "enable");
        put(&mut settings, "type", "custom");
        let node = self.section(NTP, true)?;
        self.change(node, &settings, NTP)
    }

    fn set_syslog(&mut self, servers: &[String]) -> py::Result<()> {
        if servers.len() > 4 {
            fail!("FortiGate accepts four syslog servers at most.");
        }
        for (name, server) in ["syslogd", "syslogd2", "syslogd3", "syslogd4"].iter().zip(servers) {
            let section = format!("log {} setting", name);
            let node = self.section(&section, true)?;
            let mut settings = Settings::default();
            put(&mut settings, "status", "enable");
            put(&mut settings, "server", quote(server));
            self.change(node, &settings, &section)?;
        }
        Ok(())
    }

    fn set_management(&mut self, interface: &str, services: &[String]) -> py::Result<()> {
        if let Some(service) = services.iter().find(|s| !MANAGEMENT.contains(&s.as_str())) {
            fail!("\"{}\" is not an administrative service. Use: {}.", service, MANAGEMENT.join(", "));
        }
        const INTERFACES: &str = "system interface";
        let own = self.model.interface(interface).map(|i| i.node);
        let Some(node) = own.or_else(|| self.b().all(INTERFACES).into_iter().find(|n| self.b().name(*n) == interface)) else {
            fail!("No entry \"{}\" in {}.", interface, INTERFACES);
        };
        let mut settings = Settings::default();
        settings.insert("allowaccess", (!services.is_empty()).then(|| services.join(" ")));
        self.change(node, &settings, INTERFACES)
    }
}
