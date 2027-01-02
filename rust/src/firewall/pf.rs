//! pfSense and OPNsense exports. Both configure the pf packet filter and share most of
//! their format; what differs is decided by `vendor`.
//!
//! OPNsense stores rules in two places: the older `<filter><rule>` list, shared with
//! pfSense, and the newer `OPNsense/Firewall/Filter` model. Both can be active at the same
//! time and are merged here in the order the product applies them.

use super::config::{Config, Node, Vendor, ROOT};
use super::ir::*;
use super::sets::{parse_address, parse_ports, union_of, FuzzySet, Universe, DYNAMIC};
use super::xml::Document;
use crate::dict::Dict;
use crate::py;
use crate::re;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use Universe::{Addresses, Ports};

pub const MVC_RULES: &str = "OPNsense/Firewall/Filter/rules";
pub const MVC_ALIASES: &str = "OPNsense/Firewall/Alias/aliases";
const DYNAMIC_ADDRESSES: &[&str] = &["dhcp", "pppoe", "ppp", "pptp", "l2tp", "dhcp6"];
const PRIVATE: &[&str] =
    &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fd00::/8", "fe80::/10"];
// Match options that depend on something the evaluator does not model.
const CONDITIONS: &[&str] = &["sched", "os", "tagged", "tcpflags1", "icmptype", "icmp6-type", "vlanprio", "received-on", "prio"];
const MVC_CONDITIONS: &[&str] = &["sched", "tcpflags1", "tagged", "icmptype", "icmp6type", "prio", "received-on"];

fn alias_kind(text: &str) -> AliasKind {
    match text {
        "host" | "network" | "networkgroup" => AliasKind::Address,
        "port" => AliasKind::Port,
        _ => AliasKind::Other,
    }
}

fn well_known_port(name: &str) -> &str {
    match name {
        "ssh" => "22",
        "telnet" => "23",
        "smtp" => "25",
        "domain" => "53",
        "http" => "80",
        "pop3" => "110",
        "ntp" => "123",
        "imap" => "143",
        "snmp" => "161",
        "ldap" => "389",
        "https" => "443",
        "ldaps" => "636",
        "imaps" => "993",
        "pop3s" => "995",
        "microsoft-ds" => "445",
        "ms-sql-s" => "1433",
        "mysql" => "3306",
        "rfb" => "5900",
        "isakmp" => "500",
        "ftp" => "21",
        other => other,
    }
}

/// Use the vendor's identifier when it is unique; otherwise derive one from the content.
pub fn stable_ids(d: &Document, nodes: &[Node], native: &[String], prefix: &str) -> Vec<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    native.iter().for_each(|n| *counts.entry(n).or_default() += 1);
    let mut taken: HashSet<String> = HashSet::new();
    let mut ids = Vec::with_capacity(nodes.len());
    for (node, name) in nodes.iter().zip(native) {
        let base = if name.is_empty() || counts[name.as_str()] > 1 {
            let raw = d.serialize(*node);
            let raw = re!(r">\s+<").sub(py::strip(&raw), |_| "><".into());
            format!("{}-{}", prefix, &py::sha256(raw)[..10])
        } else {
            name.clone()
        };
        let mut id = base.clone();
        let mut copy = 2;
        while !taken.insert(id.clone()) {
            id = format!("{}-{}", base, copy);
            copy += 1;
        }
        ids.push(id);
    }
    ids
}

fn protocols_of(text: &str) -> BTreeSet<String> {
    let lowered = text.to_lowercase();
    if lowered.is_empty() || lowered == ANY {
        return protocols(&[ANY]);
    }
    lowered.split('/').map(|name| if matches!(name, "ipv6-icmp" | "icmp6") { "icmp" } else { name }.to_string()).collect()
}

fn versions_of(text: &str) -> Versions {
    match text {
        "inet6" => Versions { v4: false, v6: true },
        "inet46" => Versions::BOTH,
        _ => Versions::V4,
    }
}

/// `any`, a name or an address; `!` marks a negated spec.
pub fn address_spec(d: &Document, element: Option<Node>) -> String {
    let Some(element) = element else { return String::new() };
    let negated = d.child(element, "not").is_some_and(|n| d.text(Some(n)) != "0");
    for &child in d.children(element) {
        let value = match d.tag(child) {
            ANY => return ANY.into(),
            "thisfirewall" => d.text_or(Some(child), "(self)"),
            "network" | "address" => d.text(Some(child)),
            _ => continue,
        };
        return if value.to_lowercase() == ANY {
            ANY.into()
        } else if value.is_empty() {
            String::new()
        } else {
            format!("{}{}", if negated { "!" } else { "" }, value)
        };
    }
    String::new()
}

fn port_spec(d: &Document, element: Option<Node>) -> String {
    let port = element.map_or("", |e| d.get(e, "port"));
    if port.to_lowercase() == ANY { String::new() } else { port.into() }
}

fn tokens(text: &str) -> Vec<&str> {
    text.split(|c: char| py::is_space(c) || c == ',').filter(|t| !t.is_empty()).collect()
}

fn number(d: &Document, node: Node, tag: &str, default: u64) -> u64 {
    let text = d.get(node, tag);
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) { text.parse().unwrap_or(u64::MAX) } else { default }
}

struct Adapter {
    model: Firewall,
    opnsense: bool,
    addresses: Rc<Resolver>,
    ports: Rc<Resolver>,
}

pub fn build(config: Config) -> Firewall {
    let opnsense = config.vendor == Vendor::OpnSense;
    let nothing = || Rc::new(Resolver::new(std::iter::empty(), Addresses));
    let mut a = Adapter { model: Firewall::new(config), opnsense, addresses: nothing(), ports: nothing() };
    a.interfaces();
    a.model.aliases = a.aliases();
    // An alias of the wrong kind is reported as unknown.
    let usable = |kind| a.model.aliases.iter().filter(move |(_, alias)| alias.kind == kind || alias.kind == AliasKind::Other);
    let (addresses, ports) = (Resolver::new(usable(AliasKind::Address), Addresses), Resolver::new(usable(AliasKind::Port), Ports));
    (a.addresses, a.ports) = (Rc::new(addresses), Rc::new(ports));
    a.settings();
    a.model.filter_node = a.d().child(ROOT, "filter");
    a.model.rules = a.rules();
    a.model.forwards = a.forwards();
    a.model.auto_rules = a.auto_rules();
    a.model
}

impl Adapter {
    fn d(&self) -> &Document {
        self.model.config.xml()
    }

    fn interfaces(&mut self) {
        let d = self.model.config.xml();
        let section = d.child(ROOT, "interfaces");
        let mut found = Vec::new();
        for (index, &node) in section.map_or(&[][..], |s| d.children(s)).iter().enumerate() {
            let name = d.tag(node).to_lowercase();
            let address = d.get(node, "ipaddr");
            let dynamic = DYNAMIC_ADDRESSES.contains(&address.to_lowercase().as_str());
            let mut ranges = Vec::new();
            let mut network = FuzzySet::empty(Addresses);
            let sized = |address: &str, tag: &str, default: &str| parse_address(&format!("{}/{}", address, d.get_or(node, tag, default)));
            if let Some(parsed) = parse_address(address) {
                ranges.extend(&parsed.certain);
                network = sized(address, "subnet", "32").unwrap_or(parsed);
            } else if dynamic {
                let value = (DYNAMIC, index as u128, index as u128);
                ranges.push(value);
                network = FuzzySet { certain: vec![value], ..FuzzySet::unresolved(&format!("the {} network", name), Addresses) };
            }
            let address6 = d.get(node, "ipaddrv6");
            if let Some(parsed) = parse_address(address6) {
                ranges.extend(&parsed.certain);
                network = union_of([network, sized(address6, "subnetv6", "128").unwrap_or(parsed)], Addresses);
            }
            let wan = name == "wan" || (name != "lan" && (dynamic || !d.get(node, "gateway").is_empty()));
            found.push(Interface {
                node,
                label: d.get(node, "descr").into(),
                address: address.into(),
                ip_set: FuzzySet::of(ranges, Addresses),
                network,
                ip6_set: FuzzySet::empty(Universe::Addresses),
                network6: FuzzySet::empty(Universe::Addresses),
                ipv6: if address6.to_lowercase() == "none" { String::new() } else { address6.into() },
                wan,
                enabled: d.flag(d.child(node, "enable")),
                segment: !wan && name != "lan",
                management: None,
                name,
            });
        }
        let mut groups = Dict::default();
        for entry in d.all(ROOT, "ifgroups/ifgroupentry") {
            let members = d.get(entry, "members").to_lowercase();
            groups.insert(&d.get(entry, "ifname").to_lowercase(), tokens(&members).into_iter().map(String::from).collect());
        }
        self.model.interfaces_node = section;
        self.model.interfaces = found;
        self.model.groups = groups;
    }

    fn aliases(&self) -> Dict<Alias> {
        let d = self.d();
        let mut found = Dict::default();
        let mut add = |node, kind: String, usable: bool, values: &str, description: &str, store| {
            let name = d.get(node, "name").to_string();
            let alias = Alias {
                kind: if usable { alias_kind(&kind) } else { AliasKind::Other },
                values: values.split(py::is_space).filter(|v| !v.is_empty()).map(String::from).collect(),
                node,
                description: description.into(),
                store,
                type_: kind,
                name: name.clone(),
            };
            found.insert(&name, alias);
        };
        for node in d.all(ROOT, "aliases/alias") {
            add(node, d.get_or(node, "type", "host").to_lowercase(), true, d.get(node, "address"), d.get(node, "descr"), "legacy");
        }
        if self.opnsense {
            for node in d.all(ROOT, &format!("{}/alias", MVC_ALIASES)) {
                // A disabled alias is empty at run time, so its rules cannot be evaluated.
                let enabled = d.get_or(node, "enabled", "1") == "1";
                add(node, d.get_or(node, "type", "host").to_lowercase(), enabled, d.get(node, "content"), d.get(node, "description"), "mvc");
            }
        }
        found
    }

    fn literal_address(&self, name: &str) -> Option<FuzzySet> {
        let lowered = name.to_lowercase();
        if lowered == ANY {
            return Some(FuzzySet::everything(Addresses));
        }
        if matches!(lowered.as_str(), "(self)" | "self" | "thisfirewall") {
            return Some(union_of(self.model.interfaces.iter().map(|i| i.ip_set.clone()), Addresses));
        }
        for item in &self.model.interfaces {
            let (set, what) = if lowered == item.name {
                (&item.network, "network")
            } else if lowered.strip_suffix("ip") == Some(&item.name) {
                (&item.ip_set, "address")
            } else {
                continue;
            };
            let missing = || FuzzySet::unresolved(&format!("the {} {}", item.name, what), Addresses);
            return Some(if set.possible.is_empty() { missing() } else { set.clone() });
        }
        parse_address(name)
    }

    /// Resolve a written address: `any`, a comma-separated list, or a negated one.
    fn address_set(&self, spec: &str) -> FuzzySet {
        if spec.is_empty() {
            return FuzzySet::unresolved("an empty address", Addresses);
        }
        let (negated, list) = spec.strip_prefix('!').map_or((false, spec), |s| (true, s));
        let result = self.addresses.resolve(&tokens(list), &|name| self.literal_address(name));
        if negated { result.inverted() } else { result }
    }

    fn port_set(&self, spec: &str) -> FuzzySet {
        if spec.is_empty() {
            return FuzzySet::everything(Ports);
        }
        self.ports.resolve(&tokens(spec), &|name| {
            let lowered = name.to_lowercase();
            if lowered == ANY {
                return Some(FuzzySet::everything(Ports));
            }
            parse_ports(well_known_port(&lowered)).or_else(|| parse_ports(name))
        })
    }

    fn expand(&self, names: &str) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        for name in names.to_lowercase().split(',').map(py::strip) {
            let single = [name.to_string()];
            let members = self.model.groups.get(name).map_or(if name.is_empty() { &[][..] } else { &single }, |g| g.as_slice());
            for member in members {
                if !result.contains(member) {
                    result.push(member.clone());
                }
            }
        }
        if result.is_empty() { vec![ANY.into()] } else { result }
    }

    fn is_disabled(&self, node: Node) -> bool {
        let d = self.d();
        let Some(element) = d.child(node, "disabled") else { return false };
        if !self.opnsense {
            // pfSense tests the presence of the element, not its text.
            return true;
        }
        // Written as <disabled>1</disabled>; 0 and an empty element of the newer model mean enabled.
        if !d.attribute(node, "uuid").is_empty() && d.child(node, "sequence").is_some() {
            return d.text(Some(element)) == "1";
        }
        d.text_or(Some(element), "1") != "0"
    }

    fn conditions(&self, node: Node, names: &[&str]) -> Vec<String> {
        names.iter().filter(|t| !matches!(self.d().get(node, t), "" | ANY)).map(|t| t.to_string()).collect()
    }

    fn legacy_rules(&self) -> Vec<Rule> {
        let d = self.d();
        let nodes = d.all(ROOT, "filter/rule");
        let native: Vec<String> = nodes.iter().map(|n| d.get_or(*n, "tracker", d.attribute(*n, "uuid")).to_string()).collect();
        let mut rules = Vec::new();
        for (&node, id) in nodes.iter().zip(stable_ids(d, &nodes, &native, "rule")) {
            let written = d.get(node, "interface").to_lowercase();
            let floating = d.child(node, "floating").is_some();
            let protocol = d.get_or(node, "protocol", ANY).to_lowercase();
            let (from, to) = (d.child(node, "source"), d.child(node, "destination"));
            let (source, destination) = (address_spec(d, from), address_spec(d, to));
            let family = d.get_or(node, "ipprotocol", "inet").to_lowercase();
            let port = port_spec(d, to);
            rules.push(Rule {
                interfaces: self.expand(&written),
                interface: written,
                source_set: self.address_set(&source),
                destination_set: self.address_set(&destination),
                source,
                destination,
                services: vec![Service {
                    protocols: protocols_of(&protocol),
                    ports: self.port_set(&port),
                    source_ports: self.port_set(&port_spec(d, from)),
                    unknown: vec![],
                }],
                port,
                direction: if floating { d.get_or(node, "direction", "in").to_lowercase() } else { "in".into() },
                versions: versions_of(&family),
                explicit_ipv6: matches!(family.as_str(), "inet6" | "inet46") || matches!(protocol.as_str(), "icmp6" | "ipv6-icmp"),
                protocol,
                description: d.get(node, "descr").into(),
                enabled: !self.is_disabled(node),
                log: d.flag(d.child(node, "log")),
                quick: !floating || d.flag(d.child(node, "quick")),
                floating,
                conditions: self.conditions(node, CONDITIONS),
                link: d.get(node, "associated-rule-id").into(),
                ..Rule::new(&id, Some(node), &d.get_or(node, "type", PASS).to_lowercase())
            });
        }
        rules
    }

    fn mvc_rules(&self) -> Vec<Rule> {
        let d = self.d();
        let nodes = d.all(ROOT, &format!("{}/rule", MVC_RULES));
        let native: Vec<String> = nodes.iter().map(|n| d.attribute(*n, "uuid").to_string()).collect();
        let mut rules = Vec::new();
        for (&node, id) in nodes.iter().zip(stable_ids(d, &nodes, &native, "rule")) {
            let written = d.get(node, "interface").to_lowercase();
            let protocol = d.get_or(node, "protocol", ANY).to_lowercase();
            let family = d.get_or(node, "ipprotocol", "inet").to_lowercase();
            let port = d.get(node, "destination_port").to_string();
            let inverted = d.get(node, "interfacenot") == "1";
            let mut interfaces = self.expand(&written);
            if inverted {
                interfaces = self.model.interfaces.iter().map(|i| i.name.clone()).filter(|n| !interfaces.contains(n)).collect();
                if interfaces.is_empty() {
                    interfaces.push("(none)".into());
                }
            }
            let side = |name: &str| {
                let negated = d.get(node, &format!("{}_not", name)) == "1";
                format!("{}{}", if negated { "!" } else { "" }, d.get_or(node, &format!("{}_net", name), ANY))
            };
            let (source, destination) = (side("source"), side("destination"));
            rules.push(Rule {
                floating: inverted || written.contains(',') || written.is_empty(),
                interface: format!("{}{}", if inverted { "!" } else { "" }, written),
                interfaces,
                source_set: self.address_set(&source),
                destination_set: self.address_set(&destination),
                source,
                destination,
                services: vec![Service {
                    protocols: protocols_of(&protocol),
                    ports: self.port_set(&port),
                    source_ports: self.port_set(d.get(node, "source_port")),
                    unknown: vec![],
                }],
                protocol,
                port,
                direction: d.get_or(node, "direction", "in").to_lowercase(),
                versions: versions_of(&family),
                explicit_ipv6: matches!(family.as_str(), "inet6" | "inet46"),
                description: d.get(node, "description").into(),
                enabled: d.get_or(node, "enabled", "1") == "1",
                log: d.flag(d.child(node, "log")),
                quick: d.get_or(node, "quick", "1") == "1",
                conditions: self.conditions(node, MVC_CONDITIONS),
                ..Rule::new(&id, Some(node), &d.get_or(node, "action", PASS).to_lowercase())
            });
        }
        rules
    }

    fn rules(&self) -> Vec<Rule> {
        // pf evaluates floating rules, then interface groups, then single interfaces. Inside
        // a class the newer model of OPNsense is registered first.
        let order = |r: &Rule| if r.floating { 0 } else if self.model.groups.contains(&r.interface) { 1 } else { 2 };
        let mut ranked = Vec::new();
        if self.opnsense {
            ranked.extend(self.mvc_rules().into_iter().map(|r| ((order(&r), 0, number(self.d(), r.node.unwrap_or(ROOT), "sequence", 1)), r)));
        }
        ranked.extend(self.legacy_rules().into_iter().map(|r| ((order(&r), 1, 0), r)));
        ranked.sort_by_key(|item| item.0);
        ranked.into_iter().map(|item| item.1).collect()
    }

    fn forwards(&self) -> Vec<Forward> {
        let d = self.d();
        let nodes = d.all(ROOT, "nat/rule");
        let native: Vec<String> = nodes.iter().map(|n| d.attribute(*n, "uuid").to_string()).collect();
        let mut result = Vec::new();
        for (&node, id) in nodes.iter().zip(stable_ids(d, &nodes, &native, "nat")) {
            let interface = d.get(node, "interface").to_lowercase();
            let (source, external) = (address_spec(d, d.child(node, "source")), address_spec(d, d.child(node, "destination")));
            let source = or_any(&source).to_string();
            let external_port = port_spec(d, d.child(node, "destination"));
            let local_port = d.get(node, "local-port").to_string();
            let target = d.get(node, "target").to_string();
            let link = d.get(node, "associated-rule-id").to_string();
            result.push(Forward {
                id,
                node,
                interfaces: self.expand(&interface),
                interface,
                protocols: protocols_of(d.get_or(node, "protocol", if self.opnsense { ANY } else { "tcp" })),
                source_set: self.address_set(&source),
                source,
                external_set: self.address_set(or_any(&external)),
                external,
                external_ports: self.port_set(&external_port),
                target_set: self.address_set(&target),
                target,
                local_ports: self.port_set(if local_port.is_empty() { &external_port } else { &local_port }),
                external_port,
                local_port,
                enabled: !self.is_disabled(node),
                description: d.get(node, "descr").into(),
                passes: link == PASS || d.get(node, "pass") == PASS,
                excluded: d.flag(d.child(node, "nordr")),
                used: true,
                link,
            });
        }
        if self.opnsense {
            result.sort_by_key(|f| number(d, f.node, "sequence", 0));
        }
        result
    }

    fn ssh_enabled(&self, node: Node) -> bool {
        let d = self.d();
        if self.opnsense {
            return d.child(node, "enabled").is_some_and(|e| d.text(Some(e)) != "0");
        }
        d.flag(d.child(node, "enable")) || d.flag(d.child(node, "enabled"))
    }

    fn antilockout(&self) -> bool {
        let d = self.d();
        let disabled = d.first(ROOT, "system/webgui/noantilockout").is_some();
        let filters = if self.opnsense { d.all(ROOT, "OPNsense/Firewall/Filter") } else { vec![] };
        !disabled && !filters.iter().flat_map(|f| d.descendants(*f, "no_antilockout")).any(|n| d.text(Some(n)) == "1")
    }

    fn settings(&mut self) {
        let d = self.model.config.xml();
        let webgui = d.first(ROOT, "system/webgui");
        let protocol = webgui.map_or("https", |w| d.get_or(w, "protocol", "https")).to_lowercase();
        let port = webgui.map_or("", |w| d.get(w, "port"));
        let port = if !port.is_empty() { port } else if protocol == "http" { "80" } else { "443" };
        let webgui = AdminService { enabled: webgui.is_some(), port: port.into(), protocol, node: webgui };
        let ssh = d.first(ROOT, "system/ssh").map_or_else(AdminService::default, |node| AdminService {
            enabled: self.ssh_enabled(node),
            protocol: "ssh".into(),
            port: d.get_or(node, "port", "22").into(),
            node: Some(node),
        });
        let mut syslog_node = d.child(ROOT, "syslog");
        let mut syslog: Vec<String> = syslog_node.map_or_else(Vec::new, |node| {
            ["remoteserver", "remoteserver2", "remoteserver3"].iter().map(|t| d.get(node, t)).filter(|t| !t.is_empty()).map(String::from).collect()
        });
        let (mut ntp, mut ntp_node) = (Vec::new(), None);
        for path in ["ntp/timeservers", "system/timeservers", "ntp"] {
            let Some(node) = d.first(ROOT, path) else { continue };
            if ntp_node.is_none() || !d.text(Some(node)).is_empty() {
                ntp_node = Some(node);
                ntp = d.text(Some(node)).split(py::is_space).filter(|t| !t.is_empty()).map(String::from).collect();
                if !ntp.is_empty() {
                    break;
                }
            }
        }
        let (ipsec, openvpn) = (d.child(ROOT, "ipsec"), d.child(ROOT, "openvpn"));
        let mut tunnels = Vec::new();
        let phases = ipsec.map_or_else(Vec::new, |s| d.all(s, "phase1"));
        let servers = openvpn.map_or(&[][..], |s| d.children(s)).iter().copied();
        for node in phases.into_iter().chain(servers.filter(|n| matches!(d.tag(*n), "openvpn-server" | "openvpn-client"))) {
            tunnels.push(Tunnel { mode: d.get(node, "mode").to_lowercase(), node });
        }
        if self.opnsense {
            if let Some(node) = d.first(ROOT, "OPNsense/Syslog") {
                syslog_node = Some(node);
                if d.text_or(d.first(node, "general/enabled"), "1") == "1" {
                    for item in d.all(node, "destinations/destination") {
                        if d.get_or(item, "enabled", "1") == "1" && !d.get(item, "hostname").is_empty() {
                            syslog.push(d.get(item, "hostname").into());
                        }
                    }
                }
            }
            for node in d.all(ROOT, "OPNsense/Swanctl/Connections/Connection") {
                tunnels.push(Tunnel { mode: if d.get(node, "aggressive") == "1" { "aggressive" } else { "main" }.into(), node });
            }
            for node in d.all(ROOT, "OPNsense/OpenVPN/Instances/Instance") {
                tunnels.push(Tunnel { mode: "tls".into(), node });
            }
        }
        let model = &mut self.model;
        (model.webgui, model.ssh) = (webgui, ssh);
        (model.syslog, model.syslog_node) = (syslog, syslog_node);
        (model.ntp, model.ntp_node) = (ntp, ntp_node);
        model.vpn_section = ipsec.is_some() || openvpn.is_some();
        model.tunnels = tunnels;
    }

    fn auto_rules(&self) -> Vec<Rule> {
        let d = self.d();
        let mut rules = Vec::new();
        let everything = FuzzySet::everything(Addresses);
        let private = union_of(PRIVATE.iter().filter_map(|n| parse_address(n)), Addresses);
        for item in self.model.interfaces.iter().filter(|i| d.flag(d.child(i.node, "blockpriv"))) {
            rules.push(Rule {
                interfaces: vec![item.name.clone()],
                source: "private networks".into(),
                destination: ANY.into(),
                source_set: private.clone(),
                destination_set: everything.clone(),
                services: vec![Service::default()],
                versions: Versions::BOTH,
                description: format!("Block private networks on {}", item.name),
                ..Rule::new(&format!("auto-private-{}", item.name), Some(item.node), BLOCK)
            });
        }
        let services = [&self.model.webgui, &self.model.ssh];
        let ports: Vec<&str> = services.iter().filter(|s| s.enabled && is_digits(&s.port)).map(|s| s.port.as_str()).collect();
        let names: Vec<&str> = self.model.interfaces.iter().map(|i| i.name.as_str()).collect();
        if let (true, Some(first), false) = (self.antilockout(), names.first(), ports.is_empty()) {
            let name = ["lan", "opt1"].into_iter().find(|n| names.contains(n)).unwrap_or(first);
            rules.push(Rule {
                interfaces: vec![name.into()],
                source: ANY.into(),
                destination: "(self)".into(),
                source_set: everything,
                destination_set: self.address_set("(self)"),
                services: vec![Service {
                    protocols: protocols(&["tcp"]),
                    ports: union_of(ports.iter().filter_map(|p| parse_ports(p)), Ports),
                    ..Service::default()
                }],
                versions: Versions::BOTH,
                description: format!("Anti-lockout rule on {}", name),
                ..Rule::new("auto-antilockout", self.model.webgui.node, PASS)
            });
        }
        rules
    }
}

pub fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}
