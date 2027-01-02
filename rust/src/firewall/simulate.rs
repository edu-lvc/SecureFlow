//! Answers "would this packet be accepted?" from the exported configuration.
//!
//! The evaluator follows the documented order of each vendor: port forwards first, then the
//! rules created by the firewall itself, then user rules. When an object cannot be read from
//! the export it follows both possibilities and reports the answer as uncertain if they
//! differ.

use super::ir::*;
use super::pf::is_digits;
use super::sets::{is_private, parse_address, parse_ip, FuzzySet, DYNAMIC};
use crate::fail;
use crate::json::Json;
use crate::obj;
use crate::py;
use std::collections::HashSet;

pub type Point = (u8, u128);
/// True, false, or None when the export cannot tell.
type Answer = Option<bool>;

pub const PROTOCOLS: &[&str] = &["tcp", "udp", "icmp", "sctp", "esp", "gre"];
pub const UNKNOWN: &str = "unknown";

/// Public addresses used only as stand-ins for "some Internet host" while evaluating rules.
fn internet_hosts(version: u8) -> &'static [&'static str] {
    if version == 4 { &["45.90.7.7", "91.198.7.7", "151.101.7.7", "185.70.7.7"] } else { &["2a0b:7:7::7", "2600:7:7::7"] }
}

#[derive(Clone)]
pub struct Packet<'a> {
    pub interface: &'a Interface,
    pub source: Point,
    pub destination: Point,
    pub protocol: String,
    pub port: Option<u16>,
    /// None: unknown.
    pub egress: Option<&'a str>,
    pub to_firewall: bool,
}

impl Packet<'_> {
    fn version(&self) -> u8 {
        [self.source.0, self.destination.0].into_iter().find(|v| *v != DYNAMIC).unwrap_or(4)
    }
}

#[derive(Clone)]
pub struct Decision<'a> {
    pub action: String,
    pub certain: bool,
    pub rule: Option<&'a Rule>,
    pub forward: Option<&'a Forward>,
    pub interface: String,
    pub reasons: Vec<String>,
}

impl<'a> Decision<'a> {
    fn plain(action: &str, certain: bool, interface: &str, reasons: Vec<String>) -> Decision<'a> {
        Decision { action: action.into(), certain, rule: None, forward: None, interface: interface.into(), reasons }
    }
    pub fn verdict(&self) -> &'static str {
        match (self.certain, self.action == PASS) {
            (false, _) => UNKNOWN,
            (true, true) => PASS,
            (true, false) => BLOCK,
        }
    }
    pub fn to_json(&self) -> Json {
        obj! {
            "verdict" => self.verdict(),
            "interface" => &self.interface,
            "decided_by" => self.rule.map(|r| obj! {"id" => &r.id, "description" => &r.description, "action" => &r.action}),
            "port_forward" => self.forward.map(|f| f.id.as_str()),
            "reasons" => &self.reasons,
        }
    }
}

fn first_ip(interface: &Interface, version: u8) -> Option<Point> {
    let find = |space: u8| interface.addresses().find(|i| i.0 == space).map(|i| (i.0, i.1));
    // The run-time address of a DHCP interface has no value here, only an identity.
    find(version).or_else(|| if version == 4 { find(DYNAMIC) } else { None })
}

fn mentioned(model: &Firewall) -> impl Iterator<Item = &FuzzySet> {
    let sources = model.rules.iter().chain(&model.local_rules).map(|r| &r.source_set);
    sources.chain(model.rules.iter().map(|r| &r.destination_set)).filter(|s| s.unknown.is_empty() && !s.is_everything())
}

/// A host of the interface network that no rule names individually, when there is one.
fn representative(model: &Firewall, interface: &Interface, version: u8) -> Option<Point> {
    let &(space, low, high) = interface.networks().find(|i| i.0 == version)?;
    let own = first_ip(interface, version);
    let singles: HashSet<u128> =
        mentioned(model).filter(|s| matches!(s.certain[..], [(v, a, b)] if v == version && a == b)).map(|s| s.certain[0].1).collect();
    // Skip network and broadcast addresses; start high to avoid usual server addresses.
    let candidates = (low.max(high.saturating_sub(512)).saturating_add(1)..high).rev();
    let free = candidates.into_iter().find(|value| Some((space, *value)) != own && !singles.contains(value));
    free.or(if Some((space, low)) != own { Some(low) } else { None }).map(|value| (space, value))
}

fn internet(model: &Firewall, version: u8) -> Point {
    let points: Vec<Point> = internet_hosts(version).iter().filter_map(|text| parse_ip(text)).collect();
    let free = points.iter().find(|p| !mentioned(model).any(|s| s.contains(p.0, p.1) == Some(true)));
    *free.unwrap_or(&points[0])
}

/// The interface with the smallest network that holds an address.
fn owner(model: &Firewall, point: Point) -> Option<&Interface> {
    let mut best: Option<(u128, &Interface)> = None;
    for item in &model.interfaces {
        for &(space, low, high) in item.networks() {
            if space == point.0 && (low..=high).contains(&point.1) && best.is_none_or(|b| high - low < b.0) {
                best = Some((high - low, item));
            }
        }
    }
    best.map(|b| b.1)
}

fn wan(model: &Firewall) -> py::Result<&Interface> {
    match model.wans().find(|i| i.enabled).or_else(|| model.wans().next()) {
        Some(item) => Ok(item),
        None => fail!("No WAN interface could be identified in this configuration."),
    }
}

/// Resolve an endpoint name to an address and the interface it belongs to.
fn endpoint<'a>(model: &'a Firewall, text: &str, version: u8) -> py::Result<(Point, Option<&'a Interface>)> {
    if text == "internet" {
        return Ok((internet(model, version), Some(wan(model)?)));
    }
    if let Some(interface) = model.interface(text) {
        if interface.wan {
            return Ok((internet(model, version), Some(interface)));
        }
        return match representative(model, interface, version) {
            Some(point) => Ok((point, Some(interface))),
            None => fail!("Interface {} has no IPv{} network in the export; use an address.", text, version),
        };
    }
    match parse_address(text).map(|s| s.certain[0]) {
        Some((space, low, high)) if low == high => Ok(((space, low), owner(model, (space, low)))),
        _ => {
            let names: Vec<&str> = model.interfaces.iter().map(|i| i.name.as_str()).collect();
            fail!(
                "\"{}\" is not an address, an interface name, \"internet\" or \"firewall\". Interfaces: {}.",
                text,
                if names.is_empty() { "none".into() } else { names.join(", ") }
            )
        }
    }
}

fn version_of(text: &str) -> Option<u8> {
    parse_address(text).map(|s| s.certain[0].0)
}

pub fn make_packet<'a>(
    model: &'a Firewall, source: &str, destination: &str, protocol: &str, port: Option<i64>, interface: Option<&str>,
) -> py::Result<Packet<'a>> {
    let protocol = protocol.to_lowercase();
    if !PROTOCOLS.contains(&protocol.as_str()) {
        fail!("Unsupported protocol {}. Use one of: {}.", protocol, PROTOCOLS.join(", "));
    }
    let port = if matches!(protocol.as_str(), "tcp" | "udp" | "sctp") {
        match port.and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0) {
            Some(port) => Some(port),
            None => fail!("A port between 1 and 65535 is needed for {}.", protocol),
        }
    } else {
        None
    };
    let version = version_of(destination).or_else(|| version_of(source)).unwrap_or(4);
    if version_of(source).unwrap_or(version) != version {
        fail!("Source and destination use different IP versions.");
    }
    let (source, mut ingress) = endpoint(model, source, version)?;
    if let Some(name) = interface.filter(|n| !n.is_empty()) {
        ingress = model.interface(name);
        if ingress.is_none() {
            fail!("Unknown interface: {}", name);
        }
    }
    let interface = match ingress {
        Some(item) => item,
        None => wan(model)?,
    };
    if destination == "firewall" {
        let Some(destination) = first_ip(interface, version) else {
            fail!("Interface {} has no address in the export.", interface.name);
        };
        return Ok(Packet { interface, source, destination, protocol, port, egress: None, to_firewall: true });
    }
    let (destination, owner) = endpoint(model, destination, version)?;
    let public = destination.0 != DYNAMIC && !is_private(destination.0, destination.1);
    let egress = owner.or_else(|| if public { wan(model).ok() } else { None }).map(|i| i.name.as_str());
    Ok(Packet { interface, source, destination, protocol, port, egress, to_firewall: is_own(model, destination) })
}

fn is_own(model: &Firewall, point: Point) -> bool {
    model.interfaces.iter().any(|i| [&i.ip_set, &i.ip6_set].iter().any(|s| s.contains(point.0, point.1) == Some(true)))
}

fn all(answers: &[Answer]) -> Answer {
    if answers.contains(&Some(false)) {
        Some(false)
    } else if answers.contains(&None) {
        None
    } else {
        Some(true)
    }
}

fn service_match(rule: &Rule, packet: &Packet) -> Answer {
    let mut result = Some(false);
    for service in &rule.services {
        let answer = if !service.unknown.is_empty() {
            None
        } else if !service.any_protocol() && !service.protocols.contains(&packet.protocol) {
            Some(false)
        } else {
            match packet.port {
                Some(port) if !(service.any_protocol() && service.ports.is_everything()) => {
                    all(&[service.ports.contains(1, port.into()), if service.source_ports.is_everything() { Some(true) } else { None }])
                }
                _ => Some(true),
            }
        };
        match answer {
            Some(true) => return answer,
            None => result = None,
            Some(false) => {}
        }
    }
    result
}

/// Whether a rule matches.
fn matches(rule: &Rule, packet: &Packet, interface: &str, forward: Option<&Forward>) -> Answer {
    if !rule.enabled || !rule.on(interface) || !rule.versions.has(packet.version()) {
        return Some(false);
    }
    let egress = if rule.leaves_anywhere() { Some(true) } else { packet.egress.map(|name| rule.out_interfaces.iter().any(|i| i == name)) };
    let destination = match forward {
        Some(f) if rule.forwards.contains(&f.id) => Some(true),
        _ => match rule.destination_set.contains(packet.destination.0, packet.destination.1) {
            // FortiOS: "all" does not stop published traffic unless match-vip is enabled.
            Some(true) if forward.is_some() && rule.skips_forwarded => if rule.action == PASS { None } else { Some(false) },
            answer => answer,
        },
    };
    let source = rule.source_set.contains(packet.source.0, packet.source.1);
    match all(&[egress, source, destination, service_match(rule, packet)]) {
        Some(true) if !rule.conditions.is_empty() => None,
        answer => answer,
    }
}

fn why(rule: &Rule) -> String {
    let services = rule.services.iter().flat_map(|s| s.unknown.iter().chain(&s.ports.unknown));
    let mut names: Vec<&str> = Vec::new();
    for name in rule.source_set.unknown.iter().chain(&rule.destination_set.unknown).chain(services).chain(&rule.conditions) {
        if !names.contains(&name.as_str()) {
            names.push(name);
        }
    }
    let names = if names.is_empty() { "its egress interface or source port".into() } else { names.join(", ") };
    format!("Rule {} may or may not match: it depends on {}, which the export does not define.", rule.id, names)
}

fn walk<'a>(
    rules: impl Iterator<Item = &'a Rule>, packet: &Packet, interface: &str, direction: &str, default: &str, forward: Option<&'a Forward>,
) -> Decision<'a> {
    let mut settled: Vec<(&str, Option<&Rule>)> = Vec::new();
    let mut pending: Vec<(&str, Option<&Rule>)> = vec![(default, None)];
    let mut reasons = Vec::new();
    for rule in rules {
        if rule.action == MATCH || (rule.direction != direction && rule.direction != ANY) {
            continue;
        }
        let answer = matches(rule, packet, interface, forward);
        if answer == Some(false) {
            continue;
        }
        if answer.is_none() {
            reasons.push(why(rule));
        }
        let entry = (rule.action.as_str(), Some(rule));
        match (rule.quick, answer.is_some()) {
            (true, true) => {
                pending = vec![entry];
                break;
            }
            (true, false) => settled.push(entry),
            // Without "quick" the last matching rule wins.
            (false, true) => pending = vec![entry],
            (false, false) => pending.push(entry),
        }
    }
    settled.extend(pending);
    let (action, rule) = settled[settled.len() - 1];
    let certain = settled.iter().all(|(a, _)| (*a == PASS) == (action == PASS));
    Decision {
        action: action.into(),
        certain,
        rule,
        forward,
        interface: packet.interface.name.clone(),
        reasons: if certain { vec![] } else { reasons },
    }
}

/// Apply the port forwards. The error says why it cannot be known whether one applies.
fn translate<'a>(model: &'a Firewall, packet: &mut Packet<'a>) -> Result<Option<&'a Forward>, String> {
    for forward in model.forwards.iter().filter(|f| f.enabled) {
        if !forward.interfaces.iter().any(|i| *i == packet.interface.name || i == ANY) {
            continue;
        }
        if !forward.protocols.contains(ANY) && !forward.protocols.contains(&packet.protocol) {
            continue;
        }
        let answer = all(&[
            forward.source_set.contains(packet.source.0, packet.source.1),
            forward.external_set.contains(packet.destination.0, packet.destination.1),
            packet.port.map_or(Some(true), |p| forward.external_ports.contains(1, p.into())),
        ]);
        match answer {
            Some(false) => continue,
            None => return Err(format!("Port forward {} may or may not apply: it uses an object the export does not define.", forward.id)),
            Some(true) if forward.excluded => return Ok(None),
            Some(true) => {}
        }
        let version = packet.version();
        let Some(target) = forward.target_set.certain.iter().find(|i| i.0 == version) else {
            return Err(format!("The target of port forward {} is not defined in the export.", forward.id));
        };
        if let (Some(port), Some(local)) = (packet.port, forward.local_ports.certain.first()) {
            // A range is mapped one to one starting at the first local port.
            let offset = forward.external_ports.certain.first().map_or(0, |e| u128::from(port).saturating_sub(e.1));
            packet.port = Some((local.1 + offset).min(65535) as u16);
        }
        let point = (target.0, target.1);
        packet.destination = point;
        packet.egress = owner(model, point).map(|i| i.name.as_str());
        packet.to_firewall = is_own(model, point);
        return Ok(Some(forward));
    }
    Ok(None)
}

/// FortiOS: access to the unit's own services is decided per interface.
fn management<'a>(model: &'a Firewall, packet: &Packet<'a>) -> Decision<'a> {
    let name = packet.interface.name.as_str();
    let on = |service: &AdminService| is_digits(&service.port) && service.port.parse().ok() == Some(packet.port.unwrap_or(0));
    let wanted = match packet.protocol.as_str() {
        "icmp" => "ping",
        "tcp" if on(&model.ssh) => "ssh",
        "tcp" if on(&model.webgui) => if model.webgui.protocol == "http" { "http" } else { "https" },
        _ => return Decision::plain(BLOCK, false, name, vec!["The unit's own services on this port are not modeled.".into()]),
    };
    if !packet.interface.manages(wanted) {
        return Decision::plain(BLOCK, true, name, vec![format!("{} is not in allowaccess of {}.", wanted, name)]);
    }
    let decision = walk(model.local_rules.iter(), packet, name, "in", PASS, None);
    if let (PASS, Some(hosts), true) = (decision.verdict(), &model.trusted_hosts, wanted != "ping") {
        match hosts.contains(packet.source.0, packet.source.1) {
            Some(true) => {}
            Some(false) => return Decision::plain(BLOCK, true, name, vec!["Every administrator is limited to trusted hosts.".into()]),
            None => return Decision::plain(PASS, false, name, vec!["The trusted hosts could not be read.".into()]),
        }
    }
    decision
}

/// Evaluate one connection attempt.
///
/// `source` and `destination` accept an address, an interface name (some host of that
/// network), `internet` or, for the destination, `firewall`.
pub fn evaluate<'a>(
    model: &'a Firewall, source: &str, destination: &str, protocol: &str, port: Option<i64>, interface: Option<&str>,
) -> py::Result<Decision<'a>> {
    Ok(decide(model, make_packet(model, source, destination, protocol, port, interface)?))
}

pub fn decide<'a>(model: &'a Firewall, mut packet: Packet<'a>) -> Decision<'a> {
    let name = packet.interface.name.as_str();
    let forward = match translate(model, &mut packet) {
        Ok(forward) => forward,
        Err(doubt) => return Decision::plain(BLOCK, false, name, vec![doubt]),
    };
    if model.interface_management && packet.to_firewall && forward.is_none() {
        return management(model, &packet);
    }
    if forward.is_some_and(|f| f.passes) {
        return Decision { forward, ..Decision::plain(PASS, true, name, vec![]) };
    }
    let decision = walk(model.auto_rules.iter().chain(&model.rules), &packet, name, "in", BLOCK, forward);
    let egress = match packet.egress {
        Some(egress) if decision.verdict() != BLOCK && !packet.to_firewall => egress,
        _ => return decision,
    };
    // Traffic leaving an interface passes unless an outbound rule stops it.
    let outgoing = model.rules.iter().filter(|r| r.direction == "out" || r.direction == ANY);
    let leaving = walk(outgoing, &packet, egress, "out", PASS, forward);
    match leaving.verdict() {
        PASS => decision,
        BLOCK if decision.certain => leaving,
        _ => Decision {
            action: BLOCK.into(),
            certain: false,
            reasons: if leaving.reasons.is_empty() { decision.reasons } else { leaving.reasons.clone() },
            ..leaving
        },
    }
}

/// The single earlier rule that prevents the rule at `index` from ever taking effect.
pub fn shadowing_rule(model: &Firewall, index: usize) -> Option<&Rule> {
    let rule = &model.rules[index];
    model.rules[..index].iter().find(|first| covers(first, rule))
}

/// How the rules treat traffic from one internal network to another: the first rule that
/// lets `origin` reach the whole target network, or the rule that fully blocks it before.
pub fn segment_access<'a>(model: &'a Firewall, origin: &Interface, target: &Interface) -> (Option<&'a Rule>, Option<&'a Rule>) {
    let target_name = [target.name.clone()];
    for rule in &model.rules {
        if !rule.enabled || rule.action == MATCH || rule.direction == "out" || !rule.on(&origin.name) {
            continue;
        }
        if !superset(&rule.out_interfaces, &target_name) {
            continue;
        }
        let reached = if rule.destination == target.name {
            Some(true)
        } else if target.network.possible.is_empty() {
            rule.destination_any().then_some(true)
        } else {
            rule.destination_set.covers(&target.network)
        };
        if rule.action == PASS {
            let from = rule.forwards.is_empty() && rule.source_set.intersects(&origin.network) != Some(false);
            if reached != Some(false) && (from || origin.network.possible.is_empty()) {
                return (Some(rule), None);
            }
        } else if reached == Some(true)
            && rule.quick
            && rule.conditions.is_empty()
            && (rule.source == origin.name || rule.source_set.covers(&origin.network) == Some(true))
            && rule.services.iter().any(Service::is_everything)
        {
            return (None, Some(rule));
        }
    }
    (None, None)
}
