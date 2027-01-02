//! Vendor-neutral firewall model.
//!
//! Adapters translate an export into `Firewall`. The auditor, the packet evaluator and the
//! editor work only on this model.

use super::config::{Config, Node};
use super::sets::{is_subset, union_of, FuzzySet, Interval, Universe};
use crate::dict::Dict;
use crate::json::Json;
use crate::obj;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

pub const ANY: &str = "any";
pub const PASS: &str = "pass";
pub const BLOCK: &str = "block";
pub const MATCH: &str = "match";

/// IP versions a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    pub v4: bool,
    pub v6: bool,
}

impl Versions {
    pub const V4: Versions = Versions { v4: true, v6: false };
    pub const BOTH: Versions = Versions { v4: true, v6: true };
    pub fn has(self, version: u8) -> bool {
        (version == 4 && self.v4) || (version == 6 && self.v6)
    }
    pub fn include(self, other: Versions) -> bool {
        (self.v4 || !other.v4) && (self.v6 || !other.v6)
    }
    fn name(self) -> &'static str {
        match (self.v4, self.v6) {
            (true, false) => "ipv4",
            (false, true) => "ipv6",
            _ => "both",
        }
    }
}

pub fn protocols(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// Protocols and ports accepted by a rule. `unknown` names objects that cannot be read.
#[derive(Clone, Debug)]
pub struct Service {
    pub protocols: BTreeSet<String>,
    pub ports: FuzzySet,
    pub source_ports: FuzzySet,
    pub unknown: Vec<String>,
}

impl Default for Service {
    fn default() -> Service {
        Service {
            protocols: protocols(&[ANY]),
            ports: FuzzySet::everything(Universe::Ports),
            source_ports: FuzzySet::everything(Universe::Ports),
            unknown: vec![],
        }
    }
}

impl Service {
    pub fn unreadable(name: &str) -> Service {
        Service { unknown: vec![name.into()], ..Service::default() }
    }
    pub fn any_protocol(&self) -> bool {
        self.protocols.contains(ANY)
    }
    pub fn has_ports(&self) -> bool {
        self.any_protocol() || ["tcp", "udp", "sctp"].iter().any(|p| self.protocols.contains(*p))
    }
    fn covers(&self, other: &Service) -> bool {
        self.unknown.is_empty()
            && other.unknown.is_empty()
            && (self.any_protocol() || other.protocols.is_subset(&self.protocols))
            && self.ports.covers(&other.ports) == Some(true)
            && self.source_ports.covers(&other.source_ports) == Some(true)
    }
    pub fn is_everything(&self) -> bool {
        self.any_protocol() && self.unknown.is_empty() && self.ports.is_everything()
    }
}

/// Whether a spec accepts every address of the IP versions in use. "Everyone except X"
/// counts: it is still exposure to any source.
fn is_any(spec: &str, values: &FuzzySet, versions: Versions) -> bool {
    spec == ANY || spec.starts_with('!') || Universe::Addresses.all().iter().filter(|i| versions.has(i.0)).all(|i| is_subset(&[*i], &values.certain))
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub node: Option<Node>,
    pub action: String,
    /// Expanded group members; `any` matches every interface.
    pub interfaces: Vec<String>,
    /// As written, for people.
    pub source: String,
    pub destination: String,
    pub source_set: FuzzySet,
    pub destination_set: FuzzySet,
    pub services: Vec<Service>,
    pub port: String,
    pub protocol: String,
    /// As written.
    pub interface: String,
    pub out_interfaces: Vec<String>,
    pub direction: String,
    pub versions: Versions,
    pub explicit_ipv6: bool,
    pub description: String,
    pub enabled: bool,
    pub log: bool,
    pub quick: bool,
    pub floating: bool,
    /// Match options that cannot be evaluated from the export.
    pub conditions: Vec<String>,
    /// Port forwards named as destination.
    pub forwards: Vec<String>,
    /// Associated port forward.
    pub link: String,
    /// FortiOS: source NAT set in the policy.
    pub nat: Option<bool>,
    /// FortiOS: an intrusion prevention sensor is active.
    pub inspected: Option<bool>,
    /// FortiOS: ordinary destinations do not match published traffic.
    pub skips_forwarded: bool,
}

impl Rule {
    pub fn new(id: &str, node: Option<Node>, action: &str) -> Rule {
        Rule {
            id: id.into(),
            node,
            action: action.into(),
            interfaces: vec![],
            source: String::new(),
            destination: String::new(),
            source_set: FuzzySet::empty(Universe::Addresses),
            destination_set: FuzzySet::empty(Universe::Addresses),
            services: vec![],
            port: String::new(),
            protocol: ANY.into(),
            interface: String::new(),
            out_interfaces: vec![ANY.into()],
            direction: "in".into(),
            versions: Versions::V4,
            explicit_ipv6: false,
            description: String::new(),
            enabled: true,
            log: false,
            quick: true,
            floating: false,
            conditions: vec![],
            forwards: vec![],
            link: String::new(),
            nat: None,
            inspected: None,
            skips_forwarded: false,
        }
    }
    pub fn on(&self, name: &str) -> bool {
        self.interfaces.iter().any(|i| i == name || i == ANY)
    }
    pub fn source_any(&self) -> bool {
        is_any(&self.source, &self.source_set, self.versions)
    }
    pub fn destination_any(&self) -> bool {
        is_any(&self.destination, &self.destination_set, self.versions)
    }
    pub fn leaves_anywhere(&self) -> bool {
        self.out_interfaces.iter().any(|i| i == ANY)
    }
    pub fn to_json(&self) -> Json {
        let mut data = obj! {
            "id" => &self.id,
            "enabled" => self.enabled,
            "action" => &self.action,
            "interface" => or_any(&self.interface),
        };
        if self.out_interfaces != [ANY] {
            data.set("to_interface", self.out_interfaces.join(","));
        }
        for (key, value) in [
            ("direction", Json::from(&self.direction)),
            ("ip_version", self.versions.name().into()),
            ("protocol", (&self.protocol).into()),
            ("source", or_any(&self.source).into()),
            ("destination", or_any(&self.destination).into()),
            ("port", or_any(&self.port).into()),
            ("log", self.log.into()),
            ("quick", self.quick.into()),
            ("floating", self.floating.into()),
            ("description", (&self.description).into()),
        ] {
            data.set(key, value);
        }
        if let Some(nat) = self.nat {
            data.set("nat", nat);
        }
        if !self.conditions.is_empty() {
            data.set("conditions", &self.conditions);
        }
        data
    }
}

pub fn or_any(text: &str) -> &str {
    if text.is_empty() { ANY } else { text }
}

#[derive(Clone, Debug)]
pub struct Forward {
    pub id: String,
    pub node: Node,
    pub interface: String,
    pub interfaces: Vec<String>,
    pub protocols: BTreeSet<String>,
    pub source: String,
    pub source_set: FuzzySet,
    pub external: String,
    pub external_set: FuzzySet,
    pub external_port: String,
    pub external_ports: FuzzySet,
    pub target: String,
    pub target_set: FuzzySet,
    pub local_port: String,
    pub local_ports: FuzzySet,
    pub enabled: bool,
    pub description: String,
    /// Traffic is accepted without consulting the filter rules.
    pub passes: bool,
    /// A "no redirect" entry.
    pub excluded: bool,
    /// FortiOS: a VIP does nothing until a policy names it.
    pub used: bool,
    pub link: String,
}

impl Forward {
    pub fn source_any(&self) -> bool {
        is_any(&self.source, &self.source_set, Versions::V4)
    }
    pub fn to_json(&self) -> Json {
        let local = if self.local_port.is_empty() { &self.external_port } else { &self.local_port };
        obj! {
            "id" => &self.id,
            "enabled" => self.enabled,
            "interface" => or_any(&self.interface),
            "protocol" => protocol_text(&self.protocols),
            "source" => or_any(&self.source),
            "external" => or_any(&self.external),
            "external_port" => or_any(&self.external_port),
            "target" => &self.target,
            "local_port" => or_any(local),
            "description" => &self.description,
        }
    }
}

pub fn protocol_text(protocols: &BTreeSet<String>) -> String {
    if protocols.contains(ANY) { ANY.into() } else { protocols.iter().cloned().collect::<Vec<_>>().join("/") }
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub node: Node,
    pub label: String,
    /// As written: an address, dhcp, pppoe...
    pub address: String,
    pub ip_set: FuzzySet,
    pub network: FuzzySet,
    pub ip6_set: FuzzySet,
    pub network6: FuzzySet,
    /// As written.
    pub ipv6: String,
    pub wan: bool,
    pub enabled: bool,
    /// Neither WAN nor the main LAN.
    pub segment: bool,
    /// FortiOS allowaccess.
    pub management: Option<Vec<String>>,
}

impl Interface {
    pub fn to_json(&self) -> Json {
        let mut data = obj! {
            "name" => &self.name,
            "label" => &self.label,
            "address" => &self.address,
            "address_ipv6" => &self.ipv6,
            "role" => if self.wan { "wan" } else { "internal" },
            "enabled" => self.enabled,
        };
        data = data.without_empty("address_ipv6");
        if let Some(services) = &self.management {
            data.set("management", services);
        }
        data
    }
    /// Its addresses of both IP versions, and the networks they belong to.
    pub fn addresses(&self) -> impl Iterator<Item = &Interval> {
        self.ip_set.certain.iter().chain(&self.ip6_set.certain)
    }
    pub fn networks(&self) -> impl Iterator<Item = &Interval> {
        self.network.certain.iter().chain(&self.network6.certain)
    }
    pub fn manages(&self, service: &str) -> bool {
        self.management.iter().flatten().any(|s| s == service)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasKind {
    Address,
    Port,
    Service,
    Other,
}

#[derive(Clone, Debug)]
pub struct Alias {
    pub name: String,
    /// Vendor type.
    pub type_: String,
    pub kind: AliasKind,
    pub values: Vec<String>,
    pub node: Node,
    pub description: String,
    pub store: &'static str,
}

impl Alias {
    pub fn to_json(&self) -> Json {
        obj! {"name" => &self.name, "type" => &self.type_, "values" => &self.values, "description" => &self.description}
    }
}

#[derive(Clone, Debug, Default)]
pub struct AdminService {
    pub enabled: bool,
    pub protocol: String,
    pub port: String,
    pub node: Option<Node>,
}

/// An account of the unit itself, where the export describes how it is protected.
#[derive(Clone, Debug)]
pub struct Administrator {
    pub name: String,
    pub node: Node,
    /// Only from trusted hosts.
    pub limited: bool,
    pub second_factor: bool,
    /// Authenticated by another server.
    pub remote: bool,
}

#[derive(Clone, Debug)]
pub struct Tunnel {
    pub mode: String,
    pub node: Node,
}

pub struct Firewall {
    pub config: Config,
    pub interfaces: Vec<Interface>,
    /// Interface groups and zones.
    pub groups: Dict<Vec<String>>,
    pub aliases: Dict<Alias>,
    /// In evaluation order, user rules only.
    pub rules: Vec<Rule>,
    /// Evaluated before the user rules.
    pub auto_rules: Vec<Rule>,
    /// FortiOS local-in policies.
    pub local_rules: Vec<Rule>,
    pub forwards: Vec<Forward>,
    pub webgui: AdminService,
    pub ssh: AdminService,
    pub syslog: Vec<String>,
    pub syslog_node: Option<Node>,
    pub ntp: Vec<String>,
    pub ntp_node: Option<Node>,
    pub tunnels: Vec<Tunnel>,
    pub vpn_section: bool,
    pub filter_node: Option<Node>,
    pub interfaces_node: Option<Node>,
    /// FortiOS decides access to its own services per interface instead of with rules.
    pub interface_management: bool,
    pub trusted_hosts: Option<FuzzySet>,
    pub administrators: Vec<Administrator>,
    /// What makes the administration accept outdated cryptography.
    pub weak_admin_crypto: Vec<String>,
    pub central_nat: bool,
}

impl Firewall {
    pub fn new(config: Config) -> Firewall {
        Firewall {
            config,
            interfaces: vec![],
            groups: Dict::default(),
            aliases: Dict::default(),
            rules: vec![],
            auto_rules: vec![],
            local_rules: vec![],
            forwards: vec![],
            webgui: AdminService::default(),
            ssh: AdminService::default(),
            syslog: vec![],
            syslog_node: None,
            ntp: vec![],
            ntp_node: None,
            tunnels: vec![],
            vpn_section: false,
            filter_node: None,
            interfaces_node: None,
            interface_management: false,
            trusted_hosts: None,
            administrators: vec![],
            weak_admin_crypto: vec![],
            central_nat: false,
        }
    }
    pub fn interface(&self, name: &str) -> Option<&Interface> {
        let lowered = name.to_lowercase();
        let named = self.interfaces.iter().find(|i| i.name.to_lowercase() == lowered);
        named.or_else(|| self.interfaces.iter().find(|i| !i.label.is_empty() && i.label.to_lowercase() == lowered))
    }
    pub fn wans(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.iter().filter(|i| i.wan)
    }
    pub fn internals(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.iter().filter(|i| !i.wan)
    }
    /// Whether a rule accepts traffic arriving from the Internet.
    pub fn faces_wan(&self, rule: &Rule) -> bool {
        rule.direction != "out" && self.on_wan(&rule.interfaces)
    }
    pub fn on_wan(&self, interfaces: &[String]) -> bool {
        interfaces.iter().any(|i| i == ANY || i == "wan" || self.wans().any(|w| w.name == *i))
    }
    /// The internal network a rule names as its destination, if any.
    pub fn internal_destination(&self, rule: &Rule) -> Option<&Interface> {
        if let Some(item) = self.internals().find(|i| i.name == rule.destination) {
            return Some(item);
        }
        let any = rule.destination_any();
        if any && !rule.leaves_anywhere() {
            if let Some(item) = self.internals().find(|i| rule.out_interfaces.contains(&i.name)) {
                return Some(item);
            }
        }
        self.internals().find(|i| {
            // An answer of "cannot be known" does not count as naming the network... unless
            // the destination stays inside it, which the last condition requires.
            !i.network.certain.is_empty()
                && !any
                && rule.destination_set.covers(&i.network) == Some(true)
                && is_subset(&rule.destination_set.possible, &i.network.certain)
        })
    }
    /// Whether the destination of a rule includes the firewall's address on a WAN interface.
    pub fn reaches_firewall(&self, rule: &Rule) -> Option<bool> {
        if self.wans().next().is_none() {
            // An export without the interfaces section: only the written name is left.
            let named = matches!(rule.destination.to_lowercase().as_str(), "wan" | "wanip" | "(self)" | "thisfirewall");
            return Some(named || rule.destination_any());
        }
        let answers: Vec<Option<bool>> = self
            .wans()
            .filter(|i| rule.on(&i.name) && !i.ip_set.possible.is_empty())
            .map(|i| rule.destination_set.intersects(&i.ip_set))
            .collect();
        if answers.contains(&Some(true)) {
            Some(true)
        } else if answers.contains(&None) {
            None
        } else {
            Some(false)
        }
    }
    /// Human-readable list of the objects that use an alias.
    pub fn alias_references(&self, name: &str) -> Vec<String> {
        let uses = |specs: &[&String]| {
            specs.iter().flat_map(|s| s.split([',', ' ', '\t', '\n'])).any(|token| token.trim_start_matches('!') == name && !token.is_empty())
        };
        let mut used = Vec::new();
        for rule in self.rules.iter().chain(&self.local_rules) {
            if uses(&[&rule.source, &rule.destination, &rule.port, &rule.protocol]) {
                used.push(format!("rule {}", rule.id));
            }
        }
        for f in &self.forwards {
            if uses(&[&f.source, &f.external, &f.external_port, &f.target, &f.local_port]) {
                used.push(format!("port forward {}", f.id));
            }
        }
        used.extend(self.aliases.values().filter(|a| a.name != name && a.values.iter().any(|v| v == name)).map(|a| format!("alias {}", a.name)));
        used
    }
}

pub fn superset(outer: &[String], inner: &[String]) -> bool {
    outer.iter().any(|o| o == ANY) || inner.iter().all(|i| i != ANY && outer.contains(i))
}

/// Whether every packet of `rule` is certainly taken by `first`. The cheap tests come first:
/// this runs for every pair of rules.
pub fn covers(first: &Rule, rule: &Rule) -> bool {
    first.enabled
        && first.quick
        && first.action != MATCH
        && first.conditions.is_empty()
        && first.forwards.is_empty()
        && rule.forwards.is_empty()
        && (first.direction == rule.direction || first.direction == ANY)
        && first.versions.include(rule.versions)
        && is_subset(&rule.destination_set.possible, &first.destination_set.certain)
        && is_subset(&rule.source_set.possible, &first.source_set.certain)
        && superset(&first.interfaces, &rule.interfaces)
        && superset(&first.out_interfaces, &rule.out_interfaces)
        && rule.services.iter().all(|s| first.services.iter().any(|own| own.covers(s)))
}

/// Expands aliases to sets. Cycles, missing names and remote lists stay unknown.
pub struct Resolver {
    /// Alias values, or None for an alias that cannot be evaluated.
    aliases: HashMap<String, Option<Vec<String>>>,
    universe: Universe,
    cache: RefCell<HashMap<String, FuzzySet>>,
}

type Literal<'a> = &'a dyn Fn(&str) -> Option<FuzzySet>;

impl Resolver {
    pub fn new<'a>(aliases: impl Iterator<Item = (&'a str, &'a Alias)>, universe: Universe) -> Resolver {
        let usable = |a: &Alias| (a.kind != AliasKind::Other && !a.values.is_empty()).then(|| a.values.clone());
        Resolver { aliases: aliases.map(|(n, a)| (n.to_string(), usable(a))).collect(), universe, cache: RefCell::default() }
    }
    /// `literal` reads a value that is not an alias.
    pub fn resolve<S: AsRef<str>>(&self, tokens: &[S], literal: Literal) -> FuzzySet {
        self.all(tokens, literal, &mut Vec::new())
    }
    fn all<S: AsRef<str>>(&self, tokens: &[S], literal: Literal, seen: &mut Vec<String>) -> FuzzySet {
        union_of(tokens.iter().map(|t| self.one(t.as_ref(), literal, seen)).collect::<Vec<_>>(), self.universe)
    }
    fn one(&self, token: &str, literal: Literal, seen: &mut Vec<String>) -> FuzzySet {
        let (negated, name) = token.strip_prefix('!').map_or((false, token), |n| (true, n));
        let parsed = literal(name).unwrap_or_else(|| match self.aliases.get(name) {
            Some(Some(values)) if !seen.iter().any(|s| s == name) => {
                if let Some(known) = self.cache.borrow().get(name) {
                    return known.clone();
                }
                let (excluded, included): (Vec<&String>, Vec<&String>) = values.iter().partition(|v| v.starts_with('!'));
                let excluded: Vec<&str> = excluded.iter().map(|v| &v[1..]).collect();
                seen.push(name.into());
                let result = self.all(&included, literal, seen).minus(&self.all(&excluded, literal, seen));
                seen.pop();
                if seen.is_empty() {
                    self.cache.borrow_mut().insert(name.into(), result.clone());
                }
                result
            }
            _ => FuzzySet::unresolved(name, self.universe),
        });
        if negated { parsed.inverted() } else { parsed }
    }
}
