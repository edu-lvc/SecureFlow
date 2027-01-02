//! FortiGate adapter: FortiOS configuration backups (`.conf`), one VDOM at a time.

use super::config::{Config, Node, ROOT};
use super::fortios::Blocks;
use super::ir::*;
use super::sets::{parse_address, parse_ports, union_of, FuzzySet, Universe, DYNAMIC};
use crate::dict::Dict;
use crate::re;
use std::collections::{BTreeSet, HashMap};
use Universe::{Addresses, Ports};

/// Factory service objects, for exports that leave them out.
fn builtin(name: &str) -> Option<(&'static [&'static str], &'static str)> {
    const TCP: &[&str] = &["tcp"];
    const UDP: &[&str] = &["udp"];
    const BOTH: &[&str] = &["tcp", "udp"];
    Some(match name {
        "HTTP" => (TCP, "80"),
        "HTTPS" => (TCP, "443"),
        "SSH" => (TCP, "22"),
        "TELNET" => (TCP, "23"),
        "RDP" => (TCP, "3389"),
        "FTP" => (TCP, "21"),
        "SMTP" => (TCP, "25"),
        "SMB" => (TCP, "445"),
        "NTP" => (BOTH, "123"),
        "DNS" => (BOTH, "53"),
        "VNC" => (TCP, "5900"),
        "ALL_TCP" => (TCP, "1-65535"),
        "ALL_UDP" => (UDP, "1-65535"),
        _ => return None,
    })
}

// Policy options that restrict traffic in a way the evaluator does not model.
const CONDITIONS: &[&str] = &[
    "groups", "users", "fsso-groups", "internet-service", "internet-service-src", "internet-service6", "ztna-status", "ztna-ems-tag",
    "geoip-match", "rtp-nat", "vlan-filter", "src-vendor-mac",
];

fn everywhere() -> FuzzySet {
    FuzzySet::everything(Addresses)
}

fn subnet<S: AsRef<str>>(values: &[S]) -> Option<FuzzySet> {
    let text = first_two(values);
    let parsed = parse_address(&text)?;
    let whole = parsed.certain[0].1 == 0 && (text.ends_with("/0") || text.ends_with("/0.0.0.0"));
    Some(if whole { everywhere() } else { parsed })
}
/// `address/mask`
fn first_two<S: AsRef<str>>(values: &[S]) -> String {
    values.iter().take(2).map(S::as_ref).collect::<Vec<_>>().join("/")
}

/// Parse `dst[:src]` port ranges.
fn ranges(tokens: &[String]) -> (FuzzySet, FuzzySet) {
    let (mut destination, mut source) = (Vec::new(), Vec::new());
    for token in tokens {
        let (dst, src) = token.split_once(':').unwrap_or((token, ""));
        let read = |text: &str| parse_ports(text).unwrap_or_else(|| FuzzySet::unresolved(token, Ports));
        destination.push(read(dst));
        source.push(if src.is_empty() { FuzzySet::everything(Ports) } else { read(src) });
    }
    (union_of(destination, Ports), union_of(source, Ports))
}

fn texts(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

/// The lists that hold policies.
#[derive(Clone, Copy, PartialEq)]
enum List {
    Policies,
    /// Before FortiOS 6.4, IPv6 policies had their own list.
    OldIpv6,
    LocalIn,
}

impl List {
    fn section(self) -> &'static str {
        match self {
            List::Policies => "firewall policy",
            List::OldIpv6 => "firewall policy6",
            List::LocalIn => "firewall local-in-policy",
        }
    }
}

struct Adapter {
    model: Firewall,
    sdwan: Vec<String>,
    policy_based: bool,
    /// Names with a fixed meaning. None is a name that could not be read.
    literal: HashMap<String, FuzzySet>,
    groups: Option<Resolver>,
    addresses: Dict<Alias>,
    services: Dict<Alias>,
    service_nodes: HashMap<String, Node>,
}

pub fn build(config: Config) -> Firewall {
    let mut model = Firewall::new(config);
    model.interface_management = true;
    let mut a = Adapter {
        model,
        sdwan: vec![],
        policy_based: false,
        literal: HashMap::new(),
        groups: None,
        addresses: Dict::default(),
        services: Dict::default(),
        service_nodes: HashMap::new(),
    };
    a.zones();
    a.settings();
    a.interfaces();
    a.objects();
    a.model.forwards = a.forwards();
    let policies = |list: List| a.b().all(list.section()).into_iter().map(|n| a.policy(n, list)).collect::<Vec<_>>();
    let (rules, local) = ([policies(List::Policies), policies(List::OldIpv6)].concat(), policies(List::LocalIn));
    (a.model.rules, a.model.local_rules) = (rules, local);
    let active: Vec<&Rule> = a.model.rules.iter().filter(|r| r.enabled && r.action == PASS).collect();
    for forward in &mut a.model.forwards {
        forward.used = active.iter().any(|r| a.model.central_nat || r.forwards.contains(&forward.id));
    }
    a.model.filter_node = a.b().sections("firewall policy").first().copied();
    a.model
}

impl Adapter {
    fn b(&self) -> &Blocks {
        self.model.config.forti()
    }

    /// Interfaces are listed globally; each belongs to one VDOM.
    fn own_interfaces(&self) -> Vec<Node> {
        let b = self.b();
        let own = |node: &Node| b.vdoms.is_empty() || b.get_or(*node, "vdom", "root") == b.vdom;
        b.all("system interface").into_iter().filter(own).collect()
    }

    fn zones(&mut self) {
        let b = self.b();
        let mut zones: Dict<Vec<String>> = Dict::default();
        for zone in b.all("system zone") {
            zones.insert(b.name(zone), b.values(zone, "interface").to_vec());
        }
        let mut sdwan = Vec::new();
        for section in ["system sdwan", "system virtual-wan-link"].iter().flat_map(|n| b.sections(n)) {
            for &child in b[section].children.iter().filter(|c| b.name(**c) == "members") {
                for member in b.entries(child) {
                    let port = b.get(member, "interface");
                    let zone = b.get_or(member, "zone", "virtual-wan-link");
                    sdwan.push(port.clone());
                    match zones.get_mut(&zone) {
                        Some(members) => members.push(port),
                        None => zones.insert(&zone, vec![port]),
                    }
                }
            }
        }
        self.sdwan = sdwan;
        self.model.groups = zones;
    }

    fn settings(&mut self) {
        let b = self.model.config.forti();
        let setting = |name: &str, value: &str| b.sections("system settings").iter().any(|s| b.get(*s, name) == value);
        let (central_nat, policy_based) = (setting("central-nat", "enable"), setting("ngfw-mode", "policy-based"));
        let node = b.sections("system global").first().copied().unwrap_or(ROOT);
        let interfaces = self.own_interfaces();
        let accepts = |names: &[&str]| interfaces.iter().any(|i| b.values(*i, "allowaccess").iter().any(|v| names.contains(&v.as_str())));
        let plain = accepts(&["http"]) && b.get(node, "admin-https-redirect") == "disable";
        let port = if plain { b.get_or(node, "admin-port", "80") } else { b.get_or(node, "admin-sport", "443") };
        let webgui = AdminService {
            enabled: accepts(&["http", "https"]),
            protocol: if plain { "http" } else { "https" }.into(),
            port,
            node: Some(node),
        };
        let ssh = AdminService {
            enabled: accepts(&["ssh"]), protocol: "ssh".into(), port: b.get_or(node, "admin-ssh-port", "22"), node: Some(node),
        };
        let mut weak = Vec::new();
        if b.get(node, "strong-crypto") == "disable" {
            weak.push("strong-crypto is disabled".to_string());
        }
        let old: Vec<&str> =
            b.values(node, "admin-https-ssl-versions").iter().map(String::as_str).filter(|v| matches!(*v, "tlsv1-0" | "tlsv1-1")).collect();
        if !old.is_empty() {
            weak.push(format!("the WebGUI accepts {}", old.join(", ")));
        }
        let admins = b.all("system admin");
        let mut limited = !admins.is_empty();
        let (mut hosts, mut administrators) = (Vec::new(), Vec::new());
        for admin in admins {
            let own: Vec<FuzzySet> = b[admin]
                .settings
                .iter()
                .filter(|(name, _)| re!(r"^(ip6-)?trusthost[0-9]+\z").is_match(name))
                .map(|(_, s)| subnet(&s.values).unwrap_or_else(|| FuzzySet::unresolved(&format!("a trusted host of {}", b.name(admin)), Addresses)))
                .filter(|s| !s.is_everything())
                .collect();
            limited = limited && !own.is_empty();
            administrators.push(Administrator {
                name: b.name(admin).into(),
                node: admin,
                limited: !own.is_empty(),
                second_factor: b.get_or(admin, "two-factor", "disable") != "disable" || b.get(admin, "peer-auth") == "enable",
                remote: b.get(admin, "remote-auth") == "enable",
            });
            hosts.extend(own);
        }
        let (mut syslog, mut syslog_node) = (Vec::new(), None);
        for name in ["syslogd", "syslogd2", "syslogd3", "syslogd4", "fortianalyzer", "fortianalyzer2", "fortianalyzer3"] {
            for block in b.sections(&format!("log {} setting", name)) {
                syslog_node = syslog_node.or(Some(block));
                let server = b.get(block, "server");
                if b.get(block, "status") == "enable" && !server.is_empty() {
                    syslog.push(server);
                }
            }
        }
        let (mut ntp, mut ntp_node) = (Vec::new(), None);
        for block in b.sections("system ntp").into_iter().filter(|s| b[*s].settings.contains("ntpsync")) {
            ntp_node = Some(block);
            if b.get(block, "ntpsync") != "enable" {
                continue;
            }
            ntp = if b.get_or(block, "type", "fortiguard") == "fortiguard" {
                vec!["FortiGuard".into()]
            } else {
                let lists = b[block].children.iter().filter(|c| b.name(**c) == "ntpserver");
                lists.flat_map(|c| b.entries(*c)).map(|e| b.get(e, "server")).filter(|s| !s.is_empty()).collect()
            };
        }
        let sections: Vec<Node> = ["vpn ipsec phase1-interface", "vpn ipsec phase1"].iter().flat_map(|n| b.sections(n)).collect();
        let tunnels = sections.iter().flat_map(|s| b.entries(*s)).map(|node| Tunnel { mode: b.get_or(node, "mode", "main"), node }).collect();

        self.policy_based = policy_based;
        let model = &mut self.model;
        model.central_nat = central_nat;
        (model.administrators, model.weak_admin_crypto) = (administrators, weak);
        (model.webgui, model.ssh) = (webgui, ssh);
        model.trusted_hosts = limited.then(|| union_of(hosts, Addresses));
        (model.syslog, model.syslog_node) = (syslog, syslog_node);
        (model.ntp, model.ntp_node) = (ntp, ntp_node);
        model.vpn_section = !sections.is_empty();
        model.tunnels = tunnels;
    }

    fn interfaces(&mut self) {
        let b = self.model.config.forti();
        let routed: BTreeSet<String> = b
            .all("router static")
            .into_iter()
            .filter(|r| b.get(*r, "status") != "disable")
            .filter(|r| {
                let destination = b.values(*r, "dst");
                destination.is_empty() || subnet(destination).is_some_and(|s| s.is_everything())
            })
            .map(|r| b.get(r, "device"))
            .collect();
        let mut found = Vec::new();
        for (index, node) in self.own_interfaces().into_iter().enumerate() {
            let name = b.name(node).to_string();
            let (role, mode) = (b.get(node, "role"), b.get_or(node, "mode", "static"));
            let mut address = b.get(node, "ip");
            let written = b.values(node, "ip");
            let mut ranges = Vec::new();
            let mut network = FuzzySet::empty(Addresses);
            let host = written.first().and_then(|ip| parse_address(ip.split('/').next().unwrap_or("")));
            if mode != "static" {
                address = mode.clone();
                ranges.push((DYNAMIC, index as u128, index as u128));
                network = FuzzySet::unresolved(&format!("the {} network", name), Addresses);
            } else if let Some(host) = host.filter(|h| h.certain[0].1 != 0) {
                ranges = host.certain.clone();
                network = parse_address(&first_two(written)).unwrap_or(host);
            }
            let ipv6 = b[node].children.iter().find(|c| b.name(**c) == "ipv6").map_or_else(String::new, |c| {
                let address = b.get(*c, "ip6-address");
                if address.is_empty() { b.get(*c, "ip6-mode") } else { address }
            });
            let own6 = ipv6.split_once('/').filter(|_| ipv6 != "::/0").and_then(|(host, _)| parse_address(host));
            let network6 = own6.as_ref().and_then(|_| parse_address(&ipv6));
            let nothing = || FuzzySet::empty(Addresses);
            let undecided = matches!(role.as_str(), "" | "undefined");
            let looks_wan = mode != "static" || routed.contains(&name) || re!(r"^wan[0-9]*\z").is_match(&name);
            let wan = role == "wan" || self.sdwan.contains(&name) || (undecided && looks_wan);
            let main = role == "lan" || (role.is_empty() && matches!(name.as_str(), "internal" | "lan"));
            let alias = b.get(node, "alias");
            found.push(Interface {
                node,
                label: if alias.is_empty() { role } else { alias },
                address,
                ip_set: FuzzySet::of(ranges, Addresses),
                segment: !wan && !main && !network.possible.is_empty(),
                network,
                ip6_set: own6.unwrap_or_else(nothing),
                network6: network6.unwrap_or_else(nothing),
                ipv6: if matches!(ipv6.as_str(), "::/0" | "static") { String::new() } else { ipv6 },
                wan,
                enabled: b.get_or(node, "status", "up") != "down",
                management: Some(b.values(node, "allowaccess").to_vec()),
                name,
            });
        }
        self.model.interfaces_node = b.sections("system interface").first().copied();
        self.model.interfaces = found;
    }

    fn objects(&mut self) {
        let b = self.model.config.forti();
        let mut literal: HashMap<String, FuzzySet> =
            HashMap::from([(ANY.into(), everywhere()), ("all".into(), everywhere()), ("none".into(), FuzzySet::empty(Addresses))]);
        let fixed = [ANY, "all", "none"];
        let mut addresses: Dict<Alias> = Dict::default();
        // IPv4 and IPv6 objects may share a name.
        let store = |addresses: &mut Dict<Alias>, alias: Alias| {
            let key = if addresses.contains(&alias.name) { format!("ipv6:{}", alias.name) } else { alias.name.clone() };
            addresses.insert(&key, alias);
        };
        let alias = |node: Node, type_: String, kind, values: Vec<String>, store| Alias {
            name: b.name(node).into(), type_, kind, values, node, description: b.get(node, "comment"), store,
        };
        for (section, usual) in [("firewall address", "ipmask"), ("firewall address6", "ipprefix")] {
            for node in b.all(section) {
                let (parsed, values) = self.address(node, section == "firewall address6");
                let name = b.name(node);
                store(&mut addresses, alias(node, b.get_or(node, "type", usual), AliasKind::Address, values, section));
                if !fixed.contains(&name) {
                    // A packet has one version, so the union of both objects is exact.
                    let found = parsed.unwrap_or_else(|| FuzzySet::unresolved(name, Addresses));
                    let known = literal.remove(name);
                    literal.insert(name.into(), known.into_iter().fold(found, |found, known| union_of([known, found], Addresses)));
                }
            }
        }
        let mut groups: Dict<Alias> = Dict::default();
        for section in ["firewall addrgrp", "firewall addrgrp6"] {
            for node in b.all(section) {
                let mut members = b.values(node, "member").to_vec();
                if b.get(node, "exclude") == "enable" {
                    members.extend(b.values(node, "exclude-member").iter().map(|n| format!("!{}", n)));
                }
                let group = alias(node, "group".into(), AliasKind::Address, members, section);
                store(&mut addresses, group.clone());
                match groups.get_mut(&group.name) {
                    Some(known) => known.values.extend(group.values),
                    None => groups.insert(&group.name.clone(), group),
                }
            }
        }
        let groups = Resolver::new(groups.iter(), Addresses);
        let mut services: Dict<Alias> = Dict::default();
        let mut service_nodes = HashMap::new();
        for node in b.all("firewall service custom") {
            service_nodes.insert(b.name(node).to_string(), node);
            let transports = ["tcp", "udp", "sctp"].iter();
            let mut values: Vec<String> =
                transports.flat_map(|p| b.values(node, &format!("{}-portrange", p)).iter().map(move |v| format!("{}/{}", p, v))).collect();
            if values.is_empty() {
                values.push(b.get_or(node, "protocol", "TCP/UDP/SCTP"));
            }
            services.insert(b.name(node), alias(node, "service".into(), AliasKind::Service, values, "firewall service custom"));
        }
        for node in b.all("firewall service group") {
            let members = b.values(node, "member").to_vec();
            services.insert(b.name(node), alias(node, "service-group".into(), AliasKind::Service, members, "firewall service group"));
        }
        // Address and service names are separate in FortiOS. Prefix a service only on collision.
        let mut aliases = addresses.clone();
        for (name, item) in services.iter() {
            let key = if addresses.contains(name) { format!("service:{}", name) } else { name.into() };
            aliases.insert(&key, item.clone());
        }
        self.model.aliases = aliases;
        self.literal = literal;
        self.groups = Some(groups);
        (self.addresses, self.services, self.service_nodes) = (addresses, services, service_nodes);
    }

    fn address(&self, node: Node, v6: bool) -> (Option<FuzzySet>, Vec<String>) {
        let b = self.b();
        if b.name(node).to_lowercase() == "all" {
            return (Some(everywhere()), texts(&["0.0.0.0/0"]));
        }
        let kind = b.get_or(node, "type", "ipmask");
        match kind.as_str() {
            "ipmask" | "ipprefix" => {
                let default = texts(&[if v6 { "::/0" } else { "0.0.0.0/0" }]);
                let written = [b.values(node, "subnet"), b.values(node, "ip6"), &default].into_iter().find(|v| !v.is_empty()).unwrap_or(&default);
                (subnet(written), vec![first_two(written)])
            }
            "iprange" => {
                let text = format!("{}-{}", b.get(node, "start-ip"), b.get(node, "end-ip"));
                (parse_address(&text), vec![text])
            }
            "interface-subnet" => {
                let name = b.get(node, "interface");
                let network = self.model.interface(&name).map(|i| i.network.clone()).filter(|n| !n.certain.is_empty());
                (network, vec![name])
            }
            _ => {
                let shown = [b.get(node, "fqdn"), b.get(node, "country"), kind].into_iter().find(|v| !v.is_empty());
                (None, shown.into_iter().collect())
            }
        }
    }

    fn service(&self, name: &str, seen: &mut Vec<String>) -> Vec<Service> {
        let b = self.b();
        let upper = name.to_uppercase();
        let icmp = |unknown: Vec<String>| vec![Service { protocols: protocols(&["icmp"]), unknown, ..Service::default() }];
        let Some(&node) = self.service_nodes.get(name) else {
            if let Some(group) = self.services.get(name).filter(|g| g.type_ == "service-group" && !seen.iter().any(|s| s == name)) {
                seen.push(name.into());
                let result = group.values.iter().flat_map(|member| self.service(member, seen)).collect();
                seen.pop();
                return result;
            }
            return match (upper.as_str(), builtin(&upper)) {
                ("ALL", _) => vec![Service::default()],
                ("PING" | "ALL_ICMP", _) => icmp(vec![]),
                (_, Some((names, ports))) => vec![Service {
                    protocols: protocols(names),
                    ports: parse_ports(ports).unwrap_or_else(|| FuzzySet::empty(Ports)),
                    ..Service::default()
                }],
                _ => vec![Service::unreadable(name)],
            };
        };
        let protocol = b.get_or(node, "protocol", "TCP/UDP/SCTP").to_uppercase();
        if protocol == "IP" {
            let number = b.get_or(node, "protocol-number", "0");
            let known = match number.as_str() {
                "0" => ANY,
                "1" | "58" => "icmp",
                "6" => "tcp",
                "17" => "udp",
                "47" => "gre",
                "50" => "esp",
                "132" => "sctp",
                other => &format!("ip-{}", other),
            };
            return vec![Service { protocols: protocols(&[known]), ..Service::default() }];
        }
        if protocol.starts_with("ICMP") {
            let limited = b[node].settings.contains("icmptype") && b.get(node, "icmptype") != "8";
            return icmp(if limited { vec![name.into()] } else { vec![] });
        }
        let mut result = Vec::new();
        for transport in ["tcp", "udp", "sctp"] {
            let tokens = b.values(node, &format!("{}-portrange", transport));
            if !tokens.is_empty() {
                let (ports, source_ports) = ranges(tokens);
                result.push(Service { protocols: protocols(&[transport]), ports, source_ports, unknown: vec![] });
            }
        }
        let limited = !b.get(node, "fqdn").is_empty() || !matches!(b.get(node, "iprange").as_str(), "" | "0.0.0.0");
        if limited || result.is_empty() { vec![Service::unreadable(name)] } else { result }
    }

    fn expand(&self, names: &[String]) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        for name in names {
            for member in self.model.groups.get(name).map_or(std::slice::from_ref(name), |g| g.as_slice()) {
                if !result.contains(member) {
                    result.push(member.clone());
                }
            }
        }
        if result.is_empty() { texts(&["(none)"]) } else { result }
    }

    fn set(&self, names: &[String], negated: bool) -> (String, FuzzySet) {
        let result = self.groups.as_ref().map_or_else(|| FuzzySet::empty(Addresses), |g| g.resolve(names, &|n| self.literal.get(n).cloned()));
        let written = if names.iter().any(|n| n == "all" || n == ANY) { ANY.into() } else { names.join(",") };
        if negated { (format!("!{}", written), result.inverted()) } else { (written, result) }
    }

    fn policy(&self, node: Node, list: List) -> Rule {
        let b = self.b();
        let local = list == List::LocalIn;
        let both = |a: &str, c: &str| [b.values(node, a), b.values(node, c)].concat();
        let is_vip = |name: &String| self.model.forwards.iter().any(|f| f.id == *name);
        let mut groups: HashMap<&str, &[String]> = HashMap::new();
        for group in b.all("firewall vipgrp") {
            groups.insert(b.name(group), b.values(group, "member"));
        }
        let named = both("dstaddr", "dstaddr6");
        let members = named.iter().flat_map(|n| groups.get(n.as_str()).map_or(std::slice::from_ref(n), |g| *g));
        let forwards: Vec<String> = members.filter(|v| is_vip(v)).cloned().collect();
        let plain: Vec<String> = named.iter().filter(|n| !is_vip(n) && !groups.contains_key(n.as_str())).cloned().collect();
        let (source, source_set) = self.set(&both("srcaddr", "srcaddr6"), b.get(node, "srcaddr-negate") == "enable");
        let negated = b.get(node, "dstaddr-negate") == "enable";
        let (destination, destination_set) = (self.set(&named, negated).0, self.set(&plain, negated).1);
        let internet = b.get(node, "internet-service") == "enable";
        let old6 = list == List::OldIpv6;
        let v6 = old6 || internet || !b.values(node, "srcaddr6").is_empty();
        let versions = Versions { v4: !old6 && (internet || !b.values(node, "srcaddr").is_empty() || !v6), v6 };
        let names = b.values(node, "service");
        let mut services: Vec<Service> = names.iter().flat_map(|n| self.service(n, &mut Vec::new())).collect();
        if b.get(node, "service-negate") == "enable" {
            services = vec![Service::unreadable("a negated service list")];
        }
        let everything = services.iter().any(Service::is_everything);
        let mut conditions: Vec<String> =
            CONDITIONS.iter().filter(|k| !matches!(b.get(node, k).as_str(), "" | "disable")).map(|k| k.to_string()).collect();
        let schedule = b.get_or(node, "schedule", "always");
        if schedule != "always" {
            conditions.push(format!("schedule {}", b.get(node, "schedule")));
        }
        if self.policy_based && !local {
            conditions.push("the policy-based NGFW mode, whose security policies are not evaluated".into());
        }
        conditions.extend(["srcaddr6-negate", "dstaddr6-negate"].iter().filter(|k| b.get(node, k) == "enable").map(|k| k.to_string()));
        let protocols: BTreeSet<String> = services.iter().flat_map(|s| s.protocols.iter().cloned()).collect();
        let incoming = b.values(node, if local { "intf" } else { "srcintf" });
        let comments = b.get(node, "comments");
        let action = b.get_or(node, "action", "deny");
        Rule {
            interface: incoming.join(","),
            interfaces: self.expand(incoming),
            out_interfaces: if local { texts(&[ANY]) } else { self.expand(b.values(node, "dstintf")) },
            source,
            destination,
            source_set,
            destination_set,
            services,
            protocol: if everything || protocols.is_empty() { ANY.into() } else { protocols.into_iter().collect::<Vec<_>>().join("/") },
            port: if everything { String::new() } else { names.join(",") },
            versions,
            explicit_ipv6: v6,
            description: if comments.is_empty() { b.get(node, "name") } else { comments },
            enabled: b.get_or(node, "status", "enable") == "enable",
            log: matches!(b.get(node, "logtraffic").as_str(), "all" | "utm"),
            conditions,
            forwards,
            nat: (!local).then(|| b.get(node, "nat") == "enable"),
            inspected: (!local).then(|| {
                let sensor = ["ips-sensor", "profile-group"].iter().any(|name| !b.get(node, name).is_empty());
                sensor && b.get(node, "utm-status") == "enable"
            }),
            skips_forwarded: !local && !self.model.central_nat && b.get(node, "match-vip") != "enable",
            ..Rule::new(
                &format!("{}{}", if old6 { "ipv6-" } else { "" }, b.name(node)),
                Some(node),
                if matches!(action.as_str(), "accept" | "ipsec") { PASS } else { BLOCK },
            )
        }
    }

    fn external(&self, node: Node) -> Option<FuzzySet> {
        let b = self.b();
        let parsed = parse_address(&b.get(node, "extip"))?;
        if (parsed.certain[0].1, parsed.certain[0].2) == (0, 0) {
            // 0.0.0.0 stands for the run-time address of the interface.
            return self.model.interface(&b.get(node, "extintf")).map(|i| i.ip_set.clone()).filter(|s| !s.certain.is_empty());
        }
        Some(parsed)
    }

    fn forwards(&self) -> Vec<Forward> {
        let b = self.b();
        let mut result = Vec::new();
        for node in b.all("firewall vip") {
            let name = b.name(node);
            let mapped = b.get(node, "mappedip");
            let ported = b.get(node, "portforward") == "enable";
            let (external_port, local_port) = if ported { (b.get(node, "extport"), b.get(node, "mappedport")) } else { Default::default() };
            let interface = b.get_or(node, "extintf", ANY);
            let sources = b.values(node, "src-filter");
            let source_set = if sources.is_empty() {
                everywhere()
            } else {
                union_of(sources.iter().map(|s| parse_address(s).unwrap_or_else(|| FuzzySet::unresolved(s, Addresses))), Addresses)
            };
            let unknown = |what: &str| FuzzySet::unresolved(&format!("the {} of {}", what, name), Addresses);
            let ports = |text: &str, shown: &str| parse_ports(text).unwrap_or_else(|| FuzzySet::unresolved(shown, Ports));
            let target = if b.get_or(node, "type", "static-nat") == "static-nat" { parse_address(&mapped) } else { None };
            let written = sources.join(",");
            result.push(Forward {
                id: name.into(),
                node,
                interfaces: self.expand(std::slice::from_ref(&interface)),
                interface,
                protocols: if ported { BTreeSet::from([b.get_or(node, "protocol", "tcp")]) } else { protocols(&[ANY]) },
                source: or_any(&written).into(),
                source_set,
                external: b.get(node, "extip"),
                external_set: self.external(node).unwrap_or_else(|| unknown("external address")),
                external_ports: if ported { ports(&external_port, &external_port) } else { FuzzySet::everything(Ports) },
                target: mapped,
                target_set: target.unwrap_or_else(|| unknown("target")),
                local_ports: if ported {
                    ports(if local_port.is_empty() { &external_port } else { &local_port }, &local_port)
                } else {
                    FuzzySet::empty(Ports)
                },
                external_port,
                local_port,
                enabled: b.get_or(node, "status", "enable") == "enable",
                description: Some(b.get(node, "comment")).filter(|c| !c.is_empty()).unwrap_or_else(|| name.into()),
                passes: false,
                excluded: false,
                used: false,
                link: String::new(),
            });
        }
        result
    }
}
