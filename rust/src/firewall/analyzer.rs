//! Firewall security analysis on the vendor-neutral model.
//!
//! The checks never look at vendor syntax, so a check behaves the same for every product.

use super::config::{redact_xml, Config, Node, ROOT};
use super::ir::*;
use super::pf::is_digits;
use super::sets::{parse_address, union_of, FuzzySet, Universe, DYNAMIC};
use super::simulate::{evaluate, segment_access, shadowing_rule};
use crate::model::{Check, ControlOutcome, Evidence, Finding, Status};
use crate::py;
use std::collections::{BTreeSet, HashMap, HashSet};
use Status::{Fail, NotApplicable, Pass, Unverified};

const SENSITIVE_PORTS: &[u16] = &[22, 23, 135, 139, 445, 3389, 5800, 5900];

pub const CONTROLS: &[(&str, fn(&Firewall) -> py::Result<ControlOutcome>)] = &[
    ("admin-exposure", admin_exposure),
    ("rule-permissiveness", rule_permissiveness),
    ("nat-security", nat_security),
    ("segmentation", segmentation),
    ("logging-ntp", logging_ntp),
    ("vpn-security", vpn_security),
    ("interface-security", interface_security),
    ("ipv6-security", ipv6_security),
];

pub fn analyze_firewall(model: &Firewall) -> py::Result<Vec<(String, ControlOutcome)>> {
    CONTROLS.iter().map(|(id, analyze)| Ok((id.to_string(), analyze(model)?))).collect()
}

struct State<'a> {
    config: &'a Config,
    control: &'static str,
    findings: Vec<Finding>,
    checks: Vec<Check>,
}

/// What to say about a problem, apart from where it is.
struct Problem<'a> {
    rule_id: &'a str,
    title: &'a str,
    severity: &'a str,
    result: Status,
    message: String,
    remediation: &'a str,
}

impl<'a> State<'a> {
    fn new(model: &'a Firewall, control: &'static str) -> State<'a> {
        State { config: &model.config, control, findings: vec![], checks: vec![] }
    }
    fn evidence(&self, node: Option<Node>) -> Vec<Evidence> {
        node.map(|n| self.config.evidence(n)).into_iter().collect()
    }
    /// `targets` are the elements that a plan may change to solve the problem.
    fn add(&mut self, node: Option<Node>, targets: &[Option<Node>], problem: Problem) {
        let mut evidence = self.config.evidence(node.unwrap_or(ROOT));
        evidence.snippet = redact_xml(&evidence.snippet);
        self.findings.push(Finding {
            rule_id: problem.rule_id.into(),
            control: self.control.into(),
            title: problem.title.into(),
            severity: problem.severity.into(),
            confidence: "high".into(),
            result: problem.result,
            message: problem.message,
            remediation: problem.remediation.into(),
            cwe: vec![],
            asvs: vec![],
            owasp: vec![],
            evidence,
            suppression: None,
            mitre_attack: vec![],
            telemetry_sources: vec![],
            locators: targets.iter().flatten().map(|n| self.config.locator(*n)).collect(),
        });
    }
    fn check(&mut self, id: &str, title: &str, status: Status, detail: impl Into<String>, evidence: Vec<Evidence>) {
        self.checks.push(Check::new(id, title, status, detail, evidence, vec![]));
    }
    fn finish(self, topic: &str, has_surface: bool) -> py::Result<ControlOutcome> {
        let found = |status: Status| self.findings.iter().any(|f| f.result == status);
        let checked = |status: Status| self.checks.iter().any(|c| c.status == status);
        // What a finding says takes precedence over what a check says.
        let status = if found(Fail) {
            Fail
        } else if found(Unverified) {
            Unverified
        } else if checked(Fail) {
            Fail
        } else if checked(Unverified) {
            Unverified
        } else if !has_surface {
            NotApplicable
        } else {
            Pass
        };
        let reason = match status {
            Pass => format!("{}: all configured checks passed.", topic),
            Fail => format!("{}: {} finding(s) failed.", topic, self.findings.iter().filter(|f| f.result == Fail).count()),
            Unverified => format!("{}: unresolved checks need manual review.", topic),
            NotApplicable => format!("{}: not applicable to this configuration.", topic),
        };
        Ok(ControlOutcome { status, reason, checks: self.checks, findings: self.findings })
    }
}

/// The outcome of a control that has nothing to look at.
fn absent(reason: &str, id: &str, title: &str, detail: &str) -> py::Result<ControlOutcome> {
    Ok(ControlOutcome::new(NotApplicable, reason, vec![Check::new(id, title, NotApplicable, detail, vec![], vec![])], vec![]))
}

fn sensitive_ports_in<'s>(sets: impl Iterator<Item = &'s FuzzySet> + Clone) -> Vec<String> {
    let hit = |port: &&u16| sets.clone().any(|s| s.contains(1, u128::from(**port)) == Some(true));
    SENSITIVE_PORTS.iter().filter(hit).map(u16::to_string).collect()
}

fn described(rule: &Rule) -> &str {
    if rule.description.is_empty() { "no description" } else { &rule.description }
}

fn sorted(names: Vec<String>) -> String {
    names.into_iter().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ")
}

/// Active WAN pass rules that reach a TCP port on the firewall itself.
fn wan_rules_reaching_firewall<'a>(model: &'a Firewall, port: &str) -> Vec<&'a Rule> {
    let Some(port) = port.parse::<u128>().ok().filter(|_| is_digits(port)) else { return vec![] };
    let open = |s: &Service| (s.any_protocol() || s.protocols.contains("tcp")) && s.ports.contains(1, port) == Some(true);
    let reaches = |r: &&Rule| {
        r.enabled && r.action == PASS && model.faces_wan(r) && model.reaches_firewall(r) == Some(true) && r.services.iter().any(open)
    };
    model.rules.iter().filter(reaches).collect()
}

fn admin_exposure(model: &Firewall) -> py::Result<ControlOutcome> {
    let mut state = State::new(model, "admin-exposure");
    let (webgui, ssh) = (&model.webgui, &model.ssh);
    let present = webgui.node.is_some();
    let port = webgui.port.as_str();

    if present && webgui.protocol == "http" {
        state.add(webgui.node, &[], Problem {
            rule_id: "FW-ADMIN-001",
            title: "WebGUI uses cleartext HTTP",
            severity: "high",
            result: Fail,
            message: "The administration interface is configured to use HTTP, exposing credentials and session tokens to interception.".into(),
            remediation: "Use HTTPS for administration and restrict access to a trusted interface.",
        });
    } else {
        let evidence = state.evidence(webgui.node);
        state.check("webgui-protocol", "WebGUI protocol", Pass, "WebGUI is configured to use HTTPS.", evidence);
    }

    for item in model.interfaces.iter().filter(|i| i.enabled && i.manages("telnet")) {
        state.add(Some(item.node), &[Some(item.node)], Problem {
            rule_id: "FW-ADMIN-005",
            title: "Telnet administration enabled",
            severity: if item.wan { "critical" } else { "high" },
            result: Fail,
            message: format!("Interface {} accepts administration over Telnet, which sends credentials in cleartext.", item.name),
            remediation: "Remove telnet from the administrative access of the interface and use SSH.",
        });
    }

    for account in model.administrators.iter().filter(|a| !a.second_factor && !a.limited) {
        let how = if account.remote { "a remote account; its second factor is not visible here" } else { "a password only" };
        state.add(Some(account.node), &[Some(account.node)], Problem {
            rule_id: "FW-ADMIN-006",
            title: "Administrator without second factor or trusted hosts",
            severity: "medium",
            result: if account.remote { Unverified } else { Fail },
            message: format!("The administrator {} can sign in from any address with {}.", account.name, how),
            remediation: "Enable two-factor authentication or limit the account to trusted hosts.",
        });
    }
    if !model.weak_admin_crypto.is_empty() {
        state.add(webgui.node, &[], Problem {
            rule_id: "FW-ADMIN-007",
            title: "Weak cryptography for administration",
            severity: "medium",
            result: Fail,
            message: format!("Administration accepts outdated cryptography: {}.", model.weak_admin_crypto.join("; ")),
            remediation: "Enable strong-crypto and accept TLS 1.2 and TLS 1.3 only.",
        });
    }

    if present && port != "443" && port != "8443" {
        state.add(webgui.node, &[], Problem {
            rule_id: "FW-ADMIN-002",
            title: "WebGUI listens on a non-standard port",
            severity: "low",
            result: Unverified,
            message: format!(
                "The WebGUI port ({}) is not the standard HTTPS port. Verify that this is intentional and documented.",
                port
            ),
            remediation: "Consider using port 443 or 8443 for the WebGUI unless a compensating control exists.",
        });
    }

    if model.interface_management {
        for (service, rule_id, label) in [(webgui, "FW-ADMIN-004", "WebGUI"), (ssh, "FW-ADMIN-003", "SSH")] {
            if !service.enabled || !is_digits(&service.port) {
                continue;
            }
            // WAN interfaces that answer on the port.
            for item in model.wans().filter(|i| i.enabled && !i.ip_set.certain.is_empty()) {
                let decision = evaluate(model, "internet", "firewall", "tcp", service.port.parse().ok(), Some(&item.name))?;
                if decision.forward.is_some() || decision.verdict() == BLOCK {
                    continue;
                }
                let certain = decision.certain;
                state.add(Some(item.node), &[Some(item.node)], Problem {
                    rule_id,
                    title: &format!("{} administration reachable from WAN", label),
                    severity: if certain { "critical" } else { "medium" },
                    result: if certain { Fail } else { Unverified },
                    message: format!(
                        "WAN interface {} accepts {} administration on port {}{}.",
                        item.name,
                        label,
                        service.port,
                        if certain { " from any source" } else { "; the allowed sources could not be evaluated" }
                    ),
                    remediation:
                        "Remove the service from the administrative access of the interface and administer through a VPN or an internal network.",
                });
            }
        }
        if !state.findings.iter().any(|f| matches!(f.rule_id.as_str(), "FW-ADMIN-003" | "FW-ADMIN-004")) {
            let (status, detail) = if model.wans().next().is_some() {
                (Pass, "No WAN interface accepts WebGUI or SSH administration from the Internet.")
            } else {
                (Unverified, "No WAN interface could be identified, so exposure cannot be decided.")
            };
            state.check("management-wan-access", "Management access on WAN", status, detail, vec![]);
        }
        return state.finish("Administrative services", true);
    }

    for rule in if present { wan_rules_reaching_firewall(model, port) } else { vec![] } {
        state.add(rule.node, &[rule.node], Problem {
            rule_id: "FW-ADMIN-004",
            title: "WebGUI reachable from WAN",
            severity: if rule.source_any() { "critical" } else { "high" },
            result: Fail,
            message: format!(
                "A WAN rule allows {} to reach the WebGUI port {} on the firewall.",
                if rule.source.is_empty() { "a source" } else { &rule.source },
                port
            ),
            remediation: "Disable the rule and administer the firewall from a management network or VPN.",
        });
    }

    if ssh.enabled {
        let allow: Vec<Option<Node>> = wan_rules_reaching_firewall(model, &ssh.port).iter().map(|r| r.node).collect();
        if allow.is_empty() {
            let detail = "SSH is enabled but no WAN allow rule was found. Verify management access is restricted.";
            let evidence = state.evidence(ssh.node);
            state.check("ssh-wan-access", "SSH WAN access", Unverified, detail, evidence);
        } else {
            state.add(ssh.node, &allow, Problem {
                rule_id: "FW-ADMIN-003",
                title: "SSH administrative access allowed from WAN",
                severity: "critical",
                result: Fail,
                message: "A firewall rule permits SSH access on the WAN interface.".into(),
                remediation: "Remove the WAN SSH rule or restrict SSH to a trusted management network / VPN.",
            });
        }
    } else {
        state.check("ssh-enabled", "SSH enabled", NotApplicable, "SSH is not enabled in the configuration.", vec![]);
    }
    state.finish("Administrative services", present || ssh.enabled)
}

/// Report a pass rule on a sensitive port according to its exposure.
///
/// Only rules on a WAN interface are WAN exposures. Rules on internal interfaces are judged
/// by their source and destination: access from specific networks to specific hosts is
/// legitimate and must not be reported as a serious exposure.
fn sensitive_port(state: &mut State, model: &Firewall, rule: &Rule, ports: &str) {
    let reach = format!("allows {} to reach sensitive port {}", rule.source, ports);
    let (title, severity, result, message, remediation) = if model.faces_wan(rule) {
        if rule.source_any() {
            (
                "Sensitive administrative port exposed to any source",
                "critical",
                Fail,
                format!("A WAN rule allows any source to reach sensitive port {}.", ports),
                "Restrict the source network and expose management ports through a VPN or bastion host only.",
            )
        } else {
            (
                "Sensitive administrative port exposed on WAN",
                "high",
                Fail,
                format!("A rule on the {} interface {}.", rule.interface, reach),
                "Restrict the source to a trusted management network and expose management ports through a VPN or bastion host only.",
            )
        }
    } else if rule.source_any() {
        (
            "Sensitive port reachable from any origin",
            "high",
            Fail,
            format!("An internal rule allows any source to reach sensitive port {}.", ports),
            "Restrict the source networks to the hosts that legitimately require this service.",
        )
    } else if rule.destination_any() {
        (
            "Sensitive port reachable toward any destination",
            "medium",
            Unverified,
            format!("A rule on {} {} on any destination.", rule.interface, reach),
            "Limit the destination to the specific hosts that provide this service.",
        )
    } else {
        (
            "Internal access to a sensitive service",
            "low",
            Unverified,
            format!("Rule on {} {} on host {}. Confirm this internal access is intentional.", rule.interface, reach, rule.destination),
            "Document and review this internal service access, and keep the source and destination sets as small as possible.",
        )
    };
    state.add(rule.node, &[rule.node], Problem { rule_id: "FW-RULE-003", title, severity, result, message, remediation });
}

fn rule_permissiveness(model: &Firewall) -> py::Result<ControlOutcome> {
    if model.rules.is_empty() {
        return absent("No firewall rules were found in the configuration.", "rules-present", "Rules present", "No filter rules.");
    }
    let mut state = State::new(model, "rule-permissiveness");
    let (mut permissive_wan, mut any_to_lan, mut portless_wan) = (Vec::new(), Vec::new(), Vec::new());
    let (mut sensitive, mut unresolved) = (Vec::new(), Vec::new());
    let (mut conflicts, mut shadowed) = (Vec::new(), Vec::new());
    let mut groups: HashMap<[&str; 6], Vec<&Rule>> = HashMap::new();
    let outgoing: Vec<String> = model.rules.iter().map(|r| r.out_interfaces.join(",")).collect();

    for (index, rule) in model.rules.iter().enumerate() {
        if !rule.enabled || rule.action == MATCH {
            continue;
        }
        let pass = rule.action == PASS;
        let unrestricted = rule.services.iter().any(|s| s.has_ports() && s.unknown.is_empty() && s.ports.is_everything());
        if pass && rule.source_any() {
            let on_wan = model.faces_wan(rule);
            let internal = model.internal_destination(rule);
            let any_protocol = rule.protocol == ANY;
            if on_wan && unrestricted && rule.forwards.is_empty() {
                if rule.destination_any() {
                    permissive_wan.push(rule);
                } else if !(any_protocol && internal.is_some()) {
                    portless_wan.push(rule);
                }
            }
            // A FortiOS policy between two internal interfaces names its source by interface.
            let crosses = rule.out_interfaces == [ANY] || on_wan;
            if let (Some(network), true) = (internal, any_protocol && crosses && !(on_wan && rule.destination_any())) {
                any_to_lan.push((rule, network));
            }
        }
        if pass && !unrestricted {
            let hits = sensitive_ports_in(rule.services.iter().filter(|s| s.has_ports()).map(|s| &s.ports));
            let readable = rule.services.iter().filter(|s| s.has_ports() || !s.unknown.is_empty());
            let missing: Vec<String> = readable.flat_map(|s| s.unknown.iter().chain(&s.ports.unknown)).cloned().collect();
            if !hits.is_empty() {
                let written = hits.contains(&rule.port);
                let ports = if written { rule.port.clone() } else { format!("{} (includes {})", rule.port, hits.join(", ")) };
                sensitive.push((rule, ports));
            } else if !missing.is_empty() {
                unresolved.push((rule, missing));
            }
        }
        // Conflicts: same interface, source, destination and service but different actions.
        let key = [&rule.interface, &outgoing[index], &rule.source, &rule.destination, &rule.protocol, &rule.port].map(String::as_str);
        let same = groups.entry(key).or_default();
        let before = conflicts.len();
        conflicts.extend(same.iter().filter(|other| other.action != rule.action).map(|other| (*other, rule)));
        same.push(rule);
        if conflicts.len() == before {
            if let Some(first) = shadowing_rule(model, index).filter(|f| (f.action == PASS) != pass) {
                shadowed.push((first, rule));
            }
        }
    }

    for (first, rule) in shadowed {
        let blocks = rule.action != PASS;
        state.add(rule.node, &[rule.node], Problem {
            rule_id: "FW-RULE-007",
            title: if blocks { "Block rule never takes effect" } else { "Allow rule never takes effect" },
            severity: if blocks { "high" } else { "low" },
            result: if blocks { Fail } else { Unverified },
            message: format!(
                "Rule {} ({}) is evaluated after rule {} ({}), which already {} all of its traffic.",
                rule.id,
                described(rule),
                first.id,
                described(first),
                if blocks { "allows" } else { "blocks" }
            ),
            remediation: "Move the specific rule before the general one, or remove it if it is not needed.",
        });
    }
    for rule in permissive_wan {
        state.add(rule.node, &[rule.node], Problem {
            rule_id: "FW-RULE-001",
            title: "Overly permissive WAN allow rule",
            severity: "critical",
            result: Fail,
            message: format!(
                "A WAN rule allows any source to reach any destination without a port restriction (protocol: {}).",
                rule.protocol
            ),
            remediation: "Replace with least-privilege rules that limit source networks, destination addresses and protocols/ports.",
        });
    }
    for rule in portless_wan {
        state.add(rule.node, &[rule.node], Problem {
            rule_id: "FW-RULE-006",
            title: "WAN allow rule without a port restriction",
            severity: "high",
            result: Fail,
            message: format!(
                "A WAN rule allows any source to reach every {} port on {}.",
                if rule.protocol == ANY { "TCP and UDP".into() } else { rule.protocol.to_uppercase() },
                if rule.destination.is_empty() { "its destination" } else { &rule.destination }
            ),
            remediation: "Limit the rule to the ports of the published service and restrict the source where possible.",
        });
    }
    for (rule, missing) in unresolved {
        state.add(rule.node, &[], Problem {
            rule_id: "FW-RULE-005",
            title: "Port alias could not be resolved",
            severity: if model.faces_wan(rule) { "medium" } else { "low" },
            result: Unverified,
            message: format!(
                "The destination port uses {}, which is missing, empty or self-referencing in the export. Its exposure cannot be evaluated.",
                sorted(missing)
            ),
            remediation: "Export the complete configuration, or replace the alias with explicit ports, and audit again.",
        });
    }
    for (rule, network) in any_to_lan {
        state.add(rule.node, &[rule.node], Problem {
            rule_id: "FW-RULE-002",
            title: "Any-to-internal network allow rule",
            severity: "high",
            result: Fail,
            message: format!("A rule allows any source to reach the {} network with any protocol.", network.name),
            remediation: "Restrict the source to specific networks and limit the destination ports.",
        });
    }
    for rule in model.rules.iter().filter(|r| r.enabled && r.action == PASS && r.inspected == Some(false) && model.faces_wan(r)) {
        state.add(rule.node, &[rule.node], Problem {
            rule_id: "FW-RULE-008",
            title: "Internet-facing policy without intrusion prevention",
            severity: "medium",
            result: Unverified,
            message: format!("Policy {} accepts traffic from the Internet and has no active intrusion prevention sensor.", rule.id),
            remediation: "Set an intrusion prevention sensor, or confirm that another system inspects this traffic.",
        });
    }
    for (rule, ports) in sensitive {
        sensitive_port(&mut state, model, rule, &ports);
    }
    for (first, second) in conflicts {
        state.add(second.node, &[], Problem {
            rule_id: "FW-RULE-004",
            title: "Conflicting firewall rules",
            severity: "medium",
            result: Unverified,
            message: format!(
                "Two rules match the same interface, source, destination and protocol but have different actions ({} vs {}).",
                first.action, second.action
            ),
            remediation: "Review rule ordering and remove or consolidate conflicting rules.",
        });
    }
    if state.findings.is_empty() {
        let detail = "No overly permissive WAN rules, any-to-internal rules or sensitive-port exposures were found.";
        state.check("rule-permissiveness", "Rule permissiveness", Pass, detail, vec![]);
    }
    state.finish("Firewall rules", true)
}

fn nat_security(model: &Firewall) -> py::Result<ControlOutcome> {
    let mut state = State::new(model, "nat-security");
    let mut forwards = model.forwards.iter().filter(|f| f.enabled && f.used && !f.excluded).peekable();
    if forwards.peek().is_none() {
        return absent("No port forward rules were found.", "nat-present", "NAT present", "No port forwards.");
    }
    for forward in forwards {
        // Protocols without ports (GRE, ESP) cannot reach an administrative port.
        let ported = !forward.external_port.is_empty() || !forward.local_port.is_empty();
        let sets = [&forward.external_ports, &forward.local_ports];
        let sets = &sets[..if ported { 2 } else { 0 }];
        let hits = sensitive_ports_in(sets.iter().copied());
        let missing: Vec<String> = sets.iter().flat_map(|s| s.unknown.iter().cloned()).collect();
        if !hits.is_empty() {
            let local = if forward.local_port.is_empty() { &forward.external_port } else { &forward.local_port };
            state.add(Some(forward.node), &[Some(forward.node)], Problem {
                rule_id: "FW-NAT-001",
                title: "Port forward to sensitive administrative port",
                severity: "critical",
                result: Fail,
                message: format!(
                    "A port forward on {} maps port {} to {}:{}, which includes sensitive port {}.",
                    if forward.interface.is_empty() { "an unspecified interface" } else { &forward.interface },
                    or_any(&forward.external_port),
                    forward.target,
                    local,
                    hits.join(", ")
                ),
                remediation: "Remove the forward or restrict it to a VPN/bastion source and use a non-administrative port.",
            });
        } else if !missing.is_empty() {
            state.add(Some(forward.node), &[], Problem {
                rule_id: "FW-NAT-003",
                title: "Port forward alias could not be resolved",
                severity: "medium",
                result: Unverified,
                message: format!("The port forward uses {}, which is not defined in the export.", sorted(missing)),
                remediation: "Export the complete configuration and audit again.",
            });
        } else if forward.source_any() {
            state.add(Some(forward.node), &[], Problem {
                rule_id: "FW-NAT-002",
                title: "Port forward accepts any source",
                severity: "medium",
                result: Unverified,
                message: format!(
                    "Port forward {} -> {}:{} accepts traffic from any source.",
                    forward.external_port, forward.target, forward.local_port
                ),
                remediation: "Restrict the source address/network in the NAT rule or associated filter rule.",
            });
        }
    }
    if state.findings.is_empty() {
        let detail = "No port forwards to sensitive ports were found; sources are restricted or documented.";
        state.check("nat-security", "NAT security", Pass, detail, vec![]);
    }
    state.finish("NAT rules", true)
}

fn segmentation(model: &Firewall) -> py::Result<ControlOutcome> {
    let mut state = State::new(model, "segmentation");
    let (segments, lans): (Vec<&Interface>, Vec<&Interface>) = model.internals().partition(|i| i.segment);
    let filter = Some(model.filter_node.unwrap_or(ROOT));
    let interfaces = Some(model.interfaces_node.unwrap_or(ROOT));

    if segments.is_empty() {
        state.add(interfaces, &[], Problem {
            rule_id: "FW-SEG-001",
            title: "No DMZ or VLAN segmentation",
            severity: "medium",
            result: Unverified,
            message: "Only LAN and WAN interfaces are present. Segmentation of servers or guest networks cannot be verified.".into(),
            remediation: "Consider adding a DMZ or VLAN interface for untrusted or public-facing systems.",
        });
    } else {
        let mut names: Vec<&str> = segments.iter().map(|i| i.name.as_str()).collect();
        names.sort_unstable();
        let detail = format!("At least one DMZ or optional/VLAN interface is configured: {}.", names.join(", "));
        let evidence = state.evidence(interfaces);
        state.check("segmentation-present", "Segmentation present", Pass, detail, evidence);
    }

    let named = |words: &[&str]| -> Vec<&Interface> {
        let mentions = |i: &&&Interface| {
            let text = format!("{} {}", i.name, i.label).to_lowercase();
            words.iter().any(|w| text.contains(w))
        };
        segments.iter().filter(mentions).copied().collect()
    };
    // The rules are followed in evaluation order: a block that comes after a broad allow
    // does not isolate anything.
    for dmz in named(&["dmz"]) {
        for lan in &lans {
            let (allow, block) = segment_access(model, dmz, lan);
            if let Some(allow) = allow {
                state.add(allow.node, &[], Problem {
                    rule_id: "FW-SEG-002",
                    title: "DMZ can reach the LAN",
                    severity: "high",
                    result: Unverified,
                    message: format!(
                        "Rule {} ({}) lets DMZ interface {} reach the {} network, and no earlier rule blocks that traffic.",
                        allow.id,
                        described(allow),
                        dmz.name,
                        lan.name
                    ),
                    remediation: "Add a block rule from the DMZ to the internal network before the broad allow rule.",
                });
                continue;
            }
            let how = block.map_or("by the default deny".into(), |b| format!("by rule {}", b.id));
            let detail = format!("Traffic from DMZ interface {} to {} is blocked {}.", dmz.name, lan.name, how);
            let evidence = state.evidence(block.map_or(filter, |b| b.node));
            state.check("dmz-to-lan-block", "DMZ to LAN block", Pass, detail, evidence);
        }
    }
    let guests = named(&["wifi", "wi-fi", "guest", "hotspot"]);
    for guest in &guests {
        for lan in &lans {
            let (allow, block) = segment_access(model, guest, lan);
            if let Some(allow) = allow {
                state.add(allow.node, &[], Problem {
                    rule_id: "FW-SEG-003",
                    title: "Guest/WiFi network can reach internal networks",
                    severity: "medium",
                    result: Unverified,
                    message: format!(
                        "Interface {} has an allow rule toward {} ({}) with no preceding block to {}. Guest clients may reach internal hosts.",
                        guest.name,
                        allow.destination,
                        described(allow),
                        lan.name
                    ),
                    remediation: &format!(
                        "Add an explicit block rule from {} to the {} network before broad allow rules, or restrict the allow rules to \
                         specific external destinations.",
                        guest.name, lan.name
                    ),
                });
                continue;
            }
            let how = block.map_or("the default deny applies".into(), |b| format!("rule {} blocks it", b.id));
            let detail =
                format!("Interface {} cannot reach the whole {} network: {} (rules for specific hosts may still exist).", guest.name, lan.name, how);
            let evidence = state.evidence(block.map_or(filter, |b| b.node));
            state.check("guest-isolation", "Guest/WiFi isolation", Pass, detail, evidence);
        }
    }
    // The purpose of the other segments is not in the file, so reachability is a question, not a pass.
    let covered: HashSet<&str> = named(&["dmz"]).iter().chain(&guests).map(|i| i.name.as_str()).collect();
    for segment in segments.iter().filter(|s| !covered.contains(s.name.as_str())) {
        for lan in &lans {
            let (allow, block) = segment_access(model, segment, lan);
            if let Some(allow) = allow {
                state.add(allow.node, &[], Problem {
                    rule_id: "FW-SEG-004",
                    title: "Segment can reach the LAN",
                    severity: "medium",
                    result: Unverified,
                    message: format!(
                        "Rule {} ({}) lets segment {} ({}) reach the {} network. The file does not say whether this is intended.",
                        allow.id,
                        described(allow),
                        segment.name,
                        if segment.label.is_empty() { "no name" } else { &segment.label },
                        lan.name
                    ),
                    remediation: &format!(
                        "If the segment must be isolated, add a block rule from {} to the {} network before the broad allow rule.",
                        segment.name, lan.name
                    ),
                });
                continue;
            }
            let how = block.map_or("the default deny applies".into(), |b| format!("rule {} blocks it", b.id));
            let detail =
                format!("Segment {} cannot reach the whole {} network: {} (rules for specific hosts may still exist).", segment.name, lan.name, how);
            let evidence = state.evidence(block.map_or(filter, |b| b.node));
            state.check("segment-isolation", "Segment isolation", Pass, detail, evidence);
        }
    }
    state.finish("Network segmentation", true)
}

fn logging_ntp(model: &Firewall) -> py::Result<ControlOutcome> {
    let mut state = State::new(model, "logging-ntp");
    let problem = |rule_id, title, result, message: &str, remediation| Problem {
        rule_id, title, severity: "medium", result, message: message.into(), remediation,
    };
    let remote = model.syslog.join(", ");
    if model.syslog_node.is_none() {
        state.add(None, &[], problem(
            "FW-LOG-002",
            "Syslog configuration not found",
            Unverified,
            "The configuration does not contain a syslog section. Verify that logging is enabled.",
            "Add syslog configuration and a remote log collector.",
        ));
    } else if remote.is_empty() {
        state.add(model.syslog_node, &[], problem(
            "FW-LOG-001",
            "No remote syslog server configured",
            Unverified,
            "Logs are kept locally. Centralized logging is recommended for tamper resistance and incident response.",
            "Configure a remote syslog server.",
        ));
    } else {
        let evidence = state.evidence(model.syslog_node);
        state.check("remote-syslog", "Remote syslog configured", Pass, format!("Syslog events are forwarded to {}.", remote), evidence);
    }
    if !model.ntp.is_empty() {
        let evidence = state.evidence(model.ntp_node);
        state.check("ntp-servers", "NTP servers configured", Pass, format!("NTP servers: {}", model.ntp.join(" ")), evidence);
    } else if model.ntp_node.is_some() {
        state.add(model.ntp_node, &[], problem(
            "FW-LOG-003",
            "NTP servers not configured",
            Fail,
            "A time sync section exists but no time servers are defined. Clock drift breaks log correlation and certificate validation.",
            "Configure reliable NTP servers.",
        ));
    } else {
        state.add(None, &[], problem(
            "FW-LOG-004",
            "NTP configuration not found",
            Unverified,
            "No time synchronization configuration was found. Verify that the firewall synchronizes time.",
            "Add NTP configuration.",
        ));
    }
    state.finish("Logging and time sync", true)
}

fn vpn_security(model: &Firewall) -> py::Result<ControlOutcome> {
    if model.tunnels.is_empty() {
        let detail = if model.vpn_section {
            "VPN elements exist but contain no IPsec phase1 or OpenVPN tunnel definitions."
        } else {
            "No VPN tunnels."
        };
        return absent("No IPsec or OpenVPN tunnels are configured.", "vpn-present", "VPN present", detail);
    }
    let mut state = State::new(model, "vpn-security");
    for tunnel in &model.tunnels {
        let node = Some(tunnel.node);
        match tunnel.mode.as_str() {
            "aggressive" => state.add(node, &[node], Problem {
                rule_id: "FW-VPN-001",
                title: "IPsec aggressive mode",
                severity: "high",
                result: Fail,
                message: "IPsec phase 1 is configured in aggressive mode, which is vulnerable to offline pre-shared-key attacks.".into(),
                remediation: "Use main mode with certificate-based authentication or migrate to IKEv2.",
            }),
            "p2p_shared_key" => state.add(node, &[], Problem {
                rule_id: "FW-VPN-002",
                title: "OpenVPN shared-key mode",
                severity: "medium",
                result: Unverified,
                message: "OpenVPN is using a pre-shared key. Key distribution and rotation are harder than with TLS.".into(),
                remediation: "Use OpenVPN TLS mode with certificates and unique client keys.",
            }),
            _ => {}
        }
    }
    if state.findings.is_empty() {
        let detail = format!("No obviously weak VPN modes were detected across {} configured tunnel(s).", model.tunnels.len());
        let evidence = model.tunnels.iter().take(5).map(|t| model.config.evidence(t.node)).collect();
        state.check("vpn-security", "VPN security", Pass, detail, evidence);
    }
    state.finish("VPN configuration", true)
}

fn interface_security(model: &Firewall) -> py::Result<ControlOutcome> {
    if model.interfaces_node.is_none() {
        return absent("No interfaces section found.", "interfaces-present", "Interfaces present", "No interfaces.");
    }
    let mut state = State::new(model, "interface-security");
    for item in model.interfaces.iter().filter(|i| !i.enabled) {
        state.add(Some(item.node), &[], Problem {
            rule_id: "FW-IFACE-002",
            title: "Interface is disabled",
            severity: "info",
            result: Unverified,
            message: format!("Interface {} is not enabled. Verify this is intentional.", item.name),
            remediation: "Enable the interface or remove unused configuration.",
        });
    }
    if state.findings.is_empty() {
        let detail = format!("All {} configured interface(s) are enabled.", model.interfaces.len());
        let evidence = state.evidence(model.interfaces_node);
        state.check("interface-enabled", "Interfaces enabled", Pass, detail, evidence);
    }
    let rfc1918 = union_of(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].iter().filter_map(|n| parse_address(n)), Universe::Addresses);
    for item in model.wans() {
        let node = Some(item.node);
        if item.ip_set.certain.iter().all(|i| i.0 == DYNAMIC) {
            // The question cannot be answered from the exported configuration alone.
            let detail = format!(
                "The address of {} is assigned dynamically ({}); whether the runtime address is public or private cannot be verified \
                 from the configuration.",
                item.name,
                if item.address.is_empty() { "unspecified" } else { &item.address }
            );
            let evidence = state.evidence(node);
            state.check("wan-address", "WAN address", Unverified, detail, evidence);
        } else if rfc1918.intersects(&item.ip_set) == Some(true) {
            state.add(node, &[], Problem {
                rule_id: "FW-IFACE-001",
                title: "WAN interface uses RFC 1918 address",
                severity: "low",
                result: Unverified,
                message: format!(
                    "The address {} of {} is in a private range. This may indicate double NAT; verify the deployment context.",
                    item.address, item.name
                ),
                remediation: "Confirm the upstream connection and document whether double NAT is intentional.",
            });
        } else {
            let evidence = state.evidence(node);
            let detail = format!("{} uses a static non-private address ({}).", item.name, item.address);
            state.check("wan-address", "WAN address", Pass, detail, evidence);
        }
    }
    if model.wans().next().is_none() {
        state.check("wan-address", "WAN address", NotApplicable, "No WAN interface was found in the configuration.", vec![]);
    }
    state.finish("Interface configuration", true)
}

fn ipv6_security(model: &Firewall) -> py::Result<ControlOutcome> {
    if model.interfaces_node.is_none() {
        return absent("No interfaces section found.", "ipv6-present", "IPv6 present", "No interfaces.");
    }
    if model.interfaces.iter().all(|i| i.ipv6.is_empty()) {
        return absent("IPv6 does not appear to be enabled on any interface.", "ipv6-enabled", "IPv6 enabled", "IPv6 not enabled.");
    }
    let mut state = State::new(model, "ipv6-security");
    let active: Vec<&Rule> = model.rules.iter().filter(|r| r.explicit_ipv6 && r.enabled).collect();
    if active.is_empty() {
        state.add(model.filter_node, &[], Problem {
            rule_id: "FW-IPV6-001",
            title: "IPv6 enabled but no active IPv6 firewall rules",
            severity: "medium",
            result: Unverified,
            message: "IPv6 is configured on at least one interface, but no active (non-disabled) IPv6-specific rules were identified. \
                      Disabled rules do not provide protection."
                .into(),
            remediation: "Add explicit IPv6 block rules on WAN and review ICMPv6 handling.",
        });
    } else {
        let detail = format!("IPv6 is enabled and {} active IPv6-specific rule(s) were found.", active.len());
        let evidence = active.iter().take(5).flat_map(|r| state.evidence(r.node)).collect();
        state.check("ipv6-rules", "IPv6 rules", Pass, detail, evidence);
    }
    state.finish("IPv6 configuration", true)
}
