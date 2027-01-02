//! Turns audit findings into an edit request that works for every supported vendor.

use super::analyzer::analyze_firewall;
use super::edit::EDIT_SCHEMA;
use super::ir::{Firewall, Interface};
use crate::dict::Dict;
use crate::json::Json;
use crate::model::Status;
use crate::obj;
use crate::py;
use std::collections::HashMap;

const NTP_SERVERS: &[&str] = &["0.pool.ntp.org", "1.pool.ntp.org"];

fn needs_decision(code: &str) -> Option<&'static str> {
    Some(match code {
        "FW-ADMIN-006" => "Enable a second factor or trusted hosts for the administrator on the unit.",
        "FW-ADMIN-007" => "Enable strong-crypto and TLS 1.2 or later on the unit after checking old clients.",
        "FW-RULE-008" => "Choose an intrusion prevention sensor and set it with update_rule (field ips_sensor).",
        "FW-LOG-001" | "FW-LOG-002" => "Set the address of your log collector (setting syslog.servers).",
        "FW-RULE-007" => "Decide whether the hidden rule should win, then move it with move_rule or delete it.",
        "FW-SEG-002" => "Add a block rule from the DMZ to the internal network before the broad allow rule.",
        "FW-SEG-003" => "Add a block rule from the guest network to the internal network before the broad allow rule.",
        "FW-SEG-004" => "Decide whether the segment needs the LAN. If not, add a block rule before the broad allow rule.",
        "FW-VPN-001" => "Change the IPsec phase 1 mode together with the remote peer.",
        _ => return None,
    })
}

/// Checks solved by turning off what they point at.
fn disables(code: &str) -> bool {
    matches!(code, "FW-ADMIN-003" | "FW-ADMIN-004" | "FW-RULE-001" | "FW-RULE-002" | "FW-RULE-003" | "FW-RULE-006" | "FW-NAT-001")
}

/// A conservative request, and the findings that need a human decision.
///
/// Rules are disabled, not deleted: the change is easy to revert and the definition stays
/// available for review.
pub fn build_edit_request(model: &Firewall) -> py::Result<(Json, Vec<String>)> {
    enum Target<'a> {
        Rule(&'a str),
        Forward(&'a str),
        Interface(&'a Interface),
    }
    let locator = |node| model.config.locator(node);
    let mut targets: HashMap<String, Target> = HashMap::new();
    targets.extend(model.interfaces.iter().map(|i| (locator(i.node), Target::Interface(i))));
    targets.extend(model.forwards.iter().map(|f| (locator(f.node), Target::Forward(&f.id))));
    targets.extend(model.rules.iter().filter_map(|r| r.node.map(|n| (locator(n), Target::Rule(&r.id)))));
    let mut operations: Vec<Json> = Vec::new();
    let mut manual: Vec<String> = Vec::new();
    let mut management: Dict<Vec<String>> = Dict::default();
    let mut add = |operation: Json| {
        if !operations.contains(&operation) {
            operations.push(operation);
        }
    };
    for finding in analyze_firewall(model)?.iter().flat_map(|(_, outcome)| &outcome.findings) {
        let code = finding.rule_id.as_str();
        if let Some(text) = needs_decision(code) {
            let note = format!("{}: {}", code, text);
            if !manual.contains(&note) {
                manual.push(note);
            }
        } else if code == "FW-ADMIN-001" {
            add(obj! {"op" => "set", "setting" => "webgui.protocol", "value" => "https"});
        } else if matches!(code, "FW-LOG-003" | "FW-LOG-004") {
            add(obj! {"op" => "set", "setting" => "ntp.servers", "value" => NTP_SERVERS});
        } else if code == "FW-ADMIN-005" || (disables(code) && finding.result == Status::Fail) {
            for target in finding.locators.iter().filter_map(|l| targets.get(l)) {
                match target {
                    Target::Rule(id) => add(obj! {"op" => "disable_rule", "id" => *id}),
                    Target::Forward(id) => add(obj! {"op" => "disable_forward", "id" => *id}),
                    Target::Interface(item) => {
                        let mut left = management.get(&item.name).or(item.management.as_ref()).cloned().unwrap_or_default();
                        let telnet = code == "FW-ADMIN-005";
                        left.retain(|s| s != "telnet" && (telnet || !matches!(s.as_str(), "https" | "http" | "ssh")));
                        management.insert(&item.name, left);
                    }
                }
            }
        }
    }
    for (name, services) in management.iter() {
        add(obj! {"op" => "set", "setting" => "interface.management", "interface" => name, "value" => services});
    }
    let request = obj! {
        "schema_version" => EDIT_SCHEMA,
        "config_sha256" => model.config.sha256(),
        "vdom" => model.config.vdom(),
        "reason" => "Remediation of SecureFlow audit findings",
        "operations" => operations,
    };
    let request = request.without_empty("vdom");
    Ok((request, manual))
}
