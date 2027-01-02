//! Plans for pfSense: element paths and what to do with them, and how to apply them.
//!
//! Applying a plan needs a confirmation and always leaves a backup. The input is never
//! changed.

use super::analyzer::analyze_firewall;
use super::config::{Config, Node, Vendor, ROOT};
use super::edit_pf::editable;
use super::load_firewall;
use super::reports::{build_report, Operation};
use super::xml::{self, Document};
use super::xmledit::{XmlEdit, UNMAPPED};
use crate::fail;
use crate::json::Json;
use crate::model::{ControlOutcome, Finding};
use crate::obj;
use crate::py;
use crate::re;
use std::path::{Path, PathBuf};

const ACTIONS: &[&str] = &["set_text", "append", "disable", "remove", "manual"];
const FIELDS: &[&str] = &["action", "xpath", "description", "value", "attribute", "rationale"];
const NTP_SERVERS: &str = "0.pool.ntp.org 1.pool.ntp.org";

/// Rules that expose a service are disabled instead of removed: the change is reversible
/// from the pfSense UI and keeps the original definition for review.
fn disabled_because(rule_id: &str) -> Option<&'static str> {
    Some(match rule_id {
        "FW-ADMIN-003" => "Disable the WAN rule that reaches SSH on the firewall.",
        "FW-ADMIN-004" => "Disable the WAN rule that reaches the WebGUI.",
        "FW-RULE-001" => "Disable the overly permissive WAN allow rule.",
        "FW-RULE-002" => "Disable the any-to-internal allow rule.",
        "FW-RULE-003" => "Disable the rule exposing a sensitive administrative port.",
        "FW-RULE-006" => "Disable the WAN allow rule that has no port restriction.",
        "FW-NAT-001" => "Disable the port forward to a sensitive administrative port.",
        _ => return None,
    })
}

fn change(action: &str, xpath: &str, value: &str, description: &str, finding: &Finding) -> Json {
    obj! {
        "action" => action,
        "xpath" => xpath,
        "description" => description,
        "value" => value,
        "attribute" => "",
        "rationale" => &finding.remediation,
    }
}

/// Check a change that comes from a file.
pub fn read_change(entry: &Json) -> py::Result<Json> {
    if !entry.is_obj() {
        fail!("Each planned change must be an object.");
    }
    let mut unknown: Vec<&str> = entry.items().iter().map(|(k, _)| k.as_str()).filter(|k| !FIELDS.contains(k)).collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        fail!("Planned change has unknown fields: {}", unknown.join(", "));
    }
    let mut result = Json::Obj(vec![]);
    for field in FIELDS {
        match entry.get(field) {
            None => result.set(field, ""),
            Some(Json::Str(text)) => result.set(field, text),
            Some(_) => fail!("Planned change fields must be strings."),
        }
    }
    if !ACTIONS.contains(&result.str_at("action")) || result.str_at("xpath").is_empty() {
        fail!("Planned change needs an xpath and one of these actions: {}", ACTIONS.join(", "));
    }
    Ok(result)
}

fn changes_for(d: &Document, finding: &Finding) -> Vec<Json> {
    let id = finding.rule_id.as_str();
    // Low and medium findings on sensitive ports describe legitimate internal access.
    if id == "FW-RULE-003" && !matches!(finding.severity.as_str(), "critical" | "high") {
        return vec![];
    }
    if let Some(description) = disabled_because(id) {
        return finding.locators.iter().map(|locator| change("disable", locator, "", description, finding)).collect();
    }
    match id {
        "FW-ADMIN-001" => vec![change("set_text", "./system/webgui/protocol", "https", "Change WebGUI protocol to HTTPS.", finding)],
        "FW-VPN-001" => {
            let description = "Change IPsec phase 1 mode from aggressive to main. The remote peer must match.";
            finding.locators.iter().map(|l| change("set_text", &format!("{}/mode", l), "main", description, finding)).collect()
        }
        "FW-LOG-001" => {
            let description = "Set the address of your log collector in Status > System Logs > Settings.";
            vec![change("manual", "./syslog/remoteserver", "", description, finding)]
        }
        "FW-LOG-003" | "FW-LOG-004" => {
            let description = "Configure NTP time servers.";
            if let Some(path) = ["./ntp/timeservers", "./system/timeservers"].into_iter().find(|p| d.find_path(p).is_some()) {
                return vec![change("set_text", path, NTP_SERVERS, description, finding)];
            }
            let servers = format!("<timeservers>{}</timeservers>", NTP_SERVERS);
            vec![if d.child(ROOT, "system").is_some() {
                change("append", "./system", &servers, description, finding)
            } else {
                change("append", ".", &format!("<ntp>{}</ntp>", servers), description, finding)
            }]
        }
        _ => vec![],
    }
}

type Outcomes = Vec<(String, ControlOutcome)>;

/// A conservative change set from the findings of an audit.
pub fn plan_changes(config: &Config, outcomes: &Outcomes) -> Vec<Json> {
    let mut changes: Vec<Json> = Vec::new();
    for item in outcomes.iter().flat_map(|(_, o)| &o.findings).flat_map(|f| changes_for(config.xml(), f)) {
        let same = |other: &Json| ["action", "xpath", "value"].iter().all(|k| other.at(k) == item.at(k));
        if !changes.iter().any(same) {
            changes.push(item);
        }
    }
    changes
}

fn find_element(d: &Document, xpath: &str) -> Option<Node> {
    if xpath == "." {
        return Some(ROOT);
    }
    d.find_path(xpath.strip_prefix("./").unwrap_or(xpath.trim_start_matches('/')))
}

/// Apply one change. The result is its status and, if it was not applied, the reason.
fn apply(edit: &mut XmlEdit, d: &Document, item: &Json, node: Option<Node>) -> Result<(), (&'static str, String)> {
    let skipped = |reason: &str| Err(("skipped", reason.to_string()));
    let value = item.str_at("value");
    let action = item.str_at("action");
    if action == "manual" {
        return Err(("manual", "Needs a site-specific value; not applied.".into()));
    }
    let Some(node) = node else {
        return skipped(if action == "append" { "Parent not found." } else { "Target element not found." });
    };
    match action {
        "set_text" => edit.set_text(node, value),
        "disable" => {
            if d.child(node, "disabled").is_none() {
                edit.set_child(node, "disabled", "");
            }
        }
        "append" => {
            if re!(r"(?i)<!DOCTYPE|<!ENTITY").is_match(value) {
                return skipped("Entity declarations are not accepted.");
            }
            if let Err(error) = xml::parse(value) {
                return skipped(&format!("Invalid XML value: {}", error));
            }
            edit.append_text(node, py::strip(value));
        }
        _ if node == ROOT => return skipped("Cannot determine parent."),
        _ => edit.remove(node),
    }
    Ok(())
}

/// Apply changes to a copy of a pfSense configuration. Returns what happened to each one.
fn apply_changes(input: &str, changes: &[Json], output: &str, backup: Option<&str>) -> py::Result<Vec<Json>> {
    if !Path::new(input).is_file() {
        fail!("Input configuration not found: {}", input);
    }
    let original = py::resolve(input);
    if py::resolve(output) == original {
        fail!("Refusing to overwrite the input configuration: {}", input);
    }
    // Parse with the auditor's own checks before anything is written.
    let config = Config::read(input, Vendor::PfSense, "")?;
    editable(&config.data)?;
    let d = config.xml();
    if d.nodes.iter().any(|n| n.tag.starts_with('{')) {
        fail!("{}", UNMAPPED);
    }
    let backup = backup.map_or_else(|| PathBuf::from(format!("{}.bak", py::path_str(output))), PathBuf::from);
    if py::resolve(&backup) == original {
        fail!("Backup path must differ from the input configuration.");
    }
    py::make_parent(&backup)?;
    std::fs::copy(input, &backup).map_err(|e| py::os_error(&e, &py::display(&backup)))?;

    let mut edit = XmlEdit::new(d, &config.text);
    let mut applied = Vec::new();
    for item in changes {
        let mut entry = item.clone();
        match apply(&mut edit, d, item, find_element(d, item.str_at("xpath"))) {
            Ok(()) => entry.set("status", "applied"),
            Err((status, reason)) => {
                entry.set("status", status);
                entry.set("reason", reason);
            }
        }
        applied.push(entry);
    }
    let text = edit.result()?;
    xml::parse(&text)?; // never write a file that cannot be read back
    py::make_parent(output)?;
    let bom: &[u8] = if config.data.starts_with(b"\xef\xbb\xbf") { b"\xef\xbb\xbf" } else { b"" };
    std::fs::write(output, [bom, text.as_bytes()].concat()).map_err(|e| py::os_error(&e, output))?;
    Ok(applied)
}

/// Apply a plan and audit the result. Returns the changes, the path written and the report.
pub fn apply_and_verify(input: &str, changes: &[Json], output: &str, backup: Option<&str>) -> py::Result<(Vec<Json>, String, Json)> {
    let applied = apply_changes(input, changes, output, backup)?;
    let written = py::resolved(output);
    let model = load_firewall(&written, Vendor::PfSense.id(), "")?;
    let report = build_report(&model.config, &analyze_firewall(&model)?, Operation { name: "verify", ..Operation::default() });
    Ok((applied, written, report))
}
