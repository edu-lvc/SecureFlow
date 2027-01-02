//! Safe edits of a firewall configuration file.
//!
//! An edit is a list of typed operations bound to the exact file that was reviewed. It is
//! applied to a copy in memory, audited and compared with the original. A result is only
//! written when the caller confirms the hash of that same result, so what a person approved
//! is what ends up on disk. Nothing here contacts a firewall.

use super::analyzer::analyze_firewall;
use super::build_firewall;
use super::config::{redact_xml, Vendor};
use super::edit_fortigate::FortigateEditor;
use super::edit_pf::PfEditor;
use super::edit_values::{bool_value, choice, known_fields, list_value, text, text_value, Position, Values, ALIAS_TYPES};
use super::fortios;
use super::ir::*;
use super::pf::is_digits;
use super::sets::{FuzzySet, DYNAMIC};
use super::simulate::{evaluate, shadowing_rule, Decision};
use crate::dict::Dict;
use crate::difflib::unified_diff;
use crate::fail;
use crate::json::Json;
use crate::obj;
use crate::py;
use crate::re;
use crate::VERSION;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub const EDIT_SCHEMA: &str = "secureflow.firewall.edit/v1";
const RECORD_SCHEMA: &str = "secureflow.firewall.edit-record/v1";
pub const WAIVABLE: &[&str] = &["new-findings", "lockout", "no-effect"];
const MAX_OPERATIONS: usize = 200;
const REQUEST: &[&str] = &["schema_version", "config_sha256", "reason", "vdom", "operations", "expect"];
const EXPECT: &[&str] = &["from", "to", "protocol", "port", "interface", "expect"];
const SETTINGS: &[&str] =
    &["webgui.protocol", "webgui.port", "ssh.enabled", "ssh.port", "ntp.servers", "syslog.servers", "interface.management"];
/// Name, required fields and optional fields.
const OPERATIONS: &[(&str, &[&str], &[&str])] = &[
    ("add_rule", &["rule"], &["position"]),
    ("update_rule", &["id", "set"], &[]),
    ("enable_rule", &["id"], &[]),
    ("disable_rule", &["id"], &[]),
    ("delete_rule", &["id"], &[]),
    ("move_rule", &["id", "position"], &[]),
    ("add_alias", &["name", "type", "values"], &["description"]),
    ("update_alias", &["name"], &["values", "description"]),
    ("delete_alias", &["name"], &[]),
    ("add_forward", &["forward"], &[]),
    ("update_forward", &["id", "set"], &[]),
    ("enable_forward", &["id"], &[]),
    ("disable_forward", &["id"], &[]),
    ("delete_forward", &["id"], &[]),
    ("set", &["setting", "value"], &["interface"]),
];

/// One revision of a configuration that can be changed. Every operation leaves a new,
/// already parsed revision; an error leaves nothing usable.
pub trait Editor {
    fn model(&self) -> &Firewall;
    /// CLI commands that make the same changes on a running unit.
    fn commands(&self) -> &[String] {
        &[]
    }
    fn rule(&self, id: &str) -> py::Result<&Rule> {
        find_rule(self.model(), id)
    }
    fn forward(&self, id: &str) -> py::Result<&Forward> {
        match self.model().forwards.iter().find(|f| f.id == id) {
            Some(forward) => Ok(forward),
            None => fail!("No port forward with id \"{}\". List them with show-firewall.", id),
        }
    }
    // The methods that take an id return it as it is after the change.
    fn add_rule(&mut self, spec: &Json, position: &Position) -> py::Result<String>;
    fn update_rule(&mut self, id: &str, changes: &Json) -> py::Result<String>;
    fn delete_rule(&mut self, id: &str) -> py::Result<()>;
    fn move_rule(&mut self, id: &str, position: &Position) -> py::Result<String>;
    fn add_alias(&mut self, name: &str, kind: &str, values: &[String], description: &str) -> py::Result<()>;
    fn update_alias(&mut self, name: &str, values: Option<&[String]>, description: Option<&str>) -> py::Result<()>;
    fn delete_alias(&mut self, name: &str) -> py::Result<()>;
    fn add_forward(&mut self, spec: &Json) -> py::Result<String>;
    fn update_forward(&mut self, id: &str, changes: &Json) -> py::Result<String>;
    fn delete_forward(&mut self, id: &str) -> py::Result<()>;
    fn set_webgui(&mut self, field: &str, value: &str) -> py::Result<()>;
    fn set_ssh_enabled(&mut self, value: bool) -> py::Result<()>;
    fn set_ssh_port(&mut self, value: &str) -> py::Result<()>;
    fn set_ntp(&mut self, servers: &[String]) -> py::Result<()>;
    fn set_syslog(&mut self, servers: &[String]) -> py::Result<()>;
    fn set_management(&mut self, interface: &str, services: &[String]) -> py::Result<()>;
}

pub fn find_rule<'m>(model: &'m Firewall, id: &str) -> py::Result<&'m Rule> {
    match model.rules.iter().find(|r| r.id == id) {
        Some(rule) => Ok(rule),
        None => fail!("No rule with id \"{}\". List them with show-firewall.", id),
    }
}

/// What was asked, what it does and what speaks against it.
pub struct EditResult {
    pub path: String,
    pub vendor: Vendor,
    /// The FortiGate virtual domain, or nothing.
    pub vdom: String,
    pub before_sha256: String,
    pub data: Vec<u8>,
    pub diff: String,
    pub reason: String,
    pub operations: Vec<Json>,
    pub problems: Vec<Json>,
    pub waived: Vec<Json>,
    pub warnings: Vec<String>,
    pub new: Vec<Json>,
    pub resolved: Vec<Json>,
    pub impact: Vec<Json>,
    pub checks: Vec<Json>,
    pub commands: String,
}

impl EditResult {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
    pub fn sha256(&self) -> String {
        py::sha256(&self.data)
    }
    /// The change record.
    pub fn to_json(&self, written: Option<&str>) -> Json {
        let name = |path: &str| Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let record = obj! {
            "schema_version" => RECORD_SCHEMA,
            "tool" => obj! {"name" => "secureflow-gate", "version" => VERSION},
            "created_at" => py::now(),
            "vendor" => self.vendor.id(),
            "vdom" => &self.vdom,
            "config" => name(&self.path),
            "config_sha256" => &self.before_sha256,
            "result_sha256" => self.sha256(),
            "accepted" => self.ok(),
            "written" => written.is_some(),
            "output" => written.map(name),
            "reason" => &self.reason,
            "operations" => &self.operations,
            "problems" => &self.problems,
            "waived" => &self.waived,
            "warnings" => &self.warnings,
            "findings" => obj! {"new" => &self.new, "resolved" => &self.resolved},
            "impact" => &self.impact,
            "expectations" => &self.checks,
            "diff" => &self.diff,
            "commands" => &self.commands,
        };
        record.without_empty("vdom")
    }
}

// --- request -------------------------------------------------------------------------------

fn position(value: &Json) -> py::Result<Position> {
    if let [(key, Json::Str(target))] = value.items() {
        match key.as_str() {
            "before" if !target.is_empty() => return Ok(Position::Before(target.clone())),
            "after" if !target.is_empty() => return Ok(Position::After(target.clone())),
            _ => {}
        }
    }
    match value {
        Json::Null => Ok(Position::Last),
        Json::Str(text) if text == "first" => Ok(Position::First),
        Json::Str(text) if text == "last" => Ok(Position::Last),
        _ => fail!("position must be \"first\", \"last\", {{\"before\": \"<rule id>\"}} or {{\"after\": \"<rule id>\"}}."),
    }
}

fn check_operation(entry: &Json, index: usize) -> py::Result<()> {
    let label = format!("operations[{}]", index);
    if !entry.is_obj() {
        fail!("{} must be an object.", label);
    }
    let name = entry.at("op");
    let Some((name, required, optional)) = OPERATIONS.iter().find(|o| name.as_str() == Some(o.0)) else {
        let names: Vec<&str> = OPERATIONS.iter().map(|o| o.0).collect();
        fail!("{}: unknown operation {}. Available: {}.", label, name.pyrepr(), names.join(", "));
    };
    let label = format!("{} ({})", label, name);
    known_fields(entry, &[&["op"], *required, *optional].concat(), &label)?;
    let missing: Vec<&str> = required.iter().copied().filter(|k| entry.get(k).is_none()).collect();
    if !missing.is_empty() {
        fail!("{} is missing: {}.", label, missing.join(", "));
    }
    Ok(())
}

fn check_expectation(entry: &Json, index: usize) -> py::Result<()> {
    let label = format!("expect[{}]", index);
    known_fields(entry, EXPECT, &label)?;
    if !matches!(entry.at("expect").as_str(), Some("pass" | "block")) {
        fail!("{}: expect must be \"pass\" or \"block\".", label);
    }
    for key in ["from", "to", "protocol"] {
        text(entry.at(key), &format!("{}.{}", label, key))?;
    }
    if !matches!(entry.at("port"), Json::Null | Json::Int(_) | Json::Big(_)) {
        fail!("{}.port must be a number.", label);
    }
    if entry.get("interface").is_some() {
        text(entry.at("interface"), &format!("{}.interface", label))?;
    }
    Ok(())
}

// --- applying ------------------------------------------------------------------------------

const KINDS: [&str; 2] = ["rule", "forward"];

/// Runs the operations and follows identifiers that change with the content.
struct Session {
    editor: Box<dyn Editor>,
    /// Id in the original file (or given to a new object) -> current id; None once deleted.
    /// Kept for rules and for port forwards: a FortiGate policy and a VIP may share a name.
    known: [Dict<Option<String>>; 2],
    /// Current ids of rules that must take effect.
    touched: Vec<String>,
    /// Port forwards as they were before a change.
    retired: Vec<Forward>,
}

/// The id and the summary of what an operation did.
type Done = (String, String);

impl Session {
    fn new(editor: Box<dyn Editor>) -> Session {
        let mut session = Session { editor, known: Default::default(), touched: vec![], retired: vec![] };
        for (known, ids) in session.known.iter_mut().zip(ids(session.editor.model())) {
            ids.iter().for_each(|id| known.insert(id, Some(id.clone())));
        }
        session
    }

    fn current(&self, value: &Json, kind: usize) -> py::Result<String> {
        let id = text(value, "id")?;
        match self.known[kind].get(&id) {
            Some(Some(current)) => Ok(current.clone()),
            Some(None) => fail!("\"{}\" was deleted by an earlier operation.", id),
            None => Ok(id),
        }
    }

    fn position(&self, value: &Json) -> py::Result<Position> {
        let current = |id: String| self.current(&id.into(), 0);
        Ok(match position(value)? {
            Position::Before(id) => Position::Before(current(id)?),
            Position::After(id) => Position::After(current(id)?),
            other => other,
        })
    }

    /// Run one operation and follow every object to its id afterwards.
    ///
    /// An id made from the content changes with it, and identical objects are numbered, so an
    /// edit can also change the id of its neighbours. All other objects keep their order,
    /// which identifies them.
    fn run(&mut self, op: &Json) -> py::Result<Json> {
        let name = op.str_at("op");
        let before = ids(self.editor.model());
        let kind = KINDS.iter().position(|k| name.ends_with(&format!("_{}", k)));
        let old = match (op.get("id"), kind) {
            (Some(id), Some(kind)) => Some(self.current(id, kind)?),
            _ => None,
        };
        let mut gone: [HashSet<String>; 2] = Default::default();
        if let (Some(old), Some(kind), true) = (&old, kind, name.starts_with("delete_")) {
            gone[kind].insert(old.clone());
            if kind == 1 {
                let model = self.editor.model();
                let link = model.forwards.iter().find(|f| f.id == *old).map(|f| f.link.as_str()).filter(|l| !l.is_empty());
                gone[0].extend(model.rules.iter().filter(|r| Some(r.link.as_str()) == link).map(|r| r.id.clone()));
            }
        }
        let touched = std::mem::take(&mut self.touched);
        let (id, summary) = self.apply(op)?;
        for (group, now) in ids(self.editor.model()).into_iter().enumerate() {
            let ids = &before[group];
            let mut moved: HashMap<String, Option<String>> = gone[group].iter().map(|item| (item.clone(), None)).collect();
            if let Some(old) = old.as_ref().filter(|old| kind == Some(group) && !gone[group].contains(*old)) {
                moved.insert(old.clone(), Some(id.clone()));
            }
            let mut added: HashSet<String> = HashSet::new();
            if now.len() > ids.len() {
                if kind == Some(group) {
                    added.insert(id.clone());
                } else {
                    added.extend(now.iter().filter(|item| !ids.contains(item)).cloned());
                }
            }
            let settled: HashSet<&String> = moved.values().flatten().chain(&added).collect();
            let rest: Vec<&String> = ids.iter().filter(|item| !moved.contains_key(*item)).collect();
            let others: Vec<String> = now.iter().filter(|item| !settled.contains(item)).cloned().collect();
            if rest.len() != others.len() {
                fail!("The edited objects cannot be told apart. Split the request.");
            }
            let followed: Vec<(String, String)> = rest.into_iter().cloned().zip(others).collect();
            moved.extend(followed.into_iter().map(|(from, to)| (from, Some(to))));
            let follow = |id: &String| moved.get(id).cloned().unwrap_or_else(|| Some(id.clone()));
            let mut known = Dict::default();
            for (item, current) in self.known[group].iter() {
                known.insert(item, current.as_ref().and_then(follow));
            }
            for item in added.iter().filter(|item| !self.known[group].contains(item)) {
                known.insert(item, Some(item.clone()));
            }
            self.known[group] = known;
            if group == 0 {
                let fresh = std::mem::take(&mut self.touched);
                self.touched = touched.iter().filter_map(follow).chain(fresh).collect();
            }
        }
        Ok(obj! {"op" => name, "id" => id, "summary" => summary})
    }

    fn apply(&mut self, op: &Json) -> py::Result<Done> {
        let name = op.str_at("op");
        if name.ends_with("_alias") {
            return self.alias(op);
        } else if name.ends_with("_forward") {
            return self.forward(op);
        } else if name == "set" {
            return self.set(op);
        }
        if name == "add_rule" {
            let spec = Values::new(self.editor.model()).rule(op.at("rule"), None)?;
            let position = self.position(op.at("position"))?;
            let new = self.editor.add_rule(&spec, &position)?;
            self.touched.push(new.clone());
            let summary = describe(self.editor.rule(&new)?);
            return Ok((new, summary));
        }
        let old = self.current(op.at("id"), 0)?;
        let new = match name {
            "delete_rule" => {
                let summary = describe(self.editor.rule(&old)?);
                self.editor.delete_rule(&old)?;
                return Ok((old, summary));
            }
            "move_rule" => {
                let position = self.position(op.at("position"))?;
                self.editor.move_rule(&old, &position)?
            }
            _ => {
                let rule = self.editor.rule(&old)?;
                let changes = if name == "update_rule" {
                    Values::new(self.editor.model()).rule(op.at("set"), Some(&spec_of(rule)))?
                } else {
                    obj! {"enabled" => name == "enable_rule"}
                };
                self.editor.update_rule(&old, &changes)?
            }
        };
        let rule = self.editor.rule(&new)?;
        if name == "move_rule" || (rule.enabled && name != "disable_rule") {
            self.touched.push(new.clone());
        }
        let summary = describe(rule);
        Ok((new, summary))
    }

    fn alias(&mut self, op: &Json) -> py::Result<Done> {
        let model = self.editor.model();
        let values = Values::new(model);
        let description = op.get("description").map(|d| text(d, "description")).transpose()?;
        if op.str_at("op") == "add_alias" {
            let name = values.object_name(op.at("name"))?;
            let kind = choice(op.at("type"), "type", ALIAS_TYPES)?;
            let entries = values.alias_values(op.at("values"), &kind, &name)?;
            self.editor.add_alias(&name, &kind, &entries, description.as_deref().unwrap_or(""))?;
            return Ok((name, format!("{} alias with {} value(s)", kind, entries.len())));
        }
        let name = text(op.at("name"), "name")?;
        let Some(alias) = model.aliases.get(&name) else { fail!("No alias named \"{}\".", name) };
        if op.str_at("op") == "delete_alias" {
            let used = model.alias_references(&name);
            if !used.is_empty() {
                fail!("Alias \"{}\" is used by {}.", name, used[..used.len().min(10)].join(", "));
            }
            self.editor.delete_alias(&name)?;
            return Ok((name, "deleted".into()));
        }
        let entries = match op.get("values") {
            None if description.is_none() => fail!("update_alias needs values or description."),
            None => None,
            Some(entries) => {
                let kind = match alias.type_.as_str() {
                    "service" => "port",
                    "ipmask" | "group" | "iprange" => "network",
                    other => other,
                };
                if !ALIAS_TYPES.contains(&kind) {
                    fail!("Alias \"{}\" has type {}, whose content is not edited here.", name, alias.type_);
                }
                Some(values.alias_values(entries, kind, &name)?)
            }
        };
        self.editor.update_alias(&name, entries.as_deref(), description.as_deref())?;
        Ok((name, "updated".into()))
    }

    fn forward(&mut self, op: &Json) -> py::Result<Done> {
        let name = op.str_at("op");
        let new = if name == "add_forward" {
            let before: HashSet<String> = self.editor.model().rules.iter().map(|r| r.id.clone()).collect();
            let spec = Values::new(self.editor.model()).forward(op.at("forward"), false)?;
            let new = self.editor.add_forward(&spec)?;
            let rules = self.editor.model().rules.iter();
            self.touched.extend(rules.filter(|r| r.enabled && !before.contains(&r.id)).map(|r| r.id.clone()));
            new
        } else {
            let old = self.current(op.at("id"), 1)?;
            self.retired.push(self.editor.forward(&old)?.clone());
            if name == "delete_forward" {
                self.editor.delete_forward(&old)?;
                return Ok((old, "deleted".into()));
            }
            let changes = if name == "update_forward" {
                Values::new(self.editor.model()).forward(op.at("set"), true)?
            } else {
                obj! {"enabled" => name == "enable_forward"}
            };
            self.editor.update_forward(&old, &changes)?
        };
        let item = self.editor.forward(&new)?;
        let local = if item.local_port.is_empty() { &item.external_port } else { &item.local_port };
        let summary = format!(
            "{}{}:{} -> {}:{}",
            if item.enabled { "" } else { "[disabled] " },
            item.interface,
            or_any(&item.external_port),
            item.target,
            or_any(local)
        );
        Ok((new, summary))
    }

    fn set(&mut self, op: &Json) -> py::Result<Done> {
        let values = Values::new(self.editor.model());
        let value = op.at("value");
        let Some(setting) = op.at("setting").as_str().filter(|s| SETTINGS.contains(s)) else {
            fail!("Unknown setting {}. Available: {}.", op.at("setting").pyrepr(), SETTINGS.join(", "));
        };
        if op.get("interface").is_some() != (setting == "interface.management") {
            fail!("interface is needed for interface.management and for no other setting.");
        }
        match setting {
            "webgui.protocol" => {
                let protocol = choice(value, setting, &["https", "http"])?;
                self.editor.set_webgui("protocol", &protocol)?;
            }
            "webgui.port" | "ssh.port" => {
                let port = values.port(value, setting)?;
                if !is_digits(&port) {
                    fail!("{} must be one port number.", setting);
                }
                if setting == "ssh.port" { self.editor.set_ssh_port(&port)? } else { self.editor.set_webgui("port", &port)? }
            }
            "ssh.enabled" => self.editor.set_ssh_enabled(bool_value(value, setting)?)?,
            "interface.management" => {
                let empty = value.as_list().is_some_and(Vec::is_empty);
                let services = if empty { vec![] } else { list_value(value, "value")? };
                let interface = values.interface(op.at("interface"), "interface", false)?;
                self.editor.set_management(&interface, &services)?;
            }
            _ => {
                let servers = list_value(value, "value")?;
                if let Some(server) = servers.iter().find(|s| !re!(r"^[A-Za-z0-9.:-]{1,253}\z").is_match(s)) {
                    fail!("{}: \"{}\" is not a host name or address.", setting, server);
                }
                if setting == "ntp.servers" { self.editor.set_ntp(&servers)? } else { self.editor.set_syslog(&servers)? }
            }
        }
        let suffix = op.get("interface").map_or_else(String::new, |i| format!(":{}", i.pystr()));
        Ok((format!("{}{}", setting, suffix), format!("set to {}", value.pystr())))
    }
}

/// The ids of the rules and of the port forwards.
fn ids(model: &Firewall) -> [Vec<String>; 2] {
    [model.rules.iter().map(|r| r.id.clone()).collect(), model.forwards.iter().map(|f| f.id.clone()).collect()]
}

fn spec_of(rule: &Rule) -> Json {
    let mut spec = rule.to_json();
    for key in ["id", "to_interface", "quick", "floating", "conditions"] {
        spec.remove(key);
    }
    spec.set("port", &rule.port);
    spec
}

fn describe(rule: &Rule) -> String {
    format!(
        "{}{} {} on {} from {} to {}{}",
        if rule.enabled { "" } else { "[disabled] " },
        rule.action,
        rule.protocol,
        or_any(&rule.interface),
        or_any(&rule.source),
        or_any(&rule.destination),
        if matches!(rule.port.as_str(), "" | ANY) { String::new() } else { format!(" port {}", rule.port) }
    )
}

// --- guardrails ----------------------------------------------------------------------------

fn severity(text: &str) -> usize {
    ["info", "low", "medium", "high", "critical"].iter().position(|s| *s == text).unwrap_or(0)
}

/// Findings keyed by check and object, so that a moved line is not a new finding.
fn findings(model: &Firewall, known: &[&Dict<Option<String>>]) -> py::Result<Dict<Json>> {
    let rules = model.rules.iter().filter_map(|r| r.node.map(|n| (n, &r.id)));
    let forwards = model.forwards.iter().map(|f| (f.node, &f.id));
    let names: HashMap<String, &String> = rules.chain(forwards).map(|(node, id)| (model.config.locator(node), id)).collect();
    let mut result: Dict<Json> = Dict::default();
    for finding in analyze_firewall(model)?.into_iter().flat_map(|(_, outcome)| outcome.findings) {
        let mut subjects: Vec<String> = Vec::new();
        for locator in &finding.locators {
            let name = names.get(locator).copied().unwrap_or(locator);
            subjects.push(known.iter().find_map(|k| k.get(name)).and_then(Option::as_ref).unwrap_or(name).clone());
        }
        let mut sorted = subjects.clone();
        sorted.sort();
        let key = format!("{}\n{}", finding.rule_id, sorted.join(","));
        if result.get(&key).is_none_or(|known| severity(&finding.severity) > severity(known.str_at("severity"))) {
            let entry = obj! {
                "rule_id" => finding.rule_id,
                "title" => finding.title,
                "severity" => finding.severity,
                "result" => finding.result,
                "message" => finding.message,
                "objects" => subjects,
            };
            result.insert(&key, entry);
        }
    }
    Ok(result)
}

fn ports_of<'s>(sets: impl IntoIterator<Item = &'s FuzzySet>) -> Vec<i64> {
    let ranges = sets.into_iter().flat_map(|s| s.certain.iter().take(3));
    ranges.filter(|(_, low, high)| *low > 0 && !(*low <= 1 && *high >= 65535)).map(|r| r.1 as i64).collect()
}

fn admin_ports(model: &Firewall) -> impl Iterator<Item = i64> + '_ {
    [&model.webgui, &model.ssh].into_iter().filter(|s| s.enabled && is_digits(&s.port)).filter_map(|s| s.port.parse().ok())
}

/// Internal networks, and whether the administrator can reach the WebGUI or SSH from them.
fn reachable_admin(model: &Firewall) -> Dict<bool> {
    let mut result = Dict::default();
    for item in model.internals().filter(|i| i.enabled && i.network.certain.first().is_some_and(|n| n.0 != DYNAMIC)) {
        let open = |port| {
            // A question that makes no sense for this configuration is not a way in.
            evaluate(model, &item.name, "firewall", "tcp", Some(port), None).is_ok_and(|d| d.action == PASS && d.forward.is_none())
        };
        result.insert(&item.name, admin_ports(model).any(open));
    }
    result
}

/// (from, to, protocol, port, interface)
type Question = (String, String, &'static str, Option<i64>, Option<String>);

/// Flows worth comparing: between networks, to the firewall and those of changed rules.
fn questions(before: &Firewall, after: &Firewall) -> Vec<Question> {
    let known = after.internals().filter(|i| i.enabled && !i.network.certain.is_empty());
    let inside: Vec<String> = known.take(12).map(|i| i.name.clone()).collect();
    // The last definition counts when two rules share an id.
    let index = |rules: &'_ [Rule]| -> HashMap<String, Json> { rules.iter().map(|r| (r.id.clone(), r.to_json())).collect() };
    let (old, new) = (index(&before.rules), index(&after.rules));
    let mut changed: Vec<&Rule> = after.rules.iter().filter(|r| old.get(&r.id) != Some(&r.to_json())).collect();
    changed.extend(before.rules.iter().filter(|r| !new.contains_key(&r.id)));
    changed.truncate(20);
    let mut ports: BTreeSet<i64> = ports_of(changed.iter().flat_map(|r| &r.services).map(|s| &s.ports)).into_iter().collect();
    ports.extend([22, 443, 445, 3389]);
    let admin: BTreeSet<i64> = admin_ports(before).chain(admin_ports(after)).collect();
    let published = ports_of([before, after].into_iter().flat_map(|m| m.forwards.iter().take(50)).map(|f| &f.external_ports));

    let mut result: Vec<Question> = Vec::new();
    for origin in &inside {
        for target in inside.iter().map(String::as_str).chain(["internet"]).filter(|t| t != origin) {
            result.extend(ports.iter().take(12).map(|port| (origin.clone(), target.into(), "tcp", Some(*port), None)));
            result.push((origin.clone(), target.into(), "udp", Some(53), None));
        }
        result.extend(admin.iter().map(|port| (origin.clone(), "firewall".into(), "tcp", Some(*port), None)));
    }
    let outside: BTreeSet<i64> = admin.iter().copied().chain(published).collect();
    for wan in after.wans().filter(|i| i.enabled) {
        let ports = outside.iter().take(60);
        result.extend(ports.map(|port| ("internet".into(), "firewall".into(), "tcp", Some(*port), Some(wan.name.clone()))));
    }
    for rule in changed {
        // A specific destination deserves its own question; "any" is covered above.
        let address = match rule.destination_set.certain[..] {
            [(4, low, high)] if low == high => Ipv4Addr::from(low as u32).to_string(),
            [(6, low, high)] if low == high => Ipv6Addr::from(low).to_string(),
            _ => continue,
        };
        let any = rule.interfaces.iter().any(|i| i == ANY);
        let origins = if any { inside.iter() } else { rule.interfaces.iter() };
        for (origin, item) in origins.filter_map(|name| after.interface(name).map(|i| (name, i))).take(6) {
            for service in rule.services.iter().take(3) {
                let Some(protocol) = ["tcp", "udp"].into_iter().find(|p| service.any_protocol() || service.protocols.contains(*p)) else {
                    continue;
                };
                let mut ports = ports_of([&service.ports]);
                if ports.is_empty() {
                    ports.push(443);
                }
                let from = if item.wan { "internet" } else { origin };
                result.extend(ports.iter().take(3).map(|p| (from.into(), address.clone(), protocol, Some(*p), Some(origin.clone()))));
            }
        }
    }
    let mut seen = HashSet::new();
    result.retain(|q| seen.insert(q.clone()));
    result
}

fn impact(before: &Firewall, after: &Firewall) -> Vec<Json> {
    let mut changes = Vec::new();
    for (source, target, protocol, port, interface) in questions(before, after) {
        let ask = |model| evaluate(model, &source, &target, protocol, port, interface.as_deref());
        let (Ok(first), Ok(second)) = (ask(before), ask(after)) else { continue };
        if first.verdict() != second.verdict() {
            changes.push(obj! {
                "from" => source,
                "to" => target,
                "protocol" => protocol,
                "port" => port,
                "interface" => second.interface.as_str(),
                "before" => first.verdict(),
                "after" => second.verdict(),
            });
        }
    }
    changes
}

fn diff(before: &Firewall, after: &Firewall, name: &str) -> String {
    // Redact the whole files first: a hunk could cut the tag that marks a value as secret.
    let redacted = |model: &Firewall| {
        let text = &model.config.text;
        if model.config.vendor == Vendor::FortiGate { fortios::redact(text) } else { redact_xml(text) }.replace("\r\n", "\n")
    };
    let (old, new) = (redacted(before), redacted(after));
    let (old, new): (Vec<&str>, Vec<&str>) = (old.split_inclusive('\n').collect(), new.split_inclusive('\n').collect());
    let mut result = String::new();
    for line in unified_diff(&old, &new, name, &format!("{} (edited)", name)) {
        let short = py::head(&line, 2000);
        result.push_str(short);
        if short.len() < line.len() && !(line.len() == short.len() + 1 && line.ends_with('\n') && py::len(&line) <= 2000) {
            result.push_str("...\n");
        } else if !short.ends_with('\n') {
            result.push('\n');
        }
    }
    result
}

fn guard(result: &mut EditResult, before: &Firewall, session: &Session, allow: &[String], expect: &[Json]) -> py::Result<()> {
    let after = session.editor.model();
    let mut problem = |code: &str, message: String| {
        let entry = obj! {"code" => code, "message" => message};
        if allow.iter().any(|a| a == code) { result.waived.push(entry) } else { result.problems.push(entry) }
    };
    let old = findings(before, &[&session.known[0], &session.known[1]])?;
    let new = findings(after, &[])?;
    for (key, item) in new.iter() {
        let level = severity(item.str_at("severity"));
        let failing = item.str_at("result") == "FAIL";
        let worse = old.get(key).is_none_or(|known| {
            (failing && known.str_at("result") != "FAIL") || level > severity(known.str_at("severity"))
        });
        if !worse {
            continue;
        }
        result.new.push(item.clone());
        let (code, message) = (item.str_at("rule_id"), item.str_at("message"));
        // Losing isolation is reported as "needs review", but it is as serious as an exposure.
        if failing || level >= severity("high") {
            problem("new-findings", format!("The edit introduces {} ({}): {}", code, item.str_at("severity"), message));
        } else if code != "FW-RULE-004" {
            result.warnings.push(format!("{} needs review after this edit: {}", code, message));
        }
    }
    result.resolved = old.iter().filter(|(key, _)| !new.contains(key)).map(|(_, item)| item.clone()).collect();

    let (reachable, remains) = (reachable_admin(before), reachable_admin(after));
    let mut lost: Vec<&str> = reachable.iter().filter(|(name, open)| **open && remains.get(name) != Some(&true)).map(|r| r.0).collect();
    lost.sort_unstable();
    if !lost.is_empty() {
        if remains.values().any(|open| *open) {
            result.warnings.push(format!("Administration is no longer reachable from: {}.", lost.join(", ")));
        } else {
            let message = "After this edit no internal network can reach the administration of the firewall (before: ";
            problem("lockout", format!("{}{}).", message, lost.join(", ")));
        }
    }

    let mut seen = HashSet::new();
    for id in session.touched.iter().filter(|id| seen.insert(*id)) {
        let Some(index) = after.rules.iter().position(|r| r.id == *id).filter(|i| after.rules[*i].enabled) else { continue };
        let rule = &after.rules[index];
        match shadowing_rule(after, index) {
            Some(first) if (first.action == PASS) == (rule.action == PASS) => result.warnings.push(format!(
                "Rule {} is redundant: rule {} already does the same for all of its traffic.",
                rule.id, first.id
            )),
            Some(first) => problem(
                "no-effect",
                format!(
                    "Rule {} never applies because rule {} ({}) already decides all of its traffic. Place it before that rule.",
                    rule.id,
                    first.id,
                    if first.description.is_empty() { describe(first) } else { first.description.clone() }
                ),
            ),
            None => {}
        }
        if !rule.log && rule.action == PASS && after.faces_wan(rule) {
            result.warnings.push(format!("Rule {} accepts traffic from the Internet without logging.", rule.id));
        }
        let leaves = rule.nat == Some(false) && rule.action == PASS && rule.versions.v4 && after.wans().any(|w| rule.out_interfaces.contains(&w.name));
        if leaves && !after.central_nat && !after.faces_wan(rule) {
            result.warnings.push(format!("Rule {} lets traffic out to the Internet without NAT; private addresses get no answer.", rule.id));
        }
    }
    // Not every product links a port forward to its rule, so a rule can be left behind.
    let key = |f: &Forward| (f.interface.clone(), f.target.clone(), f.local_port.clone());
    let active: HashSet<_> = after.forwards.iter().filter(|f| f.enabled).map(key).collect();
    let left: HashSet<_> = session.retired.iter().map(key).filter(|k| !active.contains(k)).collect();
    for rule in after.rules.iter().filter(|r| r.enabled && r.action == PASS) {
        if left.contains(&(rule.interface.clone(), rule.destination.clone(), rule.port.clone())) {
            result.warnings.push(format!(
                "Rule {} still accepts the traffic of a port forward that was changed or removed. Disable it if nothing else needs it.",
                rule.id
            ));
        }
    }

    for item in expect {
        let s = |key: &str| item.str_at(key);
        let port = item.at("port").as_int();
        let decision: Decision = evaluate(after, s("from"), s("to"), s("protocol"), port, item.at("interface").as_str())?;
        let met = decision.verdict() == s("expect");
        let mut check = item.clone();
        check.set("result", decision.verdict());
        check.set("met", met);
        result.checks.push(check);
        if !met {
            problem("expectation", format!(
                "Expected {} from {} to {} ({}{}), but the edited configuration gives {}. {}",
                s("expect"),
                s("from"),
                s("to"),
                s("protocol"),
                port.filter(|p| *p != 0).map_or_else(String::new, |p| format!("/{}", p)),
                decision.verdict(),
                decision.reasons.join(" ")
            ));
        }
    }
    Ok(())
}

// --- entry points --------------------------------------------------------------------------

/// Apply a request in memory and check the result. Never writes anything.
pub fn prepare_edit(path: &str, request: &Json, vendor: &str, allow: &[String]) -> py::Result<EditResult> {
    if let Some(code) = allow.iter().find(|a| !WAIVABLE.contains(&a.as_str())) {
        fail!("{} cannot be waived. Options: {}.", code, WAIVABLE.join(", "));
    }
    let data = known_fields(request, REQUEST, "The edit request")?;
    if data.at("schema_version").as_str() != Some(EDIT_SCHEMA) {
        fail!("schema_version must be {}.", EDIT_SCHEMA);
    }
    let operations = data.list_at("operations");
    if !(1..=MAX_OPERATIONS).contains(&operations.len()) {
        fail!("operations must be a list with 1 to {} entries.", MAX_OPERATIONS);
    }
    let expect = data.list_at("expect");
    if data.get("expect").is_some_and(|e| e.as_list().is_none()) || expect.len() > 500 {
        fail!("expect must be a list.");
    }
    operations.iter().enumerate().try_for_each(|(index, entry)| check_operation(entry, index))?;
    expect.iter().enumerate().try_for_each(|(index, entry)| check_expectation(entry, index))?;
    let reason = data.get("reason").map_or(Ok(String::new()), |r| text_value(r, "reason", 1000))?;
    let vdom = data.get("vdom").map_or(Ok(String::new()), |v| text_value(v, "vdom", 255))?;

    if !Path::new(path).is_file() {
        fail!("Configuration file not found: {}", path);
    }
    let raw = py::read_bytes(path)?;
    if data.at("config_sha256").as_str() != Some(&py::sha256(&raw)) {
        fail!("The request was made for a different configuration (config_sha256 does not match). Run show-firewall again.");
    }
    let Some(vendor) = (if vendor == "auto" { Vendor::detect(&raw) } else { Vendor::parse(vendor) }) else {
        fail!("Could not recognize the firewall configuration in {}.", path);
    };
    let editor: Box<dyn Editor> = if vendor == Vendor::FortiGate {
        Box::new(FortigateEditor::new(path, &raw, &vdom)?)
    } else {
        let editor = PfEditor::new(path, &raw, vendor)?;
        if !vdom.is_empty() {
            fail!("vdom only exists on FortiGate.");
        }
        Box::new(editor)
    };
    let mut session = Session::new(editor);
    let mut done = Vec::new();
    for (index, op) in operations.iter().enumerate() {
        done.push(session.run(op).map_err(|e| format!("operations[{}] ({}): {}", index, op.str_at("op"), e))?);
    }
    let before = build_firewall(path, raw, vendor, &vdom)?;
    let after = session.editor.model();
    if after.config.data == before.config.data {
        fail!("The operations do not change the configuration.");
    }
    let name = Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let commands = session.editor.commands();
    let mut result = EditResult {
        path: path.into(),
        vendor,
        vdom: after.config.vdom().into(),
        before_sha256: before.config.sha256(),
        data: after.config.data.clone(),
        diff: diff(&before, after, &name),
        reason,
        operations: done,
        problems: vec![],
        waived: vec![],
        warnings: vec![],
        new: vec![],
        resolved: vec![],
        impact: impact(&before, after),
        checks: vec![],
        commands: if commands.is_empty() { String::new() } else { commands.join("\n") + "\n" },
    };
    guard(&mut result, &before, &session, allow, expect)?;
    Ok(result)
}

/// Write a reviewed result to a new file. `confirm` is the hash shown in the preview.
pub fn write_edit(result: &EditResult, output: &str, confirm: &str) -> py::Result<String> {
    if !result.ok() {
        fail!("The edit was refused; nothing can be written.");
    }
    let sha256 = result.sha256();
    if confirm.to_lowercase() != sha256 {
        fail!("--confirm must be the result hash shown in the preview ({}).", sha256);
    }
    if py::resolve(output) == py::resolve(&result.path) {
        fail!("Refusing to overwrite the input configuration.");
    }
    py::make_parent(output)?;
    // Fails if the file exists, also when it appears between the check and the write.
    let mut file = match std::fs::OpenOptions::new().write(true).create_new(true).open(output) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => fail!("The output file already exists: {}", output),
        Err(error) => return Err(py::os_error(&error, output)),
    };
    file.write_all(&result.data).and_then(|_| file.sync_all()).map_err(|e| py::os_error(&e, output))?;
    drop(file);
    if py::sha256(py::read_bytes(output)?) != sha256 {
        fail!("The written file does not match the reviewed result: {}", output);
    }
    Ok(py::resolved(output))
}
