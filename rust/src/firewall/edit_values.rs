//! Validation of the values an edit may write.
//!
//! An edit request usually comes from an AI agent, so nothing in it is trusted: every field is
//! checked against a closed grammar and against the objects that exist in the configuration.

use super::config::Vendor;
use super::ir::*;
use super::pf::is_digits;
use super::sets::{parse_address, parse_ports};
use crate::fail;
use crate::json::Json;
use crate::obj;
use crate::py;
use crate::re;
use std::collections::HashSet;

pub const REJECT: &str = "reject";
const PROTOCOLS: &[&str] = &[ANY, "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "sctp", "igmp"];
pub const WITH_PORTS: &[&str] = &["tcp", "udp", "tcp/udp", "sctp"];
const RULE_FIELDS: &[&str] = &[
    "action", "interface", "to_interface", "direction", "ip_version", "protocol", "source", "destination", "port", "log", "enabled",
    "description", "nat", "ips_sensor",
];
/// Sensors that FortiOS ships; exports may leave them out.
const FACTORY_SENSORS: &[&str] =
    &["default", "all_default", "all_default_pass", "protect_client", "protect_http_server", "protect_email_server", "high_security"];
const FORWARD_FIELDS: &[&str] = &[
    "name", "interface", "to_interface", "protocol", "source", "external", "external_port", "target", "local_port", "description", "enabled",
    "filter_rule",
];
pub const ALIAS_TYPES: &[&str] = &["host", "network", "port"];
const RESERVED: &[&str] = &[
    ANY, "all", "none", "self", "firewall", "internet", "tcp", "udp", "icmp", "pass", "block", "match", "in", "out", "on", "from", "to", "port",
    "table", "rdr", "nat", "quick", "log", "proto", "inet", "inet6", "http", "https", "ssh", "ftp", "smtp", "domain",
];

/// Where a rule goes.
#[derive(Clone, Debug)]
pub enum Position {
    First,
    Last,
    Before(String),
    After(String),
}

pub fn text_value(value: &Json, name: &str, limit: usize) -> py::Result<String> {
    let Some(text) = value.as_str() else { fail!("{} must be a string.", name) };
    if text.contains(|c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}')) {
        fail!("{} contains control characters.", name);
    }
    if py::len(text) > limit {
        fail!("{} is longer than {} characters.", name, limit);
    }
    Ok(py::strip(text).into())
}
pub fn text(value: &Json, name: &str) -> py::Result<String> {
    text_value(value, name, 255)
}

pub fn bool_value(value: &Json, name: &str) -> py::Result<bool> {
    match value {
        Json::Bool(value) => Ok(*value),
        _ => fail!("{} must be true or false.", name),
    }
}

pub fn list_value(value: &Json, name: &str) -> py::Result<Vec<String>> {
    let Some(items) = value.as_list().filter(|l| (1..=5000).contains(&l.len())) else {
        fail!("{} must be a non-empty list of strings.", name);
    };
    let result = items.iter().map(|item| text(item, name)).collect::<py::Result<Vec<String>>>()?;
    if result.iter().any(|item| item.is_empty() || item.contains(py::is_space)) {
        fail!("{} must hold one value per entry, without spaces.", name);
    }
    if result.iter().collect::<HashSet<_>>().len() != result.len() {
        fail!("{} contains the same value twice.", name);
    }
    Ok(result)
}

pub fn known_fields<'j>(data: &'j Json, allowed: &[&str], label: &str) -> py::Result<&'j Json> {
    if !data.is_obj() {
        fail!("{} must be an object.", label);
    }
    let mut unknown: Vec<&str> = data.items().iter().map(|(k, _)| k.as_str()).filter(|k| !allowed.contains(k)).collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        fail!("{} has unknown fields: {}. Allowed: {}.", label, unknown.join(", "), allowed.join(", "));
    }
    Ok(data)
}

pub fn choice(value: &Json, name: &str, options: &[&str]) -> py::Result<String> {
    match value.as_str().map(str::to_lowercase).filter(|v| options.contains(&v.as_str())) {
        Some(value) => Ok(value),
        None => fail!("{}: {} is not valid. Use one of: {}.", name, value.pyrepr(), options.join(", ")),
    }
}

fn missing(data: &Json, required: &[&str], label: &str) -> py::Result<()> {
    let missing: Vec<&str> = required.iter().copied().filter(|k| data.get(k).is_none()).collect();
    if !missing.is_empty() {
        fail!("{} is missing: {}.", label, missing.join(", "));
    }
    Ok(())
}

/// Checks values against one configuration.
pub struct Values<'a> {
    model: &'a Firewall,
    forti: bool,
}

impl<'a> Values<'a> {
    pub fn new(model: &'a Firewall) -> Values<'a> {
        Values { model, forti: model.config.vendor == Vendor::FortiGate }
    }

    pub fn interface(&self, value: &Json, name: &str, several: bool) -> py::Result<String> {
        let written = text(value, name)?;
        let parts: Vec<&str> = written.split(',').map(py::strip).collect();
        if parts.len() > 1 && !several {
            fail!("{} must name one interface.", name);
        }
        let mut result: Vec<String> = Vec::new();
        for part in parts {
            let lowered = part.to_lowercase();
            if let Some(item) = self.model.interface(part).filter(|_| !part.is_empty()) {
                result.push(item.name.clone());
            } else if let Some(group) = [part, &lowered].into_iter().find(|p| self.model.groups.contains(p)) {
                result.push(group.into());
            } else if lowered == ANY && self.forti {
                result.push(ANY.into());
            } else {
                let interfaces = self.model.interfaces.iter().map(|i| i.name.as_str());
                let names: Vec<&str> = interfaces.chain(self.model.groups.iter().map(|g| g.0)).collect();
                fail!("{}: \"{}\" is not an interface. Available: {}.", name, part, names.join(", "));
            }
        }
        if result.iter().collect::<HashSet<_>>().len() != result.len() {
            fail!("{} names an interface twice.", name);
        }
        Ok(result.join(","))
    }

    /// The canonical spec: `any`, an object or interface name, or a literal address.
    fn address(&self, value: &Json, name: &str, version: &str) -> py::Result<String> {
        let written = text(value, name)?;
        let (prefix, body) = written.strip_prefix('!').map_or(("", written.as_str()), |rest| ("!", py::strip(rest)));
        let lowered = body.to_lowercase();
        if lowered == ANY {
            if !prefix.is_empty() {
                fail!("{}: \"!any\" matches nothing.", name);
            }
            return Ok(ANY.into());
        }
        if lowered == "firewall" || lowered == "(self)" {
            if self.forti {
                fail!("{}: FortiGate policies do not control access to the unit itself; use the interface.management setting.", name);
            }
            return Ok(format!("{}(self)", prefix));
        }
        if let Some(alias) = self.model.aliases.get(body) {
            if matches!(alias.kind, AliasKind::Port | AliasKind::Service) {
                fail!("{}: \"{}\" holds ports, not addresses.", name, body);
            }
            return Ok(format!("{}{}", prefix, body));
        }
        if self.forti && prefix.is_empty() && self.model.forwards.iter().any(|f| f.id == body) {
            return Ok(body.into());
        }
        if !self.forti && lowered.strip_suffix("ip").is_some_and(|n| self.model.interface(n).is_some()) {
            return Ok(format!("{}{}", prefix, lowered));
        }
        if let Some(item) = self.model.interface(body) {
            return Ok(format!("{}{}", prefix, item.name));
        }
        self.literal(body, name, version, false)?;
        Ok(format!("{}{}", prefix, body))
    }

    pub fn literal(&self, text: &str, name: &str, version: &str, host: bool) -> py::Result<String> {
        let Some(parsed) = parse_address(text).filter(|_| !text.contains('-')) else {
            if host {
                fail!("{}: \"{}\" is not an IP address.", name, text);
            }
            fail!("{}: \"{}\" is not \"any\", an interface, an existing alias or an IP address or network.", name, text);
        };
        let (space, low, high) = parsed.certain[0];
        if host && low != high {
            fail!("{} must be a single IP address.", name);
        }
        if version == "both" {
            fail!("{}: a literal address needs ip_version \"ipv4\" or \"ipv6\".", name);
        }
        if (space == 6) != (version == "ipv6") {
            fail!("{}: {} is an IPv{} address but the rule is for {}.", name, text, space, version);
        }
        Ok(text.into())
    }

    /// Empty for any port, a number, a range `a-b` or a port alias. Numbers may be JSON integers.
    pub fn port(&self, value: &Json, name: &str) -> py::Result<String> {
        let written = match value {
            Json::Int(_) | Json::Big(_) => value.pystr(),
            _ => text(value, name)?,
        };
        if written.to_lowercase() == ANY {
            return Ok(String::new());
        }
        if self.model.aliases.get(&written).is_some_and(|a| matches!(a.kind, AliasKind::Port | AliasKind::Service)) {
            return Ok(written);
        }
        match parse_ports(&written).map(|p| p.certain[0]).filter(|p| p.1 != 0) {
            Some((_, low, high)) if low == high => Ok(low.to_string()),
            Some((_, low, high)) => Ok(format!("{}-{}", low, high)),
            None => fail!("{}: \"{}\" is not a port from 1 to 65535, a range or a port alias.", name, written),
        }
    }

    /// Validate a rule. With `base` only the given fields are checked and returned.
    pub fn rule(&self, data: &Json, base: Option<&Json>) -> py::Result<Json> {
        let fields = known_fields(data, RULE_FIELDS, "rule")?;
        let has = |key: &str| fields.get(key).is_some();
        if base.is_none() {
            let required = ["action", "interface", "source", "destination", "protocol", "to_interface"];
            missing(fields, &required[..if self.forti { 6 } else { 5 }], "rule")?;
        } else if fields.items().is_empty() {
            fail!("set must name at least one field to change.");
        }
        if has("to_interface") && !self.forti {
            fail!("to_interface only exists on FortiGate. Use destination.");
        }
        let mut merged = obj! {
            "ip_version" => "ipv4", "direction" => "in", "port" => "", "log" => false, "enabled" => true, "description" => "",
        };
        for (key, value) in base.map_or(&[][..], Json::items) {
            merged.set(key, value);
        }
        let mut result = Json::Obj(vec![]);
        if has("ip_version") {
            result.set("ip_version", choice(fields.at("ip_version"), "ip_version", &["ipv4", "ipv6", "both"])?);
        }
        let version = result.get("ip_version").unwrap_or(merged.at("ip_version")).as_str().unwrap_or("").to_string();
        if self.forti && base.is_some() && has("ip_version") {
            fail!("ip_version of an existing FortiGate policy cannot be changed. Add a policy instead.");
        }
        if !self.forti && (has("nat") || has("ips_sensor")) {
            fail!("nat and ips_sensor only exist on FortiGate.");
        }
        if has("action") {
            let action = choice(fields.at("action"), "action", &[PASS, BLOCK, REJECT])?;
            if self.forti && action == REJECT {
                fail!("FortiGate has no reject action; use block.");
            }
            result.set("action", action);
        }
        if has("protocol") {
            result.set("protocol", choice(fields.at("protocol"), "protocol", PROTOCOLS)?);
        }
        if has("direction") {
            result.set("direction", choice(fields.at("direction"), "direction", &["in", "out", ANY])?);
        }
        for key in ["interface", "to_interface"].into_iter().filter(|k| has(k)) {
            result.set(key, self.interface(fields.at(key), key, true)?);
        }
        for key in ["source", "destination"].into_iter().filter(|k| has(k)) {
            result.set(key, self.address(fields.at(key), key, &version)?);
        }
        if has("port") {
            result.set("port", self.port(fields.at("port"), "port")?);
        }
        for key in ["log", "enabled", "nat"].into_iter().filter(|k| has(k)) {
            result.set(key, bool_value(fields.at(key), key)?);
        }
        if has("description") {
            result.set("description", text(fields.at("description"), "description")?);
        }
        if has("ips_sensor") {
            result.set("ips_sensor", self.sensor(fields.at("ips_sensor"))?);
        }
        for (key, value) in result.items() {
            merged.set(key, value);
        }
        if merged.at("port").truthy() && (has("port") || has("protocol")) && !WITH_PORTS.contains(&merged.str_at("protocol")) {
            fail!("A port needs protocol tcp, udp, tcp/udp or sctp, not \"{}\".", merged.str_at("protocol"));
        }
        if base.is_none() {
            return Ok(merged);
        }
        if has("ip_version") {
            for key in ["source", "destination"] {
                self.address(merged.at(key), key, &version)?;
            }
        }
        Ok(result)
    }

    /// The name of an intrusion prevention sensor, or nothing to remove it.
    fn sensor(&self, value: &Json) -> py::Result<String> {
        let name = text(value, "ips_sensor")?;
        let blocks = self.model.config.forti();
        let mut known: Vec<&str> = Vec::new();
        for sensor in blocks.all("ips sensor").into_iter().map(|n| blocks.name(n)).chain(FACTORY_SENSORS.iter().copied()) {
            if !known.contains(&sensor) {
                known.push(sensor);
            }
        }
        if !name.is_empty() && !known.contains(&name.as_str()) {
            fail!("ips_sensor: no sensor \"{}\". Available: {}.", name, known.join(", "));
        }
        Ok(name)
    }

    /// Validate a port forward; `update` for the changes to an existing one.
    pub fn forward(&self, data: &Json, update: bool) -> py::Result<Json> {
        let fields = known_fields(data, FORWARD_FIELDS, "forward")?;
        let has = |key: &str| fields.get(key).is_some();
        if !update {
            let required = ["interface", "protocol", "source", "external_port", "target", "to_interface"];
            missing(fields, &required[..if self.forti { 6 } else { 5 }], "forward")?;
        } else if fields.items().is_empty() {
            fail!("set must name at least one field to change.");
        } else {
            let fixed: Vec<&str> = ["filter_rule", "name", "to_interface"].into_iter().filter(|k| has(k)).collect();
            if !fixed.is_empty() {
                fail!("{} cannot be changed on an existing port forward.", fixed.join(", "));
            }
        }
        if !self.forti && (has("name") || has("to_interface")) {
            fail!("name and to_interface only exist on FortiGate.");
        }
        let mut result = Json::Obj(vec![]);
        if has("interface") {
            result.set("interface", self.interface(fields.at("interface"), "interface", false)?);
        }
        if has("to_interface") {
            result.set("to_interface", self.interface(fields.at("to_interface"), "to_interface", true)?);
        }
        if has("protocol") {
            let options = ["tcp", "udp", "tcp/udp"];
            result.set("protocol", choice(fields.at("protocol"), "protocol", &options[..if self.forti { 2 } else { 3 }])?);
        }
        for key in ["source", "external"].into_iter().filter(|k| has(k)) {
            result.set(key, self.address(fields.at(key), key, "ipv4")?);
        }
        for key in ["external_port", "local_port"].into_iter().filter(|k| has(k)) {
            let port = self.port(fields.at(key), key)?;
            if port.is_empty() && key == "external_port" {
                fail!("external_port must name the published port.");
            }
            result.set(key, port);
        }
        if has("target") {
            let target = text(fields.at("target"), "target")?;
            let alias = !self.forti && self.model.aliases.get(&target).is_some_and(|a| a.kind == AliasKind::Address);
            result.set("target", if alias { target } else { self.literal(&target, "target", "ipv4", true)? });
        }
        for key in ["enabled", "filter_rule"].into_iter().filter(|k| has(k)) {
            result.set(key, bool_value(fields.at(key), key)?);
        }
        if has("description") {
            result.set("description", text(fields.at("description"), "description")?);
        }
        if has("name") {
            result.set("name", self.object_name(fields.at("name"))?);
        }
        if update {
            return Ok(result);
        }
        let external_port = result.str_at("external_port").to_string();
        for (key, value) in
            [("local_port", Json::from(external_port)), ("enabled", true.into()), ("filter_rule", true.into()), ("description", "".into())]
        {
            if result.get(key).is_none() {
                result.set(key, value);
            }
        }
        Ok(result)
    }

    pub fn object_name(&self, value: &Json) -> py::Result<String> {
        let name = text(value, "name")?;
        let pattern =
            if self.forti { re!(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,34}\z") } else { re!(r"^[A-Za-z][A-Za-z0-9_]{0,30}\z") };
        if !pattern.is_match(&name) {
            fail!("\"{}\" is not a valid object name.", name);
        }
        let lowered = name.to_lowercase();
        if RESERVED.contains(&lowered.as_str()) || self.model.interface(&name).is_some() || self.model.groups.contains(&name) {
            fail!("\"{}\" is a reserved or interface name.", name);
        }
        if self.model.aliases.iter().any(|(n, _)| n.to_lowercase() == lowered) || self.model.forwards.iter().any(|f| f.id == name) {
            fail!("An object named \"{}\" already exists.", name);
        }
        Ok(name)
    }

    pub fn alias_values(&self, value: &Json, kind: &str, owner: &str) -> py::Result<Vec<String>> {
        let values = list_value(value, "values")?;
        for item in &values {
            let alias = self.model.aliases.get(item);
            let ports = alias.is_some_and(|a| matches!(a.kind, AliasKind::Port | AliasKind::Service));
            if item == owner {
                fail!("Alias \"{}\" cannot contain itself.", owner);
            }
            if kind == "port" {
                if !ports && self.port(&item.into(), "values")?.is_empty() {
                    fail!("An alias cannot hold any port.");
                }
            } else if let Some(alias) = alias {
                if alias.kind == AliasKind::Address && self.contains(item, owner, &mut Vec::new()) {
                    fail!("Alias \"{}\" already contains \"{}\".", item, owner);
                }
                if ports {
                    fail!("\"{}\" holds ports, not addresses.", item);
                }
            } else if !(kind == "host" && is_fqdn(item)) {
                let parsed = parse_address(item).filter(|_| !(kind == "network" && self.forti && item.contains('-')));
                let Some(parsed) = parsed else { fail!("values: \"{}\" is not an address, a network or an existing alias.", item) };
                if kind == "host" && item.contains('/') && parsed.certain[0].1 != parsed.certain[0].2 {
                    fail!("values: \"{}\" is a network; use an alias of type network.", item);
                }
            }
        }
        Ok(values)
    }

    fn contains(&self, name: &str, owner: &str, seen: &mut Vec<String>) -> bool {
        let Some(alias) = self.model.aliases.get(name).filter(|_| !seen.iter().any(|s| s == name)) else { return false };
        if alias.values.iter().any(|v| v == owner) {
            return true;
        }
        seen.push(name.into());
        let found = alias.values.iter().any(|v| self.contains(v, owner, seen));
        seen.pop();
        found
    }
}

fn is_fqdn(text: &str) -> bool {
    (4..=253).contains(&text.len()) && re!(r"^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\z").is_match(text)
}

/// `int(text)` for a number that fits, or None.
pub fn number(text: &str) -> Option<u64> {
    text.parse().ok().filter(|_| is_digits(text))
}
