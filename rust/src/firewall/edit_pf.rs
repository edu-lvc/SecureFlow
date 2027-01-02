//! Writes pfSense and OPNsense configuration: one method per typed operation.

use super::build_firewall;
use super::config::{Node, Vendor, ROOT};
use super::edit::Editor;
use super::edit_values::{number, Position};
use super::ir::*;
use super::pf::{MVC_ALIASES, MVC_RULES};
use super::xmledit::{branch, leaf, Item, XmlEdit, UNMAPPED};
use crate::fail;
use crate::json::Json;
use crate::obj;
use crate::py;
use crate::re;
use std::cell::Cell;
use std::collections::HashSet;

const MAX_SEQUENCE: u64 = 999_999;
const BOM: &[u8] = b"\xef\xbb\xbf";

pub struct PfEditor {
    model: Firewall,
    opnsense: bool,
    bom: bool,
    seed: String,
    count: Cell<usize>,
}

/// Check that the text can be written back without losing anything.
pub fn editable(data: &[u8]) -> py::Result<()> {
    if std::str::from_utf8(data).is_err() {
        fail!("The configuration is not valid UTF-8, so it cannot be edited without losing data.");
    }
    Ok(())
}

fn family(version: &str) -> &'static str {
    match version {
        "ipv6" => "inet6",
        "both" => "inet46",
        _ => "inet",
    }
}

/// OPNsense lists protocols in capitals and has a separate ICMP for IPv6.
fn protocol_name(name: &str, version: &str) -> String {
    match (name, version) {
        (ANY, _) => ANY.into(),
        ("icmp", "ipv6") => "IPV6-ICMP".into(),
        _ => name.to_uppercase(),
    }
}

fn bare(spec: &str) -> &str {
    spec.trim_start_matches('!')
}

fn bit(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

/// `str(sorted(spec.items()))`: part of the identifiers of new objects.
fn fingerprint(spec: &Json) -> String {
    let mut items: Vec<&(String, Json)> = spec.items().iter().collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let pairs: Vec<String> = items.iter().map(|(k, v)| format!("({}, {})", py::repr(k), v.pyrepr())).collect();
    format!("[{}]", pairs.join(", "))
}

/// Section of a rule or forward and its position there: stable while its content changes.
type Place = (&'static str, usize);
const NAT: &str = "nat/rule";
const LEGACY: &str = "filter/rule";
const MVC: &str = "OPNsense/Firewall/Filter/rules/rule";

impl PfEditor {
    pub fn new(path: &str, data: &[u8], vendor: Vendor) -> py::Result<PfEditor> {
        editable(data)?;
        let editor = PfEditor {
            model: build_firewall(path, data.to_vec(), vendor, "")?,
            opnsense: vendor == Vendor::OpnSense,
            bom: data.starts_with(BOM),
            seed: py::sha256(short(data)),
            count: Cell::new(0),
        };
        editor.mapped()?;
        if let Some(m) = re!(r#"^\s*<\?xml[^>]*encoding=["']([\w-]+)"#).captures(&editor.model.config.text) {
            if !matches!(m.g(1).to_lowercase().as_str(), "utf-8" | "us-ascii") {
                fail!("The configuration declares encoding {}; only UTF-8 can be edited.", m.g(1));
            }
        }
        Ok(editor)
    }

    /// Elements of a namespace are not written as they are read, so nothing is edited.
    fn mapped(&self) -> py::Result<()> {
        if self.model.config.xml().nodes.iter().any(|n| n.tag.starts_with('{')) {
            fail!("{}", UNMAPPED);
        }
        Ok(())
    }

    fn load(&mut self, text: String) -> py::Result<()> {
        let mut data = if self.bom { BOM.to_vec() } else { vec![] };
        data.extend(text.into_bytes());
        self.model = build_firewall(&self.model.config.path, data, self.model.config.vendor, "")?;
        self.mapped()
    }

    fn edit(&self) -> XmlEdit<'_> {
        XmlEdit::new(self.model.config.xml(), &self.model.config.text)
    }

    fn all(&self, path: &str) -> Vec<Node> {
        self.model.config.xml().all(ROOT, path)
    }
    fn has(&self, node: Node, tag: &str) -> bool {
        self.model.config.xml().child(node, tag).is_some()
    }
    fn exists(&self, path: &str) -> bool {
        self.model.config.xml().first(ROOT, path).is_some()
    }

    fn unique(&self, kind: &str, part: &str) -> String {
        self.count.set(self.count.get() + 1);
        py::sha256([&self.seed, &self.count.get().to_string(), kind, part].join("\x1f"))
    }
    /// An identifier derived from the request, so that the reviewed result can be reproduced.
    fn uuid(&self, kind: &str, part: &str) -> String {
        let raw = self.unique(kind, part);
        let variant = raw.as_bytes()[16] as char;
        let variant = ["8", "9", "a", "b"][variant.to_digit(16).unwrap_or(0) as usize % 4];
        format!("{}-{}-5{}-{}{}-{}", &raw[..8], &raw[8..12], &raw[13..16], variant, &raw[17..20], &raw[20..32])
    }

    /// Find a section, creating the missing levels. Positions taken before are not valid after.
    fn section(&mut self, path: &str) -> py::Result<Node> {
        loop {
            let d = self.model.config.xml();
            let mut parent = ROOT;
            let mut missing = None;
            for name in path.split('/') {
                match d.child(parent, name) {
                    Some(child) => parent = child,
                    None => {
                        missing = Some(name);
                        break;
                    }
                }
            }
            let Some(name) = missing else { return Ok(parent) };
            let mut edit = self.edit();
            edit.insert(parent, &leaf(name, ""), None, None);
            let text = edit.result()?;
            self.load(text)?;
        }
    }

    fn is_mvc(&self, rule: &Rule) -> bool {
        let has = |tag| rule.node.is_some_and(|n| self.has(n, tag));
        has("source_net") || has("sequence") || !(has("source") || has("type"))
    }

    fn place(&self, node: Node) -> py::Result<Place> {
        for path in [LEGACY, MVC, NAT] {
            if let Some(index) = self.all(path).iter().position(|n| *n == node) {
                return Ok((path, index));
            }
        }
        fail!("The object is not in an editable section.")
    }
    fn at(&self, place: Place) -> String {
        let node = self.all(place.0)[place.1];
        let rule = self.model.rules.iter().find(|r| r.node == Some(node)).map(|r| &r.id);
        rule.or_else(|| self.model.forwards.iter().find(|f| f.node == node).map(|f| &f.id)).cloned().unwrap_or_default()
    }

    fn address_item(&self, tag: &str, spec: &str, port: &str) -> Item {
        let body = bare(spec);
        let named = |name: &str| self.model.interfaces.iter().any(|i| i.name == name);
        let mut content = vec![if body == ANY {
            leaf("any", "")
        } else if named(body) || body == "(self)" || body.strip_suffix("ip").is_some_and(named) {
            leaf("network", body)
        } else {
            leaf("address", body)
        }];
        if spec.starts_with('!') {
            content.push(leaf("not", if self.opnsense { "1" } else { "" }));
        }
        if !port.is_empty() {
            content.push(leaf("port", port));
        }
        branch(tag, content)
    }

    fn legacy_item(&self, spec: &Json, link: &str) -> Item {
        let mark = if self.opnsense { "1" } else { "" };
        let floating = spec.str_at("interface").contains(',') || spec.str_at("direction") != "in";
        let mut tag = "rule".to_string();
        let mut content = Vec::new();
        if self.opnsense {
            tag = format!("rule uuid=\"{}\"", self.uuid("rule", &fingerprint(spec)));
        } else {
            let d = self.model.config.xml();
            let last = self.all("filter/rule/tracker").iter().filter_map(|n| number(d.text(Some(*n)))).max().unwrap_or(0);
            content.extend([leaf("id", ""), leaf("tracker", &(last.max(1_700_000_000) + 1).to_string())]);
        }
        content.extend([
            leaf("type", spec.str_at("action")),
            leaf("interface", spec.str_at("interface")),
            leaf("ipprotocol", family(spec.str_at("ip_version"))),
        ]);
        if floating {
            content.extend([
                leaf("floating", "yes"),
                leaf("quick", if self.opnsense { "1" } else { "yes" }),
                leaf("direction", spec.str_at("direction")),
            ]);
        }
        content.push(leaf("statetype", "keep state"));
        if spec.str_at("protocol") != ANY {
            content.push(leaf("protocol", spec.str_at("protocol")));
        }
        content.push(self.address_item("source", spec.str_at("source"), ""));
        content.push(self.address_item("destination", spec.str_at("destination"), spec.str_at("port")));
        if spec.at("log").truthy() {
            content.push(leaf("log", mark));
        }
        if !spec.at("enabled").truthy() {
            content.push(leaf("disabled", mark));
        }
        content.push(leaf("descr", spec.str_at("description")));
        if !link.is_empty() {
            content.push(leaf("associated-rule-id", link));
        }
        branch(&tag, content)
    }

    /// Evaluation class: floating rules, interface groups, single interfaces.
    fn group_of(&self, interface: &str, direction: &str) -> u8 {
        if interface.contains(',') || direction != "in" {
            0
        } else if self.model.groups.contains(interface) {
            1
        } else {
            2
        }
    }
    fn order(&self, rule: &Rule) -> u8 {
        if rule.floating { 0 } else if self.model.groups.contains(&rule.interface) { 1 } else { 2 }
    }

    /// The neighbour a position names inside one evaluation class, and whether to go before it.
    fn anchor(&self, group: u8, position: &Position, interface: &str) -> py::Result<(Option<&Rule>, bool)> {
        if let Position::Before(id) | Position::After(id) = position {
            let neighbour = self.rule(id)?;
            if self.order(neighbour) != group {
                fail!(
                    "Rule {} is evaluated in a different group (floating rules, then interface groups, then single interfaces), so a \
                     position relative to it has no effect.",
                    neighbour.id
                );
            }
            return Ok((Some(neighbour), matches!(position, Position::Before(_))));
        }
        let mut same = self.model.rules.iter().filter(|r| self.order(r) == group && (group == 0 || r.interface == interface));
        if matches!(position, Position::First) {
            let first = same.next();
            return Ok((first, first.is_some()));
        }
        Ok((same.last(), false))
    }

    fn insert_rule(&mut self, spec: &Json, position: &Position, link: &str) -> py::Result<String> {
        // On pf a rule that leaves by an interface is a floating rule.
        let interface = spec.str_at("interface");
        let prefers = self.prefers_mvc();
        let group = self.group_of(interface, if prefers { "in" } else { spec.str_at("direction") });
        let (neighbour, before) = self.anchor(group, position, interface)?;
        let known: HashSet<String> = self.model.rules.iter().map(|r| r.id.clone()).collect();
        let mvc = neighbour.map_or(prefers, |n| self.is_mvc(n));
        let neighbour = neighbour.map(|n| n.id.clone());
        if self.opnsense && mvc && link.is_empty() {
            self.add_mvc(spec, neighbour.as_deref(), before)?;
        } else {
            let parent = self.section("filter")?;
            let node = match &neighbour {
                Some(id) => self.rule(id)?.node,
                None => None,
            };
            let last = self.model.config.xml().all(parent, "rule").last().copied();
            let mut edit = self.edit();
            edit.insert(parent, &self.legacy_item(spec, link), node.filter(|_| before), if before { None } else { node.or(last) });
            let text = edit.result()?;
            self.load(text)?;
        }
        match self.model.rules.iter().find(|r| !known.contains(&r.id)) {
            Some(rule) => Ok(rule.id.clone()),
            None => fail!("The new rule could not be found after the edit."),
        }
    }

    /// New rules go where the existing rules are; an empty firewall uses the current model.
    fn prefers_mvc(&self) -> bool {
        self.opnsense && (self.exists(MVC) || !self.exists(LEGACY))
    }

    fn sequences(&self, group: u8) -> Vec<&Rule> {
        self.model.rules.iter().filter(|r| self.is_mvc(r) && self.order(r) == group).collect()
    }
    fn sequence(&self, rule: &Rule) -> u64 {
        rule.node.and_then(|n| number(self.model.config.xml().get(n, "sequence"))).unwrap_or(1)
    }

    /// Return a sequence for position `index` and renumber only the rules that must move.
    fn make_room(&self, edit: &mut XmlEdit, order: &[&Rule], index: usize) -> py::Result<u64> {
        let low = if index > 0 { self.sequence(order[index - 1]) } else { 0 };
        if index == order.len() {
            if low + 1 > MAX_SEQUENCE {
                fail!("There is no free sequence number after the last rule.");
            }
            return Ok((low + 10).min(MAX_SEQUENCE));
        }
        let high = self.sequence(order[index]);
        if high >= low + 2 {
            return Ok((low + high) / 2);
        }
        let chosen = low + 1;
        let mut floor = chosen;
        for rule in &order[index..] {
            if self.sequence(rule) > floor {
                break;
            }
            floor += 1;
            if floor > MAX_SEQUENCE {
                fail!("There is no free sequence number.");
            }
            if let Some(node) = rule.node {
                edit.set_child(node, "sequence", &floor.to_string());
            }
        }
        Ok(chosen)
    }

    fn add_mvc(&mut self, spec: &Json, neighbour: Option<&str>, before: bool) -> py::Result<()> {
        let parent = self.section(MVC_RULES)?;
        let order = self.sequences(self.group_of(spec.str_at("interface"), "in"));
        let mut index = order.len();
        if let Some(position) = neighbour.and_then(|id| order.iter().position(|r| r.id == id)) {
            index = position + usize::from(!before);
        }
        let mut edit = self.edit();
        let sequence = self.make_room(&mut edit, &order, index)?;
        let s = |key: &str| spec.str_at(key);
        let not = |key: &str| bit(spec.str_at(key).starts_with('!'));
        let content = vec![
            leaf("enabled", bit(spec.at("enabled").truthy())),
            leaf("statetype", "keep"),
            leaf("sequence", &sequence.to_string()),
            leaf("action", s("action")),
            leaf("quick", "1"),
            leaf("interface", s("interface")),
            leaf("direction", s("direction")),
            leaf("ipprotocol", family(s("ip_version"))),
            leaf("protocol", &protocol_name(s("protocol"), s("ip_version"))),
            leaf("source_net", bare(s("source"))),
            leaf("source_not", not("source")),
            leaf("destination_net", bare(s("destination"))),
            leaf("destination_not", not("destination")),
            leaf("destination_port", s("port")),
            leaf("log", bit(spec.at("log").truthy())),
            leaf("description", s("description")),
        ];
        edit.insert(parent, &branch(&format!("rule uuid=\"{}\"", self.uuid("rule", &fingerprint(spec))), content), None, None);
        let text = edit.result()?;
        self.load(text)
    }

    fn update_mvc(&self, edit: &mut XmlEdit, rule: &Rule, fields: &Json) {
        let node = rule.node.unwrap_or(ROOT);
        for (key, value) in fields.items() {
            let text = value.as_str().unwrap_or("");
            match key.as_str() {
                "source" | "destination" => {
                    edit.set_child(node, &format!("{}_net", key), bare(text));
                    let not = format!("{}_not", key);
                    if text.starts_with('!') || self.has(node, &not) {
                        edit.set_child(node, &not, bit(text.starts_with('!')));
                    }
                }
                "enabled" | "log" => edit.set_child(node, key, bit(value.truthy())),
                "ip_version" => edit.set_child(node, "ipprotocol", family(text)),
                "protocol" => {
                    let own = if rule.versions.v6 && !rule.versions.v4 { "ipv6" } else { "ipv4" };
                    let version = fields.at("ip_version").as_str().unwrap_or(own);
                    edit.set_child(node, "protocol", &protocol_name(text, version));
                }
                "port" => edit.set_child(node, "destination_port", text),
                _ => edit.set_child(node, key, text),
            }
        }
    }

    fn update_legacy(&self, edit: &mut XmlEdit, rule: &Rule, fields: &Json) {
        let d = self.model.config.xml();
        let node = rule.node.unwrap_or(ROOT);
        let given = |key: &str| fields.get(key).and_then(Json::as_str);
        for (key, tag) in [("action", "type"), ("interface", "interface"), ("direction", "direction"), ("description", "descr")] {
            if let Some(value) = given(key) {
                edit.set_child(node, tag, value);
            }
        }
        if let Some(version) = given("ip_version") {
            edit.set_child(node, "ipprotocol", family(version));
        }
        match given("protocol") {
            Some(ANY) => d.child(node, "protocol").into_iter().for_each(|n| edit.remove(n)),
            Some(protocol) => edit.set_child_after(node, "protocol", protocol, &["interface", "ipprotocol", "statetype"]),
            None => {}
        }
        if let Some(source) = given("source") {
            edit.put_item(node, &self.address_item("source", source, d.text(d.first(node, "source/port"))));
        }
        if given("destination").is_some() || given("port").is_some() {
            let port = given("port").unwrap_or(&rule.port);
            let spec = given("destination").unwrap_or(or_any(&rule.destination));
            edit.put_item(node, &self.address_item("destination", spec, if port == ANY { "" } else { port }));
        }
        if let Some(log) = fields.get("log") {
            self.flag(edit, node, "log", log.truthy());
        }
        if let Some(enabled) = fields.get("enabled") {
            self.flag(edit, node, "disabled", !enabled.truthy());
        }
    }

    fn flag(&self, edit: &mut XmlEdit, node: Node, tag: &str, value: bool) {
        if value {
            edit.set_child(node, tag, if self.opnsense { "1" } else { "" });
        } else if let Some(present) = self.model.config.xml().child(node, tag) {
            edit.remove(present);
        }
    }

    fn alias(&self, name: &str) -> py::Result<&Alias> {
        match self.model.aliases.get(name) {
            Some(alias) => Ok(alias),
            None => fail!("No alias named \"{}\".", name),
        }
    }

    fn linked(&self, forward: &Forward) -> Vec<&Rule> {
        self.model.rules.iter().filter(|r| !forward.link.is_empty() && r.link == forward.link).collect()
    }

    /// Set the text of one child of a section.
    fn put(&mut self, section: &str, tag: &str, value: &str) -> py::Result<()> {
        let node = self.section(section)?;
        let mut edit = self.edit();
        edit.set_child(node, tag, value);
        let text = edit.result()?;
        self.load(text)
    }
}

/// `str(data)` for bytes: the seed of the identifiers of new objects.
fn short(data: &[u8]) -> String {
    let quote = if data.contains(&b'\'') && !data.contains(&b'"') { '"' } else { '\'' };
    let mut out = format!("b{}", quote);
    for &b in data {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b if b as char == quote => out.extend(['\\', quote]),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{:02x}", b)),
        }
    }
    out.push(quote);
    out
}

impl Editor for PfEditor {
    fn model(&self) -> &Firewall {
        &self.model
    }

    fn add_rule(&mut self, spec: &Json, position: &Position) -> py::Result<String> {
        self.insert_rule(spec, position, "")
    }

    fn update_rule(&mut self, id: &str, changes: &Json) -> py::Result<String> {
        let rule = self.rule(id)?;
        if !rule.link.is_empty() && changes.items().iter().any(|(k, _)| !matches!(k.as_str(), "log" | "description" | "enabled")) {
            fail!("Rule {} belongs to a port forward; change the port forward instead.", id);
        }
        let mvc = self.is_mvc(rule);
        if changes.get("interface").is_some() || changes.get("direction").is_some() {
            let direction = if mvc { "in" } else { changes.at("direction").as_str().unwrap_or(&rule.direction) };
            if self.group_of(changes.at("interface").as_str().unwrap_or(&rule.interface), direction) != self.order(rule) {
                fail!("This change moves the rule to another evaluation group; delete it and add a new one.");
            }
        }
        let place = self.place(rule.node.unwrap_or(ROOT))?;
        let mut edit = self.edit();
        if mvc {
            self.update_mvc(&mut edit, rule, changes);
        } else {
            self.update_legacy(&mut edit, rule, changes);
        }
        let text = edit.result()?;
        self.load(text)?;
        Ok(self.at(place))
    }

    fn delete_rule(&mut self, id: &str) -> py::Result<()> {
        let rule = self.rule(id)?;
        if !rule.link.is_empty() && self.model.forwards.iter().any(|f| f.link == rule.link) {
            fail!("Rule {} belongs to a port forward; delete the port forward instead.", id);
        }
        let mut edit = self.edit();
        edit.remove(rule.node.unwrap_or(ROOT));
        let text = edit.result()?;
        self.load(text)
    }

    fn move_rule(&mut self, id: &str, position: &Position) -> py::Result<String> {
        let rule = self.rule(id)?;
        let (neighbour, before) = self.anchor(self.order(rule), position, &rule.interface)?;
        let Some(neighbour) = neighbour.filter(|n| n.id != rule.id) else { return Ok(id.into()) };
        let mvc = self.is_mvc(rule);
        if mvc != self.is_mvc(neighbour) {
            fail!("Rules of the old and the new OPNsense rule lists cannot be reordered against each other.");
        }
        let node = rule.node.unwrap_or(ROOT);
        let mut edit = self.edit();
        if !mvc {
            edit.move_to(node, neighbour.node.filter(|_| before), neighbour.node.filter(|_| !before));
            let text = edit.result()?;
            self.load(text)?;
            return Ok(id.into());
        }
        let order: Vec<&Rule> = self.sequences(self.order(rule)).into_iter().filter(|r| r.id != rule.id).collect();
        let index = order.iter().position(|r| r.id == neighbour.id).map_or(order.len(), |i| i + usize::from(!before));
        let place = self.place(node)?;
        let sequence = self.make_room(&mut edit, &order, index)?;
        edit.set_child(node, "sequence", &sequence.to_string());
        let text = edit.result()?;
        self.load(text)?;
        Ok(self.at(place))
    }

    fn add_alias(&mut self, name: &str, kind: &str, values: &[String], description: &str) -> py::Result<()> {
        let stored = |store: &str| self.model.aliases.values().any(|a| a.store == store);
        let mvc = self.opnsense && (stored("mvc") || (!stored("legacy") && !self.exists(LEGACY)));
        let (section, item) = if mvc {
            let content = vec![
                leaf("enabled", "1"),
                leaf("name", name),
                leaf("type", kind),
                leaf("content", &values.join(self.edit().newline)),
                leaf("description", description),
            ];
            (MVC_ALIASES, branch(&format!("alias uuid=\"{}\"", self.uuid("alias", name)), content))
        } else {
            let content = vec![
                leaf("name", name),
                leaf("type", kind),
                leaf("address", &values.join(" ")),
                leaf("descr", description),
                leaf("detail", &"||".repeat(values.len().saturating_sub(1))),
            ];
            ("aliases", branch("alias", content))
        };
        let parent = self.section(section)?;
        let mut edit = self.edit();
        edit.insert(parent, &item, None, None);
        let text = edit.result()?;
        self.load(text)
    }

    fn update_alias(&mut self, name: &str, values: Option<&[String]>, description: Option<&str>) -> py::Result<()> {
        let alias = self.alias(name)?;
        let mvc = alias.store == "mvc";
        let d = self.model.config.xml();
        let mut edit = self.edit();
        if let Some(values) = values {
            let joined = values.join(if mvc { edit.newline } else { " " });
            edit.set_child(alias.node, if mvc { "content" } else { "address" }, &joined);
            if let Some(detail) = d.child(alias.node, "detail") {
                // pfSense keeps one comment per entry in the same order.
                let notes: Vec<(&String, &str)> = alias.values.iter().zip(d.text(Some(detail)).split("||")).collect();
                let note = |value: &String| notes.iter().rev().find(|(v, _)| *v == value).map_or("", |(_, n)| n);
                edit.set_text(detail, &values.iter().map(note).collect::<Vec<_>>().join("||"));
            }
        }
        if let Some(description) = description {
            edit.set_child(alias.node, if mvc { "description" } else { "descr" }, description);
        }
        let text = edit.result()?;
        self.load(text)
    }

    fn delete_alias(&mut self, name: &str) -> py::Result<()> {
        let mut edit = self.edit();
        edit.remove(self.alias(name)?.node);
        let text = edit.result()?;
        self.load(text)
    }

    fn add_forward(&mut self, spec: &Json) -> py::Result<String> {
        let s = |key: &str| spec.str_at(key);
        let d = self.model.config.xml();
        let default = format!("{}ip", s("interface"));
        let external = spec.at("external").as_str().unwrap_or(&default);
        let existing = self.all(NAT);
        let known: HashSet<String> = self.model.forwards.iter().map(|f| f.id.clone()).collect();
        let filter_rule = spec.at("filter_rule").truthy();
        let mut link = String::new();
        let mut content = vec![
            self.address_item("source", s("source"), ""),
            self.address_item("destination", external, s("external_port")),
            leaf("ipprotocol", "inet"),
            leaf("protocol", s("protocol")),
            leaf("target", s("target")),
            leaf("local-port", s("local_port")),
            leaf("interface", s("interface")),
            leaf("descr", s("description")),
        ];
        let mut tag = "rule".to_string();
        if self.opnsense {
            tag = format!("rule uuid=\"{}\"", self.uuid("nat", &fingerprint(spec)));
            if existing.is_empty() || existing.iter().any(|n| self.has(*n, "sequence")) {
                let last = existing.iter().filter_map(|n| number(d.get(*n, "sequence"))).max().unwrap_or(0);
                content.insert(0, leaf("sequence", &(last + 1).to_string()));
            }
        } else {
            if filter_rule {
                let raw = self.unique("nat", &fingerprint(spec));
                link = format!("nat_{}.{:08}", &raw[..14], u64::from_str_radix(&raw[14..22], 16).unwrap_or(0) % 100_000_000);
            }
            content.push(leaf("associated-rule-id", &link));
        }
        if !spec.at("enabled").truthy() {
            content.push(leaf("disabled", if self.opnsense { "1" } else { "" }));
        }
        let parent = self.section("nat")?;
        let last = self.model.config.xml().all(parent, "rule").last().copied();
        let mut edit = self.edit();
        edit.insert(parent, &branch(&tag, content), None, last);
        let text = edit.result()?;
        self.load(text)?;
        let Some(new) = self.model.forwards.iter().find(|f| !known.contains(&f.id)).map(|f| f.id.clone()) else {
            fail!("The new port forward could not be found after the edit.");
        };
        if filter_rule {
            let rule = obj! {
                "action" => "pass",
                "interface" => s("interface"),
                "direction" => "in",
                "ip_version" => "ipv4",
                "protocol" => s("protocol"),
                "source" => s("source"),
                "destination" => s("target"),
                "port" => s("local_port"),
                "log" => false,
                "enabled" => spec.at("enabled"),
                "description" => py::strip(&format!("NAT {}", s("description"))),
            };
            self.insert_rule(&rule, &Position::Last, &link)?;
        }
        Ok(new)
    }

    fn update_forward(&mut self, id: &str, changes: &Json) -> py::Result<String> {
        let forward = self.forward(id)?;
        let place = self.place(forward.node)?;
        let node = forward.node;
        let d = self.model.config.xml();
        let given = |key: &str| changes.get(key).and_then(Json::as_str);
        let mut edit = self.edit();
        if let Some(source) = given("source") {
            edit.put_item(node, &self.address_item("source", source, d.text(d.first(node, "source/port"))));
        }
        if given("external").is_some() || given("external_port").is_some() {
            let external = given("external").unwrap_or(or_any(&forward.external));
            let port = given("external_port").unwrap_or(&forward.external_port);
            edit.put_item(node, &self.address_item("destination", external, port));
        }
        for (key, tag) in [
            ("interface", "interface"), ("protocol", "protocol"), ("target", "target"), ("local_port", "local-port"), ("description", "descr"),
        ] {
            if let Some(value) = given(key) {
                edit.set_child(node, tag, value);
            }
        }
        if let Some(enabled) = changes.get("enabled") {
            self.flag(&mut edit, node, "disabled", !enabled.truthy());
        }
        let mut same = Json::Obj(vec![]);
        for (key, to) in [
            ("interface", "interface"), ("protocol", "protocol"), ("source", "source"), ("enabled", "enabled"), ("target", "destination"),
            ("local_port", "port"),
        ] {
            if let Some(value) = changes.get(key) {
                same.set(to, value);
            }
        }
        for rule in self.linked(forward) {
            self.update_legacy(&mut edit, rule, &same);
        }
        let text = edit.result()?;
        self.load(text)?;
        Ok(self.at(place))
    }

    fn delete_forward(&mut self, id: &str) -> py::Result<()> {
        let forward = self.forward(id)?;
        let mut edit = self.edit();
        for rule in self.linked(forward) {
            edit.remove(rule.node.unwrap_or(ROOT));
        }
        edit.remove(forward.node);
        let text = edit.result()?;
        self.load(text)
    }

    fn set_webgui(&mut self, field: &str, value: &str) -> py::Result<()> {
        self.put("system/webgui", field, value)
    }

    fn set_ssh_enabled(&mut self, value: bool) -> py::Result<()> {
        if !value && !self.exists("system/ssh") {
            return Ok(());
        }
        let node = self.section("system/ssh")?;
        let mut edit = self.edit();
        if !value {
            let d = self.model.config.xml();
            ["enable", "enabled"].iter().filter_map(|tag| d.child(node, tag)).for_each(|n| edit.remove(n));
        } else if !self.model.ssh.enabled {
            edit.set_child(node, if self.opnsense { "enabled" } else { "enable" }, "enabled");
        }
        let text = edit.result()?;
        self.load(text)
    }

    fn set_ssh_port(&mut self, value: &str) -> py::Result<()> {
        self.put("system/ssh", "port", value)
    }

    fn set_ntp(&mut self, servers: &[String]) -> py::Result<()> {
        let Some(legacy) = self.model.config.xml().first(ROOT, "ntp/timeservers") else {
            return self.put("system", "timeservers", &servers.join(" "));
        };
        let mut edit = self.edit();
        edit.set_text(legacy, &servers.join(" "));
        let text = edit.result()?;
        self.load(text)
    }

    fn set_syslog(&mut self, servers: &[String]) -> py::Result<()> {
        const DESTINATIONS: &str = "OPNsense/Syslog/destinations";
        if self.opnsense && !self.exists("syslog/remoteserver") {
            let parent = self.section(DESTINATIONS)?;
            let d = self.model.config.xml();
            let mut edit = self.edit();
            let mut known: Vec<String> = Vec::new();
            for node in d.all(parent, "destination") {
                let host = d.get(node, "hostname").to_string();
                edit.set_child(node, "enabled", bit(servers.contains(&host)));
                known.push(host);
            }
            let text = edit.result()?;
            self.load(text)?;
            for server in servers.iter().filter(|s| !known.contains(s)) {
                let parent = self.section(DESTINATIONS)?;
                let content = vec![
                    leaf("enabled", "1"),
                    leaf("transport", "udp4"),
                    leaf("hostname", server),
                    leaf("port", "514"),
                    leaf("description", "Remote log collector"),
                ];
                let mut edit = self.edit();
                edit.insert(parent, &branch(&format!("destination uuid=\"{}\"", self.uuid("syslog", server)), content), None, None);
                let text = edit.result()?;
                self.load(text)?;
            }
            return Ok(());
        }
        if servers.len() > 3 {
            fail!("This firewall accepts three remote syslog servers at most.");
        }
        let node = self.section("syslog")?;
        let fresh = !self.has(node, "enable") && self.model.syslog.is_empty();
        for (index, tag) in ["remoteserver", "remoteserver2", "remoteserver3"].into_iter().enumerate() {
            let server = servers.get(index).map_or("", String::as_str);
            let node = self.section("syslog")?;
            if !server.is_empty() || self.has(node, tag) {
                self.put("syslog", tag, server)?;
            }
        }
        if fresh {
            // Without these two switches the addresses are stored but nothing is sent.
            self.put("syslog", "enable", "")?;
            self.put("syslog", "logall", "")?;
        }
        Ok(())
    }

    fn set_management(&mut self, _: &str, _: &[String]) -> py::Result<()> {
        fail!("interface.management only exists on FortiGate; use firewall rules.")
    }
}
