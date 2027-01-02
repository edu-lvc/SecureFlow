//! Parser for the FortiOS configuration language that keeps source positions.

use super::config::Node;
use crate::dict::Dict;
use crate::py;
use crate::re;
use crate::re::Re;
use std::ops::{Index, IndexMut};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Root,
    Config,
    Edit,
}

#[derive(Debug, Default, Clone)]
pub struct Setting {
    pub values: Vec<String>,
    /// Every statement that sets this name.
    pub spans: Vec<(usize, usize)>,
}

/// A `config` section or an `edit` entry.
#[derive(Debug)]
pub struct Block {
    pub kind: Kind,
    pub name: String,
    pub start: usize,
    pub line: usize,
    pub parent: Option<Node>,
    pub end: usize,
    /// Position of the closing keyword line.
    pub close: usize,
    pub settings: Dict<Setting>,
    pub children: Vec<Node>,
    pub moves: Vec<(String, bool, String)>,
}

#[derive(Debug)]
pub struct Blocks {
    blocks: Vec<Block>,
    /// Names of the virtual domains, in file order.
    pub vdoms: Vec<String>,
    /// The one that is read. Empty if the unit does not use VDOMs.
    pub vdom: String,
}

impl Index<Node> for Blocks {
    type Output = Block;
    fn index(&self, node: Node) -> &Block {
        &self.blocks[node]
    }
}
impl IndexMut<Node> for Blocks {
    fn index_mut(&mut self, node: Node) -> &mut Block {
        &mut self.blocks[node]
    }
}

/// The end of the statement that starts at `from`, after its newline. Quoted values and
/// escaped characters may contain newlines. None if a quote is never closed.
fn statement_end(text: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let (mut i, mut quoted) = (from, false);
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                i += text.get(i..)?.chars().next()?.len_utf8();
                continue;
            }
            b'"' => quoted = !quoted,
            b'\n' if !quoted => return Some((i, i + 1)),
            _ => {}
        }
        i += 1;
    }
    (!quoted).then_some((i, i))
}

/// Split a statement into words, removing quotes and escapes.
fn words(body: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted = false;
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            word.get_or_insert_with(String::new).extend(chars.next());
        } else if c == '"' {
            quoted = !quoted;
            word.get_or_insert_with(String::new);
        } else if !quoted && py::is_space(c) {
            result.extend(word.take());
        } else {
            word.get_or_insert_with(String::new).push(c);
        }
    }
    result.extend(word);
    result
}

impl Blocks {
    fn open(&mut self, kind: Kind, name: String, start: usize, line: usize, parent: Node) -> Node {
        let node = self.blocks.len();
        self.blocks.push(Block {
            kind, name, start, line, parent: Some(parent), end: 0, close: 0, settings: Dict::default(), children: vec![], moves: vec![],
        });
        self[parent].children.push(node);
        node
    }

    pub fn get<'a>(&'a self, node: Node, name: &str) -> String {
        self[node].settings.get(name).map_or_else(String::new, |s| s.values.join(" "))
    }
    pub fn get_or(&self, node: Node, name: &str, default: &str) -> String {
        match self[node].settings.get(name) {
            Some(setting) if !setting.values.is_empty() => setting.values.join(" "),
            _ => default.into(),
        }
    }
    pub fn values(&self, node: Node, name: &str) -> &[String] {
        self[node].settings.get(name).map_or(&[], |s| &s.values)
    }
    pub fn name(&self, node: Node) -> &str {
        &self[node].name
    }
    /// `edit` entries in effective order, after any `move` statements.
    pub fn entries(&self, node: Node) -> Vec<Node> {
        let block = &self[node];
        let mut result: Vec<Node> = block.children.iter().copied().filter(|c| self[*c].kind == Kind::Edit).collect();
        for (name, after, other) in &block.moves {
            let find = |list: &[Node], name: &str| list.iter().position(|n| self.name(*n) == name);
            let (Some(item), Some(anchor)) = (find(&result, name), find(&result, other)) else { continue };
            if item == anchor {
                continue;
            }
            let anchor = result[anchor];
            let node = result.remove(item);
            let place = result.iter().position(|n| *n == anchor).unwrap_or(0) + usize::from(*after);
            result.insert(place, node);
        }
        result
    }
    /// Choose the VDOM to read. Each one is a separate firewall with its own policies.
    pub fn select(&mut self, vdom: &str) -> Result<(), String> {
        let names = self.vdoms.join(", ");
        if !vdom.is_empty() && self.vdoms.is_empty() {
            return Err("This configuration has no VDOMs; leave the VDOM out.".into());
        }
        if !vdom.is_empty() && !self.vdoms.iter().any(|name| name == vdom) {
            return Err(format!("No VDOM \"{}\" in this configuration. Available: {}.", vdom, names));
        }
        if vdom.is_empty() && self.vdoms.len() > 1 {
            return Err(format!(
                "This configuration has several VDOMs ({}). Each one is a separate firewall: choose one with --vdom.",
                names
            ));
        }
        self.vdom = if vdom.is_empty() { self.vdoms.first().cloned().unwrap_or_default() } else { vdom.into() };
        Ok(())
    }
    /// The root, the global block and the blocks of the chosen VDOM.
    pub fn scopes(&self) -> Vec<Node> {
        let mut result = vec![0];
        for &child in &self[0].children {
            match self.name(child) {
                "global" => result.push(child),
                "vdom" => result.extend(self[child].children.iter().filter(|c| self.name(**c) == self.vdom)),
                _ => {}
            }
        }
        result
    }
    pub fn sections(&self, name: &str) -> Vec<Node> {
        let children = self.scopes().into_iter().flat_map(|s| self[s].children.clone());
        children.filter(|c| self[*c].kind == Kind::Config && self.name(*c) == name).collect()
    }
    /// The entries of every section with this name.
    pub fn all(&self, name: &str) -> Vec<Node> {
        self.sections(name).into_iter().flat_map(|s| self.entries(s)).collect()
    }
}

pub fn parse(text: &str) -> Result<Blocks, String> {
    let root = Block {
        kind: Kind::Root, name: String::new(), start: 0, line: 1, parent: None, end: text.len(), close: text.len(),
        settings: Dict::default(), children: vec![], moves: vec![],
    };
    let mut blocks = Blocks { blocks: vec![root], vdoms: vec![], vdom: String::new() };
    let mut current = 0;
    let (mut position, mut line) = (0, 1);
    while position < text.len() {
        let start = position;
        let lead = text[start..].len() - text[start..].trim_start_matches([' ', '\t', '\r']).len();
        if text[start + lead..].starts_with('#') {
            position = text[start + lead..].find('\n').map_or(text.len(), |k| start + lead + k + 1);
            line += 1;
            continue;
        }
        let Some((body, end)) = statement_end(text, start) else {
            return Err(format!("Unterminated quoted value at line {}.", line));
        };
        position = end;
        let here = line;
        line += text[start..end].matches('\n').count();
        let mut words = words(&text[start..body]);
        if words.is_empty() {
            continue;
        }
        let verb = words.remove(0);
        let kind = blocks[current].kind;
        let parent = blocks[current].parent;
        match (verb.as_str(), parent) {
            ("config", _) => current = blocks.open(Kind::Config, words.join(" "), start, here, current),
            ("edit", _) => {
                if let (Kind::Edit, Some(section)) = (kind, parent) {
                    if blocks.name(section) == "vdom" {
                        // "edit" of the next VDOM without "next"
                        blocks[current].close = start;
                        blocks[current].end = start;
                        current = section;
                    }
                }
                if blocks[current].kind != Kind::Config || words.len() != 1 {
                    return Err(format!("Unexpected edit statement at line {}.", here));
                }
                current = blocks.open(Kind::Edit, words.remove(0), start, here, current);
            }
            ("next", Some(parent)) if kind == Kind::Edit => {
                blocks[current].close = start;
                blocks[current].end = position;
                current = parent;
            }
            ("next", _) => return Err(format!("Unexpected next statement at line {}.", here)),
            ("end", _) => {
                if let (Kind::Edit, Some(section)) = (kind, parent) {
                    blocks[current].close = start;
                    blocks[current].end = start;
                    current = section;
                }
                let (Kind::Config, Some(parent)) = (blocks[current].kind, blocks[current].parent) else {
                    return Err(format!("Unexpected end statement at line {}.", here));
                };
                blocks[current].close = start;
                blocks[current].end = position;
                current = parent;
            }
            ("set" | "append", _) if !words.is_empty() => {
                let name = words.remove(0);
                let settings = &mut blocks[current].settings;
                let mut setting = settings.get(&name).cloned().unwrap_or_default();
                if verb == "set" {
                    setting.values.clear();
                }
                setting.values.extend(words);
                setting.spans.push((start, position));
                settings.insert(&name, setting);
            }
            ("unset", _) if !words.is_empty() => blocks[current].settings.remove(&words[0]),
            ("move", _) if words.len() == 3 && matches!(words[1].as_str(), "before" | "after") => {
                let other = words.remove(2);
                let after = words[1] == "after";
                blocks[current].moves.push((words.remove(0), after, other));
            }
            _ => {}
        }
    }
    if current != 0 {
        let block = &blocks[current];
        return Err(format!("Section \"{}\" opened at line {} is never closed.", block.name, block.line));
    }
    let mut vdoms: Vec<String> = Vec::new();
    for &list in blocks[0].children.iter().filter(|c| blocks.name(**c) == "vdom") {
        for &entry in &blocks[list].children {
            if !vdoms.iter().any(|name| name == blocks.name(entry)) {
                vdoms.push(blocks.name(entry).into());
            }
        }
    }
    blocks.vdoms = vdoms;
    Ok(blocks)
}

fn secret_key() -> &'static Re {
    re!(r"(?i)passw(or)?d|passwd|secret|psk|private|token|passphrase|credential|(^|-)key(\z|-)|auth-pwd|priv-pwd|community|^certificate\z")
}

pub fn redact(text: &str) -> String {
    re!(r#"(?ims)^([ \t]*(?:set|append)[ \t]+([\w-]+)[ \t]+)((?:"(?:\\.|[^"\\])*"|\\.|[^"\n\\])+)"#).sub(text, |m| {
        let value = m.g(3);
        if secret_key().is_match(m.g(2)) || py::lstrip(value).starts_with("ENC ") || value.contains("-----BEGIN") {
            format!("{}***REDACTED***", m.g(1))
        } else {
            m.g(0).into()
        }
    })
}
