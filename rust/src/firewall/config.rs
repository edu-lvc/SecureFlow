//! A parsed configuration file of any vendor, with what the auditor needs as evidence.

use super::fortios::{self, Blocks, Kind};
use super::xml::{self, Document};
use crate::fail;
use crate::model::{snippet_hash, Evidence};
use crate::py;
use crate::re;
use std::path::Path;

/// An XML element or a FortiOS block, depending on the vendor. 0 is the root of both.
pub type Node = usize;
pub const ROOT: Node = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    PfSense,
    OpnSense,
    FortiGate,
}

impl Vendor {
    pub const ALL: [Vendor; 3] = [Vendor::PfSense, Vendor::OpnSense, Vendor::FortiGate];
    pub fn id(self) -> &'static str {
        match self {
            Vendor::PfSense => "pfsense",
            Vendor::OpnSense => "opnsense",
            Vendor::FortiGate => "fortigate",
        }
    }
    pub fn product(self) -> &'static str {
        match self {
            Vendor::PfSense => "pfSense",
            Vendor::OpnSense => "OPNsense",
            Vendor::FortiGate => "FortiGate",
        }
    }
    pub fn parse(text: &str) -> Option<Vendor> {
        Vendor::ALL.into_iter().find(|v| v.id() == text)
    }
    /// The vendor of a configuration, from its first bytes.
    pub fn detect(data: &[u8]) -> Option<Vendor> {
        let text = String::from_utf8_lossy(&data[..data.len().min(65536)]);
        let head = text.strip_prefix('\u{feff}').unwrap_or(&text);
        if let Some(m) = re!(r"(?s)^(?:\s|<\?.*?\?>|<!--.*?-->|<!DOCTYPE[^>]*>)*<([\w.-]+)").captures(head) {
            return Vendor::parse(m.g(1)).filter(|v| *v != Vendor::FortiGate);
        }
        (head.starts_with("#config-version=F") || re!(r"(?m)^config (system|firewall|vdom|global)\b").is_match(head)).then_some(Vendor::FortiGate)
    }
}

fn decode(data: &[u8]) -> String {
    let decoded = String::from_utf8_lossy(data);
    decoded.strip_prefix('\u{feff}').unwrap_or(&decoded).to_string()
}

/// Names of the VDOMs in a FortiGate backup, in file order. Empty if it cannot be read.
pub fn list_vdoms(data: &[u8]) -> Vec<String> {
    fortios::parse(&decode(data)).map(|blocks| blocks.vdoms).unwrap_or_default()
}

pub enum Tree {
    Xml(Document),
    Forti(Blocks),
}

pub struct Config {
    pub path: String,
    pub text: String,
    /// Bytes as stored on disk, so hashes agree with tools such as sha256sum.
    pub data: Vec<u8>,
    pub vendor: Vendor,
    pub version: Option<String>,
    pub tree: Tree,
}

impl Config {
    /// `vdom` selects a virtual domain of a FortiGate backup; empty for any other file.
    pub fn read(path: &str, vendor: Vendor, vdom: &str) -> py::Result<Config> {
        if !Path::new(path).is_file() {
            fail!("Configuration file not found: {}", path);
        }
        Config::parse(path, py::read_bytes(path)?, vendor, vdom)
    }

    pub fn parse(path: &str, data: Vec<u8>, vendor: Vendor, vdom: &str) -> py::Result<Config> {
        let text = decode(&data);
        let (tree, version) = if vendor == Vendor::FortiGate {
            let mut blocks = fortios::parse(&text)?;
            blocks.select(vdom)?;
            if blocks[ROOT].children.is_empty() {
                fail!("{} contains no FortiOS configuration sections.", path);
            }
            let version = re!(r"^#config-version=\w+?-([0-9]+\.[0-9]+(?:\.[0-9]+)?)").captures(&text).map(|m| m.g(1).to_string());
            (Tree::Forti(blocks), version)
        } else {
            if re!(r"(?i)<!DOCTYPE|<!ENTITY").is_match(&text) {
                fail!("DOCTYPE and entity declarations are not accepted in {}", path);
            }
            let document = xml::parse(&text).map_err(|e| format!("Invalid XML in {}: {}", path, e))?;
            if document.tag(ROOT) != vendor.id() {
                fail!("Root element is not <{}>: {}", vendor.id(), document.tag(ROOT));
            }
            let version = Some(document.get(ROOT, "version").to_string()).filter(|v| !v.is_empty());
            (Tree::Xml(document), version)
        };
        Ok(Config { path: path.into(), text, data, vendor, version, tree })
    }

    /// The XML tree. Only adapters and editors of the XML vendors call this.
    pub fn xml(&self) -> &Document {
        match &self.tree {
            Tree::Xml(document) => document,
            Tree::Forti(_) => unreachable!("not an XML configuration"),
        }
    }
    pub fn forti(&self) -> &Blocks {
        match &self.tree {
            Tree::Forti(blocks) => blocks,
            Tree::Xml(_) => unreachable!("not a FortiOS configuration"),
        }
    }
    /// The FortiGate virtual domain this describes, or nothing.
    pub fn vdom(&self) -> &str {
        match &self.tree {
            Tree::Forti(blocks) => &blocks.vdom,
            Tree::Xml(_) => "",
        }
    }
    pub fn sha256(&self) -> String {
        py::sha256(&self.data)
    }
    fn system(&self, xml: &str, section: &str, name: &str) -> String {
        match &self.tree {
            Tree::Xml(d) => d.text(d.first(ROOT, xml)).into(),
            Tree::Forti(b) => b.sections(section).into_iter().map(|s| b.get(s, name)).find(|v| !v.is_empty()).unwrap_or_default(),
        }
    }
    pub fn hostname(&self) -> String {
        self.system("system/hostname", "system global", "hostname")
    }
    pub fn domain(&self) -> String {
        self.system("system/domain", "system dns", "domain")
    }
    pub fn locator(&self, node: Node) -> String {
        match &self.tree {
            Tree::Xml(d) => d.locator(node),
            Tree::Forti(b) => {
                let mut parts = Vec::new();
                let mut current = node;
                while let Some(parent) = b[current].parent {
                    parts.push(format!("{} {}", if b[current].kind == Kind::Edit { "edit" } else { "config" }, b.name(current)));
                    current = parent;
                }
                parts.reverse();
                if parts.is_empty() { ".".into() } else { parts.join("/") }
            }
        }
    }
    pub fn evidence(&self, node: Node) -> Evidence {
        let (line, snippet, hash, language) = match &self.tree {
            Tree::Xml(d) => {
                // Redact before truncating: a cut element would lose the closing tag that
                // marks its value as sensitive.
                let raw = redact_xml(&d.serialize(node)).replace('\n', " ");
                let raw = if py::len(&raw) > 300 { format!("{}...", py::head(&raw, 297)) } else { raw };
                let shown = redact_xml(&raw);
                (d.node(node).line, shown.clone(), snippet_hash(&shown), "xml")
            }
            Tree::Forti(b) => {
                // The root stands for "something is missing": quoting the file would not help.
                let block = &b[node];
                let raw = if block.kind == Kind::Root { "" } else { &self.text[block.start..block.end] };
                let redacted = fortios::redact(raw);
                let lines: Vec<&str> = py::splitlines(&redacted).into_iter().map(py::strip).filter(|l| !l.is_empty()).collect();
                let shown = lines.join(" ; ");
                let shown = if py::len(&shown) > 300 { format!("{}...", py::head(&shown, 297)) } else { shown };
                (block.line, shown.clone(), py::sha256(&shown), "fortios")
            }
        };
        Evidence { path: self.path.clone(), line, column: 1, snippet, snippet_sha256: hash, language: language.into() }
    }
}

pub fn is_sensitive_tag(tag: &str) -> bool {
    re!(concat!(
        r"(?i)(passw(or)?d|passwd|_pass\z|^pass\z|secret|psk|pre-?shared|shared_?key|^priv|^prv\z|",
        r"private|token|api_?key|^key\z|bindpw|community\z|(^|[-_])hash\z|^tls\z|credential)"
    ))
    .is_match(tag)
}

/// Mask the contents of credential-bearing XML elements. An element whose closing tag was
/// lost to truncation is masked as well.
pub fn redact_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(open) = text[at..].find('<').map(|k| at + k) {
        out.push_str(&text[at..open]);
        at = open;
        let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-');
        let rest = &text[open + 1..];
        let tag = &rest[..rest.find(|c| !name(c)).unwrap_or(rest.len())];
        let Some(close) = rest.find('>').filter(|_| !tag.is_empty()) else {
            out.push('<');
            at += 1;
            continue;
        };
        let start = open + 1 + close + 1;
        let mut end = start;
        while end < text.len() {
            if text[end..].starts_with("<![CDATA[") {
                match text[end..].find("]]>") {
                    Some(k) => end += k + 3,
                    None => break,
                }
            } else if text.as_bytes()[end] == b'<' {
                break;
            } else {
                end = text[end..].find('<').map_or(text.len(), |k| end + k);
            }
        }
        let closing = format!("</{}>", tag);
        let closed = text[end..].starts_with(&closing);
        if (closed || end == text.len()) && !rest[..close].ends_with('/') && !py::strip(&text[start..end]).is_empty() && is_sensitive_tag(tag) {
            out.push_str(&text[open..start]);
            out.push_str("***REDACTED***");
            at = end;
        } else {
            // Continue after the opening tag; nothing inside it starts another element.
            out.push_str(&text[open..start]);
            at = start;
        }
    }
    out.push_str(&text[at..]);
    out
}
