//! Edits an XML document by changing only the characters that must change.
//!
//! Serializing a parsed tree would reformat the whole file, drop comments and CDATA, and make
//! the diff useless for review.

use super::xml::{escaped, Document, Node};
use crate::fail;
use crate::py;

/// An element to write.
pub struct Item {
    /// The tag, with its attributes.
    pub name: String,
    pub content: Content,
}
pub enum Content {
    Text(String),
    Items(Vec<Item>),
}

pub fn leaf(name: &str, text: &str) -> Item {
    Item { name: name.into(), content: Content::Text(text.into()) }
}
pub fn branch(name: &str, items: Vec<Item>) -> Item {
    Item { name: name.into(), content: Content::Items(items) }
}

pub const UNMAPPED: &str = "The structure of the XML file could not be mapped; it was not edited.";

/// Pending changes to one revision of a document.
pub struct XmlEdit<'a> {
    doc: &'a Document,
    text: &'a str,
    pub newline: &'static str,
    edits: Vec<(usize, usize, String)>,
}

impl<'a> XmlEdit<'a> {
    pub fn new(doc: &'a Document, text: &'a str) -> XmlEdit<'a> {
        XmlEdit { doc, text, newline: if text.contains("\r\n") { "\r\n" } else { "\n" }, edits: vec![] }
    }

    fn splice(&mut self, start: usize, end: usize, text: String) {
        self.edits.push((start, end, text));
    }

    pub fn result(mut self) -> py::Result<String> {
        let mut text = self.text.to_string();
        let mut last = text.len() + 1;
        // From the end to the start, so that the positions stay valid.
        self.edits.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)));
        for (start, end, replacement) in self.edits {
            if end > last {
                fail!("Two changes overlap; split them into separate edits.");
            }
            text.replace_range(start..end, &replacement);
            last = start;
        }
        Ok(text)
    }

    /// Indentation of an element that starts its own line.
    fn indent_of(&self, position: usize) -> Option<&'a str> {
        let line = self.text[..position].rfind('\n')? + 1;
        let lead = &self.text[line..position];
        py::strip(lead).is_empty().then_some(lead)
    }

    /// One level of indentation, as the file does it.
    fn unit(&self, parent: Node) -> &'a str {
        let mut probe = Some(parent);
        while let Some(node) = probe {
            let element = self.doc.node(node);
            if let Some(&child) = element.children.first() {
                let own = self.indent_of(element.start).unwrap_or("");
                if let Some(unit) = self.indent_of(self.doc.node(child).start).and_then(|inner| inner.strip_prefix(own)) {
                    return if unit.is_empty() { "  " } else { unit };
                }
            }
            probe = element.parent;
        }
        let outer = self.indent_of(self.doc.node(parent).start);
        if outer.is_some_and(|o| o.contains('\t')) { "\t" } else { "  " }
    }

    /// Indentation for a new child, or None in a file written without line breaks.
    fn child_indent(&self, parent: Node) -> Option<String> {
        let element = self.doc.node(parent);
        if let Some(&child) = element.children.first() {
            return self.indent_of(self.doc.node(child).start).map(String::from);
        }
        match self.indent_of(element.start) {
            Some(own) => Some(format!("{}{}", own, self.unit(parent))),
            None => element.parent.is_none().then(String::new),
        }
    }

    fn render(&self, item: &Item, indent: Option<&str>, unit: &str) -> String {
        let name = &item.name;
        let tag = name.split(' ').next().unwrap_or(name);
        let items = match &item.content {
            Content::Text(text) => return format!("<{}>{}</{}>", name, escaped(text), tag),
            Content::Items(items) => items,
        };
        let Some(indent) = indent else {
            let inside: String = items.iter().map(|child| self.render(child, None, unit)).collect();
            return format!("<{}>{}</{}>", name, inside, tag);
        };
        let inner = format!("{}{}", indent, unit);
        let mut lines = vec![format!("<{}>", name)];
        lines.extend(items.iter().map(|child| format!("{}{}", inner, self.render(child, Some(&inner), unit))));
        lines.push(format!("{}</{}>", indent, tag));
        lines.join(self.newline)
    }

    /// Insert an element before or after a sibling; at the end of the parent without one.
    pub fn insert(&mut self, parent: Node, item: &Item, before: Option<Node>, after: Option<Node>) {
        let indent = self.child_indent(parent);
        let raw = self.render(item, indent.as_deref(), self.unit(parent));
        self.insert_raw(parent, &raw, indent.as_deref(), before, after);
    }

    /// Append markup that the caller has already parsed and accepted.
    pub fn append_text(&mut self, parent: Node, raw: &str) {
        let indent = self.child_indent(parent);
        self.insert_raw(parent, raw, indent.as_deref(), None, None);
    }

    fn insert_raw(&mut self, parent: Node, raw: &str, indent: Option<&str>, before: Option<Node>, after: Option<Node>) {
        let line = indent.map_or_else(String::new, |i| format!("{}{}", self.newline, i));
        if let Some(before) = before {
            let place = self.doc.node(before).start;
            self.splice(place, place, format!("{}{}", raw, line));
            return;
        }
        let element = self.doc.node(parent);
        match after.or(element.children.last().copied()) {
            Some(sibling) => {
                let place = self.doc.node(sibling).end;
                self.splice(place, place, format!("{}{}", line, raw));
            }
            None if indent.is_none() => self.fill(parent, raw),
            None => {
                let own = self.indent_of(element.start).unwrap_or("");
                self.fill(parent, &format!("{}{}{}{}", line, raw, self.newline, own));
            }
        }
    }

    /// Replace the whole content of an element, opening it if it is self-closing.
    fn fill(&mut self, node: Node, content: &str) {
        let element = self.doc.node(node);
        let opening = &self.text[element.start..element.open_end];
        if element.open_end == element.end && opening.ends_with("/>") {
            // The name as written, which is also the closing tag.
            let name = &opening[1..opening.find(|c: char| py::is_space(c) || c == '/').unwrap_or(1)];
            self.splice(element.start, element.end, format!("{}>{}</{}>", py::rstrip(&opening[..opening.len() - 2]), content, name));
        } else {
            self.splice(element.open_end, element.close_start, content.into());
        }
    }

    pub fn set_text(&mut self, node: Node, value: &str) {
        self.fill(node, &escaped(value));
    }

    pub fn set_child(&mut self, parent: Node, tag: &str, value: &str) {
        self.set_child_after(parent, tag, value, &[]);
    }

    /// Set the text of a child, creating it if needed after the last of `after`.
    pub fn set_child_after(&mut self, parent: Node, tag: &str, value: &str, after: &[&str]) {
        match self.doc.child(parent, tag) {
            Some(child) => {
                let element = self.doc.node(child);
                if element.text != value || !element.children.is_empty() {
                    self.set_text(child, value);
                }
            }
            None => {
                let anchor = after.iter().rev().find_map(|name| self.doc.child(parent, name));
                self.insert(parent, &leaf(tag, value), None, anchor);
            }
        }
    }

    /// Replace a child, or add it.
    pub fn put_item(&mut self, parent: Node, item: &Item) {
        let Some(child) = self.doc.child(parent, &item.name) else { return self.insert(parent, item, None, None) };
        let element = self.doc.node(child);
        let raw = self.render(item, self.indent_of(element.start), self.unit(parent));
        self.splice(element.start, element.end, raw);
    }

    pub fn remove(&mut self, node: Node) {
        let element = self.doc.node(node);
        let (mut start, mut end) = (element.start, element.end);
        if self.indent_of(start).is_some() {
            start = self.text[..start].rfind('\n').unwrap_or(0);
            start -= usize::from(self.text[..start].ends_with('\r'));
        }
        if let Some(parent) = element.parent.map(|p| self.doc.node(p)).filter(|p| p.children.len() == 1) {
            let blank = |from: usize, to: usize| py::strip(&self.text[from..to]).is_empty();
            if blank(parent.open_end, element.start) && blank(element.end, parent.close_start) {
                // The last child leaves: do not keep a line with only the closing tag.
                (start, end) = (parent.open_end, parent.close_start);
            }
        }
        self.splice(start, end, String::new());
    }

    pub fn move_to(&mut self, node: Node, before: Option<Node>, after: Option<Node>) {
        let element = self.doc.node(node);
        let Some(parent) = element.parent else { return };
        let raw = &self.text[element.start..element.end];
        self.remove(node);
        self.insert_raw(parent, raw, self.indent_of(element.start), before, after);
    }
}
