//! A strict XML reader that keeps the position of every element in the original text.
//!
//! Positions are byte offsets. They let the editor change only the characters that must
//! change, and give every finding its line. Entity declarations are never accepted.

use crate::py;

pub type Node = usize;
pub const ROOT: Node = 0;

#[derive(Debug, Default)]
pub struct Element {
    pub tag: String,
    pub attributes: Vec<(String, String)>,
    pub text: String,
    tail: String,
    pub children: Vec<Node>,
    pub parent: Option<Node>,
    pub line: usize,
    pub start: usize,
    pub open_end: usize,
    pub close_start: usize,
    pub end: usize,
}

#[derive(Debug)]
pub struct Document {
    pub nodes: Vec<Element>,
}

struct Reader<'a> {
    text: &'a str,
    bytes: &'a [u8],
}

type Read<T> = Result<T, (String, usize)>;
const INVALID: &str = "not well-formed (invalid token)";

fn name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == ':' || (c as u32 >= 0xc0 && c.is_alphabetic())
}
fn name_char(c: char) -> bool {
    name_start(c) || c.is_ascii_digit() || matches!(c, '-' | '.' | '\u{b7}') || (c as u32 >= 0x300 && c.is_alphanumeric())
}
fn allowed(c: char) -> bool {
    !matches!(c, '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}')
}

impl<'a> Reader<'a> {
    fn space(&self, mut i: usize) -> usize {
        while matches!(self.bytes.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            i += 1;
        }
        i
    }
    /// The end of a name that starts at `i`.
    fn name(&self, i: usize, token: usize) -> Read<usize> {
        let mut chars = self.text[i..].char_indices();
        match chars.next() {
            None => return Err(("unclosed token".into(), token)),
            Some((_, c)) if !name_start(c) => return Err((INVALID.into(), i)),
            _ => {}
        }
        Ok(chars.find(|(_, c)| !name_char(*c)).map_or(self.text.len(), |(k, _)| i + k))
    }
    /// Resolve the reference at `i`, which is an ampersand.
    fn reference(&self, i: usize) -> Read<(char, usize)> {
        let rest = &self.text[i + 1..];
        if let Some(number) = rest.strip_prefix('#') {
            let (digits, radix, skip) = number.strip_prefix('x').map_or((number, 10, 2), |hex| (hex, 16, 3));
            let length = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
            let end = i + skip + length;
            if length == 0 || self.bytes.get(end) != Some(&b';') {
                return Err(if end >= self.text.len() { ("unclosed token".into(), i) } else { (INVALID.into(), end) });
            }
            let c = u32::from_str_radix(&digits[..length], radix).ok().and_then(char::from_u32).filter(|c| allowed(*c));
            return c.map(|c| (c, end + 1)).ok_or(("reference to invalid character number".into(), i));
        }
        let end = self.name(i + 1, i)?;
        if self.bytes.get(end) != Some(&b';') {
            return Err(if end >= self.text.len() { ("unclosed token".into(), i) } else { (INVALID.into(), end) });
        }
        let c = match &self.text[i + 1..end] {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => return Err(("undefined entity".into(), i)),
        };
        Ok((c, end + 1))
    }
    /// An attribute value; `i` is the opening quote.
    fn value(&self, i: usize, token: usize) -> Read<(String, usize)> {
        let quote = match self.bytes.get(i) {
            Some(q @ (b'"' | b'\'')) => *q as char,
            None => return Err(("unclosed token".into(), token)),
            _ => return Err((INVALID.into(), i)),
        };
        let mut out = String::new();
        let mut at = i + 1;
        loop {
            let Some(c) = self.text[at..].chars().next() else { return Err(("unclosed token".into(), token)) };
            match c {
                c if c == quote => return Ok((out, at + 1)),
                '&' => {
                    let (c, end) = self.reference(at)?;
                    out.push(c);
                    at = end;
                    continue;
                }
                '<' => return Err((INVALID.into(), at)),
                '\r' if self.bytes.get(at + 1) == Some(&b'\n') => {}
                '\t' | '\n' | '\r' => out.push(' '),
                c if !allowed(c) => return Err((INVALID.into(), at)),
                c => out.push(c),
            }
            at += c.len_utf8();
        }
    }
    /// Check `version`, `encoding` and `standalone` in that order; `i` is after `<?xml`.
    fn declaration(&self, i: usize) -> Read<()> {
        let quoted = |value: &str| format!(r#"\s*=\s*(?:"{0}"|'{0}')"#, value);
        let word = r"[A-Za-z0-9._:-]+";
        let parts = [r"\s+version".to_string() + &quoted(word), format!(r"(?:\s+encoding{})?", quoted(word)), format!(r"(?:\s+standalone{})?\s*\?>", quoted("(?:yes|no)"))];
        let mut at = i;
        for part in parts {
            match crate::re::Re::new(&format!("^{}", part)).expect("valid pattern").find(&self.text[at..]) {
                Some((_, end)) => at += end,
                None => return Err(("XML declaration not well-formed".into(), self.space(at))),
            }
        }
        Ok(())
    }
    /// Why `<!` at `i` starts nothing that is allowed there.
    fn misplaced(&self, i: usize, inside: bool, outside: &str) -> (String, usize) {
        let rest = &self.bytes[i + 2..];
        let cdata = b"[CDATA[";
        let wrong = match rest.first() {
            Some(b'-') => Some(1),
            Some(b'[') if inside && rest.len() >= cdata.len() => rest.iter().zip(cdata).position(|(found, wanted)| found != wanted),
            Some(b'[') if inside => None,
            Some(b'[') => return (outside.into(), i),
            _ if inside => Some(0),
            _ => {
                let name = rest.iter().take_while(|b| b.is_ascii_alphabetic() || **b == b'_').count();
                if name > 0 && rest.get(name).is_some_and(|b| b" \t\r\n".contains(b)) {
                    return (outside.into(), i);
                }
                Some(name)
            }
        };
        match wrong.filter(|k| *k < rest.len()) {
            Some(k) => (INVALID.into(), i + 2 + k),
            None => ("unclosed token".into(), i),
        }
    }
    /// The end of `<!-- -->`, `<? ?>` or `<![CDATA[ ]]>`, or None if this is something else.
    fn special(&self, i: usize) -> Read<Option<(usize, Option<&'a str>)>> {
        for (open, close, data) in [("<!--", "--", false), ("<![CDATA[", "]]>", true), ("<?", "?>", false)] {
            let Some(rest) = self.text[i..].strip_prefix(open) else { continue };
            let body = i + open.len();
            if open == "<?" {
                let end = self.name(body, i)?;
                let after = &self.text[end..];
                if after.is_empty() || after == "?" {
                    return Err(("unclosed token".into(), i));
                }
                if !after.starts_with([' ', '\t', '\r', '\n']) && !after.starts_with(close) {
                    return Err((INVALID.into(), end + usize::from(after.starts_with('?'))));
                }
                if after.contains(close) && self.text[body..end].eq_ignore_ascii_case("xml") {
                    if i > 0 {
                        return Err(("XML or text declaration not at start of entity".into(), i));
                    }
                    self.declaration(end)?;
                }
            }
            let length = rest.find(close);
            let content = &rest[..length.unwrap_or(rest.len())];
            if let Some((k, _)) = content.char_indices().find(|(_, c)| !allowed(*c)) {
                return Err((INVALID.into(), body + k));
            }
            let Some(end) = length.map(|length| body + length + close.len()) else {
                return Err(if data { ("unclosed CDATA section".into(), self.text.len()) } else { ("unclosed token".into(), i) });
            };
            // "--" may only appear at the end of a comment.
            return match self.bytes.get(end) {
                _ if close != "--" => Ok(Some((end, data.then_some(content)))),
                Some(b'>') => Ok(Some((end + 1, None))),
                Some(_) => Err((INVALID.into(), end)),
                None => Err(("unclosed token".into(), i)),
            };
        }
        Ok(None)
    }
}

fn normalized(text: &str) -> String {
    py::newlines(text.to_string())
}

/// Parse a document. The error has the form of Python's `ParseError`.
pub fn parse(text: &str) -> Result<Document, String> {
    read(text).map_err(|(message, at)| {
        let before = &text[..at.min(text.len())];
        let line = py::newlines(before.to_string()).matches('\n').count() + 1;
        let start = before.rfind(['\n', '\r']).map_or(0, |i| i + 1);
        format!("{}: line {}, column {}", message, line, py::len(&before[start..]))
    })
}

fn read(text: &str) -> Read<Document> {
    let r = Reader { text, bytes: text.as_bytes() };
    let mut nodes: Vec<Element> = Vec::new();
    let mut open: Vec<Node> = Vec::new();
    // Namespace declarations in scope: (depth, prefix, uri).
    let mut spaces: Vec<(usize, String, String)> = vec![(0, "xml".into(), "http://www.w3.org/XML/1998/namespace".into())];
    let (mut i, mut line, mut counted) = (0, 1, 0);
    let add = |nodes: &mut Vec<Element>, open: &[Node], data: &str| {
        if let Some(&top) = open.last() {
            match nodes[top].children.last().copied() {
                Some(child) => nodes[child].tail.push_str(data),
                None => nodes[top].text.push_str(data),
            }
        }
    };
    while i < text.len() {
        let outside = if nodes.is_empty() { "syntax error" } else { "junk after document element" };
        if r.bytes[i] != b'<' {
            let end = text[i..].find('<').map_or(text.len(), |k| i + k);
            if open.is_empty() {
                let at = r.space(i);
                if at < end {
                    // The usual mistake is a FortiOS file: its first line starts with "#name=".
                    let hash = (r.bytes[at] == b'#').then(|| r.name(at + 1, at));
                    if let Some(Ok(name)) = hash {
                        if !matches!(r.bytes.get(name), None | Some(b' ' | b'\t' | b'\r' | b'\n' | b')' | b',' | b'>' | b'%' | b'|')) {
                            return Err((INVALID.into(), name));
                        }
                    }
                    return Err((outside.into(), at));
                }
                i = end;
                continue;
            }
            let mut from = i;
            for (k, c) in text[i..end].char_indices().map(|(k, c)| (i + k, c)) {
                if k < from {
                    continue;
                }
                if c == '&' {
                    add(&mut nodes, &open, &normalized(&text[from..k]));
                    let (c, next) = r.reference(k)?;
                    add(&mut nodes, &open, c.encode_utf8(&mut [0; 4]));
                    from = next;
                } else if text[k..].starts_with("]]>") {
                    return Err((INVALID.into(), k + 2));
                } else if !allowed(c) {
                    return Err((INVALID.into(), k));
                }
            }
            add(&mut nodes, &open, &normalized(&text[from..end]));
            i = end;
            continue;
        }
        if let Some((end, data)) = r.special(i)? {
            if let Some(data) = data {
                if open.is_empty() {
                    return Err((outside.into(), i));
                }
                add(&mut nodes, &open, &normalized(data));
            }
            i = end;
            continue;
        }
        if text[i..].starts_with("<!") {
            return Err(r.misplaced(i, !open.is_empty(), outside));
        }
        if text[i..].starts_with("</") {
            if open.is_empty() {
                return Err((INVALID.into(), i + 1));
            }
            let end = r.name(i + 2, i)?;
            let close = r.space(end);
            match r.bytes.get(close) {
                Some(b'>') => {}
                None => return Err(("unclosed token".into(), i)),
                _ => return Err((INVALID.into(), close)),
            }
            let Some(&top) = open.last() else { continue };
            let written = &text[nodes[top].start + 1..][..end - i - 2];
            let same = written == &text[i + 2..end] && !text[nodes[top].start + 1 + written.len()..].starts_with(name_char);
            if !same {
                return Err(("mismatched tag".into(), i + 2));
            }
            nodes[top].close_start = i;
            nodes[top].end = close + 1;
            spaces.retain(|s| s.0 < open.len() || s.0 == 0);
            open.pop();
            i = close + 1;
            continue;
        }

        if open.is_empty() && !nodes.is_empty() {
            return Err(("junk after document element".into(), i));
        }
        let start = i;
        let end = r.name(i + 1, i)?;
        let raw = &text[i + 1..end];
        let depth = open.len() + 1;
        let mut attributes: Vec<(String, String)> = Vec::new();
        let mut at = end;
        let empty = loop {
            let next = r.space(at);
            match r.bytes.get(next) {
                None => return Err(("unclosed token".into(), start)),
                Some(b'>') => {
                    i = next + 1;
                    break false;
                }
                Some(b'/') => match r.bytes.get(next + 1) {
                    Some(b'>') => {
                        i = next + 2;
                        break true;
                    }
                    None => return Err(("unclosed token".into(), start)),
                    _ => return Err((INVALID.into(), next + 1)),
                },
                _ if next == at => return Err((INVALID.into(), next)),
                _ => {}
            }
            let name_end = r.name(next, start)?;
            let name = &text[next..name_end];
            let equals = r.space(name_end);
            match r.bytes.get(equals) {
                Some(b'=') => {}
                None => return Err(("unclosed token".into(), start)),
                _ => return Err((INVALID.into(), equals)),
            }
            let (value, value_end) = r.value(r.space(equals + 1), start)?;
            if attributes.iter().any(|(n, _)| n == name) {
                return Err(("duplicate attribute".into(), next));
            }
            attributes.push((name.into(), value));
            at = value_end;
        };
        for (name, value) in &attributes {
            if name == "xmlns" {
                spaces.push((depth, String::new(), value.clone()));
            } else if let Some(prefix) = name.strip_prefix("xmlns:") {
                spaces.push((depth, prefix.into(), value.clone()));
            }
        }
        attributes.retain(|(name, _)| name != "xmlns" && !name.starts_with("xmlns:"));
        let qualify = |name: &str, element: bool| -> Read<String> {
            let (prefix, local) = name.split_once(':').unwrap_or(("", name));
            if prefix.is_empty() && !element {
                return Ok(name.into());
            }
            match spaces.iter().rev().find(|s| s.1 == prefix) {
                Some((_, _, uri)) if uri.is_empty() => Ok(local.into()),
                Some((_, _, uri)) => Ok(format!("{{{}}}{}", uri, local)),
                None if prefix.is_empty() => Ok(name.into()),
                None => Err(("unbound prefix".into(), start)),
            }
        };
        let tag = qualify(raw, true)?;
        for item in &mut attributes {
            item.0 = qualify(&item.0, false)?;
        }
        line += normalized(&text[counted..start]).matches('\n').count();
        counted = start;
        let node = nodes.len();
        nodes.push(Element { tag, attributes, parent: open.last().copied(), line, start, open_end: i, close_start: i, end: i, ..Element::default() });
        if let Some(&parent) = open.last() {
            nodes[parent].children.push(node);
        }
        if empty {
            spaces.retain(|s| s.0 < depth || s.0 == 0);
        } else {
            open.push(node);
        }
    }
    if nodes.is_empty() || !open.is_empty() {
        return Err(("no element found".into(), text.len()));
    }
    Ok(Document { nodes })
}

fn escape(out: &mut String, text: &str, attribute: bool) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\r' if attribute => out.push_str("&#13;"),
            '\n' if attribute => out.push_str("&#10;"),
            '\t' if attribute => out.push_str("&#09;"),
            c => out.push(c),
        }
    }
}
/// Escape text for use inside an element.
pub fn escaped(text: &str) -> String {
    let mut out = String::new();
    escape(&mut out, text, false);
    out
}

impl Document {
    pub fn node(&self, node: Node) -> &Element {
        &self.nodes[node]
    }
    pub fn tag(&self, node: Node) -> &str {
        &self.nodes[node].tag
    }
    pub fn children(&self, node: Node) -> &[Node] {
        &self.nodes[node].children
    }
    pub fn child(&self, node: Node, tag: &str) -> Option<Node> {
        self.children(node).iter().copied().find(|c| self.tag(*c) == tag)
    }
    /// All elements at a path of tags below `node`, such as `filter/rule`.
    pub fn all(&self, node: Node, path: &str) -> Vec<Node> {
        let mut level = vec![node];
        for tag in path.split('/') {
            level = level.iter().flat_map(|n| self.children(*n)).copied().filter(|c| self.tag(*c) == tag).collect();
        }
        level
    }
    pub fn first(&self, node: Node, path: &str) -> Option<Node> {
        self.all(node, path).into_iter().next()
    }
    /// Every element below `node` with a tag.
    pub fn descendants(&self, node: Node, tag: &str) -> Vec<Node> {
        (node + 1..self.nodes.len()).take_while(|n| self.nodes[*n].start < self.nodes[node].end).filter(|n| self.tag(*n) == tag).collect()
    }
    pub fn attribute(&self, node: Node, name: &str) -> &str {
        self.nodes[node].attributes.iter().find(|(n, _)| n == name).map_or("", |(_, v)| v)
    }
    /// The stripped text of an element; empty when there is none.
    pub fn text(&self, node: Option<Node>) -> &str {
        node.map_or("", |n| py::strip(&self.nodes[n].text))
    }
    pub fn text_or<'a>(&'a self, node: Option<Node>, default: &'a str) -> &'a str {
        let text = self.text(node);
        if text.is_empty() { default } else { text }
    }
    /// The stripped text of a child.
    pub fn get(&self, node: Node, tag: &str) -> &str {
        self.text(self.child(node, tag))
    }
    pub fn get_or<'a>(&'a self, node: Node, tag: &str, default: &'a str) -> &'a str {
        self.text_or(self.child(node, tag), default)
    }
    /// A boolean of pf: an empty element counts as set.
    pub fn flag(&self, node: Option<Node>) -> bool {
        node.is_some() && matches!(self.text(node).to_lowercase().as_str(), "" | "1" | "true" | "enabled" | "yes" | "on")
    }

    /// `ElementTree.tostring`: the element, its content and the text that follows it.
    pub fn serialize(&self, node: Node) -> String {
        let mut spaces: Vec<String> = Vec::new();
        let last = (node..self.nodes.len()).take_while(|n| *n == node || self.nodes[*n].start < self.nodes[node].end);
        for n in last {
            for name in std::iter::once(&self.nodes[n].tag).chain(self.nodes[n].attributes.iter().map(|a| &a.0)) {
                if let Some((uri, _)) = name.strip_prefix('{').and_then(|r| r.split_once('}')) {
                    if !spaces.iter().any(|s| s == uri) {
                        spaces.push(uri.into());
                    }
                }
            }
        }
        let mut out = String::new();
        self.write(&mut out, node, &spaces, true);
        out
    }
    fn write(&self, out: &mut String, node: Node, spaces: &[String], top: bool) {
        let short = |name: &str| match name.strip_prefix('{').and_then(|r| r.split_once('}')) {
            Some((uri, local)) => format!("ns{}:{}", spaces.iter().position(|s| s == uri).unwrap_or(0), local),
            None => name.to_string(),
        };
        let element = &self.nodes[node];
        let tag = short(&element.tag);
        out.push('<');
        out.push_str(&tag);
        for (name, value) in &element.attributes {
            out.push_str(&format!(" {}=\"", short(name)));
            escape(out, value, true);
            out.push('"');
        }
        if top {
            for (i, uri) in spaces.iter().enumerate() {
                out.push_str(&format!(" xmlns:ns{}=\"", i));
                escape(out, uri, true);
                out.push('"');
            }
        }
        if element.text.is_empty() && element.children.is_empty() {
            out.push_str(" />");
        } else {
            out.push('>');
            escape(out, &element.text, false);
            for child in &element.children {
                self.write(out, *child, spaces, false);
            }
            out.push_str(&format!("</{}>", tag));
        }
        escape(out, &element.tail, false);
    }

    /// Exact path with 1-based positions, such as `./filter/rule[2]`.
    pub fn locator(&self, node: Node) -> String {
        let mut parts = Vec::new();
        let mut current = node;
        while let Some(parent) = self.nodes[current].parent {
            let position = self.children(parent).iter().filter(|c| self.tag(**c) == self.tag(current)).position(|c| *c == current);
            parts.push(format!("{}[{}]", self.tag(current), position.unwrap_or(0) + 1));
            current = parent;
        }
        if parts.is_empty() {
            return ".".into();
        }
        parts.reverse();
        format!("./{}", parts.join("/"))
    }
    /// The first element that matches a path in the XPath subset of Python's ElementTree.
    pub fn find_path(&self, path: &str) -> Option<Node> {
        let mut found = vec![ROOT];
        let mut deep = false;
        for step in split_steps(path) {
            let end = step.find('[').unwrap_or(step.len());
            let (tag, mut rest) = (&step[..end], &step[end..]);
            found = match tag {
                "" if rest.is_empty() => {
                    deep = true;
                    continue;
                }
                "." => found,
                ".." => found.iter().filter_map(|n| self.nodes[*n].parent).collect(),
                _ => {
                    let below = |node: &Node| if deep { self.descendants(*node, "*") } else { self.children(*node).to_vec() };
                    found.iter().flat_map(below).filter(|n| tag == "*" || self.tag(*n) == tag).collect()
                }
            };
            deep = false;
            while !rest.is_empty() {
                let close = rest.find(']')?;
                let test = &rest[1..close];
                rest = &rest[close + 1..];
                found.retain(|n| self.matches(*n, test));
            }
        }
        found.first().copied()
    }

    /// A predicate: a position, `last()`, `@name`, `@name='x'`, `tag` or `tag='x'`.
    fn matches(&self, node: Node, test: &str) -> bool {
        if let Some((name, value)) = test.split_once('=') {
            let Some(value) = ['\'', '"'].iter().find_map(|q| py::strip(value).strip_prefix(*q)?.strip_suffix(*q)) else { return false };
            let whole = |n: Node| self.descendants(n, "*").iter().fold(self.nodes[n].text.clone(), |all, d| all + &self.nodes[*d].text + &self.nodes[*d].tail);
            return match (py::strip(name), py::strip(name).strip_prefix('@')) {
                (_, Some(name)) => self.nodes[node].attributes.iter().any(|(n, v)| n == name && v == value),
                (".", _) => whole(node) == value,
                (name, _) => self.children(node).iter().any(|c| self.tag(*c) == name && whole(*c) == value),
            };
        }
        if let Some(name) = test.strip_prefix('@') {
            return self.nodes[node].attributes.iter().any(|(n, _)| n == name);
        }
        let position = |from_end: bool| {
            let siblings = self.children(self.nodes[node].parent?);
            let same: Vec<Node> = siblings.iter().copied().filter(|c| self.tag(*c) == self.tag(node)).collect();
            let index = same.iter().position(|c| *c == node)?;
            Some(if from_end { same.len() - index } else { index + 1 })
        };
        match test.parse::<usize>() {
            Ok(number) => position(false) == Some(number),
            Err(_) if test == "last()" => position(true) == Some(1),
            Err(_) => self.child(node, test).is_some(),
        }
    }
}

/// Split a path at the slashes outside predicates. `//` gives an empty step.
fn split_steps(path: &str) -> Vec<&str> {
    let (mut steps, mut start, mut inside) = (Vec::new(), 0, false);
    for (i, c) in path.char_indices() {
        match c {
            '[' => inside = true,
            ']' => inside = false,
            '/' if !inside => {
                steps.push(&path[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    steps.push(&path[start..]);
    steps
}
