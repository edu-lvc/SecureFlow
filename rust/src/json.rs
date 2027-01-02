//! JSON values that read and print exactly like Python's `json` module.
//!
//! Reports are hashed over their serialized form, so key order, number formatting and
//! escaping must match the reference implementation byte for byte.

use std::fmt::Write;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    /// An integer that does not fit in 64 bits, kept as its digits.
    Big(String),
    Float(f64),
    Str(String),
    List(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

pub static NULL: Json = Json::Null;

#[macro_export]
macro_rules! obj {
    ($($key:expr => $value:expr),* $(,)?) => {
        $crate::json::Json::Obj(vec![$(($key.to_string(), $crate::json::Json::from($value))),*])
    };
}

macro_rules! from_int {
    ($($t:ty),*) => { $(impl From<$t> for Json { fn from(v: $t) -> Json { Json::Int(v as i64) } })* };
}
from_int!(i64, i32, u16, u32, u64, usize);

impl From<bool> for Json {
    fn from(v: bool) -> Json {
        Json::Bool(v)
    }
}
impl From<&str> for Json {
    fn from(v: &str) -> Json {
        Json::Str(v.to_string())
    }
}
impl From<String> for Json {
    fn from(v: String) -> Json {
        Json::Str(v)
    }
}
impl From<&String> for Json {
    fn from(v: &String) -> Json {
        Json::Str(v.clone())
    }
}
impl From<&Json> for Json {
    fn from(v: &Json) -> Json {
        v.clone()
    }
}
impl<T: Into<Json>> From<Vec<T>> for Json {
    fn from(v: Vec<T>) -> Json {
        Json::List(v.into_iter().map(Into::into).collect())
    }
}
impl<T: Clone + Into<Json>> From<&[T]> for Json {
    fn from(v: &[T]) -> Json {
        Json::List(v.iter().cloned().map(Into::into).collect())
    }
}
impl<T: Clone + Into<Json>> From<&Vec<T>> for Json {
    fn from(v: &Vec<T>) -> Json {
        Json::List(v.iter().cloned().map(Into::into).collect())
    }
}
impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(v: Option<T>) -> Json {
        v.map_or(Json::Null, Into::into)
    }
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    /// The member, or `null` when it does not exist.
    pub fn at(&self, key: &str) -> &Json {
        self.get(key).unwrap_or(&NULL)
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Json> {
        match self {
            Json::Obj(items) => items.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    /// The object without a key whose value says nothing.
    pub fn without_empty(mut self, key: &str) -> Json {
        if let Json::Obj(items) = &mut self {
            items.retain(|(name, value)| name != key || value.truthy());
        }
        self
    }
    pub fn set(&mut self, key: &str, value: impl Into<Json>) {
        let value = value.into();
        if let Some(slot) = self.get_mut(key) {
            *slot = value;
        } else if let Json::Obj(items) = self {
            items.push((key.to_string(), value));
        }
    }
    pub fn remove(&mut self, key: &str) -> Option<Json> {
        match self {
            Json::Obj(items) => items.iter().position(|(k, _)| k == key).map(|i| items.remove(i).1),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    /// The string member, or an empty string.
    pub fn str_at(&self, key: &str) -> &str {
        self.at(key).as_str().unwrap_or("")
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Json::Int(v) => Some(*v),
            _ => None,
        }
    }
    pub fn int_at(&self, key: &str) -> i64 {
        self.at(key).as_int().unwrap_or(0)
    }
    pub fn as_list(&self) -> Option<&Vec<Json>> {
        match self {
            Json::List(v) => Some(v),
            _ => None,
        }
    }
    /// The list member, or an empty slice.
    pub fn list_at(&self, key: &str) -> &[Json] {
        self.at(key).as_list().map_or(&[], |v| v.as_slice())
    }
    pub fn as_obj(&self) -> Option<&Vec<(String, Json)>> {
        match self {
            Json::Obj(v) => Some(v),
            _ => None,
        }
    }
    pub fn items(&self) -> &[(String, Json)] {
        self.as_obj().map_or(&[], |v| v.as_slice())
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
    pub fn is_obj(&self) -> bool {
        matches!(self, Json::Obj(_))
    }
    pub fn is_str(&self) -> bool {
        matches!(self, Json::Str(_))
    }
    /// The strings of a list; other items are ignored.
    pub fn strings(&self) -> Vec<String> {
        self.as_list().map_or_else(Vec::new, |v| v.iter().filter_map(|i| i.as_str().map(String::from)).collect())
    }
    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Int(v) => *v != 0,
            Json::Big(_) => true,
            Json::Float(v) => *v != 0.0,
            Json::Str(s) => !s.is_empty(),
            Json::List(v) => !v.is_empty(),
            Json::Obj(v) => !v.is_empty(),
        }
    }
    /// What Python's `str()` prints.
    pub fn pystr(&self) -> String {
        match self {
            Json::Str(s) => s.clone(),
            other => other.pyrepr(),
        }
    }
    pub fn pyrepr(&self) -> String {
        match self {
            Json::Null => "None".into(),
            Json::Bool(true) => "True".into(),
            Json::Bool(false) => "False".into(),
            Json::Int(v) => v.to_string(),
            Json::Big(v) => v.clone(),
            Json::Float(v) => float_repr(*v).to_lowercase(),
            Json::Str(s) => crate::py::repr(s),
            Json::List(v) => format!("[{}]", v.iter().map(Json::pyrepr).collect::<Vec<_>>().join(", ")),
            Json::Obj(v) => {
                format!("{{{}}}", v.iter().map(|(k, v)| format!("{}: {}", crate::py::repr(k), v.pyrepr())).collect::<Vec<_>>().join(", "))
            }
        }
    }

    /// `json.dumps(self, separators=(",", ":"), sort_keys=True, ensure_ascii=False)`
    pub fn canonical(&self) -> String {
        self.dump(&Style { indent: None, sort: true, ascii: false, item: ",", key: ":" })
    }
    /// `json.dumps(self, indent=2, ensure_ascii=False)`
    pub fn pretty(&self) -> String {
        self.dump(&Style { indent: Some(2), sort: false, ascii: false, item: ",", key: ": " })
    }
    /// `json.dumps(self, ensure_ascii=False)`
    pub fn inline(&self) -> String {
        self.dump(&Style { indent: None, sort: false, ascii: false, item: ", ", key: ": " })
    }
    pub fn dump(&self, style: &Style) -> String {
        let mut out = String::new();
        self.write(&mut out, style, 0);
        out
    }

    fn write(&self, out: &mut String, style: &Style, level: usize) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
            Json::Int(v) => {
                let _ = write!(out, "{}", v);
            }
            Json::Big(v) => out.push_str(v),
            Json::Float(v) => out.push_str(&float_repr(*v)),
            Json::Str(s) => write_string(out, s, style.ascii),
            Json::List(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(style.item);
                    }
                    style.newline(out, level + 1);
                    item.write(out, style, level + 1);
                }
                style.newline(out, level);
                out.push(']');
            }
            Json::Obj(items) => {
                if items.is_empty() {
                    out.push_str("{}");
                    return;
                }
                let mut order: Vec<&(String, Json)> = items.iter().collect();
                if style.sort {
                    order.sort_by(|a, b| a.0.cmp(&b.0));
                }
                out.push('{');
                for (i, (key, value)) in order.into_iter().enumerate() {
                    if i > 0 {
                        out.push_str(style.item);
                    }
                    style.newline(out, level + 1);
                    write_string(out, key, style.ascii);
                    out.push_str(style.key);
                    value.write(out, style, level + 1);
                }
                style.newline(out, level);
                out.push('}');
            }
        }
    }
}

pub struct Style {
    pub indent: Option<usize>,
    pub sort: bool,
    pub ascii: bool,
    pub item: &'static str,
    pub key: &'static str,
}

impl Style {
    fn newline(&self, out: &mut String, level: usize) {
        if let Some(width) = self.indent {
            out.push('\n');
            out.extend(std::iter::repeat(' ').take(width * level));
        }
    }
}

fn write_string(out: &mut String, text: &str, ascii: bool) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if ascii && !c.is_ascii() => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `repr(float)`, with the JSON names for the special values.
fn float_repr(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    let text = format!("{:e}", value);
    let (mantissa, exponent) = text.split_once('e').unwrap();
    let exponent: i32 = exponent.parse().unwrap();
    if (-4..16).contains(&exponent) {
        let plain = format!("{}", value);
        return if plain.contains('.') { plain } else { plain + ".0" };
    }
    format!("{}e{}{:02}", mantissa, if exponent < 0 { '-' } else { '+' }, exponent.abs())
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
}

type Parsed<T> = Result<T, String>;
const MAX_DEPTH: usize = 900;

pub fn parse(text: &str) -> Parsed<Json> {
    let p = Parser { text, bytes: text.as_bytes() };
    if text.starts_with('\u{feff}') {
        return Err(p.error("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0));
    }
    let (value, end) = p.value(p.space(0), 0)?;
    let end = p.space(end);
    if end != text.len() {
        return Err(p.error("Extra data", end));
    }
    Ok(value)
}

impl Parser<'_> {
    fn error(&self, message: &str, at: usize) -> String {
        let before = &self.text[..at.min(self.text.len())];
        let line = before.matches('\n').count() + 1;
        let column = before[before.rfind('\n').map_or(0, |i| i + 1)..].chars().count() + 1;
        format!("{}: line {} column {} (char {})", message, line, column, before.chars().count())
    }
    fn space(&self, mut i: usize) -> usize {
        while matches!(self.bytes.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            i += 1;
        }
        i
    }
    fn value(&self, i: usize, depth: usize) -> Parsed<(Json, usize)> {
        if depth > MAX_DEPTH {
            return Err(self.error("Too many nested values", i));
        }
        let rest = &self.bytes[i.min(self.bytes.len())..];
        match rest.first() {
            Some(b'"') => self.string(i + 1).map(|(s, end)| (Json::Str(s), end)),
            Some(b'{') => self.object(i + 1, depth),
            Some(b'[') => self.array(i + 1, depth),
            _ => {
                for (word, value) in [
                    ("null", Json::Null),
                    ("true", Json::Bool(true)),
                    ("false", Json::Bool(false)),
                    ("NaN", Json::Float(f64::NAN)),
                    ("Infinity", Json::Float(f64::INFINITY)),
                    ("-Infinity", Json::Float(f64::NEG_INFINITY)),
                ] {
                    if rest.starts_with(word.as_bytes()) {
                        return Ok((value, i + word.len()));
                    }
                }
                self.number(i).ok_or_else(|| self.error("Expecting value", i))
            }
        }
    }
    fn number(&self, start: usize) -> Option<(Json, usize)> {
        let digits = |mut i: usize| {
            while self.bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            i
        };
        let first = start + usize::from(self.bytes.get(start) == Some(&b'-'));
        let mut end = match self.bytes.get(first)? {
            b'0' => first + 1,
            b'1'..=b'9' => digits(first),
            _ => return None,
        };
        let mut float = false;
        if self.bytes.get(end) == Some(&b'.') && digits(end + 1) > end + 1 {
            end = digits(end + 1);
            float = true;
        }
        if matches!(self.bytes.get(end), Some(b'e' | b'E')) {
            let sign = end + 1 + usize::from(matches!(self.bytes.get(end + 1), Some(b'+' | b'-')));
            if digits(sign) > sign {
                end = digits(sign);
                float = true;
            }
        }
        let text = &self.text[start..end];
        let value = if float {
            Json::Float(text.parse().ok()?)
        } else {
            text.parse().map(Json::Int).unwrap_or_else(|_| Json::Big(text.to_string()))
        };
        Some((value, end))
    }
    fn array(&self, start: usize, depth: usize) -> Parsed<(Json, usize)> {
        let mut items = Vec::new();
        let mut i = self.space(start);
        if self.bytes.get(i) == Some(&b']') {
            return Ok((Json::List(items), i + 1));
        }
        loop {
            let (value, end) = self.value(i, depth + 1)?;
            items.push(value);
            i = self.space(end);
            match self.bytes.get(i) {
                Some(b']') => return Ok((Json::List(items), i + 1)),
                Some(b',') => i = self.space(i + 1),
                _ => return Err(self.error("Expecting ',' delimiter", i)),
            }
        }
    }
    fn object(&self, start: usize, depth: usize) -> Parsed<(Json, usize)> {
        let mut items: Vec<(String, Json)> = Vec::new();
        let mut positions: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let mut i = self.space(start);
        if self.bytes.get(i) == Some(&b'}') {
            return Ok((Json::Obj(items), i + 1));
        }
        loop {
            if self.bytes.get(i) != Some(&b'"') {
                return Err(self.error("Expecting property name enclosed in double quotes", i));
            }
            let (key, end) = self.string(i + 1)?;
            i = self.space(end);
            if self.bytes.get(i) != Some(&b':') {
                return Err(self.error("Expecting ':' delimiter", i));
            }
            let (value, end) = self.value(self.space(i + 1), depth + 1)?;
            // A repeated key keeps its first position and its last value.
            if let Some(&position) = positions.get(&key) {
                items[position].1 = value;
            } else {
                positions.insert(key.clone(), items.len());
                items.push((key, value));
            }
            i = self.space(end);
            match self.bytes.get(i) {
                Some(b'}') => return Ok((Json::Obj(items), i + 1)),
                Some(b',') => i = self.space(i + 1),
                _ => return Err(self.error("Expecting ',' delimiter", i)),
            }
        }
    }
    /// `start` is the position after the opening quote.
    fn string(&self, start: usize) -> Parsed<(String, usize)> {
        let mut out = String::new();
        let mut i = start;
        loop {
            let from = i;
            while self.bytes.get(i).is_some_and(|b| *b != b'"' && *b != b'\\' && *b >= 0x20) {
                i += 1;
            }
            out.push_str(&self.text[from..i]);
            match self.bytes.get(i) {
                None => return Err(self.error("Unterminated string starting at", start - 1)),
                Some(b'"') => return Ok((out, i + 1)),
                Some(b'\\') => {
                    let escape = match self.bytes.get(i + 1) {
                        None => return Err(self.error("Unterminated string starting at", start - 1)),
                        Some(b) => *b,
                    };
                    i += 2;
                    out.push(match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut unit = self.hex(i)?;
                            i += 4;
                            if (0xd800..0xdc00).contains(&unit) && self.text[i..].starts_with("\\u") {
                                if let Ok(low @ 0xdc00..=0xdfff) = self.hex(i + 2) {
                                    unit = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                                    i += 6;
                                }
                            }
                            char::from_u32(unit).unwrap_or('\u{fffd}')
                        }
                        _ => return Err(self.error("Invalid \\escape", i - 2)),
                    });
                }
                Some(_) => return Err(self.error("Invalid control character at", i)),
            }
        }
    }
    fn hex(&self, i: usize) -> Parsed<u32> {
        self.bytes
            .get(i..i + 4)
            .filter(|b| b.iter().all(u8::is_ascii_hexdigit))
            .map(|b| u32::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .ok_or_else(|| self.error("Invalid \\uXXXX escape", i - 1))
    }
}
