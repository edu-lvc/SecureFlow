//! C# / ASP.NET Core parsing helpers.
//!
//! The parser is deliberately small. It recognizes the constructs that matter for the
//! baseline controls and keeps byte offsets, so evidence points at the original text.

use crate::model::{snippet_hash, Evidence, ScanFile};
use crate::py;
use crate::re;
use std::collections::BTreeMap;

const NOT_METHODS: &[&str] = &[
    "if", "for", "foreach", "while", "switch", "catch", "using", "lock", "when", "return", "new", "typeof", "sizeof", "nameof", "checked",
    "unchecked",
];

#[derive(Clone, Debug)]
pub struct Endpoint {
    pub label: String,
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub verb: String,
    pub mutating: bool,
    pub protected: bool,
    pub anonymous: bool,
}

#[derive(Default)]
pub struct Model {
    pub endpoints: Vec<Endpoint>,
    pub fallback: Option<Evidence>,
    pub auth_config: Vec<Evidence>,
    pub use_authentication: Vec<Evidence>,
    pub cookie_auth: Vec<Evidence>,
    pub jwt_config: Vec<Evidence>,
    pub auth_scheme: Vec<Evidence>,
    pub httponly_false: Vec<Evidence>,
    pub secure_none: Vec<Evidence>,
    pub jwt_https_false: Vec<Evidence>,
    pub validation_mechanisms: BTreeMap<&'static str, Vec<Evidence>>,
    pub validation_attributes: Vec<Evidence>,
    pub suppress_validation: Vec<Evidence>,
    pub manual_validation: Vec<Evidence>,
    pub mvc_surface: Vec<Evidence>,
}

struct Mask<'a> {
    text: &'a [u8],
    out: Vec<u8>,
}

impl Mask<'_> {
    fn at(&self, i: usize) -> u8 {
        self.text.get(i).copied().unwrap_or(0)
    }
    fn blank(&mut self, i: usize) {
        if !matches!(self.text[i], b'\r' | b'\n') {
            self.out[i] = b' ';
        }
    }
    /// Blank until the closing quote and return the position after it. `doubled` means a
    /// repeated quote is content; `escapes` that a backslash protects the next character.
    fn quoted(&mut self, mut i: usize, quote: u8, doubled: bool, escapes: bool) -> usize {
        let end = self.text.len();
        while i < end {
            if escapes && self.text[i] == b'\\' && i + 1 < end {
                self.blank(i);
                self.blank(i + 1);
                i += 2;
                continue;
            }
            if self.text[i] == quote {
                if doubled && self.at(i + 1) == quote {
                    self.blank(i);
                    self.blank(i + 1);
                    i += 2;
                    continue;
                }
                return i + 1;
            }
            self.blank(i);
            i += 1;
        }
        i
    }
}

/// Mask comments, string contents and character contents without changing any offset.
pub fn mask_csharp(text: &str) -> String {
    let bytes = text.as_bytes();
    let end = bytes.len();
    let mut m = Mask { text: bytes, out: bytes.to_vec() };
    let mut i = 0;
    while i < end {
        let rest = &bytes[i..];
        if rest.starts_with(b"//") {
            while i < end && !matches!(bytes[i], b'\r' | b'\n') {
                m.blank(i);
                i += 1;
            }
        } else if rest.starts_with(b"/*") {
            let stop = text.get(i + 2..).and_then(|t| t.find("*/")).map_or(end, |p| i + 2 + p + 2);
            while i < stop {
                m.blank(i);
                i += 1;
            }
        } else if rest.starts_with(b"\"\"\"") || rest.starts_with(b"$\"\"\"") {
            let from = i + usize::from(rest[0] == b'$') + 3;
            let stop = text[from..].find("\"\"\"").map_or(end, |p| from + p);
            for k in from..stop {
                m.blank(k);
            }
            i = (stop + 3).min(end);
        } else if rest.starts_with(b"@\"") {
            i = m.quoted(i + 2, b'"', true, false);
        } else if rest.starts_with(b"@$\"") {
            i = m.quoted(i + 3, b'"', true, false);
        } else if rest.starts_with(b"$\"") {
            let verbatim = m.at(i + 2) == b'@';
            i = m.quoted(i + 2 + usize::from(verbatim), b'"', verbatim, !verbatim);
        } else if rest[0] == b'"' || rest[0] == b'\'' {
            i = m.quoted(i + 1, rest[0], false, true);
        } else {
            i += 1;
        }
    }
    // A multibyte character is either untouched or completely blank, except when a
    // backslash precedes it; finish blanking those.
    String::from_utf8(m.out).unwrap_or_else(|error| {
        let mut out = error.into_bytes();
        for (at, c) in text.char_indices().filter(|(_, c)| c.len_utf8() > 1) {
            let span = at..at + c.len_utf8();
            if out[span.clone()] != bytes[span.clone()] {
                out[span].fill(b' ');
            }
        }
        String::from_utf8(out).expect("complete characters")
    })
}

/// 1-based line and column (in characters) of a byte offset.
pub fn line_column(text: &str, position: usize) -> (usize, usize) {
    let before = &text[..position];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    (before.bytes().filter(|b| *b == b'\n').count() + 1, py::len(&before[line_start..]) + 1)
}

pub fn evidence_at(file: &ScanFile, position: usize) -> Evidence {
    let (line, column) = line_column(&file.text, position);
    let raw = file.line(line);
    Evidence {
        path: file.relpath.clone(),
        line,
        column,
        snippet: py::strip(raw).into(),
        snippet_sha256: snippet_hash(raw),
        language: "csharp".into(),
    }
}

fn find_from(text: &str, needle: &str, from: usize) -> Option<usize> {
    text.get(from..)?.find(needle).map(|i| from + i)
}

/// Move `count` characters forward from a byte offset.
fn advance(text: &str, from: usize, count: usize) -> usize {
    from + py::head(&text[from..], count).len()
}
/// Move `count` characters back from a byte offset.
fn retreat(text: &str, from: usize, count: usize) -> usize {
    from - py::tail(&text[..from], count).len()
}

fn matching(text: &str, opening: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0i64;
    for (i, b) in text.bytes().enumerate().skip(opening) {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}
pub fn matching_paren(text: &str, opening: usize) -> Option<usize> {
    matching(text, opening, b'(', b')')
}

fn has_attribute(text: &str, name: &str) -> bool {
    // The names are fixed, so each pattern is compiled once.
    let re = match name {
        "ApiController" => re!(r"\[\s*ApiController\b"),
        "Route" => re!(r"\[\s*Route\b"),
        "Authorize" => re!(r"\[\s*Authorize\b"),
        _ => re!(r"\[\s*AllowAnonymous\b"),
    };
    re.is_match(text)
}

/// The HTTP verb of a method and whether it changes state; None if it is not an endpoint.
fn verb_facts(attributes: &str) -> Option<(bool, String)> {
    if let Some(m) = re!(r"\bHttp(Post|Put|Patch|Delete)\b").captures(attributes) {
        return Some((true, m.g(1).to_uppercase()));
    }
    if let Some(m) = re!(r"\bHttp(Get|Head|Options|Trace)\b").captures(attributes) {
        return Some((false, m.g(1).to_uppercase()));
    }
    if re!(r"\bAcceptVerbs\b").is_match(attributes) {
        let verbs: Vec<String> = re!(r#""([A-Za-z]+)""#).captures_iter(attributes).iter().map(|m| m.g(1).to_uppercase()).collect();
        let mutating = verbs.iter().any(|v| matches!(v.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"));
        return Some((mutating, if verbs.is_empty() { "UNKNOWN".into() } else { verbs.join("/") }));
    }
    re!(r"\bRoute\b").is_match(attributes).then(|| (true, "ANY".into()))
}

fn method_signature(body: &str, start: usize) -> Option<(String, usize)> {
    let window = &body[start..advance(body, start, 1200)];
    let trimmed = py::lstrip(window);
    let offset = window.len() - trimmed.len();
    let stop = ["{", ";", "=>"].iter().filter_map(|t| trimmed.find(t)).min().unwrap_or(trimmed.len());
    let signature = &trimmed[..stop];
    if !signature.contains('(') || !signature.contains(')') || [" delegate ", " event ", " class ", " namespace "].iter().any(|w| signature.contains(w)) {
        return None;
    }
    let names = re!(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^<>]*>)?\s*\(").captures_iter(signature);
    let last = names.last()?;
    // A field initializer or a statement is not a method.
    if NOT_METHODS.contains(&last.g(1)) || signature[..last.start()].contains('=') {
        return None;
    }
    Some((last.g(1).into(), start + offset + last.start()))
}

fn parse_controllers(file: &ScanFile, endpoints: &mut Vec<Endpoint>) {
    let masked = file.masked();
    for class in re!(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)").captures_iter(masked) {
        let name = class.g(1);
        let Some(opening) = find_from(masked, "{", class.end()) else { continue };
        if masked[class.end()..opening].contains(';') {
            continue;
        }
        let Some(closing) = matching(masked, opening, b'{', b'}') else { continue };
        let prefix = &masked[retreat(masked, class.start(), 4000)..class.start()];
        let attributes = &prefix[prefix.rfind([';', '{', '}']).map_or(0, |i| i + 1)..];
        if !name.ends_with("Controller") && !has_attribute(attributes, "ApiController") && !has_attribute(attributes, "Route") {
            continue;
        }
        let class_authorize = has_attribute(attributes, "Authorize");
        let class_anonymous = has_attribute(attributes, "AllowAnonymous");
        let start = opening + 1;
        let body = &masked[start..closing];
        let (mut depth, mut seen) = (0i64, 0);
        for (from, to) in re!(r"(?:\[[^\[\]]*\]\s*)+").find_iter(body) {
            for b in body[seen..from].bytes() {
                depth += i64::from(b == b'{') - i64::from(b == b'}');
            }
            seen = from;
            if depth != 0 {
                continue;
            }
            let Some((method, position)) = method_signature(body, to) else { continue };
            let Some((mutating, verb)) = verb_facts(&file.text[start + from..start + to]) else { continue };
            let own = &body[from..to];
            let anonymous = class_anonymous || has_attribute(own, "AllowAnonymous");
            let (line, column) = line_column(&file.text, start + position);
            endpoints.push(Endpoint {
                label: format!("{}.{}", name, method),
                path: file.relpath.clone(),
                line,
                column,
                verb,
                mutating,
                protected: (class_authorize || has_attribute(own, "Authorize")) && !anonymous,
                anonymous,
            });
        }
    }
}

fn parse_minimal_apis(file: &ScanFile, endpoints: &mut Vec<Endpoint>) {
    let masked = file.masked();
    for m in re!(r"\.Map(Post|Put|Patch|Delete)\s*\(").captures_iter(masked) {
        let closing = call_open(masked, m.start()).and_then(|open| matching_paren(masked, open));
        let end = find_from(masked, ";", closing.unwrap_or(m.end())).unwrap_or_else(|| advance(masked, m.end(), 2000));
        let statement = &masked[m.start()..end];
        let route = re!(r#"Map(?:Post|Put|Patch|Delete)\s*\(\s*"([^"]*)""#).captures(&file.text[m.start()..end]).map_or("", |r| r.g(1));
        let (line, column) = line_column(&file.text, m.start());
        endpoints.push(Endpoint {
            label: format!("Map{}{}", m.g(1), route),
            path: file.relpath.clone(),
            line,
            column,
            verb: m.g(1).to_uppercase(),
            mutating: true,
            protected: statement.contains("RequireAuthorization"),
            anonymous: statement.contains("AllowAnonymous"),
        });
    }
}

fn detect_fallback(files: &[&ScanFile]) -> Option<Evidence> {
    for file in files {
        let masked = file.masked();
        for (from, to) in re!(r"\bFallbackPolicy\s*=\s*").find_iter(masked) {
            if !re!(r"^\s*null\b").is_match(&masked[to..advance(masked, to, 40)]) {
                return Some(evidence_at(file, from));
            }
        }
        for (from, _) in re!(r"\bnew\s+AuthorizeFilter\s*\(").find_iter(masked) {
            if re!(r"Filters\s*\.\s*Add\s*\(\s*\z").is_match(&masked[retreat(masked, from, 160)..from]) {
                return Some(evidence_at(file, from));
            }
        }
        if let Some((from, _)) = re!(r"MapControllers\s*\(\s*\)\s*\.\s*RequireAuthorization").find(masked) {
            return Some(evidence_at(file, from));
        }
    }
    None
}

pub fn parse_csharp(files: &[ScanFile]) -> Model {
    let mut model = Model::default();
    let files: Vec<&ScanFile> = files.iter().filter(|f| f.is_csharp()).collect();
    for file in &files {
        let masked = file.masked();
        parse_controllers(file, &mut model.endpoints);
        parse_minimal_apis(file, &mut model.endpoints);
        let all = |re: &crate::re::Re| -> Vec<Evidence> { re.find_iter(masked).into_iter().map(|(from, _)| evidence_at(file, from)).collect() };

        let registrations = re!(concat!(
            r"\b(AddAuthentication|AddIdentity|AddIdentityCore|AddMicrosoftIdentityWebApp|",
            r"AddOpenIdConnect|AddJwtBearer|AddCookie)\s*\("
        ));
        for m in registrations.captures_iter(masked) {
            let evidence = evidence_at(file, m.start());
            let handler = match m.g(1) {
                "AddJwtBearer" => Some(&mut model.jwt_config),
                "AddCookie" => Some(&mut model.cookie_auth),
                _ => None,
            };
            let is_handler = handler.is_some();
            if let Some(list) = handler {
                list.push(evidence.clone());
            }
            if !is_handler || !model.auth_config.iter().any(|e| e.path == evidence.path && e.line == evidence.line) {
                model.auth_config.push(evidence);
            }
        }
        model.auth_scheme.extend(all(re!(concat!(
            r"\b(AddCookie|AddJwtBearer|AddIdentity|AddIdentityCore|AddMicrosoftIdentityWebApp|",
            r"AddOpenIdConnect|AddWsFederation|AddCertificate|AddOAuth|AddScheme)\b|",
            r"\b(DefaultScheme|DefaultAuthenticateScheme|DefaultChallengeScheme|DefaultForbidScheme)\b"
        ))));
        model.use_authentication.extend(all(re!(r"\bUseAuthentication\s*\(")));
        model.httponly_false.extend(all(re!(r"\bHttpOnly\s*=\s*false\b")));
        model.secure_none.extend(all(re!(r"\bSecurePolicy\s*=\s*CookieSecurePolicy\s*\.\s*None\b")));
        model.jwt_https_false.extend(all(re!(r"\bRequireHttpsMetadata\s*=\s*false\b")));
        for (name, re) in [
            ("ApiController", re!(r"\[\s*ApiController\b")),
            ("ModelState", re!(r"\bModelState\s*\.\s*IsValid\b")),
            ("FluentValidation", re!(r"\b(AbstractValidator\s*<|AddValidatorsFromAssembly|IValidator\s*<)")),
            ("TryValidateObject", re!(r"\bValidator\s*\.\s*TryValidateObject\b")),
        ] {
            let found = all(re);
            if !found.is_empty() {
                model.validation_mechanisms.entry(name).or_default().extend(found);
            }
        }
        model.suppress_validation.extend(all(re!(r"\bSuppressModelStateInvalidFilter\s*=\s*true\b")));
        model.manual_validation.extend(all(re!(
            r"(\bModelState\s*\.\s*IsValid\b|\bValidator\s*\.\s*TryValidateObject\b|\bIValidator\s*<|\bValidate\s*\()"
        )));
        model.mvc_surface.extend(all(re!(r"\b(AddControllers|MapControllers|ControllerBase)\b|\bApiController\b")));
        model.validation_attributes.extend(all(re!(concat!(
            r"\[\s*(Required|StringLength|MaxLength|MinLength|Range|RegularExpression|",
            r"EmailAddress|Phone|Url|Compare|CustomValidation|BindRequired|JsonRequired)\b"
        ))));
    }
    model.fallback = detect_fallback(&files);
    if model.fallback.is_some() {
        model.endpoints.iter_mut().filter(|e| !e.anonymous).for_each(|e| e.protected = true);
    }
    model.endpoints.sort_by(|a, b| (a.line, &a.label).cmp(&(b.line, &b.label)));
    model
}

pub fn statement_end(text: &str, start: usize) -> usize {
    let limit = advance(text, start, 2500);
    find_from(text, ";", start).map_or(limit, |end| (end + 1).min(limit))
}

pub fn call_open(text: &str, start: usize) -> Option<usize> {
    find_from(text, "(", start)
}

/// Top-level argument ranges of a masked call.
pub fn argument_ranges(text: &str, opening: usize) -> Vec<(usize, usize)> {
    let Some(closing) = matching_paren(text, opening) else { return vec![] };
    let mut ranges = Vec::new();
    let (mut start, mut depth) = (opening + 1, 0i64);
    for (i, b) in text.bytes().enumerate().take(closing).skip(opening + 1) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                ranges.push((start, i));
                start = i + 1;
            }
            _ => {}
        }
    }
    ranges.push((start, closing));
    ranges
}

pub fn first_argument(text: &str, start: usize) -> (usize, usize) {
    match call_open(text, start) {
        None => (start, start),
        Some(opening) => argument_ranges(text, opening).first().copied().unwrap_or((opening + 1, opening + 1)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Expression {
    /// Built with interpolation or concatenation.
    Dynamic,
    Constant,
    Identifier,
    /// Anything else needs a person.
    Review,
}

pub fn classify(expression: &str) -> Expression {
    let text = py::strip(py::strip(expression).trim_end_matches(';'));
    if text.contains("$\"") || text.contains("$@\"") || re!(r#"\+\s*(?:["$A-Za-z_])"#).is_match(text) {
        return Expression::Dynamic;
    }
    if re!(r#"(?s)^@?"(?:[^"\\]|\\.)*"\z"#).is_match(text) || re!(r#"(?s)^@"(?:[^"]|"")*"\z"#).is_match(text) {
        return Expression::Constant;
    }
    if re!(r"^[A-Za-z_][A-Za-z0-9_\.]*\z").is_match(text) {
        return Expression::Identifier;
    }
    Expression::Review
}
