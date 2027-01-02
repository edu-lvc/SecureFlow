//! Regular expressions with the call style of Python's `re`.

use fancy_regex::{Regex, RegexBuilder};

pub struct Re(Regex);

/// Compile a pattern once and return a `&'static Re`.
#[macro_export]
macro_rules! re {
    ($pattern:expr) => {{
        static CELL: std::sync::OnceLock<$crate::re::Re> = std::sync::OnceLock::new();
        CELL.get_or_init(|| $crate::re::Re::new($pattern).expect("valid built-in pattern"))
    }};
}

pub struct Caps<'t> {
    text: &'t str,
    spans: Vec<Option<(usize, usize)>>,
}

impl<'t> Caps<'t> {
    pub fn start(&self) -> usize {
        self.spans[0].unwrap().0
    }
    pub fn end(&self) -> usize {
        self.spans[0].unwrap().1
    }
    pub fn span(&self, group: usize) -> Option<(usize, usize)> {
        self.spans.get(group).copied().flatten()
    }
    pub fn opt(&self, group: usize) -> Option<&'t str> {
        self.span(group).map(|(a, b)| &self.text[a..b])
    }
    /// The group text, or an empty string when the group did not take part.
    pub fn g(&self, group: usize) -> &'t str {
        self.opt(group).unwrap_or("")
    }
}

impl Re {
    pub fn new(pattern: &str) -> Result<Re, String> {
        RegexBuilder::new(pattern).backtrack_limit(50_000_000).build().map(Re).map_err(|e| e.to_string())
    }
    /// Whether the pattern occurs anywhere. A pattern that exceeds its budget stops the
    /// program: silently answering "no match" could hide a finding.
    pub fn is_match(&self, text: &str) -> bool {
        self.0.is_match(text).expect("pattern budget exceeded")
    }
    pub fn find(&self, text: &str) -> Option<(usize, usize)> {
        self.find_at(text, 0)
    }
    pub fn find_at(&self, text: &str, from: usize) -> Option<(usize, usize)> {
        self.0.find_from_pos(text, from).expect("pattern budget exceeded").map(|m| (m.start(), m.end()))
    }
    pub fn find_iter(&self, text: &str) -> Vec<(usize, usize)> {
        self.0.find_iter(text).map(|m| m.expect("pattern budget exceeded")).map(|m| (m.start(), m.end())).collect()
    }
    pub fn captures<'t>(&self, text: &'t str) -> Option<Caps<'t>> {
        self.captures_at(text, 0)
    }
    pub fn captures_at<'t>(&self, text: &'t str, from: usize) -> Option<Caps<'t>> {
        let found = self.0.captures_from_pos(text, from).expect("pattern budget exceeded")?;
        let spans = (0..found.len()).map(|i| found.get(i).map(|m| (m.start(), m.end()))).collect();
        Some(Caps { text, spans })
    }
    pub fn captures_iter<'t>(&self, text: &'t str) -> Vec<Caps<'t>> {
        self.0
            .captures_iter(text)
            .map(|c| c.expect("pattern budget exceeded"))
            .map(|c| Caps { text, spans: (0..c.len()).map(|i| c.get(i).map(|m| (m.start(), m.end()))).collect() })
            .collect()
    }
    pub fn sub(&self, text: &str, replace: impl Fn(&Caps) -> String) -> String {
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for caps in self.captures_iter(text) {
            out.push_str(&text[last..caps.start()]);
            out.push_str(&replace(&caps));
            last = caps.end();
        }
        out.push_str(&text[last..]);
        out
    }
}
