//! Portable glob matching used by rules, policies and scanning.

use crate::re::Re;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

pub fn normalize_path(path: &str) -> String {
    path.replace('\\', "/").trim_matches('/').to_string()
}

fn escape(out: &mut String, c: char) {
    if c.is_ascii() && !c.is_ascii_alphanumeric() && c != '_' {
        out.push('\\');
    }
    out.push(c);
}

/// Supports `**` (any path segments), `*` (within one segment), `?` and character classes.
/// Case is ignored on Windows, as its file systems do.
fn translate(pattern: &str) -> String {
    let chars: Vec<char> = normalize_path(pattern).chars().collect();
    let mut out = String::from(if cfg!(windows) { "(?i)^" } else { "^" });
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                i += 2;
                if chars.get(i) == Some(&'/') {
                    i += 1;
                    out.push_str("(?:.*/)?");
                } else {
                    out.push_str(".*");
                }
                continue;
            }
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            '[' => match chars[i + 1..].iter().position(|c| *c == ']') {
                None => out.push_str("\\["),
                Some(length) => {
                    let mut content = &chars[i + 1..i + 1 + length];
                    out.push('[');
                    if let [first @ ('!' | '^'), rest @ ..] = content {
                        let _ = first;
                        out.push('^');
                        content = rest;
                    }
                    for c in content {
                        // A range keeps its meaning; everything else is literal.
                        if *c == '-' || c.is_alphanumeric() {
                            out.push(*c);
                        } else {
                            escape(&mut out, *c);
                        }
                    }
                    out.push(']');
                    i += length + 1;
                }
            },
            c => escape(&mut out, c),
        }
        i += 1;
    }
    out + "\\z"
}

thread_local! {
    static CACHE: RefCell<HashMap<String, Option<Rc<Re>>>> = RefCell::new(HashMap::new());
}

fn matches(path: &str, pattern: &str) -> bool {
    let compiled = CACHE.with(|cache| {
        cache.borrow_mut().entry(pattern.to_string()).or_insert_with(|| Re::new(&translate(pattern)).ok().map(Rc::new)).clone()
    });
    compiled.is_some_and(|re| re.is_match(path))
}

pub fn matches_any<S: AsRef<str>>(path: &str, patterns: &[S]) -> bool {
    let normalized = normalize_path(path);
    patterns.iter().any(|pattern| matches(&normalized, pattern.as_ref()))
}

/// `fnmatch.fnmatchcase`: `*` and `?` also match separators.
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let (name, pattern): (Vec<char>, Vec<char>) = (name.chars().collect(), pattern.chars().collect());
    let (mut n, mut p) = (0, 0);
    // Where to continue when the text after the last star does not fit.
    let mut retry: Option<(usize, usize)> = None;
    loop {
        if pattern.get(p) == Some(&'*') {
            retry = Some((n, p + 1));
            p += 1;
            continue;
        }
        if n == name.len() && p == pattern.len() {
            return true;
        }
        match (n < name.len() && p < pattern.len()).then(|| match_one(name[n], &pattern[p..])).flatten() {
            Some(length) => {
                n += 1;
                p += length;
            }
            None => match retry {
                Some((start, after)) if start < name.len() => {
                    retry = Some((start + 1, after));
                    (n, p) = (start + 1, after);
                }
                _ => return false,
            },
        }
    }
}

/// The length of the pattern item that matches `c`, or None if it does not match.
fn match_one(c: char, pattern: &[char]) -> Option<usize> {
    let first = pattern[0];
    if first == '[' {
        let negated = pattern.get(1) == Some(&'!');
        let start = 1 + usize::from(negated);
        // A bracket right after the start is part of the set.
        let end = pattern.iter().skip(start + 1).position(|c| *c == ']').map(|i| i + start + 1);
        if let Some(end) = end {
            let set = &pattern[start..end];
            let (mut i, mut found) = (0, false);
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == '-' {
                    found |= (set[i]..=set[i + 2]).contains(&c);
                    i += 3;
                } else {
                    found |= set[i] == c;
                    i += 1;
                }
            }
            return (found != negated).then_some(end + 1);
        }
    }
    (first == '?' || first == c).then_some(1)
}
