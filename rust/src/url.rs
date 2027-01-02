//! URL helpers with the behavior of Python's `urllib.parse`.

use crate::fail;
use crate::py;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Default)]
pub struct Url {
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub query: String,
}

/// `urllib.parse.urlsplit`, without the fragment.
pub fn split(text: &str) -> py::Result<Url> {
    let text = text.trim_start_matches(|c: char| c <= ' ').replace(['\t', '\r', '\n'], "");
    let mut url = Url::default();
    let mut rest = text.as_str();
    if let Some((scheme, after)) = text.split_once(':') {
        let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
        if scheme.starts_with(|c: char| c.is_ascii_alphabetic()) && scheme.chars().all(valid) {
            url.scheme = scheme.to_ascii_lowercase();
            rest = after;
        }
    }
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        url.netloc = after[..end].into();
        rest = &after[end..];
        if url.netloc.contains(['[', ']']) {
            check_brackets(&url.netloc)?;
        }
    }
    let rest = rest.split('#').next().unwrap_or_default();
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    (url.path, url.query) = (path.into(), query.into());
    Ok(url)
}

fn check_brackets(netloc: &str) -> py::Result<()> {
    let host = netloc.rsplit('@').next().unwrap_or_default();
    let inner = host.strip_prefix('[').and_then(|h| h.split_once(']')).filter(|(_, port)| port.is_empty() || port.starts_with(':'));
    let Some((address, _)) = inner else { fail!("Invalid IPv6 URL") };
    if address.starts_with('v') {
        return if crate::re!(r"^v[a-fA-F0-9]+\..+\z").is_match(address) { Ok(()) } else { Err("IPvFuture address is invalid".into()) };
    }
    if address.parse::<Ipv4Addr>().is_ok() {
        fail!("An IPv4 address cannot be in brackets");
    }
    if address.split('%').next().unwrap_or_default().parse::<Ipv6Addr>().is_err() {
        fail!("{} does not appear to be an IPv4 or IPv6 address", py::repr(address));
    }
    Ok(())
}

impl Url {
    /// The host in lower case, without user, port and brackets; empty when there is none.
    pub fn host(&self) -> String {
        let host = self.netloc.rsplit('@').next().unwrap_or_default();
        let host = match host.split_once('[') {
            Some((_, inner)) => inner.split(']').next(),
            None => host.split(':').next(),
        };
        let host = host.unwrap_or_default();
        match host.split_once('%') {
            Some((name, zone)) => format!("{}%{}", name.to_lowercase(), zone),
            None => host.to_lowercase(),
        }
    }
}

/// `urllib.parse.quote`
pub fn quote(text: &str, safe: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"_.-~".contains(&byte) || safe.as_bytes().contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn unquote(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let code = text.get(i + 1..i + 3).filter(|_| bytes[i] == b'%').filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
        if let Some(value) = code.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            out.push(value);
            i += 3;
        } else {
            out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The last non-empty value of a query parameter.
pub fn parameter(query: &str, name: &str) -> Option<String> {
    let pairs = query.split('&').filter_map(|pair| pair.split_once('='));
    pairs.filter(|(key, value)| !value.is_empty() && unquote(key) == name).last().map(|(_, value)| unquote(value))
}
