//! Redaction of credential-like values in snippets and command output.

use crate::re;
use crate::re::Re;

pub const REDACTED: &str = "***REDACTED***";

macro_rules! key {
    () => {
        r"password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|private[_-]?key|jwt[_-]?key|signing[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token"
    };
}

fn assignment() -> &'static Re {
    re!(concat!(r#"(?i)(\b(?:"#, key!(), r#")\b)(["']?)(\s*[:=]\s*)(["']?)([^"'\s,;]{4,})\4"#))
}
fn connection() -> &'static Re {
    re!(r#"(?i)(\b(?:password|pwd)\b)(\s*=\s*)(["']?)([^;"'\s]{3,})\3"#)
}
fn token() -> &'static Re {
    re!(concat!(
        r"(?i)\b(",
        r"(?:AKIA|ASIA)[0-9A-Z]{16}|",
        r"gh[pousr]_[A-Za-z0-9]{20,}|",
        r"github_pat_[A-Za-z0-9_]{20,}|",
        r"glpat-[A-Za-z0-9_-]{16,}|",
        r"xox[baprs]-[A-Za-z0-9-]{10,}|",
        r"[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|",
        r"sk-(?:ant-|proj-)[A-Za-z0-9_-]{16,}|",
        r"sk-[A-Za-z0-9]{20,}|",
        r"AIza[A-Za-z0-9_-]{30,}|",
        r"npm_[A-Za-z0-9]{30,}|",
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        r")(?![A-Za-z0-9])"
    ))
}
fn pem() -> &'static Re {
    re!(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[\s\S]*)")
}
fn bearer() -> &'static Re {
    re!(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}")
}
fn secret_name() -> &'static Re {
    re!(concat!(r"(?i)(^|[_-])(", key!(), r"|token|auth|authorization|cookie|credentials?|pat)($|[_-])"))
}

/// Whether text holds a value in a recognized credential format.
pub fn contains_credential(text: &str) -> bool {
    token().is_match(text) || pem().is_match(text) || bearer().is_match(text)
}

/// Whether a parameter, variable or header name denotes a credential.
pub fn is_secret_name(name: &str) -> bool {
    let mut words = String::new();
    let mut previous = ' ';
    for c in name.chars() {
        if c.is_ascii_uppercase() && (previous.is_ascii_lowercase() || previous.is_ascii_digit()) {
            words.push('_');
        }
        words.push(c);
        previous = c;
    }
    secret_name().is_match(name) || secret_name().is_match(&words)
}

/// Whether a configuration value is empty or refers to the environment instead of a literal.
pub fn is_placeholder(value: &str) -> bool {
    let text = crate::py::strip(value);
    text.is_empty() || re!(r"(?i)^((bearer|basic)\s+)?(\$\{[^}]+\}|\$[A-Za-z_]\w*|%\w+%|\{env:[^}]+\}|<[^>]+>)\z").is_match(text)
}

/// Mask credential values while leaving the key and location readable.
pub fn redact_snippet(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let text = token().sub(text, |_| REDACTED.into());
    let text = pem().sub(&text, |_| "-----BEGIN ***REDACTED*** PRIVATE KEY-----".into());
    let text = bearer().sub(&text, |m| format!("{} {}", m.g(1), REDACTED));
    let text = assignment().sub(&text, |m| {
        if matches!(m.g(5), REDACTED | "***" | "...") {
            return m.g(0).into();
        }
        format!("{}{}{}{}{}{}", m.g(1), m.g(2), m.g(3), m.g(4), REDACTED, m.g(4))
    });
    connection().sub(&text, |m| format!("{}{}{}{}", m.g(1), m.g(2), REDACTED, m.g(3)))
}
