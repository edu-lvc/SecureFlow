//! Audit of agent-authored security claims.
//!
//! Claims are untrusted annotations. They can be confirmed, contradicted or rejected, but
//! they never change a control status.

use crate::fail;
use crate::json::{parse, Json};
use crate::model::{snippet_hash, ScanFile, Status};
use crate::obj;
use crate::py;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

pub const SCHEMA: &str = "secureflow.claims/v1";

pub fn load_claims(path: &str) -> py::Result<Json> {
    if !Path::new(path).is_file() {
        fail!("Claims file not found: {}", path);
    }
    let data = parse(&py::read_text(path)?).map_err(|e| format!("Claims file is not valid JSON: {}", e))?;
    if data.at("schema_version").as_str() != Some(SCHEMA) {
        fail!("Claims schema_version must be {}", SCHEMA);
    }
    if data.at("claims").as_list().is_none() {
        fail!("Claims file must contain a claims list");
    }
    Ok(data)
}

fn verdict(claimed: Status, actual: Status) -> (&'static str, String) {
    use Status::*;
    let found = actual.value();
    match (claimed, actual) {
        (a, b) if a == b => ("confirmed", "The claim matches the gate result.".into()),
        (Pass, Unverified) => ("unverified", "The claim asserts PASS, but the gate could not verify the control.".into()),
        (Pass, _) => ("contradiction_overstated", format!("The claim asserts PASS, but the gate result is {}.", found)),
        (Fail | Unverified, _) => {
            ("contradiction_understated", format!("The claim asserts {}, but the gate result is {}.", claimed.value(), found))
        }
        (NotApplicable, Fail) => ("contradiction_understated", "The claim asserts NOT_APPLICABLE, but the gate found a failure.".into()),
        (NotApplicable, _) => ("contradiction_overstated", format!("The claim asserts NOT_APPLICABLE, but the gate result is {}.", found)),
    }
}

fn check_evidence(root: &Path, files: &HashMap<&str, &ScanFile>, evidence: &Json, label: &str) -> Result<Json, Vec<String>> {
    let one = |text: String| Err(vec![format!("{}{}", label, text)]);
    if !evidence.is_obj() {
        return one(" is not an object".into());
    }
    let text = |key: &str| evidence.at(key).as_str().filter(|v| !py::strip(v).is_empty());
    let (path, snippet) = (text("path"), text("snippet"));
    let line = evidence.at("line").as_int().filter(|v| *v >= 1);
    let digest = match evidence.get("sha256") {
        None => Some(""),
        Some(value) => value.as_str(),
    };
    let (Some(path), Some(line), Some(snippet), Some(digest)) = (path, line, snippet, digest) else {
        let problems = [
            (path.is_none(), "path must be a non-empty string"),
            (line.is_none(), "line must be a positive integer"),
            (snippet.is_none(), "snippet must be a non-empty string"),
            (digest.is_none(), "sha256 must be a string"),
        ];
        return Err(problems.iter().filter(|p| p.0).map(|p| format!("{}.{}", label, p.1)).collect());
    };
    if Path::new(path).is_absolute() || path.starts_with(['/', '\\']) {
        return one(".path must be relative to the scan root".into());
    }
    let normalized = path.replace('\\', "/");
    let mut normalized = normalized.as_str();
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    if normalized.starts_with("../") || normalized.contains("/../") || normalized == ".." || normalized == "." {
        return one(".path escapes the scan root".into());
    }
    let root = py::resolve(root);
    let candidate = py::resolve(root.join(normalized));
    if !candidate.starts_with(&root) {
        return one(".path resolves outside the scan root".into());
    }
    if !candidate.is_file() {
        return one(format!(".path does not exist: {}", normalized));
    }
    let read;
    let text = match files.get(normalized) {
        Some(file) => file.text.as_str(),
        None => match std::fs::read(&candidate) {
            Ok(data) => {
                read = py::newlines(String::from_utf8_lossy(&data).into_owned());
                read.as_str()
            }
            Err(error) => return one(format!(".path could not be read: {}", py::os_error(&error, &py::display(&candidate)))),
        },
    };
    let lines = py::lines(text);
    let Some(actual) = usize::try_from(line).ok().and_then(|n| lines.get(n - 1)) else {
        return one(format!(".line {} is outside the file ({} lines)", line, lines.len()));
    };
    if py::strip(actual) != py::strip(snippet) {
        return one(format!(".snippet does not match {}:{}", normalized, line));
    }
    let computed = snippet_hash(actual);
    if !digest.is_empty() && py::strip(digest).to_lowercase() != computed {
        return one(".sha256 does not match the evidence line".into());
    }
    Ok(obj! {"path" => normalized, "line" => line, "snippet" => py::strip(snippet), "sha256" => computed})
}

pub fn audit_claims(data: &Json, root: &Path, files: &[ScanFile], statuses: &BTreeMap<String, Status>, source: &str) -> Json {
    let files: HashMap<&str, &ScanFile> = files.iter().map(|f| (f.relpath.as_str(), f)).collect();
    let mut audited = Vec::new();
    let (mut accepted, mut rejected, mut contradictions, mut unverified) = (0usize, 0usize, 0usize, 0usize);
    for (index, claim) in data.list_at("claims").iter().enumerate() {
        let mut errors: Vec<String> = Vec::new();
        let mut evidence = Vec::new();
        let mut claimed = None;
        let actual = claim.at("control").as_str().and_then(|c| statuses.get(c)).copied();
        if !claim.is_obj() {
            errors.push("claim is not an object".into());
        } else {
            if actual.is_none() {
                errors.push("unknown or missing control".into());
            }
            match claim.at("status").as_str() {
                None => errors.push("status must be a string".into()),
                Some(text) => {
                    claimed = Status::parse(text);
                    if claimed.is_none() {
                        errors.push("status must be PASS, FAIL, UNVERIFIED, or NOT_APPLICABLE".into());
                    }
                }
            }
            let entries = claim.get("evidence");
            if matches!(claimed, Some(Status::Pass | Status::Fail)) && !entries.is_some_and(Json::truthy) {
                errors.push("PASS and FAIL claims require evidence".into());
            }
            match entries {
                None => {}
                Some(Json::List(items)) => {
                    for (number, item) in items.iter().enumerate() {
                        match check_evidence(root, &files, item, &format!("claims[{}].evidence[{}]", index, number)) {
                            Ok(checked) => evidence.push(checked),
                            Err(problems) => errors.extend(problems),
                        }
                    }
                }
                Some(_) => errors.push("evidence must be a list".into()),
            }
        }
        let (gate, result, reason) = match (claimed, actual) {
            (Some(claimed), Some(actual)) if errors.is_empty() => {
                let (result, reason) = verdict(claimed, actual);
                (Some(actual), result, reason)
            }
            _ => (None, "rejected", if claim.is_obj() { errors.join("; ") } else { String::new() }),
        };
        *match result {
            "confirmed" => &mut accepted,
            "unverified" => &mut unverified,
            "rejected" => &mut rejected,
            _ => &mut contradictions,
        } += 1;
        audited.push(obj! {
            "index" => index,
            "control" => claim.at("control"),
            "claimed_status" => claimed,
            "gate_status" => gate,
            "verdict" => result,
            "summary" => claim.str_at("summary"),
            "reason" => reason,
            "evidence" => evidence,
            "errors" => errors,
        });
    }
    let mut warnings = Vec::new();
    if contradictions > 0 {
        warnings.push(format!("{} claim(s) contradict the gate result. Claims never change control status.", contradictions));
    }
    if rejected > 0 {
        warnings.push(format!("{} claim(s) were rejected because evidence was invalid.", rejected));
    }
    obj! {
        "schema_version" => SCHEMA,
        "source" => source,
        "claims" => audited,
        "summary" => obj! {
            "accepted" => accepted, "rejected" => rejected, "contradictions" => contradictions, "unverified" => unverified,
        },
        "warnings" => warnings,
    }
}
