//! Shared building blocks for auditors that report through the check catalog.

use crate::catalog::get_check;
use crate::fail;
use crate::json::Json;
use crate::model::{snippet_hash, worst_status, Check, ControlOutcome, Evidence, Finding, Status};
use crate::obj;
use crate::py;
use std::collections::BTreeMap;
use std::path::Path;

pub const MAX_FINDINGS_PER_CHECK: usize = 100;
const SNIPPET_LENGTH: usize = 300;

pub type Outcome = (String, String, ControlOutcome);

/// Outcome of one auditor over one target.
pub struct AuditResult {
    pub outcomes: Vec<Outcome>,
    pub limitations: Vec<String>,
    pub details: Json,
}

pub fn source_entry(path: &str, data: &[u8]) -> Json {
    obj! {"path" => path, "sha256" => py::sha256(data), "size" => data.len()}
}

/// Build evidence from an already redacted snippet.
pub fn make_evidence(path: &str, line: usize, snippet: &str, language: &str) -> Evidence {
    let mut text = py::squeeze(snippet);
    if py::len(&text) > SNIPPET_LENGTH {
        text = format!("{}...", py::head(&text, SNIPPET_LENGTH - 3));
    }
    Evidence {
        path: path.into(),
        line: line.max(1),
        column: 1,
        snippet_sha256: snippet_hash(&text),
        snippet: text,
        language: language.into(),
    }
}

/// Collects check results for one control.
///
/// A check passes only when `evaluated` says it ran and no finding was recorded for it.
/// Nothing passes by omission.
pub struct ControlBuilder {
    pub id: String,
    pub title: String,
    absent: String,
    evaluated: BTreeMap<String, (String, Vec<Evidence>)>,
    findings: BTreeMap<String, Vec<Finding>>,
    overflow: BTreeMap<String, usize>,
    notes: Vec<Check>,
}

/// Optional parts of a finding; the catalog supplies the defaults.
#[derive(Default)]
pub struct Extra {
    pub message: Option<String>,
    pub result: Option<Status>,
    pub severity: Option<&'static str>,
}

impl ControlBuilder {
    pub fn new(id: &str, title: &str) -> ControlBuilder {
        ControlBuilder {
            id: id.into(),
            title: title.into(),
            absent: "The input has nothing this control applies to.".into(),
            evaluated: BTreeMap::new(),
            findings: BTreeMap::new(),
            overflow: BTreeMap::new(),
            notes: Vec::new(),
        }
    }
    pub fn absent(mut self, text: &str) -> ControlBuilder {
        self.absent = text.into();
        self
    }
    pub fn evaluated(&mut self, check: &str, detail: impl Into<String>) {
        self.evaluated_with(check, detail, Vec::new());
    }
    pub fn evaluated_with(&mut self, check: &str, detail: impl Into<String>, evidence: Vec<Evidence>) {
        self.evaluated.insert(check.into(), (detail.into(), evidence));
    }
    /// Record a check that has no catalog entry, such as missing input.
    pub fn note(&mut self, check: &str, title: &str, status: Status, detail: impl Into<String>) {
        self.notes.push(Check::new(check, title, status, detail, vec![], vec![]));
    }
    pub fn fail(&mut self, check: &str, evidence: Evidence, message: impl Into<String>) {
        self.finding(check, evidence, Extra { message: Some(message.into()), ..Extra::default() });
    }
    pub fn review(&mut self, check: &str, evidence: Evidence, message: impl Into<String>) {
        self.finding(check, evidence, Extra { message: Some(message.into()), result: Some(Status::Unverified), severity: None });
    }
    pub fn finding(&mut self, check: &str, evidence: Evidence, extra: Extra) {
        let definition = get_check(check);
        let result = extra.result.unwrap_or(Status::Fail);
        let bucket = self.findings.entry(check.into()).or_default();
        if bucket.len() >= MAX_FINDINGS_PER_CHECK {
            *self.overflow.entry(check.into()).or_default() += 1;
            // The list is capped, but a failure must never be hidden behind items to review.
            match bucket.iter().position(|item| item.result != Status::Fail) {
                Some(position) if result == Status::Fail => {
                    bucket.remove(position);
                }
                _ => return,
            }
        }
        bucket.push(Finding {
            rule_id: check.into(),
            control: self.id.clone(),
            title: definition.str_at("title").into(),
            severity: extra.severity.unwrap_or(definition.str_at("severity")).into(),
            confidence: if result == Status::Fail { "high" } else { "medium" }.into(),
            result,
            message: extra.message.filter(|m| !m.is_empty()).unwrap_or_else(|| definition.str_at("description").into()),
            remediation: definition.str_at("remediation").into(),
            cwe: definition.at("cwe").strings(),
            asvs: vec![],
            owasp: definition.at("owasp").strings(),
            evidence,
            suppression: None,
            mitre_attack: vec![],
            telemetry_sources: vec![],
            locators: vec![],
        });
    }

    pub fn build(mut self) -> Outcome {
        let mut checks = std::mem::take(&mut self.notes);
        let mut findings = Vec::new();
        let mut ids: Vec<&String> = self.evaluated.keys().chain(self.findings.keys()).collect();
        ids.sort();
        ids.dedup();
        for id in ids {
            let title = get_check(id).str_at("title");
            match self.findings.get(id) {
                Some(hits) => {
                    let extra = self.overflow.get(id).copied().unwrap_or(0);
                    let mut detail = format!("{} finding(s).", hits.len() + extra);
                    if extra > 0 {
                        detail += &format!(" The first {} are listed.", hits.len());
                    }
                    let evidence = hits.iter().take(5).map(|item| item.evidence.clone()).collect();
                    checks.push(Check::new(id, title, worst_status(hits.iter().map(|i| i.result)), detail, evidence, vec![id.clone()]));
                    findings.extend(hits.iter().cloned());
                }
                None => {
                    let (detail, evidence) = &self.evaluated[id];
                    checks.push(Check::new(id, title, Status::Pass, detail.clone(), evidence.iter().take(5).cloned().collect(), vec![id.clone()]));
                }
            }
        }
        if checks.is_empty() {
            checks.push(Check::new("surface", "Applicable input", Status::NotApplicable, self.absent.clone(), vec![], vec![]));
        }
        let status = worst_status(checks.iter().map(|c| c.status));
        let reason = reason(status, &checks);
        (self.id, self.title, ControlOutcome { status, reason, checks, findings })
    }
}

fn reason(status: Status, checks: &[Check]) -> String {
    match status {
        Status::NotApplicable => checks[0].detail.clone(),
        Status::Pass => format!("{} check(s) passed.", checks.iter().filter(|c| c.status == Status::Pass).count()),
        _ => {
            let names: Vec<&str> = checks.iter().filter(|c| c.status == status).map(|c| c.title.as_str()).collect();
            format!("{}: {}.", if status == Status::Fail { "Failed" } else { "Needs review" }, names.join("; "))
        }
    }
}

pub const INPUT_LIMIT: u64 = 32 * 1024 * 1024;

pub fn read_input(path: &str, label: &str) -> py::Result<Vec<u8>> {
    read_limited(path, label, INPUT_LIMIT)
}
pub fn read_limited(path: &str, label: &str, limit: u64) -> py::Result<Vec<u8>> {
    let target = Path::new(path);
    if !target.is_file() {
        fail!("{} not found: {}", label, path);
    }
    if target.metadata().map_err(|e| py::os_error(&e, path))?.len() > limit {
        fail!("{} is larger than {} MiB: {}", label, limit / (1024 * 1024), path);
    }
    py::read_bytes(target)
}
