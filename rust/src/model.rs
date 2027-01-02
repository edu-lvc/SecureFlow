//! Core data model: statuses, evidence, checks and findings.

use crate::json::Json;
use crate::obj;
use crate::py;
use std::cell::OnceCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    // The order is the severity order used by `worst_status`.
    NotApplicable,
    Pass,
    Unverified,
    Fail,
}

impl Status {
    /// The order in which reports list the statuses.
    pub const ALL: [Status; 4] = [Status::Pass, Status::Fail, Status::Unverified, Status::NotApplicable];

    pub fn value(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Unverified => "UNVERIFIED",
            Status::NotApplicable => "NOT_APPLICABLE",
        }
    }
    pub fn parse(text: &str) -> Option<Status> {
        Status::ALL.into_iter().find(|s| s.value() == text)
    }
}
impl From<Status> for Json {
    fn from(v: Status) -> Json {
        v.value().into()
    }
}

pub fn worst_status(statuses: impl IntoIterator<Item = Status>) -> Status {
    statuses.into_iter().max().unwrap_or(Status::NotApplicable)
}

pub fn snippet_hash(text: &str) -> String {
    py::sha256(py::strip(text))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub snippet_sha256: String,
    pub language: String,
}

impl Evidence {
    pub fn to_json(&self) -> Json {
        obj! {
            "path" => &self.path,
            "line" => self.line,
            "column" => self.column,
            "snippet" => &self.snippet,
            "snippet_sha256" => &self.snippet_sha256,
            "language" => &self.language,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Check {
    pub id: String,
    pub title: String,
    pub status: Status,
    pub detail: String,
    pub evidence: Vec<Evidence>,
    pub rule_ids: Vec<String>,
}

impl Check {
    pub fn new(id: &str, title: &str, status: Status, detail: impl Into<String>, evidence: Vec<Evidence>, rule_ids: Vec<String>) -> Check {
        Check { id: id.into(), title: title.into(), status, detail: detail.into(), evidence, rule_ids }
    }
    pub fn to_json(&self) -> Json {
        obj! {
            "id" => &self.id,
            "title" => &self.title,
            "status" => self.status,
            "detail" => &self.detail,
            "rule_ids" => &self.rule_ids,
            "evidence" => self.evidence.iter().map(Evidence::to_json).collect::<Vec<_>>(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub rule_id: String,
    pub control: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub result: Status,
    pub message: String,
    pub remediation: String,
    pub cwe: Vec<String>,
    pub asvs: Vec<String>,
    pub owasp: Vec<String>,
    pub evidence: Evidence,
    pub suppression: Option<Json>,
    pub mitre_attack: Vec<String>,
    pub telemetry_sources: Vec<String>,
    /// Exact element paths in the audited document. Used for planning, never serialized.
    pub locators: Vec<String>,
}

impl Finding {
    pub fn fingerprint(&self) -> String {
        let e = &self.evidence;
        let raw = format!("{}|{}|{}|{}|{}", self.rule_id, e.path, e.line, e.column, e.snippet_sha256);
        py::sha256(raw)[..16].to_string()
    }
    pub fn to_json(&self) -> Json {
        let mut data = obj! {
            "fingerprint" => self.fingerprint(),
            "rule_id" => &self.rule_id,
            "control" => &self.control,
            "title" => &self.title,
            "severity" => &self.severity,
            "confidence" => &self.confidence,
            "result" => self.result,
            "message" => &self.message,
            "remediation" => &self.remediation,
            "cwe" => &self.cwe,
            "asvs" => &self.asvs,
            "owasp" => &self.owasp,
            "mitre_attack" => &self.mitre_attack,
            "telemetry_sources" => &self.telemetry_sources,
            "evidence" => self.evidence.to_json(),
        };
        if let Some(suppression) = &self.suppression {
            data.set("suppression", suppression);
        }
        data
    }
}

#[derive(Clone, Debug)]
pub struct ControlOutcome {
    pub status: Status,
    pub reason: String,
    pub checks: Vec<Check>,
    pub findings: Vec<Finding>,
}

impl ControlOutcome {
    pub fn new(status: Status, reason: &str, checks: Vec<Check>, findings: Vec<Finding>) -> ControlOutcome {
        ControlOutcome { status, reason: reason.into(), checks, findings }
    }
}

pub struct ScanFile {
    pub relpath: String,
    pub text: String,
    pub sha256: String,
    pub size: usize,
    masked: OnceCell<String>,
}

impl ScanFile {
    pub fn new(relpath: String, text: String, sha256: String, size: usize) -> ScanFile {
        ScanFile { relpath, text, sha256, size, masked: OnceCell::new() }
    }
    pub fn is_csharp(&self) -> bool {
        self.relpath.to_lowercase().ends_with(".cs")
    }
    /// The C# text without comments and string contents, at the same offsets.
    pub fn masked(&self) -> &str {
        self.masked.get_or_init(|| crate::csharp::mask_csharp(&self.text))
    }
    pub fn line(&self, number: usize) -> &str {
        number.checked_sub(1).and_then(|i| py::lines(&self.text).get(i).copied()).unwrap_or("")
    }
}
