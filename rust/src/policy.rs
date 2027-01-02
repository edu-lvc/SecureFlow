//! Policy loading and suppression handling.
//!
//! Suppressions are explicit, reasoned and time bounded. They never delete evidence: a
//! suppressed finding is reported separately with its justification.

use crate::fail;
use crate::globs::matches_any;
use crate::json::{parse, Json};
use crate::model::{Check, ControlOutcome, Finding, Status};
use crate::obj;
use crate::py;
use std::collections::BTreeSet;
use std::path::Path;

pub const SCHEMA: &str = "secureflow.policy/v1";

pub struct Suppression {
    pub rule_id: String,
    pub path: String,
    pub reason: String,
    pub expires: String,
    pub owner: String,
}

impl Suppression {
    pub fn to_json(&self) -> Json {
        obj! {
            "rule_id" => &self.rule_id,
            "path" => &self.path,
            "reason" => &self.reason,
            "expires" => &self.expires,
            "owner" => &self.owner,
        }
    }
}

#[derive(Default)]
pub struct Policy {
    pub suppressions: Vec<Suppression>,
    pub warnings: Vec<String>,
}

impl Policy {
    fn find(&self, finding: &Finding) -> Option<&Suppression> {
        self.suppressions.iter().find(|s| s.rule_id == finding.rule_id && matches_any(&finding.evidence.path, &[&s.path]))
    }
}

pub fn load_policy(path: &str) -> py::Result<Policy> {
    load_policy_on(path, chrono::Local::now().date_naive())
}

/// Load a policy without the entries that expired before `today`.
pub fn load_policy_on(path: &str, today: chrono::NaiveDate) -> py::Result<Policy> {
    if !Path::new(path).is_file() {
        fail!("Policy file not found: {}", path);
    }
    let data = parse(&py::read_text(path)?).map_err(|e| format!("Policy file is not valid JSON: {}", e))?;
    if data.at("schema_version").as_str() != Some(SCHEMA) {
        fail!("Policy schema_version must be {}", SCHEMA);
    }
    let empty = Vec::new();
    let entries = match data.get("suppressions") {
        None => &empty,
        Some(Json::List(items)) => items,
        Some(_) => fail!("Policy suppressions must be a list"),
    };
    let mut policy = Policy::default();
    for (index, entry) in entries.iter().enumerate() {
        let label = format!("suppressions[{}]", index);
        if !entry.is_obj() {
            policy.warnings.push(format!("{} is not an object and was ignored", label));
            continue;
        }
        let field = |name: &str| entry.at(name).as_str().filter(|v| !py::strip(v).is_empty());
        let (Some(rule_id), Some(target), Some(reason), Some(expires)) = (field("rule_id"), field("path"), field("reason"), field("expires"))
        else {
            policy.warnings.push(format!("{} is missing rule_id, path, reason, or expires and was ignored", label));
            continue;
        };
        match py::parse_date(expires) {
            None => {
                policy.warnings.push(format!("{} has an invalid expires date and was ignored", label));
                continue;
            }
            Some(date) if date < today => {
                policy.warnings.push(format!("{} expired on {} and was ignored", label, expires));
                continue;
            }
            Some(_) => {}
        }
        let owner = entry.at("owner");
        policy.suppressions.push(Suppression {
            rule_id: py::strip(rule_id).into(),
            path: py::strip(target).into(),
            reason: py::strip(reason).into(),
            expires: expires.into(),
            owner: if owner.truthy() { owner.pystr() } else { String::new() },
        });
    }
    Ok(policy)
}

fn aggregate(checks: &[Check]) -> Status {
    let any = |status| checks.iter().any(|c| c.status == status);
    if any(Status::Fail) {
        Status::Fail
    } else if any(Status::Unverified) {
        Status::Unverified
    } else if !checks.is_empty() && checks.iter().all(|c| c.status == Status::NotApplicable) {
        Status::NotApplicable
    } else {
        Status::Pass
    }
}

/// Remove suppressed findings from the control status and return them with their warnings.
pub fn apply_policy<'a>(outcomes: impl IntoIterator<Item = &'a mut ControlOutcome>, policy: Option<&Policy>) -> (Vec<Finding>, Vec<String>) {
    let (mut suppressed, mut warnings) = (Vec::new(), Vec::new());
    let Some(policy) = policy else { return (suppressed, warnings) };
    for outcome in outcomes {
        let mut active = Vec::new();
        let mut hidden = BTreeSet::new();
        for mut finding in std::mem::take(&mut outcome.findings) {
            let Some(suppression) = policy.find(&finding) else {
                active.push(finding);
                continue;
            };
            finding.suppression = Some(suppression.to_json());
            warnings.push(format!(
                "Suppressed {} at {}:{} until {}: {}",
                finding.rule_id, finding.evidence.path, finding.evidence.line, suppression.expires, suppression.reason
            ));
            hidden.insert(finding.rule_id.clone());
            suppressed.push(finding);
        }
        let live: BTreeSet<&str> = active.iter().map(|f| f.rule_id.as_str()).collect();
        let mut notes = Vec::new();
        for check in &mut outcome.checks {
            if check.status != Status::Fail || check.rule_ids.iter().any(|id| live.contains(id.as_str())) || !check.rule_ids.iter().any(|id| hidden.contains(id)) {
                continue;
            }
            check.status = Status::Pass;
            check.detail += " Suppressed by policy with an expiry date.";
            notes.push(check.id.clone());
        }
        outcome.findings = active;
        let previous = outcome.status;
        outcome.status = aggregate(&outcome.checks);
        if !notes.is_empty() {
            notes.sort();
            outcome.reason += &format!(" Policy suppressions applied to: {}.", notes.join(", "));
        }
        if outcome.status == Status::Pass && previous == Status::Fail {
            outcome.reason = "All active findings for this control were suppressed by policy until their expiry date.".into();
        }
    }
    (suppressed, warnings)
}
