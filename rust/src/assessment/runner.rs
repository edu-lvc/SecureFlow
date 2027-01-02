//! Runs every auditor of a workspace and normalizes the results into one record.

use super::workspace::{Kind, Target, Workspace};
use crate::agents::audit::{audit_agent, discover};
use crate::agents::probes::{audit_probes, load_manifest};
use crate::agents::trace::audit_trace;
use crate::engine::{run_scan, ScanOptions};
use crate::firewall::analyzer::analyze_firewall;
use crate::firewall::load_firewall;
use crate::firewall::reports::LIMITATIONS as FIREWALL_LIMITATIONS;
use crate::json::Json;
use crate::model::{worst_status, Check, Finding, Status};
use crate::obj;
use crate::outcome::AuditResult;
use crate::policy::{apply_policy, load_policy_on, Policy};
use crate::py;
use crate::scanner::scan_tree;
use crate::wazuh::config::audit_wazuh;
use crate::VERSION;
use chrono::{DateTime, Duration, NaiveTime, Timelike, Utc};
use std::collections::BTreeMap;
use std::path::Path;

pub const ASSESSMENT_SCHEMA: &str = "secureflow.assessment/v1";
const METHOD: &str = "Read-only analysis of declared inputs. Each check records PASS, FAIL, UNVERIFIED or NOT_APPLICABLE with the \
    evidence it used. A check passes only when it ran and found no violation; missing input is UNVERIFIED. \
    The status of a control, target and assessment is the worst status below it.";

fn firewall_title(control: &str) -> &str {
    match control {
        "admin-exposure" => "Administration exposure",
        "rule-permissiveness" => "Firewall rules",
        "nat-security" => "Port forwards",
        "segmentation" => "Network segmentation",
        "logging-ntp" => "Logging and time",
        "vpn-security" => "VPN configuration",
        "interface-security" => "Interfaces",
        "ipv6-security" => "IPv6",
        other => other,
    }
}

// --- sources -------------------------------------------------------------------------------

fn file_entry(workspace: &Workspace, path: &Path) -> py::Result<Json> {
    let data = py::read_bytes(path)?;
    Ok(obj! {"path" => workspace.relative(path), "sha256" => py::sha256(&data), "size" => data.len()})
}

/// Hash every input the auditor of this target reads. Used now and at verification.
pub fn collect_sources(workspace: &Workspace, target: &Target) -> py::Result<Vec<Json>> {
    let entry = |path: &str, item: Json| {
        let mut item = item;
        item.set("path", workspace.relative(&target.path.join(path)));
        item
    };
    if target.kind == Kind::Application {
        let tree = scan_tree(&py::display(&target.path), &[])?;
        let row = |f: &crate::model::ScanFile| entry(&f.relpath, obj! {"path" => "", "sha256" => &f.sha256, "size" => f.size});
        return Ok(tree.files.iter().map(row).collect());
    }
    if target.kind == Kind::Agent {
        let (_, sources, _) = discover(&target.path)?;
        return Ok(sources.into_iter().map(|item| entry(&item.str_at("path").to_string(), item)).collect());
    }
    let mut paths = vec![target.path.clone()];
    paths.extend(target.policy.clone());
    if let Some(trace) = &target.trace {
        paths.push(trace.clone());
        let probes = load_manifest(&py::display(&target.path))?;
        paths.extend(probes.iter().map(|probe| target.base().join(probe.str_at("file"))));
    }
    paths.iter().filter(|path| path.is_file()).map(|path| file_entry(workspace, path)).collect()
}

/// The accepted-risk policy decides results too, so it is tracked like an input.
pub fn policy_source(workspace: &Workspace) -> py::Result<Option<Json>> {
    workspace.policy.as_ref().filter(|path| path.is_file()).map(|path| file_entry(workspace, path)).transpose()
}

/// Evidence lifetime, cut short when a risk accepted by policy expires earlier.
fn expiry(created: DateTime<Utc>, days: i64, targets: &[Json]) -> DateTime<Utc> {
    let limit = created + Duration::days(days);
    let accepted = targets.iter().flat_map(|target| target.list_at("suppressed_findings"));
    let last_days = accepted.filter_map(|finding| py::parse_date(finding.at("suppression").str_at("expires")));
    let ends = last_days.filter(|day| *day < limit.date_naive()).map(|day| day.and_time(NaiveTime::MIN).and_utc() + Duration::days(1));
    ends.fold(limit, |first, end| first.min(end))
}

// --- auditors ------------------------------------------------------------------------------

fn audit_firewall(target: &Target) -> py::Result<AuditResult> {
    let model = load_firewall(&py::display(&target.path), target.kind.id(), &target.vdom)?;
    let name = py::file_name(&py::display(&target.path));
    let mut outcomes = Vec::new();
    for (id, mut outcome) in analyze_firewall(&model)? {
        let evidence = outcome.checks.iter_mut().flat_map(|c| &mut c.evidence);
        evidence.chain(outcome.findings.iter_mut().map(|f| &mut f.evidence)).for_each(|e| e.path = name.clone());
        let mut by_rule: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
        for finding in &outcome.findings {
            by_rule.entry(&finding.rule_id).or_default().push(finding);
        }
        for (rule, hits) in by_rule {
            let status = worst_status(hits.iter().map(|hit| hit.result));
            let evidence = hits.iter().take(5).map(|hit| hit.evidence.clone()).collect();
            outcome.checks.push(Check::new(rule, &hits[0].title, status, format!("{} finding(s).", hits.len()), evidence, vec![rule.into()]));
        }
        outcomes.push((id.clone(), firewall_title(&id).to_string(), outcome));
    }
    let version = model.config.version.as_deref().filter(|v| !v.is_empty()).unwrap_or("unknown");
    Ok(AuditResult {
        outcomes,
        limitations: FIREWALL_LIMITATIONS.iter().map(|l| l.to_string()).collect(),
        details: obj! {"version" => version, "hostname" => model.config.hostname()},
    })
}

/// The part of a target result that an auditor fills in.
type Part = Vec<(&'static str, Json)>;

fn from_audit(mut result: AuditResult, policy: Option<&Policy>) -> Part {
    let (suppressed, mut warnings) = apply_policy(result.outcomes.iter_mut().map(|(_, _, outcome)| outcome), policy);
    warnings.extend(policy.iter().flat_map(|p| p.warnings.clone()));
    let controls: Vec<Json> = result
        .outcomes
        .iter()
        .map(|(id, title, outcome)| {
            obj! {
                "id" => id,
                "title" => title,
                "status" => outcome.status,
                "reason" => &outcome.reason,
                "checks" => outcome.checks.iter().map(Check::to_json).collect::<Vec<_>>(),
            }
        })
        .collect();
    let findings: Vec<Json> = result.outcomes.iter().flat_map(|(_, _, o)| &o.findings).map(Finding::to_json).collect();
    vec![
        ("controls", controls.into()),
        ("findings", findings.into()),
        ("suppressed_findings", suppressed.iter().map(Finding::to_json).collect::<Vec<_>>().into()),
        ("limitations", result.limitations.into()),
        ("details", result.details),
        ("warnings", warnings.into()),
    ]
}

fn from_scan(target: &Target, policy: Option<&Path>) -> py::Result<Part> {
    let policy = policy.map(py::display);
    let options = ScanOptions { policy: policy.as_deref(), ..ScanOptions::default() };
    let report = run_scan(&py::display(&target.path), &target.profile, &options)?;
    let scan = report.at("scan");
    let mut details = obj! {};
    for key in ["profile", "files_scanned", "files_skipped"] {
        details.set(key, scan.at(key));
    }
    let mut part: Part = ["controls", "findings", "suppressed_findings", "limitations"].map(|key| (key, report.at(key).clone())).into();
    part.push(("details", details));
    part.push(("warnings", scan.at("warnings").clone()));
    Ok(part)
}

fn assess(workspace: &Workspace, target: &Target, policy: Option<&Policy>, result: &mut Json) -> py::Result<()> {
    result.set("sources", collect_sources(workspace, target)?);
    let path = py::display(&target.path);
    let other = |path: &Option<std::path::PathBuf>| path.as_ref().map(py::display).unwrap_or_default();
    let audit = match target.kind {
        Kind::Application => {
            for (key, value) in from_scan(target, workspace.policy.as_deref())? {
                result.set(key, value);
            }
            return Ok(());
        }
        Kind::Firewall(_) => audit_firewall(target)?,
        Kind::Wazuh => audit_wazuh(&path)?,
        Kind::Agent => audit_agent(&path)?,
        Kind::AgentTrace => audit_trace(&path, &other(&target.policy))?,
        Kind::AgentProbe => audit_probes(&path, &other(&target.trace))?,
    };
    for (key, value) in from_audit(audit, policy) {
        result.set(key, value);
    }
    Ok(())
}

fn assess_target(workspace: &Workspace, target: &Target, policy: Option<&Policy>) -> Json {
    let none: Vec<Json> = Vec::new();
    let mut result = obj! {
        "id" => &target.id,
        "kind" => target.kind.id(),
        "path" => workspace.relative(&target.path),
        "base" => workspace.relative(target.base()),
        "description" => &target.description,
        "error" => Json::Null,
        "controls" => &none,
        "findings" => &none,
        "suppressed_findings" => &none,
        "limitations" => &none,
        "details" => obj! {},
        "warnings" => &none,
        "sources" => &none,
    };
    if let Err(error) = assess(workspace, target, policy, &mut result) {
        // One unreadable input must not hide the results of the others. The target stays
        // UNVERIFIED and the message is part of the record.
        result.set("error", error.0.replace(&py::display(&workspace.root), "."));
        result.set("status", Status::Unverified);
        return result;
    }
    if let Some(Json::List(findings)) = result.get_mut("findings") {
        findings.sort_by_cached_key(|f| {
            let evidence = f.at("evidence");
            (evidence.str_at("path").to_string(), evidence.int_at("line"), f.str_at("rule_id").to_string())
        });
    }
    let status = worst_of(result.list_at("controls"));
    result.set("status", status);
    result
}

fn worst_of(items: &[Json]) -> Status {
    worst_status(items.iter().map(|item| Status::parse(item.str_at("status")).unwrap_or(Status::Unverified)))
}

// --- record --------------------------------------------------------------------------------

pub fn run_assessment(workspace: &Workspace, profile: Option<&str>) -> py::Result<Json> {
    let now = Utc::now();
    let created = now.with_nanosecond(0).unwrap_or(now);
    let selected = workspace.select(profile)?;
    let policy = workspace.policy.as_ref().map(|path| load_policy_on(&py::display(path), created.date_naive())).transpose()?;
    let targets: Vec<Json> = selected.into_iter().map(|target| assess_target(workspace, target, policy.as_ref())).collect();
    let findings: Vec<&Json> = targets.iter().flat_map(|target| target.list_at("findings")).collect();
    let controls: Vec<&Json> = targets.iter().flat_map(|target| target.list_at("controls")).collect();
    let count = |items: &[&Json], key: &str, status: Status| items.iter().filter(|i| i.str_at(key) == status.value()).count();
    let mut severities = obj! {};
    for finding in findings.iter().filter(|f| f.str_at("result") == Status::Fail.value()) {
        let severity = finding.str_at("severity");
        severities.set(severity, severities.int_at(severity) + 1);
    }
    let mut statuses = obj! {};
    for status in Status::ALL {
        statuses.set(status.value(), count(&controls, "status", status));
    }
    let mut record = obj! {
        "schema_version" => ASSESSMENT_SCHEMA,
        "id" => format!("SFA-{}-{}", created.format("%Y%m%dT%H%M%SZ"), py::hex(&py::random::<4>()?)),
        "created_at" => py::iso(created),
        "expires_at" => py::iso(expiry(created, workspace.evidence_ttl_days, &targets)),
        "tool" => obj! {"name" => "secureflow", "version" => VERSION},
        "workspace" => obj! {"name" => &workspace.name, "owner" => &workspace.owner, "scope" => &workspace.scope},
        "profile" => profile,
        "policy" => policy_source(workspace)?,
        "method" => METHOD,
        "summary" => obj! {
            "overall_status" => worst_of(&targets),
            "status_counts" => statuses,
            "severity_counts" => severities,
            "finding_count" => count(&findings, "result", Status::Fail),
            "review_count" => count(&findings, "result", Status::Unverified),
            "suppressed_count" => targets.iter().map(|target| target.list_at("suppressed_findings").len()).sum::<usize>(),
            "error_count" => targets.iter().filter(|target| target.at("error").truthy()).count(),
        },
        "targets" => &targets,
    };
    // Identical inputs and tool version give the same value, whatever the time of the run.
    let stable = obj! {"tool" => record.at("tool"), "workspace" => record.at("workspace"), "profile" => profile, "targets" => targets};
    record.set("result_sha256", py::sha256(stable.canonical()));
    Ok(record)
}
