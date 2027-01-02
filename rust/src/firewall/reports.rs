//! Report construction for firewall audits.

use super::config::Config;
use crate::json::Json;
use crate::model::{worst_status, Check, ControlOutcome, Finding, Status};
use crate::report::finalize_report;
use crate::{obj, py, FIREWALL_REPORT_SCHEMA, VERSION};

pub const LIMITATIONS: &[&str] = &[
    "Static analysis of a configuration file. The auditor does not connect to a live firewall or execute remote commands.",
    "pfSense, OPNsense and FortiGate (one VDOM per report) configurations are supported. Settings outside the documented checks are not read.",
    "Rules are followed in the documented evaluation order. Schedules, users, remote lists, geography objects and dynamic names cannot be evaluated and leave the affected answer open.",
    "Routing is inferred from interface networks. Static routes, policy routing, outbound NAT and 1:1 NAT are not evaluated.",
    "VPN cryptographic details are not parsed beyond phase-1 mode and OpenVPN topology.",
    "IPv6 firewall posture is inferred from interface and rule presence, not proven.",
    "Report hashes are tamper-evident but not cryptographically signed.",
];

/// What a report says besides the audit itself.
#[derive(Default)]
pub struct Operation {
    pub name: &'static str,
    pub proposed: Vec<Json>,
    pub applied: Vec<Json>,
    pub verification: Option<Json>,
}

pub fn build_report(config: &Config, outcomes: &[(String, ControlOutcome)], operation: Operation) -> Json {
    let started = py::now();
    let mut controls = Vec::new();
    for (id, outcome) in outcomes {
        controls.push(obj! {
            "id" => id,
            "title" => outcome.checks.first().map_or(id, |c| &c.title),
            "status" => outcome.status,
            "reason" => &outcome.reason,
            "checks" => outcome.checks.iter().map(Check::to_json).collect::<Vec<_>>(),
        });
    }
    let mut findings: Vec<&Finding> = outcomes.iter().flat_map(|(_, o)| &o.findings).collect();
    findings.sort_by(|a, b| {
        let key = |f: &'_ Finding| (f.evidence.line, f.evidence.column);
        a.evidence.path.cmp(&b.evidence.path).then(key(a).cmp(&key(b))).then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    let mut status_counts = Json::Obj(vec![]);
    for status in Status::ALL {
        status_counts.set(status.value(), outcomes.iter().filter(|(_, o)| o.status == status).count());
    }
    let mut severity_counts = Json::Obj(vec![]);
    for finding in &findings {
        let count = severity_counts.int_at(&finding.severity) + 1;
        severity_counts.set(&finding.severity, count);
    }
    let (path, sha256, size) = (py::resolved(&config.path), config.sha256(), config.data.len());
    let inventory = Json::List(vec![Json::List(vec![(&path).into(), (&sha256).into(), size.into()])]);
    finalize_report(obj! {
        "schema_version" => FIREWALL_REPORT_SCHEMA,
        "tool" => obj! {"name" => "secureflow-gate", "version" => VERSION},
        "device" => (obj! {
            "vendor" => config.vendor.id(),
            "version" => config.version.as_deref(),
            "hostname" => config.hostname(),
            "domain" => config.domain(),
            "vdom" => config.vdom(),
        }).without_empty("vdom"),
        "config" => obj! {"path" => &path, "sha256" => &sha256, "size" => size},
        "operation" => operation.name,
        "started_at" => started,
        "finished_at" => py::now(),
        "summary" => obj! {
            "overall_status" => worst_status(outcomes.iter().map(|(_, o)| o.status)),
            "status_counts" => status_counts,
            "finding_count" => findings.len(),
            "severity_counts" => severity_counts,
        },
        "controls" => controls,
        "findings" => findings.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
        "proposed_changes" => operation.proposed,
        "applied_changes" => operation.applied,
        "verification" => operation.verification,
        "limitations" => LIMITATIONS,
        "integrity" => obj! {
            "algorithm" => "sha256",
            "files" => vec![obj! {"path" => &path, "sha256" => &sha256, "size" => size}],
            "inventory_sha256" => py::sha256(inventory.canonical()),
        },
    })
}

pub fn write_markdown(report: &Json, path: &str) -> py::Result<()> {
    py::make_parent(path)?;
    py::write_text(path, &render_markdown(report))
}

pub fn render_markdown(report: &Json) -> String {
    let (summary, device, config) = (report.at("summary"), report.at("device"), report.at("config"));
    let mut lines: Vec<String> = Vec::new();
    macro_rules! line {
        () => { lines.push(String::new()) };
        ($($arg:tt)*) => { lines.push(format!($($arg)*)) };
    }
    line!("# SecureFlow Firewall Report");
    line!();
    line!("**Overall status:** `{}`", summary.str_at("overall_status"));
    line!();
    line!("| Field | Value |");
    line!("| --- | --- |");
    line!("| Vendor | `{}` |", device.str_at("vendor"));
    line!("| Version | `{}` |", device.at("version").as_str().filter(|v| !v.is_empty()).unwrap_or("unknown"));
    line!("| Hostname | `{}` |", device.str_at("hostname"));
    if !device.str_at("vdom").is_empty() {
        line!("| VDOM | `{}` |", device.str_at("vdom"));
    }
    line!("| Config | `{}` |", config.str_at("path"));
    line!("| Operation | `{}` |", report.str_at("operation"));
    line!("| Started | `{}` |", report.str_at("started_at"));
    line!("| Finished | `{}` |", report.str_at("finished_at"));
    line!();
    line!("> PASS means the inspected configuration met the configured checks. It is not a proof that the device is secure or that the running state matches the exported file.");
    line!();
    line!("## Controls");
    line!();
    line!("| Control | Status | Reason |");
    line!("| --- | --- | --- |");
    for control in report.list_at("controls") {
        line!("| {} | `{}` | {} |", control.str_at("title"), control.str_at("status"), control.str_at("reason"));
    }
    line!();
    line!("## Findings");
    line!();
    let findings = report.list_at("findings");
    if findings.is_empty() {
        line!("No active findings were recorded.");
        line!();
    }
    for finding in findings {
        let evidence = finding.at("evidence");
        line!("### {} — {}", finding.str_at("rule_id"), finding.str_at("title"));
        line!();
        line!("- Result: `{}`", finding.str_at("result"));
        line!("- Control: `{}`", finding.str_at("control"));
        line!("- Severity: `{}`", finding.str_at("severity"));
        line!("- Location: `{}:{}`", evidence.str_at("path"), evidence.int_at("line"));
        line!("- Message: {}", finding.str_at("message"));
        line!("- Remediation: {}", finding.str_at("remediation"));
        if !evidence.str_at("snippet").is_empty() {
            line!();
            line!("{}", if evidence.str_at("language") == "xml" { "```xml" } else { "```text" });
            line!("{}", evidence.str_at("snippet"));
            line!("```");
        }
        line!();
    }
    for (title, key) in [("Proposed", "proposed_changes"), ("Applied", "applied_changes")] {
        let changes = report.list_at(key);
        if !changes.is_empty() {
            line!("## {} changes", title);
            line!();
            for change in changes {
                line!("- **{}**: {}", change.str_at("action"), change.str_at("description"));
            }
            line!();
        }
    }
    let verification = report.at("verification");
    if verification.truthy() {
        line!("## Verification");
        line!();
        line!("- Status: `{}`", verification.str_at("status"));
        line!("- Reason: {}", verification.str_at("reason"));
        line!();
    }
    line!("## Limitations");
    line!();
    for limitation in report.at("limitations").strings() {
        line!("- {}", limitation);
    }
    line!();
    line!("## Integrity");
    line!();
    line!("- Algorithm: `{}`", report.at("integrity").str_at("algorithm"));
    line!("- Config SHA-256: `{}`", config.str_at("sha256"));
    line!("- Report SHA-256: `{}`", report.at("integrity").str_at("report_sha256"));
    line!();
    lines.join("\n")
}
