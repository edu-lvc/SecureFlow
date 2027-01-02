//! Report serialization, integrity hashing, Markdown rendering and verification.

use crate::json::{parse, Json};
use crate::py;
use crate::scanner::{inventory_sha256, scan_tree};
use crate::{FIREWALL_REPORT_SCHEMA, REPORT_SCHEMA};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

fn without_hash(report: &Json) -> Json {
    let mut clone = report.clone();
    if let Some(integrity) = clone.get_mut("integrity") {
        integrity.remove("report_sha256");
    }
    // Wall-clock times are not hashed, so equal sources give equal reports.
    let forget = |item: &mut Json| {
        item.remove("started_at");
        item.remove("finished_at");
    };
    if let Some(scan) = clone.get_mut("scan") {
        forget(scan);
    }
    if clone.at("schema_version").as_str() == Some(FIREWALL_REPORT_SCHEMA) {
        forget(&mut clone);
        if let Some(nested) = clone.get_mut("verification").and_then(|v| v.get_mut("report")) {
            forget(nested);
        }
    }
    clone
}

pub fn compute_report_sha256(report: &Json) -> String {
    py::sha256(without_hash(report).canonical())
}

pub fn finalize_report(mut report: Json) -> Json {
    if report.get("integrity").is_none() {
        report.set("integrity", Json::Obj(vec![]));
    }
    let hash_input = {
        let integrity = report.get_mut("integrity").unwrap();
        if integrity.get("algorithm").is_none() {
            integrity.set("algorithm", "sha256");
        }
        compute_report_sha256(&report)
    };
    report.get_mut("integrity").unwrap().set("report_sha256", hash_input);
    report
}

pub fn write_json(report: &Json, path: &str) -> py::Result<()> {
    py::make_parent(path)?;
    py::write_text(path, &(report.pretty() + "\n"))
}

pub fn write_markdown(report: &Json, path: &str) -> py::Result<()> {
    py::make_parent(path)?;
    py::write_text(path, &render_markdown(report))
}

/// `str(data.get(key, default))`
fn show(data: &Json, key: &str) -> String {
    data.get(key).map_or_else(String::new, Json::pystr)
}
fn count(data: &Json, key: &str) -> String {
    data.get(key).map_or_else(|| "0".into(), Json::pystr)
}

pub fn render_markdown(report: &Json) -> String {
    let (scan, summary) = (report.at("scan"), report.at("summary"));
    let mut lines: Vec<String> = Vec::new();
    macro_rules! line {
        () => { lines.push(String::new()) };
        ($($arg:tt)*) => { lines.push(format!($($arg)*)) };
    }
    line!("# SecureFlow Gate Report");
    line!();
    line!("**Overall status:** `{}`", summary.at("overall_status").as_str().unwrap_or("UNVERIFIED"));
    line!();
    line!("| Field | Value |");
    line!("| --- | --- |");
    line!("| Profile | `{}` |", show(scan, "profile"));
    line!("| Root | `{}` |", show(scan, "root"));
    line!("| Files scanned | {} |", count(scan, "files_scanned"));
    line!("| Files skipped | {} |", count(scan, "files_skipped"));
    line!("| Started | {} |", show(scan, "started_at"));
    line!("| Finished | {} |", show(scan, "finished_at"));
    line!();
    line!("> This report is the output of a static gate. PASS means the detected surface met the configured checks; it is not a proof that the application is secure.");
    line!();

    let title = |item: &Json| item.get("title").or(item.get("id")).map_or_else(String::new, Json::pystr);
    let controls = report.list_at("controls");
    line!("## Controls");
    line!();
    line!("| Control | Status | Reason |");
    line!("| --- | --- | --- |");
    for control in controls {
        line!("| {} | `{}` | {} |", title(control), show(control, "status"), show(control, "reason"));
    }
    line!();
    for control in controls {
        let checks = control.list_at("checks");
        if checks.is_empty() {
            continue;
        }
        line!("### {} checks", title(control));
        line!();
        line!("| Check | Status | Detail |");
        line!("| --- | --- | --- |");
        for check in checks {
            line!("| {} | `{}` | {} |", title(check), show(check, "status"), show(check, "detail"));
        }
        line!();
    }

    let findings = report.list_at("findings");
    line!("## Findings and unresolved checks");
    line!();
    if findings.is_empty() {
        line!("No active findings or unresolved checks were recorded.");
        line!();
    }
    for finding in findings {
        let evidence = finding.at("evidence");
        line!("### {} — {}", show(finding, "rule_id"), show(finding, "title"));
        line!();
        line!("- Result: `{}`", show(finding, "result"));
        line!("- Control: `{}`", show(finding, "control"));
        line!("- Severity: `{}` / confidence `{}`", show(finding, "severity"), show(finding, "confidence"));
        line!("- Location: `{}:{}:{}`", show(evidence, "path"), show(evidence, "line"), show(evidence, "column"));
        line!("- Message: {}", show(finding, "message"));
        line!("- Remediation: {}", show(finding, "remediation"));
        for (label, key) in [("CWE", "cwe"), ("ASVS", "asvs"), ("OWASP", "owasp")] {
            if finding.at(key).truthy() {
                line!("- {}: {}", label, finding.at(key).strings().join(", "));
            }
        }
        if evidence.at("snippet").truthy() {
            line!();
            line!("```text");
            line!("{}", show(evidence, "snippet"));
            line!("```");
        }
        line!();
    }

    let suppressed = report.list_at("suppressed_findings");
    if !suppressed.is_empty() {
        line!("## Policy-suppressed findings");
        line!();
        line!("Suppressed findings remain visible. They do not affect control status while the suppression is valid.");
        line!();
        for finding in suppressed {
            let (evidence, suppression) = (finding.at("evidence"), finding.at("suppression"));
            line!(
                "- `{}` at `{}:{}` until `{}`: {}",
                show(finding, "rule_id"),
                show(evidence, "path"),
                show(evidence, "line"),
                show(suppression, "expires"),
                show(suppression, "reason")
            );
        }
        line!();
    }

    let claims = report.at("claims_audit");
    if claims.truthy() {
        line!("## Claims audit");
        line!();
        line!("Claims are untrusted annotations. They never change a gate status.");
        line!();
        let counts = claims.at("summary");
        line!(
            "Accepted: {} · Rejected: {} · Contradictions: {} · Unverified: {}",
            count(counts, "accepted"),
            count(counts, "rejected"),
            count(counts, "contradictions"),
            count(counts, "unverified")
        );
        line!();
        for claim in claims.list_at("claims") {
            line!(
                "- `{}`: claimed `{}`, gate `{}`, verdict `{}`. {}",
                show(claim, "control"),
                show(claim, "claimed_status"),
                show(claim, "gate_status"),
                show(claim, "verdict"),
                show(claim, "reason")
            );
        }
        line!();
    }

    let adapters = report.at("adapters");
    if adapters.truthy() {
        line!("## Adapters");
        line!();
        let build = adapters.at("dotnet_build");
        if build.at("enabled").truthy() {
            line!("- `dotnet build`: `{}` (exit {})", show(build, "status"), show(build, "exit_code"));
        } else if build.truthy() {
            line!("- `dotnet build`: not requested");
        }
        line!();
    }

    let limitations = report.list_at("limitations");
    if !limitations.is_empty() {
        line!("## Limitations");
        line!();
        for limitation in limitations {
            line!("- {}", limitation.pystr());
        }
        line!();
    }

    let integrity = report.at("integrity");
    line!("## Integrity");
    line!();
    line!("- Algorithm: `{}`", integrity.at("algorithm").as_str().unwrap_or("sha256"));
    line!("- Inventory SHA-256: `{}`", show(integrity, "inventory_sha256"));
    line!("- Report SHA-256: `{}`", show(integrity, "report_sha256"));
    line!("- Files bound to this report: {}", integrity.list_at("files").len());
    line!();
    lines.join("\n")
}

/// Resolve a report-relative path without allowing escape from the scan root.
fn safe_target(root: &Path, relpath: &Json) -> Option<PathBuf> {
    let relpath = relpath.as_str().filter(|p| !p.is_empty())?;
    let candidate = Path::new(relpath);
    if candidate.is_absolute() || candidate.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let target = py::resolve(root.join(candidate));
    target.starts_with(py::resolve(root)).then_some(target)
}

/// The problems found. An intact report has none.
pub fn verify_report(path: &str, root: Option<&str>) -> py::Result<Vec<String>> {
    if !Path::new(path).is_file() {
        return Ok(vec![format!("Report not found: {}", path)]);
    }
    let report = match parse(&py::read_text(path)?) {
        Ok(report) => report,
        Err(error) => return Ok(vec![format!("Report is not valid JSON: {}", error)]),
    };
    match report.at("schema_version").as_str() {
        Some(FIREWALL_REPORT_SCHEMA) => verify_firewall(&report, root),
        Some(REPORT_SCHEMA) => Ok(verify_scan(&report, path, root)),
        _ => Ok(vec![format!("Report schema_version must be {} or {}", REPORT_SCHEMA, FIREWALL_REPORT_SCHEMA)]),
    }
}

fn check_hash(report: &Json, errors: &mut Vec<String>) {
    let stored = report.at("integrity").at("report_sha256");
    if !stored.truthy() {
        errors.push("Report has no report_sha256".into());
    } else if stored.as_str() != Some(&compute_report_sha256(report)) {
        errors.push("Report SHA-256 does not match the report content".into());
    }
}

/// Verify a firewall report against the configuration file it was produced from.
fn verify_firewall(report: &Json, source: Option<&str>) -> py::Result<Vec<String>> {
    let mut errors = Vec::new();
    check_hash(report, &mut errors);
    let config = report.at("config");
    match source.or(config.at("path").as_str()).filter(|s| !s.is_empty()) {
        None => errors.push("Report has no configuration path".into()),
        Some(source) if !Path::new(source).is_file() => errors.push(format!("Configuration file is missing: {}", source)),
        Some(source) => {
            if config.at("sha256").as_str() != Some(&py::sha256(py::read_bytes(source)?)) {
                errors.push(format!("Configuration content changed: {}", source));
            }
        }
    }
    Ok(errors)
}

fn verify_scan(report: &Json, path: &str, root: Option<&str>) -> Vec<String> {
    let integrity = report.at("integrity");
    if report.get("integrity").is_some() && !integrity.is_obj() {
        return vec!["Report integrity section is missing".into()];
    }
    let mut errors = Vec::new();
    check_hash(report, &mut errors);
    let scan = report.at("scan");
    let Some(root_text) = root.or(scan.at("root").as_str()).filter(|r| !r.is_empty()) else {
        errors.push("Report has no scan root".into());
        return errors;
    };
    let root = Path::new(root_text);
    if !root.is_dir() {
        errors.push(format!("Scan root does not exist: {}", root_text));
        return errors;
    }
    if integrity.get("files").is_some_and(|f| f.as_list().is_none()) {
        errors.push("integrity.files is not a list".into());
    }
    let mut rows = Vec::new();
    let mut listed: BTreeSet<String> = BTreeSet::new();
    for item in integrity.list_at("files") {
        if !item.is_obj() {
            errors.push("integrity.files contains a non-object entry".into());
            continue;
        }
        let shown = show(item, "path");
        if !listed.insert(shown.clone()) {
            errors.push(format!("Duplicate file entry in report: {}", shown));
            continue;
        }
        let relpath = item.get("path").cloned().unwrap_or_else(|| "".into());
        rows.push(Json::List(vec![relpath.clone(), item.at("sha256").clone(), item.at("size").clone()]));
        let Some(target) = safe_target(root, &relpath) else {
            errors.push(format!("File path is not a safe relative path: {}", shown));
            continue;
        };
        if !target.is_file() {
            errors.push(format!("File is missing: {}", shown));
            continue;
        }
        let data = match py::read_bytes(&target) {
            Ok(data) => data,
            Err(error) => {
                errors.push(format!("File could not be read: {}", error));
                continue;
            }
        };
        if item.at("sha256").as_str() != Some(&py::sha256(&data)) {
            errors.push(format!("File content changed: {}", shown));
        }
        if item.at("size").as_int() != Some(data.len() as i64) {
            errors.push(format!("File size changed: {}", shown));
        }
    }
    if integrity.at("inventory_sha256").as_str() != Some(&inventory_sha256(rows)) {
        errors.push("Inventory SHA-256 does not match the listed files".into());
    }

    let mut excludes = scan.at("excludes").strings();
    excludes.extend(py::relative_to(path, root));
    let current: BTreeSet<String> = match scan_tree(root_text, &excludes) {
        Ok(tree) => tree.files.into_iter().map(|f| f.relpath).collect(),
        Err(error) => {
            errors.push(format!("Could not rescan root: {}", error));
            BTreeSet::new()
        }
    };
    for path in current.difference(&listed) {
        errors.push(format!("File was added after the report was produced: {}", path));
    }
    for path in listed.difference(&current).filter(|p| root.join(p).is_file()) {
        errors.push(format!("File is excluded from the current scan but bound to the report: {}", path));
    }
    errors
}
