//! Human-readable and tool-readable exports of an assessment record.

use super::workspace::kind_label;
use crate::fail;
use crate::json::Json;
use crate::obj;
use crate::py;
use crate::re;
use crate::url::quote;
use crate::wazuh::export::build_events;
use std::collections::BTreeMap;

/// Severity, its SARIF score and its SARIF level, from most to least severe.
const SEVERITIES: &[(&str, &str, &str)] = &[
    ("critical", "9.5", "error"),
    ("high", "8.0", "error"),
    ("medium", "5.5", "warning"),
    ("low", "3.0", "note"),
    ("info", "0.5", "note"),
];

pub fn severity_rank(severity: &str) -> usize {
    SEVERITIES.iter().position(|s| s.0 == severity).unwrap_or(SEVERITIES.len())
}
fn severity(finding: &Json) -> &'static (&'static str, &'static str, &'static str) {
    &SEVERITIES[severity_rank(finding.str_at("severity")).min(SEVERITIES.len() - 1)]
}

fn failed(finding: &Json) -> bool {
    finding.str_at("result") == "FAIL"
}

fn ordered(target: &Json) -> Vec<&Json> {
    let mut findings: Vec<&Json> = target.list_at("findings").iter().collect();
    findings.sort_by_key(|f| (!failed(f), severity_rank(f.str_at("severity"))));
    findings
}

fn references(finding: &Json) -> String {
    ["cwe", "asvs", "owasp"].iter().flat_map(|key| finding.at(key).strings()).collect::<Vec<_>>().join(", ")
}

fn accepted(record: &Json) -> Vec<(&str, &Json)> {
    let of = |target: &'_ Json| target.list_at("suppressed_findings").len();
    let targets = record.list_at("targets").iter().filter(|target| of(target) > 0);
    targets.flat_map(|target| target.list_at("suppressed_findings").iter().map(|f| (target.str_at("id"), f))).collect()
}

fn limitations(record: &Json) -> Vec<&str> {
    let mut seen: Vec<&str> = Vec::new();
    for text in record.list_at("targets").iter().flat_map(|t| t.list_at("limitations")).filter_map(Json::as_str) {
        if !seen.contains(&text) {
            seen.push(text);
        }
    }
    seen
}

fn source_count(record: &Json) -> usize {
    record.list_at("targets").iter().map(|target| target.list_at("sources").len()).sum()
}

fn or<'a>(text: &'a str, default: &'a str) -> &'a str {
    if text.is_empty() { default } else { text }
}

// --- Markdown ------------------------------------------------------------------------------

fn md(value: &str) -> String {
    let mut out = String::new();
    for c in py::squeeze(value).chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '\\' | '`' | '*' | '_' | '|' | '[' | ']' => out.extend(['\\', c]),
            _ => out.push(c),
        }
    }
    out
}

fn fence(text: &str) -> [String; 3] {
    let longest = text.split(|c| c != '`').map(str::len).max().unwrap_or(0).max(2);
    let fence = "`".repeat(longest + 1);
    [format!("{}text", fence), text.into(), fence]
}

fn render_markdown(record: &Json) -> String {
    let (summary, workspace) = (record.at("summary"), record.at("workspace"));
    let targets = record.list_at("targets");
    let mut out: Vec<String> = vec![
        format!("# Security assessment: {}", md(workspace.str_at("name"))),
        String::new(),
        format!("**Final status: {}**", summary.str_at("overall_status")),
        String::new(),
        "| Field | Value |".into(),
        "| --- | --- |".into(),
        format!("| Assessment | {} |", record.str_at("id")),
        format!("| Date | {} |", record.str_at("created_at")),
        format!("| Evidence valid until | {} |", record.str_at("expires_at")),
        format!("| Owner | {} |", md(or(workspace.str_at("owner"), "Not stated"))),
        format!("| Scope | {} |", md(or(workspace.str_at("scope"), "The targets listed below"))),
        format!("| Failed findings | {} |", summary.int_at("finding_count")),
        format!("| Items to review | {} |", summary.int_at("review_count")),
        format!("| Accepted by policy | {} |", summary.int_at("suppressed_count")),
        format!("| Tool | {} {} |", record.at("tool").str_at("name"), record.at("tool").str_at("version")),
        String::new(),
        "## Method".into(),
        String::new(),
        record.str_at("method").into(),
        String::new(),
        "## Results by control".into(),
        String::new(),
        "| Target | Control | Status | Reason |".into(),
        "| --- | --- | --- | --- |".into(),
    ];
    for target in targets {
        let id = md(target.str_at("id"));
        if target.at("error").truthy() {
            out.push(format!("| {} | Not evaluated | {} | {} |", id, target.str_at("status"), md(target.str_at("error"))));
        }
        for control in target.list_at("controls") {
            let (title, reason) = (md(control.str_at("title")), md(control.str_at("reason")));
            out.push(format!("| {} | {} | {} | {} |", id, title, control.str_at("status"), reason));
        }
    }
    out.extend(["", "## Findings", ""].map(String::from));
    if targets.iter().all(|target| target.list_at("findings").is_empty()) {
        out.extend(["No findings.", ""].map(String::from));
    }
    for target in targets {
        for finding in ordered(target) {
            let evidence = finding.at("evidence");
            out.extend([
                format!("### {}: {}", finding.str_at("rule_id"), md(finding.str_at("title"))),
                String::new(),
                format!("- Result: {}, severity {}", finding.str_at("result"), finding.str_at("severity")),
                format!("- Target: {}, control {}", md(target.str_at("id")), md(finding.str_at("control"))),
                format!("- Location: {} line {}", md(evidence.str_at("path")), evidence.at("line").pystr()),
                format!("- Finding: {}", md(finding.str_at("message"))),
                format!("- Remediation: {}", md(finding.str_at("remediation"))),
            ]);
            let references = references(finding);
            if !references.is_empty() {
                out.push(format!("- References: {}", md(&references)));
            }
            out.push(String::new());
            out.extend(fence(evidence.str_at("snippet")));
            out.push(String::new());
        }
    }
    let accepted = accepted(record);
    if !accepted.is_empty() {
        out.extend(["## Accepted by policy", "", "| Finding | Target | Reason | Until |", "| --- | --- | --- | --- |"].map(String::from));
        for (name, finding) in accepted {
            let rule = finding.at("suppression");
            let cells = [finding.str_at("rule_id").to_string(), md(name), md(rule.str_at("reason")), md(rule.str_at("expires"))];
            out.push(format!("| {} |", cells.join(" | ")));
        }
        out.push(String::new());
    }
    out.extend(["## Limitations", ""].map(String::from));
    out.extend(limitations(record).into_iter().map(|text| format!("- {}", md(text))));
    out.extend([
        String::new(),
        "## Integrity".into(),
        String::new(),
        format!("- Result SHA-256: `{}`", record.str_at("result_sha256")),
        format!("- Hashed inputs: {}", source_count(record)),
        format!("- Check this record with `secureflow verify --id {}`.", record.str_at("id")),
        String::new(),
    ]);
    out.join("\n")
}

// --- HTML ----------------------------------------------------------------------------------

const CSS: &str = r#"
:root{--ink:#17212b;--muted:#566470;--line:#d5dce1;--fail:#a8201a;--unv:#8a5a00;--pass:#1d6b43;--na:#5b6770}
*{box-sizing:border-box}body{font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);max-width:62rem;margin:2.5rem auto;padding:0 1.25rem}
h1{font-size:1.7rem;margin:0 0 .3rem}h2{font-size:1.2rem;margin:2.4rem 0 .7rem;border-bottom:1px solid var(--line);padding-bottom:.35rem}h3{font-size:1rem;margin:0}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.45rem .7rem .45rem 0;border-bottom:1px solid var(--line);vertical-align:top}th{font-weight:600}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1.2rem;margin:.6rem 0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.s{font-weight:650;white-space:nowrap}.FAIL{color:var(--fail)}.UNVERIFIED{color:var(--unv)}.PASS{color:var(--pass)}.NOT_APPLICABLE{color:var(--na)}
article{border:1px solid var(--line);border-radius:6px;padding:1rem 1.1rem;margin:0 0 .9rem;break-inside:avoid}
pre{background:#f3f5f7;padding:.7rem .8rem;border-radius:4px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:.85rem;margin:.6rem 0 0}
.lead{font-size:1.05rem;margin:.2rem 0 1rem}@media print{body{margin:0;max-width:none}}
"#;

fn h(value: &str) -> String {
    let text = value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    text.replace('"', "&quot;").replace('\'', "&#x27;")
}

fn status(value: &str) -> String {
    format!("<span class=\"s {}\">{}</span>", h(value), h(&value.replace('_', " ")))
}

/// A list of names and values. The values are HTML; empty ones are left out.
fn rows(pairs: &[(&str, String)]) -> String {
    let row = |(key, value): &(&str, String)| format!("<dt>{}</dt><dd>{}</dd>", h(key), value);
    format!("<dl>{}</dl>", pairs.iter().filter(|pair| !pair.1.is_empty()).map(row).collect::<String>())
}

fn cells(values: &[String]) -> String {
    format!("<tr>{}</tr>", values.iter().map(|value| format!("<td>{}</td>", value)).collect::<String>())
}

/// Self-contained page without scripts or external resources.
fn render_html(record: &Json) -> String {
    let (summary, workspace) = (record.at("summary"), record.at("workspace"));
    let targets = record.list_at("targets");
    let title = h(workspace.str_at("name"));
    let mut out = String::from("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    out += "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">";
    out += &format!("<title>Security assessment: {}</title><style>{}</style></head><body>", title, CSS);
    out += &format!("<h1>Security assessment: {}</h1>", title);
    out += &format!(
        "<p class=\"lead\">Final status: {}. {} failed finding(s), {} item(s) to review.</p>",
        status(summary.str_at("overall_status")),
        summary.int_at("finding_count"),
        summary.int_at("review_count")
    );
    out += &rows(&[
        ("Assessment", h(record.str_at("id"))),
        ("Date", h(record.str_at("created_at"))),
        ("Evidence valid until", h(record.str_at("expires_at"))),
        ("Owner", h(workspace.str_at("owner"))),
        ("Scope", h(or(workspace.str_at("scope"), "The targets listed below"))),
        ("Accepted by policy", summary.int_at("suppressed_count").to_string()),
        ("Tool", h(&format!("{} {}", record.at("tool").str_at("name"), record.at("tool").str_at("version")))),
    ]);
    out += &format!("<h2>Method</h2><p>{}</p>", h(record.str_at("method")));
    out += "<h2>Results by control</h2><table><thead><tr><th>Target</th><th>Control</th><th>Status</th><th>Reason</th></tr></thead><tbody>";
    for target in targets {
        let label = format!("{}<br><small>{}</small>", h(target.str_at("id")), h(kind_label(target.str_at("kind"))));
        if target.at("error").truthy() {
            out += &cells(&[label.clone(), "Not evaluated".into(), status(target.str_at("status")), h(target.str_at("error"))]);
        }
        for control in target.list_at("controls") {
            out += &cells(&[label.clone(), h(control.str_at("title")), status(control.str_at("status")), h(control.str_at("reason"))]);
        }
    }
    out += "</tbody></table><h2>Findings</h2>";
    if targets.iter().all(|target| target.list_at("findings").is_empty()) {
        out += "<p>No findings.</p>";
    }
    for target in targets {
        for finding in ordered(target) {
            let evidence = finding.at("evidence");
            let location = format!("{}: {} line {}", target.str_at("id"), evidence.str_at("path"), evidence.at("line").pystr());
            out += &format!("<article><h3>{}: {}</h3>", h(finding.str_at("rule_id")), h(finding.str_at("title")));
            out += &rows(&[
                ("Result", format!("{}, severity {}", status(finding.str_at("result")), h(finding.str_at("severity")))),
                ("Location", h(&location)),
                ("Finding", h(finding.str_at("message"))),
                ("Remediation", h(finding.str_at("remediation"))),
                ("References", h(&references(finding))),
            ]);
            out += &format!("<pre>{}</pre></article>", h(evidence.str_at("snippet")));
        }
    }
    let accepted = accepted(record);
    if !accepted.is_empty() {
        out += "<h2>Accepted by policy</h2><table><thead><tr><th>Finding</th><th>Target</th><th>Reason</th><th>Until</th></tr></thead><tbody>";
        for (name, finding) in accepted {
            let rule = finding.at("suppression");
            out += &cells(&[finding.str_at("rule_id"), name, rule.str_at("reason"), rule.str_at("expires")].map(h));
        }
        out += "</tbody></table>";
    }
    let items: String = limitations(record).into_iter().map(|text| format!("<li>{}</li>", h(text))).collect();
    out += &format!("<h2>Limitations</h2><ul>{}</ul><h2>Integrity</h2>", items);
    out += &rows(&[
        ("Result SHA-256", format!("<code>{}</code>", h(record.str_at("result_sha256")))),
        ("Hashed inputs", source_count(record).to_string()),
        ("Verify", format!("<code>secureflow verify --id {}</code>", h(record.str_at("id")))),
    ]);
    out + "</body></html>\n"
}

// --- SARIF ---------------------------------------------------------------------------------

fn uri(base: &str, path: &str) -> String {
    let joined = if path.starts_with('/') { path.to_string() } else { format!("{}/{}", base, path) };
    let parts: Vec<&str> = joined.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
    let text = format!("{}{}", if joined.starts_with('/') { "/" } else { "" }, parts.join("/"));
    if re!(r"^[A-Za-z]:/").is_match(&text) {
        return format!("file:///{}", quote(&text, "/:"));
    }
    format!("{}{}", if text.starts_with('/') { "file://" } else { "" }, quote(or(&text, "."), "/"))
}

fn sarif_result(target: &Json, finding: &Json) -> Json {
    let (evidence, fails) = (finding.at("evidence"), failed(finding));
    let message = format!("{}{}", if fails { "" } else { "Needs review: " }, finding.str_at("message"));
    let place = obj! {
        "artifactLocation" => obj! {"uri" => uri(target.str_at("base"), evidence.str_at("path"))},
        "region" => obj! {"startLine" => evidence.at("line"), "startColumn" => evidence.int_at("column").max(1)},
    };
    let mut result = obj! {
        "ruleId" => finding.at("rule_id"),
        "level" => if fails { severity(finding).2 } else { "note" },
        "message" => obj! {"text" => message},
        "locations" => vec![obj! {"physicalLocation" => place}],
        "partialFingerprints" => obj! {"primaryLocationLineHash" => format!("{}:1", py::head(evidence.str_at("snippet_sha256"), 16))},
        "properties" => obj! {"target" => target.at("id"), "control" => finding.at("control"), "status" => finding.at("result")},
    };
    if let Some(suppression) = finding.get("suppression").filter(|s| !s.is_null()) {
        result.set("suppressions", vec![obj! {"kind" => "external", "justification" => suppression.str_at("reason")}]);
    }
    result
}

fn render_sarif(record: &Json) -> Json {
    let mut rules: BTreeMap<&str, Json> = BTreeMap::new();
    let mut results = Vec::new();
    for target in record.list_at("targets") {
        for finding in target.list_at("findings").iter().chain(target.list_at("suppressed_findings")) {
            let (_, score, level) = severity(finding);
            let tags = [vec!["security".to_string()], finding.at("cwe").strings()].concat();
            rules.entry(finding.str_at("rule_id")).or_insert_with(|| {
                obj! {
                    "id" => finding.at("rule_id"),
                    "shortDescription" => obj! {"text" => finding.at("title")},
                    "fullDescription" => obj! {"text" => finding.at("message")},
                    "help" => obj! {"text" => finding.at("remediation")},
                    "defaultConfiguration" => obj! {"level" => *level},
                    "properties" => obj! {"tags" => tags, "security-severity" => *score},
                }
            });
            results.push(sarif_result(target, finding));
        }
    }
    let driver = obj! {
        "name" => "SecureFlow",
        "version" => record.at("tool").at("version"),
        "informationUri" => "https://github.com/edu-lvc/SecureFlow",
        "rules" => rules.into_values().collect::<Vec<_>>(),
    };
    let run = obj! {
        "tool" => obj! {"driver" => driver},
        "automationDetails" => obj! {"id" => format!("secureflow/{}", record.str_at("id"))},
        "results" => results,
    };
    obj! {"$schema" => "https://json.schemastore.org/sarif-2.1.0.json", "version" => "2.1.0", "runs" => vec![run]}
}

/// Formats with their content type and file suffix, sorted by name.
pub const FORMATS: &[(&str, &str, &str)] = &[
    ("html", "text/html; charset=utf-8", "html"),
    ("json", "application/json", "json"),
    ("markdown", "text/markdown; charset=utf-8", "md"),
    ("sarif", "application/json", "sarif"),
    ("wazuh", "application/x-ndjson", "ndjson"),
];

pub fn export_record(record: &Json, format: &str) -> py::Result<String> {
    Ok(match format {
        "html" => render_html(record),
        "markdown" => render_markdown(record),
        "sarif" => render_sarif(record).pretty() + "\n",
        "wazuh" => build_events(record).iter().map(|event| event.inline() + "\n").collect(),
        "json" => record.pretty() + "\n",
        _ => fail!("Unknown export format: {}", format),
    })
}
