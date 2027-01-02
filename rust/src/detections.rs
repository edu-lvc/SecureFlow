//! Detection coverage and Sigma rule generation.
//!
//! The generated rules are experimental stubs: the detection block must be replaced with
//! real event logic before deployment.

use crate::json::{parse, Json, Style};
use crate::obj;
use std::collections::BTreeSet;
use std::sync::OnceLock;

fn mapping() -> &'static Json {
    static DATA: OnceLock<Json> = OnceLock::new();
    DATA.get_or_init(|| parse(crate::assets::MITRE).expect("valid built-in mapping")).at("techniques")
}

/// Build the ledger. A control is covered only when one of its findings maps to a technique
/// and to a telemetry source, and a rule was generated for that pair.
pub fn build_coverage(findings: &[Json], control_ids: &[String]) -> Json {
    let mut covered: BTreeSet<String> = BTreeSet::new();
    let mut techniques: Vec<(String, Json, BTreeSet<String>)> = Vec::new();
    let mut rules = Vec::new();
    let mut missing = Vec::new();
    for finding in findings {
        let control = finding.str_at("control");
        let available = finding.at("telemetry_sources").strings();
        let mut paired = false;
        for id in finding.at("mitre_attack").strings() {
            let Some(technique) = mapping().get(&id).filter(|t| t.truthy()) else { continue };
            if !technique.at("applicable_controls").strings().iter().any(|c| c == control) {
                continue;
            }
            for source in technique.at("telemetry_sources").strings().into_iter().filter(|s| available.contains(s)) {
                paired = true;
                rules.push(generate_sigma(finding, &id, technique, &source));
                covered.insert(control.into());
                let position = techniques.iter().position(|(known, ..)| *known == id).unwrap_or_else(|| {
                    techniques.push((id.clone(), technique.clone(), BTreeSet::new()));
                    techniques.len() - 1
                });
                techniques[position].2.insert(source);
            }
        }
        if !paired && finding.at("mitre_attack").truthy() {
            missing.push(format!(
                "{} maps to MITRE but has no supported telemetry source for any technique.",
                finding.at("rule_id").as_str().unwrap_or("unknown")
            ));
        }
    }
    let uncovered: BTreeSet<&String> = control_ids.iter().filter(|c| !covered.contains(*c)).collect();
    let listed: Vec<Json> = techniques
        .into_iter()
        .map(|(id, technique, sources)| {
            obj! {
                "technique_id" => id,
                "name" => technique.str_at("name"),
                "tactics" => technique.at("tactics").strings(),
                "sources" => sources.into_iter().collect::<Vec<_>>(),
            }
        })
        .collect();
    obj! {
        "covered_controls" => covered.iter().cloned().collect::<Vec<_>>(),
        "uncovered_controls" => uncovered.into_iter().cloned().collect::<Vec<_>>(),
        "mitre_techniques" => listed,
        "sigma_rules_generated" => rules.len(),
        "sigma_rules" => rules,
        "missing_detection_justifications" => missing,
    }
}

fn logsource(source: &str) -> Json {
    match source {
        "web_server_logs" => obj! {"category" => "webserver"},
        "sysmon" | "wazuh" | "elastic" | "splunk" | "okta" => obj! {"product" => source},
        "windows_security" => obj! {"product" => "windows"},
        "sentinel" | "azure_ad" => obj! {"product" => "azure"},
        "network_ids" => obj! {"category" => "network_connection"},
        "endpoint_files" => obj! {"category" => "file_event"},
        _ => obj! {"category" => "application"},
    }
}

fn generate_sigma(finding: &Json, technique_id: &str, technique: &Json, source: &str) -> Json {
    let severity = finding.at("severity").as_str().unwrap_or("medium").to_lowercase();
    let level = if matches!(severity.as_str(), "critical" | "high" | "medium" | "low") { severity.as_str() } else { "medium" };
    let evidence = finding.at("evidence");
    let path = evidence.str_at("path");
    let line = evidence.get("line").cloned().unwrap_or(Json::Int(0));
    let (rule_id, control) = (finding.str_at("rule_id"), finding.str_at("control"));
    let title = finding.str_at("title");
    let message = finding.str_at("message");

    let mut tags = vec![format!("attack.{}", technique_id)];
    for tactic in technique.at("tactics").strings() {
        let name: String = tactic.to_lowercase().chars().map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '_' }).collect();
        tags.push(format!("attack.{}", name));
    }
    let reference = if path.is_empty() {
        format!("evidence: {}", evidence.str_at("snippet"))
    } else {
        format!("file://{}#{}", path, line.pystr())
    };
    obj! {
        "title" => format!("SecureFlow: {} [{}]", finding.at("title").as_str().unwrap_or("Finding"), technique_id),
        "id" => format!("secureflow-{}-{}-{}", finding.at("rule_id").as_str().unwrap_or("unknown"), technique_id, source),
        "status" => "experimental",
        "description" => if message.is_empty() { title } else { message },
        "logsource" => logsource(source),
        "detection" => obj! {
            "selection" => obj! {
                "secureflow_finding" => vec![obj! {
                    "rule_id" => rule_id,
                    "control" => control,
                    "evidence_path" => path,
                    "evidence_line" => &line,
                }],
            },
            "condition" => "selection",
        },
        "falsepositives" => vec!["Replace this placeholder with product-specific event logic."],
        "level" => level,
        "tags" => tags,
        "references" => vec![reference],
        "metadata" => obj! {
            "secureflow.rule_id" => rule_id,
            "secureflow.control" => control,
            "secureflow.fingerprint" => finding.str_at("fingerprint"),
            "secureflow.technique" => technique_id,
            "secureflow.source" => source,
            "secureflow.evidence.path" => path,
            "secureflow.evidence.line" => &line,
        },
    }
}

pub fn sigma_to_yaml(rule: &Json) -> String {
    yaml_value(rule, 0)
}

fn yaml_value(value: &Json, indent: usize) -> String {
    let prefix = "  ".repeat(indent);
    let block = |lead: String, item: &Json| {
        let rendered = yaml_value(item, indent + 1);
        let (first, rest) = rendered.split_once('\n').map_or((rendered.as_str(), None), |(a, b)| (a, Some(b)));
        format!("{}{}{}{}", lead, first.trim_start(), if rest.is_some() { "\n" } else { "" }, rest.unwrap_or(""))
    };
    match value {
        Json::Obj(items) if items.is_empty() => prefix + "{}",
        Json::List(items) if items.is_empty() => prefix + "[]",
        Json::Obj(items) => items.iter().map(|(k, v)| block(format!("{}{}: ", prefix, k), v)).collect::<Vec<_>>().join("\n"),
        Json::List(items) => items.iter().map(|v| block(format!("{}- ", prefix), v)).collect::<Vec<_>>().join("\n"),
        Json::Null => prefix + "null",
        Json::Bool(b) => format!("{}{}", prefix, b),
        Json::Str(s) => {
            let escaped = s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
            format!("{}\"{}\"", prefix, escaped)
        }
        number => format!("{}{}", prefix, number.pystr()),
    }
}

pub fn sigma_to_json(rule: &Json) -> String {
    rule.dump(&Style { indent: Some(2), sort: true, ascii: false, item: ",", key: ": " })
}
