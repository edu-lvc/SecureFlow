//! Export assessment results as Wazuh events, with rules that alert on them.
//!
//! Events are JSON lines for a `localfile` entry with `log_format` json. The rules use the
//! JSON decoder of Wazuh and dynamic fields. Snippets stay in SecureFlow; an event carries
//! the location of the evidence, not its content.

use crate::fail;
use crate::json::Json;
use crate::obj;
use crate::py;

pub fn build_events(record: &Json) -> Vec<Json> {
    let event = |kind: &str| {
        obj! {
            "event" => kind,
            "assessment_id" => record.at("id"),
            "workspace" => record.at("workspace").at("name"),
            "assessed_at" => record.at("created_at"),
        }
    };
    let mut events = Vec::new();
    for target in record.list_at("targets") {
        for finding in target.list_at("findings") {
            let mut item = event("finding");
            item.set("target", target.at("id"));
            item.set("kind", target.at("kind"));
            for key in ["rule_id", "control", "title", "severity", "result", "fingerprint"] {
                item.set(key, finding.at(key));
            }
            item.set("path", finding.at("evidence").str_at("path"));
            item.set("line", finding.at("evidence").int_at("line"));
            events.push(obj! {"secureflow" => item});
        }
    }
    let mut last = event("assessment");
    last.set("status", record.at("summary").at("overall_status"));
    last.set("finding_count", record.at("summary").at("finding_count"));
    events.push(obj! {"secureflow" => last});
    events
}

/// Render a rule file. Custom Wazuh rules conventionally use ids from 100000 to 120000.
pub fn render_rules(base: i64) -> py::Result<String> {
    if !(100000..=119990).contains(&base) {
        fail!("Wazuh rule base must be between 100000 and 119990");
    }
    let mut lines = vec![
        "<!-- SecureFlow assessment events. Load with a localfile entry that uses log_format json. -->".to_string(),
        "<group name=\"secureflow,security_assessment,\">".into(),
        format!("  <rule id=\"{}\" level=\"0\">", base),
        "    <decoded_as>json</decoded_as>".into(),
        "    <field name=\"secureflow.event\">^finding$|^assessment$</field>".into(),
        "    <description>SecureFlow event.</description>".into(),
        "  </rule>".into(),
    ];
    let mut rule = |offset: i64, level: i64, fields: &[(&str, &str)], description: &str| {
        lines.push(format!("  <rule id=\"{}\" level=\"{}\">", base + offset, level));
        lines.push(format!("    <if_sid>{}</if_sid>", base));
        lines.extend(fields.iter().map(|(name, pattern)| format!("    <field name=\"secureflow.{}\">{}</field>", name, pattern)));
        lines.push(format!("    <description>{}</description>", description));
        lines.push("  </rule>".into());
    };
    let place = "on $(secureflow.target): $(secureflow.title) [$(secureflow.rule_id)]";
    let levels = [("low", "^low$|^info$", 4), ("medium", "^medium$", 7), ("high", "^high$", 10), ("critical", "^critical$", 12)];
    for (index, (label, pattern, level)) in levels.into_iter().enumerate() {
        let fields = [("event", "^finding$"), ("result", "^FAIL$"), ("severity", pattern)];
        rule(index as i64 + 1, level, &fields, &format!("SecureFlow {} finding {}", label, place));
    }
    rule(5, 3, &[("event", "^finding$"), ("result", "^UNVERIFIED$")], &format!("SecureFlow item to review {}", place));
    let failed = "SecureFlow assessment of $(secureflow.workspace) failed with $(secureflow.finding_count) findings";
    rule(6, 8, &[("event", "^assessment$"), ("status", "^FAIL$")], failed);
    let finished = "SecureFlow assessment of $(secureflow.workspace) finished: $(secureflow.status)";
    rule(7, 3, &[("event", "^assessment$"), ("status", "^PASS$|^UNVERIFIED$|^NOT_APPLICABLE$")], finished);
    lines.push("</group>\n".into());
    Ok(lines.join("\n"))
}
