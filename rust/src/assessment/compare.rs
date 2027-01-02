//! Compares two assessment records.

use crate::json::Json;
use crate::obj;
use std::collections::BTreeMap;

/// Target, rule, path and hash of the snippet. The line is left out on purpose: code that
/// only moved is not a new finding.
type Identity<'a> = (&'a str, &'a str, &'a str, &'a str);

fn group<'a>(targets: impl Iterator<Item = &'a Json>) -> BTreeMap<Identity<'a>, Vec<&'a Json>> {
    let mut groups: BTreeMap<Identity, Vec<&Json>> = BTreeMap::new();
    for target in targets {
        for finding in target.list_at("findings") {
            let evidence = finding.at("evidence");
            let key = (target.str_at("id"), finding.str_at("rule_id"), evidence.str_at("path"), evidence.str_at("snippet_sha256"));
            groups.entry(key).or_default().push(finding);
        }
    }
    groups
}

fn summary(target: &str, finding: &Json) -> Json {
    let mut result = obj! {"target" => target};
    for key in ["rule_id", "control", "title", "severity", "result", "message"] {
        result.set(key, finding.at(key));
    }
    for key in ["path", "line"] {
        result.set(key, finding.at("evidence").at(key));
    }
    result
}

pub fn compare_records(base: &Json, head: &Json) -> Json {
    let find = |record: &'_ Json, id: &str| record.list_at("targets").iter().position(|t| t.str_at("id") == id);
    // A target that was not evaluated in the newer record proves nothing about old findings.
    let comparable: Vec<&Json> = head.list_at("targets").iter().filter(|target| !target.at("error").truthy()).collect();
    let is_comparable = |target: &&Json| comparable.iter().any(|other| other.str_at("id") == target.str_at("id"));
    let old = base.list_at("targets");
    let mut not_evaluated: Vec<&str> = old.iter().filter(|target| !is_comparable(target)).map(|target| target.str_at("id")).collect();
    not_evaluated.sort_unstable();
    let before = group(old.iter().filter(is_comparable));
    let after = group(comparable.iter().copied());
    let mut keys: Vec<&Identity> = before.keys().chain(after.keys()).collect();
    keys.sort_unstable();
    keys.dedup();
    let (mut introduced, mut resolved, mut persisting) = (Vec::new(), Vec::new(), 0);
    for key in keys {
        let found = |groups: &'_ BTreeMap<Identity, Vec<&Json>>| groups.get(key).map(|items| items.iter().map(|f| summary(key.0, f)).collect::<Vec<_>>());
        let (was, now) = (found(&before).unwrap_or_default(), found(&after).unwrap_or_default());
        let shared = was.len().min(now.len());
        persisting += shared;
        introduced.extend(now.into_iter().skip(shared));
        resolved.extend(was.into_iter().skip(shared));
    }
    let mut changes = Vec::new();
    for target in &comparable {
        let id = target.str_at("id");
        let Some(position) = find(base, id) else { continue };
        for control in target.list_at("controls") {
            let previous = old[position].list_at("controls").iter().find(|c| c.at("id") == control.at("id"));
            if let Some(previous) = previous.filter(|c| c.at("status") != control.at("status")) {
                changes.push(obj! {
                    "target" => id,
                    "control" => control.at("id"),
                    "title" => control.at("title"),
                    "from" => previous.at("status"),
                    "to" => control.at("status"),
                });
            }
        }
    }
    let label = |record: &Json| {
        obj! {
            "id" => record.at("id"),
            "created_at" => record.at("created_at"),
            "overall_status" => record.at("summary").at("overall_status"),
        }
    };
    obj! {
        "base" => label(base),
        "head" => label(head),
        "introduced" => introduced,
        "resolved" => resolved,
        "persisting" => persisting,
        "control_changes" => changes,
        "not_evaluated" => not_evaluated,
    }
}
