//! Rule packs. They are compiled into the program; the Python tests validate their schema.

use crate::assets;
use crate::fail;
use crate::json::{parse, Json};
use crate::obj;
use crate::py;
use crate::re::Re;
use std::collections::{BTreeMap, HashMap};

pub const PROFILES: [(&str, &[&str]); 2] = [("base", &["base"]), ("csharp-aspnetcore", &["base", "csharp-aspnetcore"])];

#[derive(Clone)]
pub struct Control {
    pub id: String,
    pub title: String,
    pub analyzers: Vec<String>,
}

pub struct Rule {
    pub id: String,
    pub control: String,
    pub title: String,
    pub kind: String,
    /// `finding` reports a failure, `review` something to look at.
    pub mode: String,
    pub severity: String,
    pub confidence: String,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pattern: Json,
    allow_pattern: Json,
    flags: String,
    pub message: String,
    pub remediation: String,
    pub cwe: Vec<String>,
    pub asvs: Vec<String>,
    pub owasp: Vec<String>,
    pub min_matches: usize,
    pub mitre_attack: Vec<String>,
    pub telemetry_sources: Vec<String>,
    pub regex: Option<Re>,
    pub allow_regex: Option<Re>,
}

impl Rule {
    pub fn to_json(&self) -> Json {
        obj! {
            "id" => &self.id,
            "control" => &self.control,
            "title" => &self.title,
            "kind" => &self.kind,
            "mode" => &self.mode,
            "severity" => &self.severity,
            "confidence" => &self.confidence,
            "include" => &self.include,
            "exclude" => &self.exclude,
            "pattern" => &self.pattern,
            "allow_pattern" => &self.allow_pattern,
            "flags" => &self.flags,
            "message" => &self.message,
            "remediation" => &self.remediation,
            "cwe" => &self.cwe,
            "asvs" => &self.asvs,
            "owasp" => &self.owasp,
            "min_matches" => self.min_matches,
            "mitre_attack" => &self.mitre_attack,
            "telemetry_sources" => &self.telemetry_sources,
        }
    }
}

pub type Rules<'a> = HashMap<&'a str, &'a Rule>;

pub struct Profile {
    pub name: String,
    pub packs: Vec<String>,
    /// Sorted by identifier.
    pub controls: BTreeMap<String, Control>,
    pub rules: Vec<Rule>,
}

impl Profile {
    pub fn rules_by_id(&self) -> Rules<'_> {
        self.rules.iter().map(|r| (r.id.as_str(), r)).collect()
    }
}

fn parse_rule(data: &Json) -> py::Result<Rule> {
    let id = data.str_at("id").to_string();
    let or = |key: &str, default: &str| data.at(key).as_str().unwrap_or(default).to_string();
    let flags = or("flags", "");
    let compile = |key: &str| -> py::Result<Option<Re>> {
        let pattern = data.str_at(key);
        if pattern.is_empty() {
            return Ok(None);
        }
        let prefix = if flags.is_empty() { String::new() } else { format!("(?{})", flags) };
        Re::new(&format!("{}{}", prefix, pattern)).map(Some).map_err(|e| format!("rule {} has an invalid regex: {}", id, e).into())
    };
    let title = py::strip(data.str_at("title"));
    Ok(Rule {
        control: or("control", ""),
        title: if title.is_empty() { id.clone() } else { title.into() },
        kind: or("kind", "regex"),
        mode: or("mode", "finding"),
        severity: or("severity", ""),
        confidence: or("confidence", ""),
        include: data.at("include").strings(),
        exclude: data.at("exclude").strings(),
        pattern: data.at("pattern").clone(),
        allow_pattern: data.at("allow_pattern").clone(),
        regex: compile("pattern")?,
        allow_regex: compile("allow_pattern")?,
        message: or("message", ""),
        remediation: or("remediation", ""),
        cwe: data.at("cwe").strings(),
        asvs: data.at("asvs").strings(),
        owasp: data.at("owasp").strings(),
        min_matches: data.at("min_matches").as_int().unwrap_or(1).max(1) as usize,
        mitre_attack: data.at("mitre_attack").strings(),
        telemetry_sources: data.at("telemetry_sources").strings(),
        flags,
        id,
    })
}

pub fn load_profile(name: &str) -> py::Result<Profile> {
    let Some((_, packs)) = PROFILES.iter().find(|(n, _)| *n == name) else {
        fail!("unknown profile {}; available: {}", py::repr(name), PROFILES.map(|p| p.0).join(", "));
    };
    let mut controls: BTreeMap<String, Control> = BTreeMap::new();
    let mut rules: Vec<Rule> = Vec::new();
    for pack in *packs {
        let text = if *pack == "base" { assets::RULEPACK_BASE } else { assets::RULEPACK_CSHARP };
        let data = parse(text).map_err(|e| format!("cannot read rule pack {}: {}", pack, e))?;
        for entry in data.list_at("controls") {
            let id = entry.str_at("id").to_string();
            let known = controls.get(&id);
            let control = Control {
                title: entry.at("title").as_str().map(String::from).or(known.map(|k| k.title.clone())).unwrap_or(id.clone()),
                analyzers: match entry.get("analyzers") {
                    Some(list) => list.strings(),
                    None => known.map(|k| k.analyzers.clone()).unwrap_or_default(),
                },
                id: id.clone(),
            };
            controls.insert(id, control);
        }
        for entry in data.list_at("rules") {
            let rule = parse_rule(entry)?;
            if !controls.contains_key(&rule.control) || rules.iter().any(|r| r.id == rule.id) {
                fail!("rule {} is repeated or has an unknown control", rule.id);
            }
            rules.push(rule);
        }
    }
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Profile { name: name.into(), packs: packs.iter().map(|p| p.to_string()).collect(), controls, rules })
}
