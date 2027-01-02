//! Scan orchestration and report construction for application source.

use crate::analyzers;
use crate::claims::{audit_claims, load_claims};
use crate::csharp::parse_csharp;
use crate::detections::build_coverage;
use crate::fail;
use crate::globs::matches_any;
use crate::json::Json;
use crate::model::{snippet_hash, worst_status, Check, ControlOutcome, Evidence, Finding, ScanFile, Status};
use crate::obj;
use crate::policy::{apply_policy, load_policy};
use crate::py;
use crate::redact::redact_snippet;
use crate::report::finalize_report;
use crate::rules::{load_profile, Control, Profile};
use crate::scanner::{inventory_rows, inventory_sha256, scan_tree};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LIMITATIONS: &[&str] = &[
    "Static analysis only. The gate does not execute target code, exploit findings, or prove the absence of vulnerabilities.",
    "The C# parser is intentionally small. Unusual syntax, generated code, and custom frameworks may not be recognized.",
    "Explicit [AllowAnonymous] mutating endpoints are treated as intentional exposure and are not reported as authorization failures.",
    "Object-level authorization and IDOR are not assessed beyond route or controller requirements.",
    "Secret detection is pattern based. Encoded, encrypted, split, or dynamically assembled secrets may be missed.",
    "Only the C# / ASP.NET Core profile is deeply implemented. Other ecosystems need additional rule packs and analyzers.",
    "Policy suppressions are explicit, reasoned, and time bounded, but they still hide an active finding from the gate status.",
    "Claims are validated against current file lines. A claim never changes a gate status.",
    "The optional dotnet build adapter compiles the project and may execute build targets. It is not a sandbox.",
];
const MATCH_LIMIT: usize = 500;
const BUILD_TIMEOUT: Duration = Duration::from_secs(180);

fn language(path: &str) -> &'static str {
    match Path::new(&path.to_lowercase()).extension().and_then(|e| e.to_str()) {
        Some("cs") => "csharp",
        Some("json") => "json",
        Some("xml") => "xml",
        Some("yml" | "yaml") => "yaml",
        Some("ps1") => "powershell",
        Some("sh") => "shell",
        Some("fs") => "fsharp",
        Some("vb") => "vbnet",
        _ => "text",
    }
}

fn run_regex_rules(files: &[ScanFile], profile: &Profile, warnings: &mut Vec<String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in files {
        // Lines end at "\n" only, so that line numbers agree with editors.
        let lines: Vec<&str> = file.text.split('\n').collect();
        for rule in &profile.rules {
            let Some(regex) = &rule.regex else { continue };
            if (!rule.include.is_empty() && !matches_any(&file.relpath, &rule.include)) || matches_any(&file.relpath, &rule.exclude) {
                continue;
            }
            let mut matches: Vec<(usize, usize)> = Vec::new();
            'lines: for (index, line) in lines.iter().enumerate() {
                if rule.allow_regex.as_ref().is_some_and(|re| re.is_match(line)) {
                    continue;
                }
                for (start, _) in regex.find_iter(line) {
                    matches.push((index, start));
                    if matches.len() >= MATCH_LIMIT {
                        warnings.push(format!("Rule {} produced more than 500 matches in {}", rule.id, file.relpath));
                        break 'lines;
                    }
                }
            }
            if matches.len() < rule.min_matches {
                continue;
            }
            for (index, start) in matches {
                // Any rule can match a line that also holds a credential.
                let snippet = redact_snippet(py::strip(lines[index]));
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    control: rule.control.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: rule.confidence.clone(),
                    result: if rule.mode == "finding" { Status::Fail } else { Status::Unverified },
                    message: rule.message.clone(),
                    remediation: rule.remediation.clone(),
                    cwe: rule.cwe.clone(),
                    asvs: rule.asvs.clone(),
                    owasp: rule.owasp.clone(),
                    mitre_attack: rule.mitre_attack.clone(),
                    telemetry_sources: rule.telemetry_sources.clone(),
                    evidence: Evidence {
                        path: file.relpath.clone(),
                        line: index + 1,
                        column: py::len(&lines[index][..start]) + 1,
                        snippet_sha256: snippet_hash(&snippet),
                        snippet,
                        language: language(&file.relpath).into(),
                    },
                    suppression: None,
                    locators: vec![],
                });
            }
        }
    }
    findings
}

fn run_analyzers(files: &[ScanFile], profile: &Profile, found: &[Finding]) -> BTreeMap<String, ControlOutcome> {
    let rules = profile.rules_by_id();
    let model = parse_csharp(files);
    let of = |control: &str| found.iter().filter(|f| f.control == control).cloned().collect::<Vec<_>>();
    let run = |control: &Control| -> ControlOutcome {
        let has = |name: &str| control.analyzers.iter().any(|a| a == name);
        if has("secrets") {
            return analyzers::secrets(files, of("secrets-management"), &rules);
        } else if has("input-validation") {
            return analyzers::input_validation(&model, &rules);
        } else if has("authentication") {
            return analyzers::authentication(&model, &rules);
        } else if has("authorization") {
            return analyzers::authorization(&model, &rules);
        } else if has("injection") {
            return analyzers::injection(files, &rules);
        } else if has("security-logging") {
            return analyzers::security_logging(&model, files, &rules);
        }
        let other = of(&control.id);
        if other.is_empty() {
            let detail = "No analyzer is registered for this profile.";
            return ControlOutcome::new(
                Status::NotApplicable,
                "No analyzer or finding surface is implemented for this control in the selected profile.",
                vec![Check::new("analyzer-availability", "Analyzer availability", Status::NotApplicable, detail, vec![], vec![])],
                vec![],
            );
        }
        let status = if other.iter().any(|f| f.result == Status::Fail) { Status::Fail } else { Status::Unverified };
        let ids: BTreeSet<String> = other.iter().map(|f| f.rule_id.clone()).collect();
        let check = Check::new(
            "regex-findings",
            "Rule findings",
            status,
            format!("{} finding(s) from rule packs.", other.len()),
            other.iter().map(|f| f.evidence.clone()).collect(),
            ids.into_iter().collect(),
        );
        ControlOutcome::new(status, "Rule-pack findings were detected.", vec![check], other)
    };
    profile.controls.iter().map(|(id, control)| (id.clone(), run(control))).collect()
}

fn build_target(files: &[ScanFile]) -> Option<&str> {
    let ending = |suffix: &str| files.iter().map(|f| f.relpath.as_str()).filter(|p| p.to_lowercase().ends_with(suffix)).collect::<Vec<_>>();
    ending(".sln").into_iter().min().or_else(|| ending(".csproj").into_iter().min_by_key(|p| (p.matches('/').count(), *p)))
}

fn dotnet_build(root: &Path, files: &[ScanFile]) -> Json {
    let result = |status: Status, code: Option<i32>, target: Option<&str>, output: String| {
        obj! {"enabled" => true, "status" => status, "exit_code" => code, "target" => target, "output" => output}
    };
    let Some(target) = build_target(files) else {
        return result(Status::Unverified, None, None, "No .sln or .csproj file was found in the scan inventory.".into());
    };
    let Some(dotnet) = py::which("dotnet") else {
        return result(Status::Unverified, None, Some(target), "The dotnet executable was not found on PATH.".into());
    };
    let mut child = match Command::new(dotnet)
        .args(["build", target, "--nologo", "-v:q"])
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return result(Status::Unverified, None, Some(target), format!("dotnet build could not start: {}", error)),
    };
    fn collect(pipe: Option<impl std::io::Read + Send + 'static>) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut data = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = std::io::Read::read_to_end(&mut pipe, &mut data);
            }
            py::newlines(String::from_utf8_lossy(&data).into_owned())
        })
    }
    let (stdout, stderr) = (collect(child.stdout.take()), collect(child.stderr.take()));
    let started = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if started.elapsed() < BUILD_TIMEOUT => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                return result(Status::Fail, None, Some(target), "dotnet build timed out after 180 seconds.".into());
            }
        }
    };
    let output = format!("{}\n{}", stdout.join().unwrap_or_default(), stderr.join().unwrap_or_default());
    let output = redact_snippet(py::tail(py::strip(&output), 4000));
    result(if code == Some(0) { Status::Pass } else { Status::Fail }, code, Some(target), output)
}

#[derive(Default)]
pub struct ScanOptions<'a> {
    pub report: Option<&'a str>,
    pub markdown: Option<&'a str>,
    pub claims: Option<&'a str>,
    pub policy: Option<&'a str>,
    pub build: bool,
}

pub fn run_scan(root: &str, profile_name: &str, options: &ScanOptions) -> py::Result<Json> {
    if !Path::new(root).is_dir() {
        fail!("Scan root is not a directory: {}", root);
    }
    let mut profile = load_profile(profile_name)?;
    let base = py::resolve(root);
    let root_text = py::display(&base);
    // The outputs of a previous run are not part of the project.
    let extra: Vec<String> = [options.report, options.markdown].iter().flatten().filter_map(|p| py::relative_to(p, &base)).collect();

    let started = py::now();
    let tree = scan_tree(&root_text, &extra)?;
    let files = &tree.files;
    let mut warnings = Vec::new();
    let found = run_regex_rules(files, &profile, &mut warnings);
    let mut outcomes = run_analyzers(files, &profile, &found);

    let policy = options.policy.map(load_policy).transpose()?;
    let (mut suppressed, policy_warnings) = apply_policy(outcomes.values_mut(), policy.as_ref());
    warnings.extend(policy_warnings);

    let mut adapter = obj! {"enabled" => false, "status" => "NOT_APPLICABLE"};
    if options.build {
        adapter = dotnet_build(&base, files);
        let status = Status::parse(adapter.str_at("status")).unwrap_or(Status::Unverified);
        let detail = format!("dotnet build target: {}; exit: {}", adapter.at("target").pystr(), adapter.at("exit_code").pystr());
        let check = Check::new("dotnet-build", "dotnet build", status, detail.clone(), vec![], vec![]);
        let id = "build-integrity".to_string();
        outcomes.insert(id.clone(), ControlOutcome::new(status, &detail, vec![check], vec![]));
        profile.controls.insert(id.clone(), Control { id, title: "Build integrity".into(), analyzers: vec![] });
    }

    let controls: Vec<Json> = outcomes
        .iter()
        .map(|(id, outcome)| {
            obj! {
                "id" => id,
                "title" => &profile.controls[id].title,
                "status" => outcome.status,
                "reason" => &outcome.reason,
                "checks" => outcome.checks.iter().map(Check::to_json).collect::<Vec<_>>(),
            }
        })
        .collect();
    let order = |f: &Finding| (f.evidence.path.clone(), f.evidence.line, f.evidence.column, f.rule_id.clone());
    let mut active: Vec<&Finding> = outcomes.values().flat_map(|o| &o.findings).collect();
    active.sort_by_key(|f| order(f));
    suppressed.sort_by_key(order);
    let active_json: Vec<Json> = active.iter().map(|f| f.to_json()).collect();

    let statuses: BTreeMap<String, Status> = outcomes.iter().map(|(id, o)| (id.clone(), o.status)).collect();
    let claims = match options.claims {
        Some(path) => Some(audit_claims(&load_claims(path)?, &base, files, &statuses, path)),
        None => None,
    };
    let finished = py::now();
    let mut severities = obj! {};
    for finding in &active {
        let count = severities.int_at(&finding.severity);
        severities.set(&finding.severity, count + 1);
    }
    let counts = Json::Obj(
        Status::ALL.iter().map(|s| (s.value().to_string(), statuses.values().filter(|v| *v == s).count().into())).collect(),
    );
    let control_ids: Vec<String> = outcomes.keys().cloned().collect();
    Ok(finalize_report(obj! {
        "schema_version" => crate::REPORT_SCHEMA,
        "tool" => obj! {"name" => "secureflow-gate", "version" => crate::VERSION},
        "scan" => obj! {
            "root" => root_text,
            "profile" => &profile.name,
            "packs" => &profile.packs,
            "started_at" => started,
            "finished_at" => finished,
            "files_scanned" => files.len(),
            "files_skipped" => tree.skipped.len(),
            "skipped" => tree.skipped.iter().map(|s| obj! {"path" => &s.path, "reason" => &s.reason}).collect::<Vec<_>>(),
            "excludes" => &tree.excludes,
            "warnings" => warnings,
        },
        "summary" => obj! {
            "overall_status" => worst_status(statuses.values().copied()),
            "status_counts" => counts,
            "finding_count" => active.len(),
            "unverified_count" => active.iter().filter(|f| f.result == Status::Unverified).count(),
            "suppressed_count" => suppressed.len(),
            "severity_counts" => severities,
            "claims_contradictions" => claims.as_ref().map_or(0, |c| c.at("summary").int_at("contradictions")),
        },
        "controls" => controls,
        "findings" => &active_json,
        "suppressed_findings" => suppressed.iter().map(Finding::to_json).collect::<Vec<_>>(),
        "claims_audit" => claims,
        "adapters" => obj! {"dotnet_build" => adapter},
        "limitations" => LIMITATIONS.to_vec(),
        "integrity" => obj! {
            "algorithm" => "sha256",
            "files" => files.iter().map(|f| obj! {"path" => &f.relpath, "sha256" => &f.sha256, "size" => f.size}).collect::<Vec<_>>(),
            "inventory_sha256" => inventory_sha256(inventory_rows(files)),
        },
        "detections" => build_coverage(&active_json, &control_ids),
    }))
}

pub fn exit_code_for(report: &Json, fail_on: &str) -> i32 {
    match (report.at("summary").str_at("overall_status"), fail_on) {
        (_, "never") => 0,
        ("FAIL", _) => 1,
        ("UNVERIFIED", "unverified") => 2,
        _ => 0,
    }
}
