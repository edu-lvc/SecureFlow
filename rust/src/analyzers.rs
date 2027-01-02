//! Control analyzers for the C# / ASP.NET Core profile.
//!
//! They never execute target code and never turn an unproven control into a pass.

use crate::csharp::*;
use crate::model::{snippet_hash, Check, ControlOutcome, Evidence, Finding, ScanFile, Status};
use crate::py;
use crate::re;
use crate::re::Re;
use crate::rules::{Rule, Rules};
use std::collections::BTreeSet;
use Status::{Fail, NotApplicable, Pass, Unverified};

fn finding(rule: &Rule, evidence: Evidence, message: impl Into<String>) -> Finding {
    Finding {
        rule_id: rule.id.clone(),
        control: rule.control.clone(),
        title: rule.title.clone(),
        severity: rule.severity.clone(),
        confidence: rule.confidence.clone(),
        result: if rule.mode == "finding" { Fail } else { Unverified },
        message: message.into(),
        remediation: rule.remediation.clone(),
        cwe: rule.cwe.clone(),
        asvs: rule.asvs.clone(),
        owasp: rule.owasp.clone(),
        mitre_attack: rule.mitre_attack.clone(),
        telemetry_sources: rule.telemetry_sources.clone(),
        evidence,
        suppression: None,
        locators: vec![],
    }
}

/// Findings of one analyzer. A rule missing from the profile reports nothing.
#[derive(Default)]
struct Findings(Vec<Finding>);

impl Findings {
    fn add(&mut self, rule: Option<&Rule>, evidence: Evidence, message: impl Into<String>) {
        if let Some(rule) = rule {
            self.0.push(finding(rule, evidence, message));
        }
    }
}

fn ids(rules: &[Option<&Rule>]) -> Vec<String> {
    rules.iter().flatten().map(|r| r.id.clone()).collect()
}

fn check(id: &str, title: &str, status: Status, detail: impl Into<String>, evidence: Vec<Evidence>, rule_ids: &[String]) -> Check {
    Check::new(id, title, status, detail, evidence, rule_ids.to_vec())
}

fn overall(findings: &[Finding], checks: &[Check], surface: bool) -> Status {
    if findings.iter().any(|f| f.result == Fail) {
        Fail
    } else if findings.iter().any(|f| f.result == Unverified) {
        Unverified
    } else if !surface {
        NotApplicable
    } else if checks.iter().all(|c| matches!(c.status, Pass | NotApplicable)) {
        Pass
    } else if checks.iter().any(|c| c.status == Fail) {
        Fail
    } else {
        Unverified
    }
}

/// `reasons` are for FAIL, UNVERIFIED, PASS and NOT_APPLICABLE.
fn conclude(findings: Vec<Finding>, checks: Vec<Check>, surface: bool, reasons: [&str; 4]) -> ControlOutcome {
    let status = overall(&findings, &checks, surface);
    let reason = match status {
        Fail => reasons[0],
        Unverified => reasons[1],
        Pass => reasons[2],
        NotApplicable => reasons[3],
    };
    ControlOutcome::new(status, reason, checks, findings)
}

fn absent(reason: &str, id: &str, title: &str, detail: &str, rule_ids: &[String]) -> ControlOutcome {
    ControlOutcome::new(NotApplicable, reason, vec![check(id, title, NotApplicable, detail, vec![], rule_ids)], vec![])
}

fn placeholder(path: &str, snippet: &str) -> Evidence {
    Evidence { path: path.into(), line: 1, column: 1, snippet: snippet.into(), snippet_sha256: snippet_hash(snippet), language: "csharp".into() }
}

pub fn input_validation(model: &Model, rules: &Rules) -> ControlOutcome {
    let rule = rules.get("SF-VAL-001").copied();
    let owned = ids(&[rule]);
    if model.endpoints.is_empty() && model.mvc_surface.is_empty() && model.validation_mechanisms.is_empty() {
        return absent(
            "No HTTP endpoints or MVC validation surface was found.",
            "input-validation-surface",
            "Validation surface",
            "No request models or endpoints were detected.",
            &[],
        );
    }
    let mechanism = model.validation_mechanisms.values().flatten().next();
    let mut findings = Findings::default();
    let (title, status, detail, evidence) = match (model.suppress_validation.first(), model.manual_validation.first()) {
        (Some(suppressed), None) => {
            findings.add(
                rule,
                suppressed.clone(),
                "Global model validation was disabled. Request models can reach actions without validation.",
            );
            (
                "Automatic request validation",
                Fail,
                "Automatic model validation is suppressed and no manual validation call was found.",
                vec![suppressed.clone()],
            )
        }
        (Some(suppressed), Some(manual)) => (
            "Automatic request validation",
            Unverified,
            "Automatic validation is disabled. Manual validation exists but full endpoint coverage is not proven.",
            vec![suppressed.clone(), manual.clone()],
        ),
        _ => {
            let (status, detail, evidence) = if let Some(evidence) = mechanism {
                (Pass, "A request validation mechanism is configured.", vec![evidence.clone()])
            } else if let Some(evidence) = model.validation_attributes.first() {
                (Unverified, "Validation attributes are present, but no enforcement mechanism was proven.", vec![evidence.clone()])
            } else {
                (Unverified, "Endpoints are present but no input validation mechanism was detected.", vec![])
            };
            ("Request validation mechanism", status, detail, evidence)
        }
    };
    let checks = vec![check("validation-active", title, status, detail, evidence, &owned)];
    conclude(
        findings.0,
        checks,
        true,
        [
            "Request input validation is bypassed.",
            "Request validation is not proven for every endpoint.",
            "A request validation mechanism is configured and active.",
            "No request validation surface was found.",
        ],
    )
}

pub fn authentication(model: &Model, rules: &Rules) -> ControlOutcome {
    if model.endpoints.is_empty() && model.mvc_surface.is_empty() {
        return absent(
            "No authentication configuration or protected surface was found.",
            "authentication-surface",
            "Authentication surface",
            "No authentication configuration was detected.",
            &[],
        );
    }
    let mut findings = Findings::default();
    let mut checks = Vec::new();
    let rule = rules.get("SF-AUTH-001").copied();
    let owned = ids(&[rule]);

    let mut middleware = |status, detail: &str, evidence| {
        checks.push(check("authentication-middleware", "Authentication middleware", status, detail, evidence, &owned));
    };
    match (model.auth_config.first(), model.use_authentication.first()) {
        (Some(config), Some(used)) => middleware(
            Pass,
            "Authentication is registered and the authentication middleware is invoked.",
            vec![config.clone(), used.clone()],
        ),
        (Some(config), None) => {
            findings.add(
                rule,
                config.clone(),
                "Authentication is registered but UseAuthentication is missing, so the request pipeline never authenticates users.",
            );
            middleware(Fail, "Authentication is registered but UseAuthentication is missing.", vec![config.clone()]);
        }
        _ => middleware(Unverified, "Endpoints exist but no authentication scheme was detected.", vec![]),
    }

    if let Some(config) = model.auth_config.first() {
        let (status, detail, evidence) = match model.auth_scheme.first() {
            Some(scheme) => (Pass, "A recognized authentication scheme is registered.", scheme),
            None => (Unverified, "Authentication is registered, but no recognized default or handler scheme was detected.", config),
        };
        checks.push(check("authentication-scheme", "Authentication scheme", status, detail, vec![evidence.clone()], &[]));
    }

    let (http_only, secure) = (rules.get("SF-AUTH-003").copied(), rules.get("SF-AUTH-004").copied());
    let (status, detail, evidence) = match model.cookie_auth.first() {
        None => (NotApplicable, "Cookie authentication is not used.", vec![]),
        Some(cookie) => {
            for evidence in &model.httponly_false {
                findings.add(
                    http_only,
                    evidence.clone(),
                    "Authentication cookie is configured with HttpOnly disabled, exposing it to script access.",
                );
            }
            for evidence in &model.secure_none {
                findings.add(
                    secure,
                    evidence.clone(),
                    "Authentication cookie can be sent over plain HTTP because SecurePolicy is None.",
                );
            }
            let bad: Vec<Evidence> = model.httponly_false.iter().chain(&model.secure_none).cloned().collect();
            if bad.is_empty() {
                (Pass, "Cookie authentication is configured without the detected insecure flags.", vec![cookie.clone()])
            } else {
                (Fail, "One or more cookie protections are disabled.", bad)
            }
        }
    };
    checks.push(check("cookie-hardening", "Authentication cookie hardening", status, detail, evidence, &ids(&[http_only, secure])));

    let jwt = rules.get("SF-AUTH-005").copied();
    for evidence in &model.jwt_https_false {
        findings.add(
            jwt,
            evidence.clone(),
            "JWT bearer metadata is allowed over plain HTTP because RequireHttpsMetadata is false.",
        );
    }
    let (status, detail, evidence) = if !model.jwt_https_false.is_empty() {
        (Fail, "JWT metadata transport protection is disabled.", model.jwt_https_false.clone())
    } else if let Some(config) = model.jwt_config.first() {
        (Pass, "JWT bearer authentication is configured without disabling HTTPS metadata.", vec![config.clone()])
    } else {
        (NotApplicable, "JWT bearer authentication is not used.", vec![])
    };
    checks.push(check("jwt-transport", "JWT metadata transport", status, detail, evidence, &ids(&[jwt])));

    conclude(
        findings.0,
        checks,
        true,
        [
            "Authentication controls are incomplete or insecure.",
            "Authentication is not proven for the detected endpoints.",
            "Authentication is registered, invoked, and configured without the detected insecure flags.",
            "No authentication surface was found.",
        ],
    )
}

pub fn authorization(model: &Model, rules: &Rules) -> ControlOutcome {
    let rule = rules.get("SF-AUTHZ-001").copied();
    let owned = ids(&[rule]);
    if model.endpoints.is_empty() {
        return absent(
            "No HTTP endpoints were found.",
            "authorization-surface",
            "Authorization surface",
            "No HTTP endpoints were detected.",
            &owned,
        );
    }
    let mut findings = Findings::default();
    let mutating: Vec<&Endpoint> = model.endpoints.iter().filter(|e| e.mutating).collect();
    let open: Vec<&&Endpoint> = mutating.iter().filter(|e| !e.protected && !e.anonymous).collect();
    for endpoint in &open {
        let snippet = format!("{} [{}]", endpoint.label, endpoint.verb);
        let evidence = Evidence { line: endpoint.line, column: endpoint.column, ..placeholder(&endpoint.path, &snippet) };
        findings.add(rule, evidence, format!("Mutating endpoint {} has no authorization requirement.", endpoint.label));
    }
    let (status, detail, evidence) = if !open.is_empty() {
        (
            Fail,
            format!("{} mutating endpoint(s) lack an authorization requirement.", open.len()),
            findings.0.iter().map(|f| f.evidence.clone()).collect(),
        )
    } else if mutating.is_empty() {
        (
            Unverified,
            "No mutating endpoints were found. Read-only endpoints and object-level authorization were not assessed.".into(),
            vec![],
        )
    } else if mutating.iter().any(|e| e.anonymous) {
        (Unverified, "Mutating endpoints are explicitly anonymous. Intentional exposure was not proven.".into(), vec![])
    } else {
        let extra = if model.fallback.is_some() {
            "A global fallback policy also applies."
        } else {
            "Object-level authorization was not assessed."
        };
        let detail = format!("All detected mutating endpoints require authorization. {}", extra);
        (Pass, detail, model.fallback.iter().cloned().collect())
    };
    let mut checks = vec![check("mutating-endpoint-authorization", "Mutating endpoint authorization", status, detail, evidence, &owned)];
    if !mutating.is_empty() && model.auth_config.is_empty() && open.is_empty() {
        checks.push(check(
            "authorization-auth-backend",
            "Authorization backend",
            Unverified,
            "Authorization attributes are present, but no authentication scheme was detected to supply identities.",
            vec![],
            &owned,
        ));
    }
    conclude(
        findings.0,
        checks,
        true,
        [
            "At least one mutating endpoint lacks an authorization requirement.",
            "Authorization is not proven for every detected endpoint.",
            "Every detected mutating endpoint requires authorization.",
            "No HTTP endpoints were found.",
        ],
    )
}

const CONFIG_SUFFIXES: &[&str] =
    &[".json", ".config", ".xml", ".yml", ".yaml", ".env", ".props", ".targets", ".csproj", ".ps1", ".sh"];

pub fn secrets(files: &[ScanFile], findings: Vec<Finding>, rules: &Rules) -> ControlOutcome {
    let surface_re = re!(concat!(
        r"(?i)\b(password|passwd|pwd|api[_-]?key|apikey|client[_-]?secret|private[_-]?key|",
        r"connectionstrings?|jwt[_-]?key|signing[_-]?key|access[_-]?token)\b"
    ));
    let provider_re = re!(concat!(
        r"\b(IConfiguration|Configuration\s*\[|GetConfiguration|GetConnectionString|GetEnvironmentVariable|AddUserSecrets|",
        r"SecretClient|GetSecret|AddAzureKeyVault|KeyVault|SecretsManager|IOptions\s*<|Vault)"
    ));
    let mut owned: Vec<String> = rules.values().filter(|r| r.control == "secrets-management").map(|r| r.id.clone()).collect();
    owned.sort();
    let relevant: Vec<&ScanFile> = files
        .iter()
        .filter(|f| f.is_csharp() || CONFIG_SUFFIXES.iter().any(|s| f.relpath.to_lowercase().ends_with(s)))
        .collect();
    let first = |re: &Re| relevant.iter().find_map(|f| re.find(&f.text).map(|(at, _)| evidence_at(f, at)));
    let surface = first(surface_re);
    let provider = first(provider_re);
    let hardcoded = |status, detail: String, evidence| check("no-hardcoded-secret", "Hardcoded secret detection", status, detail, evidence, &owned);
    let source = |status, detail: &str, evidence: Option<Evidence>| {
        check("managed-secret-source", "Managed secret source", status, detail, evidence.into_iter().collect(), &owned)
    };

    if !findings.is_empty() {
        let (status, detail) = if provider.is_some() {
            (Pass, "A managed secret source is used, but it does not offset hardcoded credentials.")
        } else {
            (Unverified, "A managed secret source does not offset hardcoded credentials.")
        };
        let checks = vec![
            hardcoded(
                Fail,
                format!("{} hardcoded credential finding(s) were detected.", findings.len()),
                findings.iter().map(|f| f.evidence.clone()).collect(),
            ),
            source(status, detail, provider),
        ];
        return ControlOutcome::new(Fail, "Hardcoded credentials or private key material were detected.", checks, findings);
    }
    let Some(surface) = surface else {
        let detail = "No secret patterns were detected, and no secret-bearing surface was found.".into();
        return ControlOutcome::new(
            NotApplicable,
            "No secret-bearing configuration surface was found.",
            vec![hardcoded(Pass, detail, vec![])],
            vec![],
        );
    };
    let clean = hardcoded(Pass, "No hardcoded credential pattern was detected.".into(), vec![surface.clone()]);
    if provider.is_some() {
        let managed = source(Pass, "Configuration or a managed secret provider is used for secret-bearing settings.", provider);
        return ControlOutcome::new(
            Pass,
            "Secret-bearing settings are supplied through configuration or a managed secret provider.",
            vec![clean, managed],
            vec![],
        );
    }
    let unknown =
        source(Unverified, "Secret-bearing settings exist but no configuration or managed secret provider was detected.", Some(surface));
    ControlOutcome::new(
        Unverified,
        "Secret usage is present but the source of secret values is not proven.",
        vec![clean, unknown],
        vec![],
    )
}

fn shell() -> &'static Re {
    re!(r#"(?i)["'](?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|sh|bash)["']"#)
}
fn argument_list() -> &'static Re {
    re!(r"\bArgumentList\s*\.\s*Add\b")
}

/// Whether FileName or Arguments is not a constant in this statement.
fn dynamic_properties(statement: &str) -> bool {
    re!(r"\b(?:FileName|Arguments)\s*=\s*([^;,\r\n]+)")
        .captures_iter(statement)
        .iter()
        .any(|m| classify(m.g(1)) != Expression::Constant)
}

/// Whether any argument of the call that opens after `start` is not a constant.
fn variable_argument(masked: &str, start: usize) -> bool {
    call_open(masked, start)
        .is_some_and(|open| argument_ranges(masked, open).iter().any(|(a, b)| classify(&masked[*a..*b]) != Expression::Constant))
}

/// Whether a shell gets non-constant data through ArgumentList.
fn shell_risk(masked: &str, original: &str) -> bool {
    shell().is_match(original)
        && re!(r"ArgumentList\s*\.\s*Add\s*\(").find_iter(masked).iter().any(|(at, _)| variable_argument(masked, *at))
}

fn dedupe(findings: Findings) -> Vec<Finding> {
    let mut seen = BTreeSet::new();
    findings.0.into_iter().filter(|f| seen.insert((f.rule_id.clone(), f.evidence.path.clone(), f.evidence.line))).collect()
}

/// Names of ProcessStartInfo variables. Unsafe means a dynamic file name or argument string,
/// or a shell whose ArgumentList receives non-constant data.
#[derive(Default)]
struct ProcessVariables {
    declared: BTreeSet<String>,
    safe: BTreeSet<String>,
    dangerous: BTreeSet<String>,
}

fn process_variables(files: &[&ScanFile]) -> ProcessVariables {
    let mut found = ProcessVariables::default();
    let uses = re!(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*ArgumentList\s*\.\s*Add\s*\(");
    for file in files {
        let masked = file.masked();
        let calls = uses.captures_iter(masked);
        for m in re!(r"\b(?:var|ProcessStartInfo)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*new\s+ProcessStartInfo\b").captures_iter(masked) {
            let name = m.g(1);
            found.declared.insert(name.into());
            let end = statement_end(masked, m.start());
            let statement = &masked[m.start()..end];
            let own: Vec<usize> = calls.iter().filter(|c| c.g(1) == name).map(|c| c.start()).collect();
            let variable = own.iter().any(|at| variable_argument(masked, *at));
            if dynamic_properties(statement) || (variable && shell().is_match(&file.text[m.start()..end])) {
                found.dangerous.insert(name.into());
            } else if !own.is_empty() || argument_list().is_match(statement) {
                found.safe.insert(name.into());
            }
        }
    }
    found.safe = &found.safe - &found.dangerous;
    found
}

#[derive(Default)]
struct Sinks {
    findings: Findings,
    surface: Option<Evidence>,
    safe: Option<Evidence>,
}

fn sql_sinks(files: &[&ScanFile], sql: Option<&Rule>, review: Option<&Rule>) -> Sinks {
    let mut s = Sinks::default();
    let patterns: [(&Re, bool); 4] = [
        (re!(r"\b(?:FromSqlRaw|ExecuteSqlRaw)\s*\("), false),
        (re!(r"\bnew\s+(?:Sqlite|Sql)Command\s*\("), false),
        (re!(r"\.CommandText\s*="), true),
        (
            re!(concat!(
                r"\b(?:connection|conn|db|database|sqlConnection|sqliteConnection)\s*\.\s*",
                r"(?:Query|QueryAsync|Execute|ExecuteAsync)\b"
            )),
            false,
        ),
    ];
    for file in files {
        let masked = file.masked();
        for (re, assignment) in patterns {
            for (from, to) in re.find_iter(masked) {
                let evidence = evidence_at(file, from);
                s.surface.get_or_insert_with(|| evidence.clone());
                let (start, end) = if assignment { (to, statement_end(masked, to)) } else { first_argument(masked, from) };
                match classify(&masked[start..end]) {
                    Expression::Constant => {}
                    Expression::Dynamic if sql.is_some() => s.findings.add(
                        sql,
                        evidence,
                        "SQL text is built with interpolation or concatenation instead of parameters.",
                    ),
                    Expression::Dynamic => {}
                    Expression::Identifier => s.findings.add(
                        review,
                        evidence,
                        "SQL text comes from a variable. Parameterization could not be proven.",
                    ),
                    Expression::Review => s.findings.add(
                        review,
                        evidence,
                        "SQL construction could not be resolved safely without running the code.",
                    ),
                }
            }
        }
        let safe = re!(concat!(
            r"\b(FromSqlInterpolated|ExecuteSqlInterpolated|SqlParameter|SqliteParameter|",
            r"Parameters\s*\.\s*Add|AddWithValue)\b"
        ));
        if let (None, Some((at, _))) = (&s.safe, safe.find(masked)) {
            s.safe = Some(evidence_at(file, at));
        }
        if let Some((at, _)) = re!(r"\b(?:FromSqlInterpolated|ExecuteSqlInterpolated)\b").find(masked) {
            s.surface.get_or_insert_with(|| evidence_at(file, at));
            s.safe.get_or_insert_with(|| evidence_at(file, at));
        }
    }
    s
}

const DYNAMIC_INFO: &str = "ProcessStartInfo builds a file name or argument string dynamically.";
const SHELL_LIST: &str = "A shell receives non-constant values through ArgumentList, which does not prevent shell evaluation.";

fn command_sinks(files: &[&ScanFile], command: Option<&Rule>, review: Option<&Rule>) -> Sinks {
    use Expression::{Constant, Dynamic, Identifier};
    let mut s = Sinks::default();
    let variables = process_variables(files);
    for file in files {
        let masked = file.masked();
        for (from, _) in re!(r"\bProcess\s*\.\s*Start\s*\(").find_iter(masked) {
            let evidence = evidence_at(file, from);
            s.surface.get_or_insert_with(|| evidence.clone());
            let Some(opening) = call_open(masked, from) else { continue };
            let ranges = argument_ranges(masked, opening);
            if ranges.is_empty() {
                continue;
            }
            let kinds: Vec<Expression> = ranges.iter().map(|(a, b)| classify(&masked[*a..*b])).collect();
            let original: Vec<&str> = ranges.iter().map(|(a, b)| &file.text[*a..*b]).collect();
            let end = statement_end(masked, from);
            let statement = &masked[from..end];

            if statement.contains("ProcessStartInfo") {
                if dynamic_properties(statement) && command.is_some() {
                    s.findings.add(command, evidence, DYNAMIC_INFO);
                } else if shell_risk(statement, &file.text[from..end]) {
                    s.findings.add(command, evidence, SHELL_LIST);
                } else if argument_list().is_match(statement) {
                    s.safe.get_or_insert(evidence);
                } else if kinds.contains(&Dynamic) {
                    s.findings.add(command, evidence, "Process.Start invokes a command with dynamically built arguments.");
                } else if shell().is_match(&original.join(" ")) && kinds.len() > 1 && kinds[1] != Constant {
                    s.findings.add(command, evidence, "A shell is invoked with argument data that is not a constant.");
                } else if kinds.len() == 1 && kinds[0] != Constant {
                    s.findings.add(
                        review,
                        evidence,
                        "A ProcessStartInfo value could not be resolved. ArgumentList usage was not proven.",
                    );
                }
                continue;
            }
            if py::strip(original[0]).starts_with("new ProcessStartInfo") {
                continue;
            }
            match kinds[0] {
                Dynamic => s.findings.add(command, evidence, "Process.Start receives a dynamically built executable name."),
                Constant if kinds.len() > 1 && matches!(kinds[1], Dynamic | Identifier) => s.findings.add(
                    command,
                    evidence,
                    "Process.Start receives argument data that is not a constant and is not isolated with ArgumentList.",
                ),
                Constant => {
                    s.safe.get_or_insert(evidence);
                }
                _ => {
                    let name = py::strip(&masked[ranges[0].0..ranges[0].1]);
                    if variables.dangerous.contains(name) {
                        s.findings.add(
                            command,
                            evidence,
                            "A ProcessStartInfo variable receives dynamic data or a shell with non-constant ArgumentList values.",
                        );
                    } else if variables.safe.contains(name) {
                        s.safe.get_or_insert(evidence);
                    } else if variables.declared.contains(name) {
                        s.findings.add(
                            review,
                            evidence,
                            "Process.Start uses a ProcessStartInfo variable without proven ArgumentList isolation.",
                        );
                    } else {
                        s.findings.add(
                            review,
                            evidence,
                            "Process.Start target could not be resolved. ArgumentList usage was not proven.",
                        );
                    }
                }
            }
        }

        for (from, _) in re!(r"\bnew\s+ProcessStartInfo\b").find_iter(masked) {
            let evidence = evidence_at(file, from);
            s.surface.get_or_insert_with(|| evidence.clone());
            let end = statement_end(masked, from);
            let statement = &masked[from..end];
            if dynamic_properties(statement) && command.is_some() {
                s.findings.add(command, evidence, DYNAMIC_INFO);
            } else if shell_risk(statement, &file.text[from..end]) {
                s.findings.add(command, evidence, SHELL_LIST);
            } else if argument_list().is_match(statement) {
                s.safe.get_or_insert(evidence);
            } else if let Some(opening) = call_open(masked, from).filter(|open| *open < end) {
                if argument_ranges(masked, opening).iter().any(|(a, b)| classify(&masked[*a..*b]) == Dynamic) {
                    s.findings.add(command, evidence, "ProcessStartInfo receives dynamically built constructor arguments.");
                }
            }
        }
    }
    s
}

/// Turn the sinks into a check. `details` are for failures, items to review and a pass; the
/// first two receive the count in front.
fn sink_check(id: &str, title: &str, none: &str, details: [&str; 3], sinks: Sinks, rule_ids: &[String]) -> (Check, Vec<Finding>, bool) {
    let Some(surface) = sinks.surface else {
        return (check(id, title, NotApplicable, none, vec![], &[]), vec![], false);
    };
    let findings = dedupe(sinks.findings);
    let with = |status| findings.iter().filter(move |f| f.result == status);
    let (fails, reviews) = (with(Fail).count(), with(Unverified).count());
    let (status, detail) = if fails > 0 {
        (Fail, format!("{} {}", fails, details[0]))
    } else if reviews > 0 {
        (Unverified, format!("{} {}", reviews, details[1]))
    } else {
        (Pass, details[2].to_string())
    };
    let mut evidence: Vec<Evidence> = with(Fail).chain(with(Unverified)).map(|f| f.evidence.clone()).collect();
    if evidence.is_empty() {
        evidence.push(sinks.safe.unwrap_or(surface));
    }
    (check(id, title, status, detail, evidence, rule_ids), findings, true)
}

pub fn injection(files: &[ScanFile], rules: &Rules) -> ControlOutcome {
    let files: Vec<&ScanFile> = files.iter().filter(|f| f.is_csharp()).collect();
    let rule = |id: &str| rules.get(id).copied();
    let (sql, sql_review) = (rule("SF-INJ-001"), rule("SF-INJ-004"));
    let (command, command_review) = (rule("SF-INJ-002"), rule("SF-INJ-003"));
    let (sql_check, mut findings, sql_surface) = sink_check(
        "sql-parameterization",
        "SQL parameterization",
        "No SQL construction surface was found.",
        [
            "SQL sink(s) build query text dynamically.",
            "SQL sink(s) could not be proven parameterized.",
            "Detected SQL sinks use constants or identifiers with parameter evidence.",
        ],
        sql_sinks(&files, sql, sql_review),
        &ids(&[sql, sql_review]),
    );
    let (command_check, command_findings, command_surface) = sink_check(
        "os-command-safety",
        "OS command safety",
        "No OS command surface was found.",
        [
            "OS command sink(s) use dynamic or unisolated input.",
            "OS command sink(s) could not be proven safe.",
            "Detected OS command sinks use constants or ArgumentList isolation.",
        ],
        command_sinks(&files, command, command_review),
        &ids(&[command, command_review]),
    );
    findings.extend(command_findings);
    conclude(
        findings,
        vec![sql_check, command_check],
        sql_surface || command_surface,
        [
            "Dynamic SQL or OS command construction was detected.",
            "Injection safety could not be proven for every detected sink.",
            "Detected SQL and OS command sinks use parameterization or argument isolation.",
            "No SQL or OS command construction surface was found.",
        ],
    )
}

pub fn security_logging(model: &Model, files: &[ScanFile], rules: &Rules) -> ControlOutcome {
    if model.endpoints.is_empty() && model.mvc_surface.is_empty() {
        return absent(
            "No HTTP endpoints or MVC surface was found.",
            "logging-surface",
            "Logging surface",
            "No web application surface was detected.",
            &[],
        );
    }
    let infrastructure = re!(concat!(
        r"\b(ILogger|ILoggerFactory|ILoggerProvider|AddLogging|AddSerilog|AddNLog|",
        r"Log\.Logger|LoggerMessage\.Define|Microsoft\.Extensions\.Logging)"
    ));
    let event = re!(r"\b_logger\.(Log(?:Information|Warning|Error|Critical)|LogDebug)|LoggerMessage\.Define");
    let keywords = re!(concat!(
        r"(?i)\b(auth|login|log[- ]?in|logout|log[- ]?out|sign[- ]?in|sign[- ]?out|",
        r"access denied|unauthorized|forbidden|admin|create|delete|update|change password|",
        r"role|permission|audit|security)\b"
    ));
    let sources: Vec<&ScanFile> = files.iter().filter(|f| f.is_csharp()).collect();
    let infra = sources.iter().find_map(|f| infrastructure.find(&f.text).map(|(at, _)| evidence_at(f, at)));
    // A security keyword must follow the logging call closely.
    let events = sources.iter().find_map(|f| {
        let calls = event.find_iter(&f.text);
        calls.iter().find(|(_, end)| keywords.is_match(py::head(&f.text[*end..], 200))).map(|(at, _)| evidence_at(f, *at))
    });

    let (rule_infra, rule_events) = (rules.get("SF-LOG-001").copied(), rules.get("SF-LOG-002").copied());
    let mut findings = Findings::default();
    // Missing infrastructure is not a failure: the code may log through a mechanism that
    // cannot be seen statically.
    let (status, detail, evidence) = match &infra {
        Some(evidence) => (Pass, "A recognized logging infrastructure is present.", evidence.clone()),
        None => {
            let evidence = placeholder(sources.first().map_or("", |f| &f.relpath), "No logging infrastructure found");
            findings.add(
                rule_infra,
                evidence.clone(),
                "The application has HTTP endpoints but no recognized logging infrastructure was detected.",
            );
            (Unverified, "No ILogger, Serilog, NLog or LoggerMessage usage was detected.", evidence)
        }
    };
    let mut checks = vec![check("logging-infrastructure", "Logging infrastructure", status, detail, vec![evidence], &ids(&[rule_infra]))];

    let (status, detail, evidence) = if model.auth_config.is_empty() && model.endpoints.is_empty() {
        (NotApplicable, "No authentication surface was detected; security event logging is not assessed.", None)
    } else if events.is_some() {
        (Pass, "Explicit security-relevant log events were detected.", events)
    } else {
        findings.add(
            rule_events,
            infra.clone().unwrap_or_else(|| placeholder("", "No security events logged")),
            "Authentication or authorization events are not explicitly logged.",
        );
        (Unverified, "Logging infrastructure exists, but no explicit security-relevant events were detected.", infra)
    };
    checks.push(check(
        "security-event-logging",
        "Security event logging",
        status,
        detail,
        evidence.into_iter().collect(),
        &ids(&[rule_events]),
    ));
    conclude(
        findings.0,
        checks,
        true,
        [
            "The application does not have a recognized logging infrastructure.",
            "Security-relevant events are not explicitly logged.",
            "Logging infrastructure and explicit security events are present.",
            "No web application surface was found.",
        ],
    )
}
