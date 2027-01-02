//! Commands for application source, reports and policies.

use crate::args::{flag, opt, Args, Command, Opt, Program, Stop};
use crate::detections::{build_coverage, sigma_to_json, sigma_to_yaml};
use crate::engine::{exit_code_for, run_scan, ScanOptions};
use crate::incident::init_incident;
use crate::json::{parse, Json};
use crate::report::{verify_report, write_json, write_markdown};
use crate::rules::load_profile;
use crate::{err, fail, obj, out, py, re, REPORT_SCHEMA, VERSION};
use std::path::Path;

pub fn print_findings(findings: &[Json]) {
    for finding in findings.iter().take(20) {
        let evidence = finding.at("evidence");
        out!(
            "  {:<14} {}:{}  {}",
            finding.str_at("rule_id"),
            evidence.str_at("path"),
            evidence.at("line").pystr(),
            finding.str_at("title")
        );
    }
    if findings.len() > 20 {
        out!("  ... {} more", findings.len() - 20);
    }
}

fn print_summary(report: &Json) {
    let (summary, scan) = (report.at("summary"), report.at("scan"));
    out!("SecureFlow Gate {}", VERSION);
    out!("Overall: {}", summary.str_at("overall_status"));
    out!("Profile: {}", scan.str_at("profile"));
    out!("Files scanned: {}", scan.int_at("files_scanned"));
    for control in report.list_at("controls") {
        out!("  {:<18} {:<14} {}", control.str_at("id"), control.str_at("status"), control.str_at("reason"));
    }
    let findings = report.list_at("findings");
    if !findings.is_empty() {
        out!("Findings and unresolved checks: {}", findings.len());
        print_findings(findings);
    }
    if summary.int_at("suppressed_count") > 0 {
        out!("Policy-suppressed findings: {}", summary.int_at("suppressed_count"));
    }
    let claims = report.at("claims_audit");
    if claims.truthy() {
        let n = |key: &str| claims.at("summary").int_at(key);
        out!(
            "Claims: accepted={} rejected={} contradictions={} unverified={}",
            n("accepted"),
            n("rejected"),
            n("contradictions"),
            n("unverified")
        );
    }
    let coverage = report.at("detections");
    out!(
        "Detection coverage: {} control(s) covered, {} rule(s) generated",
        coverage.list_at("covered_controls").len(),
        coverage.int_at("sigma_rules_generated")
    );
}

fn write_sigma_rules(report: &Json, directory: &str, format: &str) -> py::Result<()> {
    let mut rules = report.at("detections").list_at("sigma_rules").to_vec();
    if rules.is_empty() {
        // Recompute from the report contents in case the section was removed.
        let ids: Vec<String> = report.list_at("controls").iter().map(|c| c.str_at("id").to_string()).collect();
        rules = build_coverage(report.list_at("findings"), &ids).list_at("sigma_rules").to_vec();
    }
    py::make_dirs(directory)?;
    for (count, rule) in rules.iter().enumerate() {
        let fallback = format!("rule-{}", count);
        let name = re!(r"[^A-Za-z0-9._-]+").sub(rule.at("id").as_str().unwrap_or(&fallback), |_| "_".into());
        let name = name.trim_matches(['.', '_']);
        let name = if name.is_empty() { &fallback } else { name };
        let (text, suffix) = if format == "json" { (sigma_to_json(rule), "json") } else { (sigma_to_yaml(rule), "yml") };
        py::write_text(Path::new(directory).join(format!("{}.{}", name, suffix)), &(text + "\n"))?;
    }
    out!("Sigma rules written: {}", rules.len());
    Ok(())
}

fn scan(args: &Args) -> py::Result<i32> {
    let options = ScanOptions {
        report: args.set("--report"),
        markdown: args.set("--markdown"),
        claims: args.set("--claims"),
        policy: args.set("--policy"),
        build: args.has("--build"),
    };
    let report = run_scan(args.value("--root"), args.value("--profile"), &options)?;
    if let Some(path) = options.report {
        write_json(&report, path)?;
    }
    if let Some(path) = options.markdown {
        write_markdown(&report, path)?;
    }
    let sigma = args.set("--sigma-out");
    if let Some(path) = sigma {
        write_sigma_rules(&report, path, args.value("--sigma-format"))?;
    }
    print_summary(&report);
    for (label, path) in [("Report", options.report), ("Markdown", options.markdown), ("Sigma rules", sigma)] {
        if let Some(path) = path {
            out!("{}: {}", label, py::resolved(path));
        }
    }
    Ok(exit_code_for(&report, args.value("--fail-on")))
}

fn verify(args: &Args) -> py::Result<i32> {
    let errors = verify_report(args.value("--report"), args.set("--root"))?;
    if errors.is_empty() {
        out!("Report integrity verified.");
        return Ok(0);
    }
    err!("Report integrity verification failed:");
    for error in errors {
        err!("  - {}", error);
    }
    Ok(4)
}

fn explain(args: &Args) -> py::Result<i32> {
    let profile = load_profile(args.value("--profile"))?;
    match profile.rules.iter().find(|r| r.id == args.value("--rule")) {
        Some(rule) => out!("{}", rule.to_json().pretty()),
        None => fail!("Unknown rule: {}", args.value("--rule")),
    }
    Ok(0)
}

fn init_policy(args: &Args) -> py::Result<i32> {
    let target = py::path_str(args.value("--output"));
    if Path::new(&target).exists() && !args.has("--force") {
        fail!("Refusing to overwrite existing policy without --force: {}", target);
    }
    write_json(&obj! {"schema_version" => crate::policy::SCHEMA, "suppressions" => Vec::<Json>::new()}, &target)?;
    out!("Policy written to {}", py::resolved(&target));
    Ok(0)
}

fn incident(args: &Args) -> py::Result<i32> {
    let written = init_incident(args.value("--output"), args.has("--force"))?;
    out!("Incident response templates written to {}", py::resolved(args.value("--output")));
    for name in written {
        out!("  - {}", name);
    }
    Ok(0)
}

fn version(_: &Args) -> py::Result<i32> {
    out!("secureflow-gate {}", VERSION);
    Ok(0)
}

fn generate_sigma(args: &Args) -> py::Result<i32> {
    let path = py::path_str(args.value("--report"));
    if !Path::new(&path).is_file() {
        fail!("Report file not found: {}", path);
    }
    let report = parse(&py::read_text(&path)?)?;
    if report.at("schema_version").as_str() != Some(REPORT_SCHEMA) {
        fail!("Report schema_version must be {}", REPORT_SCHEMA);
    }
    write_sigma_rules(&report, args.value("--out"), args.value("--format"))?;
    Ok(0)
}

pub fn fail_on() -> Opt {
    opt("--fail-on", "Exit non-zero on FAIL, on FAIL or UNVERIFIED, or never.").choices(&["fail", "unverified", "never"]).default("fail")
}

pub fn command(name: &'static str, help: &str, options: Vec<Opt>, run: fn(&Args) -> py::Result<i32>) -> Command {
    Command { name, help: help.into(), described: false, abbreviations: true, options, run }
}

fn commands() -> Vec<Command> {
    let profile = |help| opt("--profile", help).default("csharp-aspnetcore");
    vec![
        command(
            "scan",
            "Scan a project and produce a gate report.",
            vec![
                opt("--root", "Project root to scan. Defaults to the current directory.").default("."),
                profile("Rule profile to use."),
                opt("--report", "Write the machine-readable JSON report to this path."),
                opt("--markdown", "Write a human-readable Markdown report to this path."),
                opt("--claims", "Audit an agent claims JSON file."),
                opt("--policy", "Apply a suppression policy JSON file."),
                fail_on(),
                flag("--build", "Opt in to a dotnet build adapter. Build targets are executed with the project's permissions."),
                opt("--sigma-out", "Write generated Sigma rules to this directory."),
                opt("--sigma-format", "Format for generated Sigma rules.").choices(&["yaml", "json"]).default("yaml"),
            ],
            scan,
        ),
        command(
            "verify-report",
            "Verify report hash, file hashes, and inventory.",
            vec![
                opt("--report", "Report JSON path.").required(),
                opt("--root", "Override the scan root (or firewall configuration path) stored in the report."),
            ],
            verify,
        ),
        command(
            "explain",
            "Print a rule definition as JSON.",
            vec![opt("--rule", "Rule identifier, for example SF-INJ-001.").required(), profile("Rule profile to load.")],
            explain,
        ),
        command(
            "init-policy",
            "Create an empty suppression policy.",
            vec![
                opt("--output", "Policy output path.").default("secureflow-policy.json"),
                flag("--force", "Overwrite an existing policy file."),
            ],
            init_policy,
        ),
        command(
            "init-incident",
            "Create incident response templates.",
            vec![
                opt("--output", "Output directory for templates.").default("incident-response"),
                flag("--force", "Overwrite an existing directory."),
            ],
            incident,
        ),
        command("version", "Print the gate version.", vec![], version),
        command(
            "generate-sigma",
            "Generate Sigma detection rules from a SecureFlow gate report.",
            vec![
                opt("--report", "Path to a SecureFlow gate report JSON.").required(),
                opt("--out", "Output directory for Sigma rules.").required(),
                opt("--format", "Output format for generated rules.").choices(&["yaml", "json"]).default("yaml"),
            ],
            generate_sigma,
        ),
    ]
}

pub fn program() -> Program {
    Program {
        name: "secureflow".into(),
        description: "Evidence-driven security assessment for applications, infrastructure and AI agents.",
        version: format!("secureflow-gate {}", VERSION),
        commands: [commands(), crate::firewall_cli::commands(), crate::platform_cli::commands()].into_iter().flatten().collect(),
    }
}

pub fn main(argv: &[String]) -> i32 {
    let program = program();
    let (command, args) = match program.parse(argv) {
        Ok(found) => found,
        Err(Stop::Print(text)) => {
            out!("{}", text.trim_end_matches('\n'));
            return 0;
        }
        Err(Stop::Usage(text)) => {
            err!("{}", text.trim_end_matches('\n'));
            return 3;
        }
    };
    (command.run)(&args).unwrap_or_else(|error| {
        err!("secureflow-gate: {}", error);
        3
    })
}
