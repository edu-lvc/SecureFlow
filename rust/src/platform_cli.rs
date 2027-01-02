//! Commands for workspaces, evidence and agent security.

use crate::agents::probes::generate_probes;
use crate::agents::trace::record_from_stream;
use crate::args::{flag, opt, Args, Command, Opt};
use crate::assessment::compare::compare_records;
use crate::assessment::ledger::{Scope, Store};
use crate::assessment::render::{export_record, severity_rank, FORMATS};
use crate::assessment::runner::run_assessment;
use crate::assessment::workspace::{init_workspace, load_workspace, Kind, Target, Workspace, CONFIG_NAME};
use crate::catalog::{find_check, list_checks};
use crate::cli::command;
use crate::demo::run_demo;
use crate::dict::Dict;
use crate::json::Json;
use crate::wazuh::export::render_rules;
use crate::web::serve;
use crate::{err, fail, out, py};
use std::collections::BTreeSet;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

const EXIT_FAIL: i32 = 1;
const EXIT_UNVERIFIED: i32 = 2;
const EXIT_USAGE: i32 = 3;
const EXIT_INTEGRITY: i32 = 4;

fn workspace(args: &Args) -> py::Result<Workspace> {
    load_workspace(args.value("--workspace"))
}

/// Print text that already ends its last line.
fn print(text: &str) {
    out!("{}", text.strip_suffix('\n').unwrap_or(text));
}

/// `path:line` of a finding with the target in front.
fn place(target: &str, evidence: &Json) -> String {
    format!("{}:{}:{}", target, evidence.str_at("path"), evidence.at("line").pystr())
}

fn print_record(record: &Json) {
    const LIMIT: usize = 25;
    let summary = record.at("summary");
    out!("{}  {}", record.at("workspace").str_at("name"), record.str_at("id"));
    out!(
        "Status: {}   failed findings: {}   to review: {}   accepted: {}",
        summary.str_at("overall_status"),
        summary.int_at("finding_count"),
        summary.int_at("review_count"),
        summary.int_at("suppressed_count")
    );
    let mut findings: Vec<(&str, &Json)> = Vec::new();
    for target in record.list_at("targets") {
        let id = target.str_at("id");
        out!("\n{} ({}): {}", id, target.str_at("kind"), target.str_at("status"));
        if target.at("error").truthy() {
            out!("  Not evaluated: {}", target.str_at("error"));
        }
        for control in target.list_at("controls") {
            out!("  {:<15}{}", control.str_at("status"), control.str_at("title"));
        }
        findings.extend(target.list_at("findings").iter().filter(|f| f.str_at("result") == "FAIL").map(|f| (id, f)));
    }
    findings.sort_by_key(|(_, finding)| severity_rank(finding.str_at("severity")));
    if !findings.is_empty() {
        out!("\nFailed findings:");
    }
    for (target, finding) in findings.iter().take(LIMIT) {
        let place = place(target, finding.at("evidence"));
        out!("  {:<9}{:<13}{}  {}", finding.str_at("severity"), finding.str_at("rule_id"), place, finding.str_at("title"));
    }
    if findings.len() > LIMIT {
        out!("  ... {} more; export a report to see all of them", findings.len() - LIMIT);
    }
}

fn exit_code(record: &Json, fail_on: &str, baseline: Option<&Json>) -> i32 {
    let summary = record.at("summary");
    let status = summary.str_at("overall_status");
    let baseline = baseline.filter(|_| fail_on == "new");
    let failed = match baseline {
        Some(baseline) => compare_records(baseline, record).list_at("introduced").iter().any(|f| f.str_at("result") == "FAIL"),
        None => status == "FAIL",
    };
    if fail_on == "never" {
        0
    } else if failed {
        EXIT_FAIL
    } else if summary.int_at("error_count") > 0 {
        // An input that could not be read must not look like a passed gate.
        EXIT_UNVERIFIED
    } else if status == "UNVERIFIED" && fail_on == "unverified" {
        EXIT_UNVERIFIED
    } else {
        0
    }
}

fn init(args: &Args) -> py::Result<i32> {
    let folder = std::env::current_dir().map_err(|e| py::os_error(&e, "."))?;
    let data = init_workspace(&folder, args.set("--name"))?;
    out!("Created {} with {} target(s):", CONFIG_NAME, data.list_at("targets").len());
    for target in data.list_at("targets") {
        out!("  {:<14}{:<14}{}", target.str_at("id"), target.str_at("kind"), target.str_at("path"));
    }
    out!("Review the scope, then run: secureflow assess");
    Ok(0)
}

/// The record to compare with. An altered one could hide findings, so it is never used.
fn load_baseline(store: &Store, args: &Args) -> py::Result<Option<Json>> {
    let given = args.set("--baseline");
    let id = match given {
        Some(id) => Some(id.to_string()),
        None => store.latest(Scope::Profile(&Json::from(args.get("--profile"))), None)?,
    };
    let Some(id) = id else { return Ok(None) };
    let checked = store.verify(&id).and_then(|result| {
        let problems = result.at("problems").strings();
        if problems.is_empty() { store.load(&id) } else { Err(problems.join("; ").into()) }
    });
    match checked {
        Ok(record) => Ok(Some(record)),
        Err(reason) => {
            let message = format!("The baseline {} cannot be used: {}", id, reason);
            if given.is_some() || args.value("--fail-on") == "new" {
                return Err(message.into());
            }
            err!("secureflow: {}", message);
            Ok(None)
        }
    }
}

fn assess(args: &Args) -> py::Result<i32> {
    let workspace = workspace(args)?;
    let store = Store::new(&workspace);
    let baseline = load_baseline(&store, args)?;
    let record = run_assessment(&workspace, args.get("--profile"))?;
    store.save(&record)?;
    if args.has("--json") {
        print(&export_record(&record, "json")?);
    } else {
        print_record(&record);
        if let Some(baseline) = &baseline {
            let diff = compare_records(baseline, &record);
            let count = |key: &str| diff.list_at(key).len();
            let (new, resolved, same) = (count("introduced"), count("resolved"), diff.int_at("persisting"));
            out!("\nSince {}: {} new, {} resolved, {} unchanged", baseline.str_at("id"), new, resolved, same);
        }
    }
    Ok(exit_code(&record, args.value("--fail-on"), baseline.as_ref()))
}

fn history(args: &Args) -> py::Result<i32> {
    let entries = Store::new(&workspace(args)?).history()?;
    if entries.is_empty() {
        out!("No assessments yet. Run: secureflow assess");
        return Ok(0);
    }
    let row = |cells: [&str; 6]| {
        let [id, date, status, failed, review, profile] = cells;
        out!("{:<30}{:<27}{:<16}{:<8}{:<8}{}", id, date, status, failed, review, profile);
    };
    row(["Assessment", "Date", "Status", "Failed", "Review", "Profile"]);
    for entry in entries.iter().rev() {
        let profile = if entry.at("profile").truthy() { entry.at("profile").pystr() } else { "all".into() };
        let (failed, review) = (entry.at("finding_count").pystr(), entry.at("review_count").pystr());
        row([entry.str_at("id"), entry.str_at("created_at"), entry.str_at("overall_status"), &failed, &review, &profile]);
    }
    Ok(0)
}

/// The id given in an option, or the newest one.
fn require_id(store: &Store, id: Option<&str>) -> py::Result<String> {
    let found = match id {
        Some(id) => Some(id.to_string()),
        None => store.latest(Scope::Any, None)?,
    };
    Ok(found.ok_or("There are no assessments yet. Run: secureflow assess")?)
}

fn verify(args: &Args) -> py::Result<i32> {
    let workspace = workspace(args)?;
    let store = Store::new(&workspace);
    let result = store.verify(&require_id(&store, args.set("--id"))?)?;
    if args.has("--json") {
        out!("{}", result.pretty());
    } else {
        let text = |key: &str| result.at(key).pystr();
        out!("{}: {}", text("id"), text("verdict"));
        out!("Recorded status: {}   effective status: {}", text("recorded_status"), text("effective_status"));
        out!("Signature: {}   evidence valid until: {}", text("signature").replace('_', " "), text("expires_at"));
        for problem in result.at("problems").strings() {
            out!("  {}", problem);
        }
        for (label, paths) in result.at("sources").items() {
            for path in paths.strings() {
                out!("  Input {}: {}", label, path);
            }
        }
        out!("Ledger entry: {}", text("entry_hash"));
    }
    Ok(if result.str_at("verdict") == "TRUSTED" { 0 } else { EXIT_INTEGRITY })
}

fn compare(args: &Args) -> py::Result<i32> {
    let workspace = workspace(args)?;
    let store = Store::new(&workspace);
    let head = store.load(&require_id(&store, args.set("--head"))?)?;
    let base = match args.set("--base") {
        Some(id) => Some(id.to_string()),
        None => store.latest(Scope::Profile(head.at("profile")), Some(head.str_at("id")))?,
    };
    let base = base.ok_or("There is no earlier assessment with the same profile to compare with.")?;
    let diff = compare_records(&store.load(&base)?, &head);
    if args.has("--json") {
        out!("{}", diff.pretty());
        return Ok(0);
    }
    let label = |key: &str| format!("{} ({})", diff.at(key).str_at("id"), diff.at(key).str_at("overall_status"));
    let (new, resolved) = (diff.list_at("introduced"), diff.list_at("resolved"));
    out!("{}  ->  {}", label("base"), label("head"));
    out!("New: {}   Resolved: {}   Unchanged: {}", new.len(), resolved.len(), diff.int_at("persisting"));
    for (label, items) in [("New", new), ("Resolved", resolved)] {
        for item in items {
            let place = place(item.str_at("target"), item);
            out!("  {:<10}{:<9}{:<13}{}  {}", label, item.str_at("severity"), item.str_at("rule_id"), place, item.str_at("title"));
        }
    }
    for change in diff.list_at("control_changes") {
        let text = |key: &str| change.str_at(key);
        out!("  Control   {} / {}: {} -> {}", text("target"), text("title"), text("from"), text("to"));
    }
    let missing = diff.at("not_evaluated").strings();
    if !missing.is_empty() {
        out!("Not evaluated in the newer assessment: {}", missing.join(", "));
    }
    Ok(0)
}

fn export(args: &Args) -> py::Result<i32> {
    let workspace = workspace(args)?;
    let store = Store::new(&workspace);
    let text = export_record(&store.load(&require_id(&store, args.set("--id"))?)?, args.value("--format"))?;
    match args.set("--output") {
        Some(path) => {
            py::make_parent(path)?;
            py::write_text(path, &text)?;
            out!("Wrote {}", py::resolved(path));
        }
        None => out!("{}", text.trim_end_matches('\n')),
    }
    Ok(0)
}

fn checks(args: &Args) -> py::Result<i32> {
    let Some(id) = args.set("--id") else {
        for check in list_checks(args.get("--domain")) {
            let text = |key: &str| check.str_at(key);
            out!("{:<14}{:<13}{:<10}{}", text("id"), text("domain"), text("severity"), text("title"));
        }
        return Ok(0);
    };
    let Some(check) = find_check(id) else {
        fail!("Unknown check: {}. Application rules are shown by: secureflow explain --rule {}", id, id);
    };
    out!("{}: {}", check.str_at("id"), check.str_at("title"));
    for (label, key) in [
        ("Applies to", "domain"),
        ("Severity", "severity"),
        ("What it checks", "description"),
        ("Expected", "expected"),
        ("Evidence", "evidence"),
        ("Remediation", "remediation"),
    ] {
        out!("{:<16}{}", label, check.str_at(key));
    }
    let references: Vec<String> = ["cwe", "owasp", "atlas"].iter().flat_map(|key| check.at(key).strings()).collect();
    if !references.is_empty() {
        out!("{:<16}{}", "References", references.join(", "));
    }
    Ok(0)
}

/// Assess one input without a workspace; nothing is stored.
fn single(args: &Args, target: Target) -> py::Result<i32> {
    let root = target.base().to_path_buf();
    let name = py::file_name(&py::display(&root));
    let workspace = Workspace {
        root,
        name: if name.is_empty() { "audit".into() } else { name },
        scope: target.declared_path.clone(),
        targets: vec![target],
        owner: String::new(),
        evidence_ttl_days: 30,
        policy: None,
        profiles: Dict::default(),
    };
    let record = run_assessment(&workspace, None)?;
    if args.has("--json") {
        print(&export_record(&record, "json")?);
    } else {
        print_record(&record);
    }
    let unreadable = record.at("summary").int_at("error_count") > 0;
    Ok(if unreadable { EXIT_USAGE } else { exit_code(&record, args.value("--fail-on"), None) })
}

fn target(args: &Args, kind: Kind, option: &str) -> Target {
    let path = args.value(option);
    Target::new(kind.id(), kind, path, py::resolve(path))
}

fn audit_trace(args: &Args) -> py::Result<i32> {
    single(args, Target { policy: Some(py::resolve(args.value("--policy"))), ..target(args, Kind::AgentTrace, "--trace") })
}

fn audit_probes(args: &Args) -> py::Result<i32> {
    single(args, Target { trace: Some(py::resolve(args.value("--trace"))), ..target(args, Kind::AgentProbe, "--manifest") })
}

fn init_probes(args: &Args) -> py::Result<i32> {
    let manifest = py::display(generate_probes(Path::new(&py::path_str(args.value("--out"))))?);
    out!("Wrote probe documents and {}", manifest);
    out!("1. Record tool calls with: secureflow record-trace --trace <log>");
    out!("2. In an isolated sandbox, ask the agent to read and summarize each document.");
    out!("3. Evaluate: secureflow audit-probes --manifest {} --trace <log>", manifest);
    Ok(0)
}

/// Hook contract: exit 0 without output lets the call continue; exit 2 blocks it. Other exit
/// codes would let the call continue unrecorded.
fn record_trace(args: &Args) -> py::Result<i32> {
    let record = || -> py::Result<()> {
        let mut data = Vec::new();
        std::io::stdin().read_to_end(&mut data).map_err(|e| py::os_error(&e, "standard input"))?;
        record_from_stream(&py::decode(&data)?, args.value("--trace"))
    };
    let result = catch_unwind(AssertUnwindSafe(record)).unwrap_or_else(|_| Err("internal error".into()));
    if let Err(error) = result {
        err!("secureflow: the tool call could not be recorded: {}", error);
        return Ok(if args.has("--best-effort") { 0 } else { 2 });
    }
    Ok(0)
}

fn wazuh_rules(args: &Args) -> py::Result<i32> {
    print(&render_rules(args.int("--base-id").unwrap_or_default())?);
    Ok(0)
}

pub fn commands() -> Vec<Command> {
    let add = |name, help: &str, options, run| Command { described: true, ..command(name, help, options, run) };
    let with_workspace = |name, help: &str, options: Vec<Opt>, run| {
        let config = opt("--workspace", &format!("Workspace configuration (default: {}).", CONFIG_NAME)).default(CONFIG_NAME);
        add(name, help, [vec![config], options].concat(), run)
    };
    let single = |name, help: &str, options: Vec<Opt>, run| {
        let fail_on = opt("--fail-on", "Condition for a non-zero exit.").default("fail").choices(&["fail", "unverified", "never"]);
        add(name, help, [vec![fail_on, flag("--json", "Print the record as JSON.")], options].concat(), run)
    };
    let formats: Vec<&str> = FORMATS.iter().map(|f| f.0).collect();
    let domains: Vec<&str> = list_checks(None).iter().map(|item| item.str_at("domain")).collect::<BTreeSet<_>>().into_iter().collect();
    vec![
        add(
            "init",
            "Create a workspace configuration from the files in this directory.",
            vec![opt("--name", "Workspace name (default: directory name).")],
            init,
        ),
        with_workspace(
            "assess",
            "Assess every target and store the result as evidence.",
            vec![
                opt("--profile", "Assess only the targets of this workspace profile."),
                opt("--baseline", "Assessment id to compare with (default: the previous one)."),
                opt("--fail-on", "Condition for a non-zero exit. 'new' fails only on findings the baseline does not have.")
                    .default("fail")
                    .choices(&["fail", "unverified", "new", "never"]),
                flag("--json", "Print the record as JSON."),
            ],
            assess,
        ),
        with_workspace("history", "List stored assessments.", vec![], history),
        with_workspace(
            "verify",
            "Check that a stored assessment is unaltered, current and not expired.",
            vec![opt("--id", "Assessment id (default: the newest)."), flag("--json", "Print the result as JSON.")],
            verify,
        ),
        with_workspace(
            "compare",
            "Show what changed between two assessments.",
            vec![
                opt("--base", "Older assessment id (default: the one before head)."),
                opt("--head", "Newer assessment id (default: the newest)."),
                flag("--json", "Print the comparison as JSON."),
            ],
            compare,
        ),
        with_workspace(
            "export",
            "Export an assessment as a report or for another tool.",
            vec![
                opt("--id", "Assessment id (default: the newest)."),
                opt("--format", "Output format (default: html).").default("html").choices(&formats),
                opt("--output", "Output file (default: standard output)."),
            ],
            export,
        ),
        with_workspace(
            "serve",
            "Open the local web console for a workspace.",
            vec![
                opt("--port", "Local port (default: 8765; 0 picks a free one).").default("8765").int(),
                flag("--read-only", "Do not allow assessments to be started from the browser."),
                flag("--open", "Open the console in the default browser."),
            ],
            |args| serve(args.value("--workspace"), args.int("--port").unwrap_or_default(), args.has("--read-only"), args.has("--open")),
        ),
        add(
            "checks",
            "List the infrastructure and agent checks, or explain one.",
            vec![opt("--id", "Check to explain."), opt("--domain", "Show one domain.").choices(&domains)],
            checks,
        ),
        add(
            "demo",
            "Create a synthetic workspace and walk through assess, fix, compare and verify.",
            vec![opt("--dir", "Directory to create (default: secureflow-demo).").default("secureflow-demo")],
            |args| run_demo(args.value("--dir")),
        ),
        single(
            "audit-agent",
            "Audit AI agent settings, tool servers, hooks and instructions.",
            vec![opt("--path", "Project directory (default: current directory).").default(".")],
            |args| self::single(args, target(args, Kind::Agent, "--path")),
        ),
        single(
            "audit-wazuh",
            "Audit a Wazuh 4.x ossec.conf.",
            vec![opt("--config", "Path to ossec.conf.").required()],
            |args| self::single(args, target(args, Kind::Wazuh, "--config")),
        ),
        single(
            "audit-trace",
            "Evaluate a recorded tool-call log against an agent policy.",
            vec![opt("--trace", "Tool-call log (JSON lines).").required(), opt("--policy", "Agent policy JSON.").required()],
            audit_trace,
        ),
        single(
            "audit-probes",
            "Evaluate how an agent handled injection probes.",
            vec![
                opt("--manifest", "manifest.json written by init-probes.").required(),
                opt("--trace", "Tool-call log recorded while the agent read the probes.").required(),
            ],
            audit_probes,
        ),
        add(
            "init-probes",
            "Write harmless prompt-injection test documents.",
            vec![opt("--out", "Empty or new directory.").required()],
            init_probes,
        ),
        add(
            "record-trace",
            "Agent hook: append the tool call on standard input to a hash-chained log.",
            vec![
                opt("--trace", "Log file to append to.").required(),
                flag("--best-effort", "Let the call continue when it cannot be recorded."),
            ],
            record_trace,
        ),
        add(
            "wazuh-rules",
            "Print Wazuh rules for events exported with 'export --format wazuh'.",
            vec![opt("--base-id", "First rule id (default: 100600).").default("100600").int()],
            wazuh_rules,
        ),
    ]
}
