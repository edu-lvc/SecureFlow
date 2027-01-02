//! Hash-chained tool-call log: recording and policy evaluation.
//!
//! Each log line is a JSON object that carries the hash of the previous line. Editing,
//! removing or reordering lines breaks the chain. Removing the newest lines does not, so the
//! head hash should be stored elsewhere when that matters.

use crate::fail;
use crate::globs::{fnmatch, matches_any};
use crate::json::{parse, Json};
use crate::model::{Evidence, Status};
use crate::obj;
use crate::outcome::{make_evidence, read_input, read_limited, AuditResult, ControlBuilder, Extra};
use crate::py;
use crate::re;
use crate::redact::{contains_credential, is_placeholder, is_secret_name, redact_snippet, REDACTED};
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const POLICY_SCHEMA: &str = "secureflow.agent-policy/v1";
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const SHELL_TOOLS: &[&str] = &["bash", "powershell", "shell", "exec", "exec_command", "run_command", "run_terminal_cmd"];
const PATH_KEYS: &[&str] = &["file_path", "path", "notebook_path", "filename", "target_file", "directory"];
const URL_KEYS: &[&str] = &["url", "uri", "endpoint"];
const LIMITATIONS: &[&str] = &[
    "The log shows calls that were recorded. Calls made outside the recorder are not visible.",
    "Removing the newest entries is not detectable from the log alone; compare the head hash with an external copy.",
    "Shell commands are matched as text. Indirect execution, variables and encodings can hide a target.",
    "Entries recorded by a pre-execution hook show requested calls, which may later have been refused.",
];

/// A member as text, with Python's `str` for other types. Empty when it does not exist.
fn text_of(event: &Json, key: &str) -> String {
    event.get(key).map_or_else(String::new, Json::pystr)
}

// --- recording -----------------------------------------------------------------------------

fn is_credential(key: &str, text: &str) -> bool {
    contains_credential(text) || (is_secret_name(key) && !is_placeholder(text) && text != REDACTED)
}

/// Mask credentials by their format, and by the name of the parameter that holds them.
fn redact_deep(value: &Json, key: &str) -> Json {
    match value {
        Json::Str(text) if is_secret_name(key) && is_credential(key, text) => REDACTED.into(),
        Json::Str(text) => redact_snippet(text).into(),
        Json::List(items) => Json::List(items.iter().map(|item| redact_deep(item, key)).collect()),
        Json::Obj(items) => Json::Obj(items.iter().map(|(name, item)| (name.clone(), redact_deep(item, name))).collect()),
        other => other.clone(),
    }
}

/// Call `visit` with the name and text of every string inside a value. It stops at `true`.
pub fn any_string<'a>(value: &'a Json, key: &'a str, visit: &mut dyn FnMut(&'a str, &'a str) -> bool) -> bool {
    match value {
        Json::Str(text) => visit(key, text),
        Json::List(items) => items.iter().any(|item| any_string(item, key, visit)),
        Json::Obj(items) => items.iter().any(|(name, item)| any_string(item, name, visit)),
        _ => false,
    }
}

fn entry_hash(entry: &Json) -> String {
    let mut body = entry.clone();
    body.remove("hash");
    py::sha256(body.canonical())
}

/// Read the final non-empty line without loading the complete log.
fn last_line(path: &Path) -> std::io::Result<String> {
    if !path.is_file() {
        return Ok(String::new());
    }
    let mut file = std::fs::File::open(path)?;
    let mut position = file.seek(SeekFrom::End(0))?;
    let mut data: Vec<u8> = Vec::new();
    while position > 0 && !data.trim_ascii_end().contains(&b'\n') {
        let step = position.min(65536);
        position -= step;
        file.seek(SeekFrom::Start(position))?;
        let mut block = vec![0; step as usize];
        file.read_exact(&mut block)?;
        block.extend(data);
        data = block;
    }
    let line = data.trim_ascii().rsplit(|b| matches!(b, b'\n' | b'\r')).next().unwrap_or_default();
    Ok(String::from_utf8_lossy(line).into_owned())
}

/// The sequence number and the hash of a log entry.
fn link(line: &str) -> Option<(i64, String)> {
    let entry = parse(line).ok()?;
    let number = match entry.at("seq") {
        Json::Str(text) => py::strip(text).parse().ok()?,
        other => other.as_int()?,
    };
    Some((number, entry.get("hash")?.pystr()))
}

/// Redact, link and append one tool call.
pub fn append_event(trace: &Path, event: &Json) -> py::Result<()> {
    py::make_parent(trace)?;
    let input = event.get("input").cloned().unwrap_or_else(|| obj! {});
    let kept = |key: &str| matches!(key, "session" | "tool" | "decision" | "approval" | "cwd" | "ts");
    let mut entry = Json::Obj(event.items().iter().filter(|(key, _)| kept(key)).cloned().collect());
    entry.set("input", redact_deep(&input, ""));
    if entry.get("ts").is_none() {
        entry.set("ts", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3f+00:00").to_string());
    }
    if any_string(&input, "", &mut is_credential) {
        entry.set("credential_redacted", true);
    }
    let _lock = py::FileLock::new(trace)?;
    let last = last_line(trace).map_err(|e| py::os_error(&e, &py::display(trace)))?;
    let (number, previous) = if last.is_empty() {
        (0, GENESIS.to_string())
    } else {
        match link(&last) {
            Some(found) => found,
            None => fail!("The last entry of {} is not a SecureFlow log entry.", py::display(trace)),
        }
    };
    entry.set("seq", number + 1);
    entry.set("prev", previous);
    entry.set("hash", entry_hash(&entry));
    py::append_line(trace, &entry.inline())
}

/// Convert a Claude Code tool hook payload into a log event.
fn event_from_hook(payload: &Json) -> py::Result<Json> {
    let Some(tool) = payload.at("tool_name").as_str() else { fail!("Hook input must be a JSON object with a tool_name.") };
    Ok(obj! {
        "session" => text_of(payload, "session_id"),
        "tool" => tool,
        "input" => payload.get("tool_input").cloned().unwrap_or_else(|| obj! {}),
        "cwd" => text_of(payload, "cwd"),
    })
}

pub fn record_from_stream(text: &str, trace: &str) -> py::Result<()> {
    let payload = parse(text).map_err(|e| format!("Hook input is not valid JSON: {}", e))?;
    append_event(Path::new(&py::path_str(trace)), &event_from_hook(&payload)?)
}

// --- policy --------------------------------------------------------------------------------

const POLICY_SHAPE: &[(&str, &[&str])] = &[
    ("tools", &["allow", "deny", "require_approval"]),
    ("commands", &["deny"]),
    ("paths", &["deny", "write_roots"]),
    ("network", &["allowed_hosts"]),
];

struct Policy(Json);

impl Policy {
    /// The patterns of one key, or None when the policy does not set it.
    fn get(&self, section: &str, key: &str) -> Option<Vec<String>> {
        self.0.at(section).get(key).map(Json::strings)
    }
    fn list(&self, section: &str, key: &str) -> Vec<String> {
        self.get(section, key).unwrap_or_default()
    }
}

fn load_agent_policy(path: &str) -> py::Result<Policy> {
    let text = py::decode(&read_input(path, "Agent policy")?).map_err(|e| e.0);
    let data = text.and_then(|t| parse(&t)).map_err(|e| format!("Agent policy is not valid JSON: {}", e))?;
    if data.at("schema_version").as_str() != Some(POLICY_SCHEMA) {
        fail!("Agent policy schema_version must be {}", POLICY_SCHEMA);
    }
    // A misspelled key would silently weaken the policy, so unknown keys are errors.
    let known = |key: &str| matches!(key, "schema_version" | "description") || POLICY_SHAPE.iter().any(|s| s.0 == key);
    let mut unknown: BTreeSet<String> = data.items().iter().map(|(k, _)| k.clone()).filter(|k| !known(k)).collect();
    for (section, keys) in POLICY_SHAPE {
        let Some(block) = data.get(section) else { continue };
        if !block.is_obj() {
            fail!("Agent policy section {} must be an object", section);
        }
        for (key, value) in block.items() {
            if !keys.contains(&key.as_str()) {
                unknown.insert(format!("{}.{}", section, key));
            }
            if !value.as_list().is_some_and(|items| items.iter().all(|i| i.as_str().is_some_and(|t| !t.is_empty()))) {
                fail!("{}.{} must be a list of strings", section, key);
            }
        }
    }
    if !unknown.is_empty() {
        fail!("Agent policy has unknown keys: {}", unknown.into_iter().collect::<Vec<_>>().join(", "));
    }
    if data.at("tools").get("allow").is_none() {
        fail!("Agent policy must define tools.allow");
    }
    Ok(Policy(data))
}

// --- evaluation ----------------------------------------------------------------------------

pub type Events = Vec<(usize, Json)>;
pub type Problems = Vec<(usize, &'static str)>;

/// The events with their line numbers, and the problems of the chain.
pub fn read_trace(path: &str) -> py::Result<(Events, Problems)> {
    let raw = read_limited(path, "Tool-call log", 256 * 1024 * 1024)?;
    let (mut events, mut problems): (Events, Problems) = (Vec::new(), Vec::new());
    let mut previous = Json::from(GENESIS);
    let mut expected = 1;
    let mut chained = 0;
    for (index, line) in String::from_utf8_lossy(&raw).split('\n').enumerate() {
        let number = index + 1;
        if py::strip(line).is_empty() {
            continue;
        }
        let Some(mut event) = parse(line).ok().filter(Json::is_obj) else {
            problems.push((number, "The line is not a JSON object."));
            continue;
        };
        if event.get("tool").is_none() && event.at("tool_name").is_str() {
            for (key, value) in event_from_hook(&event)?.items() {
                event.set(key, value);
            }
        }
        if let Some(hash) = event.get("hash") {
            chained += 1;
            let sequence = event.at("seq").as_int();
            if hash.as_str() != Some(&entry_hash(&event)) {
                problems.push((number, "The entry was modified after it was recorded."));
            } else if *event.at("prev") != previous || sequence != Some(expected) {
                problems.push((number, "The entry does not follow the previous one; entries were removed, added or reordered."));
            }
            previous = hash.clone();
            expected = sequence.unwrap_or(expected).saturating_add(1);
        }
        events.push((number, event));
    }
    if chained > 0 && chained != events.len() {
        let first = events.iter().find(|(_, event)| event.get("hash").is_none()).map_or(1, |e| e.0);
        problems.push((first, "The entry has no hash although others in this log do."));
    }
    Ok((events, problems))
}

pub fn describe(event: &Json) -> String {
    let tool = event.get("tool").map_or_else(|| "?".into(), Json::pystr);
    redact_snippet(&format!("{} {}", tool, event.get("input").map_or_else(|| "{}".into(), Json::inline)))
}

fn shell_command(event: &Json) -> String {
    if !SHELL_TOOLS.contains(&text_of(event, "tool").to_lowercase().as_str()) {
        return String::new();
    }
    let data = event.at("input");
    let value = if data.is_obj() { data.get("command").unwrap_or(data.at("cmd")) } else { data };
    match value {
        Json::List(items) => items.iter().map(Json::pystr).collect::<Vec<_>>().join(" "),
        Json::Str(text) => text.clone(),
        _ => String::new(),
    }
}

/// `posixpath.normpath`
fn normalize(path: &str) -> String {
    let slashes = if path.starts_with("//") && !path.starts_with("///") { "//" } else if path.starts_with('/') { "/" } else { "" };
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            ".." if parts.is_empty() && !slashes.is_empty() => {}
            _ => parts.push(part),
        }
    }
    let result = format!("{}{}", slashes, parts.join("/"));
    if result.is_empty() { ".".into() } else { result }
}

/// The path relative to the session directory when it lies inside it.
fn normalize_event_path(value: &str, cwd: &str) -> String {
    let drive = |text: &str| re!(r"^[A-Za-z]:").is_match(text);
    let path = value.replace('\\', "/");
    let base = cwd.replace('\\', "/");
    let base = base.trim_end_matches('/');
    let absolute = path.starts_with('/') || re!(r"^[A-Za-z]:/").is_match(&path);
    let path = normalize(&path);
    if absolute && !base.is_empty() {
        let fold = |text: &str| if drive(base) { text.to_lowercase() } else { text.to_string() };
        if fold(&path).starts_with(&(fold(base) + "/")) {
            return path.chars().skip(py::len(base) + 1).collect();
        }
    }
    path
}

fn hosts(event: &Json, command: &str) -> BTreeSet<String> {
    let pattern = re!(r#"(?i)\b(?:https?|wss?|ftp)://(?:[^\s/@"']*@)?(\[[0-9a-f:]+\]|[^\s/:"'?#]+)"#);
    let mut found = BTreeSet::new();
    let mut add = |text: &str| found.extend(pattern.captures_iter(text).iter().map(|m| m.g(1).to_lowercase().trim_matches(['[', ']']).into()));
    add(command);
    any_string(event.at("input"), "", &mut |key, text| {
        if URL_KEYS.contains(&key.to_lowercase().as_str()) {
            add(text);
        }
        false
    });
    found
}

fn matches(name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| fnmatch(name, pattern))
}

fn integrity_control(name: &str, events: &Events, problems: &Problems) -> ControlBuilder {
    let mut control = ControlBuilder::new("trace-integrity", "Tool-call log integrity");
    let last = events.last().map(|(_, event)| event.at("hash").pystr());
    if !problems.is_empty() {
        for (number, message) in problems {
            control.fail("AGT-TRC-001", make_evidence(name, *number, message, "text"), *message);
        }
    } else if events.is_empty() {
        control.note("empty-log", "Log content", Status::Unverified, "The log contains no tool calls.");
    } else if events[0].1.get("hash").is_none() {
        let message = "The log is not hash-chained, so later edits cannot be detected.";
        control.review("AGT-TRC-001", make_evidence(name, 1, "No hash field", "text"), message);
    } else {
        let head = last.unwrap_or_default();
        control.evaluated("AGT-TRC-001", format!("{} entries form an unbroken chain. Head: {}", events.len(), head));
    }
    control
}

pub fn audit_trace(trace_path: &str, policy_path: &str) -> py::Result<AuditResult> {
    let policy = load_agent_policy(policy_path)?;
    let (events, problems) = read_trace(trace_path)?;
    let name = py::file_name(trace_path);
    let integrity = integrity_control(&name, &events, &problems);
    let mut rules = ControlBuilder::new("trace-policy", "Tool-call policy");
    let mut data = ControlBuilder::new("trace-data", "Data exposure in tool calls");

    let refused = |event: &Json| matches!(text_of(event, "decision").to_lowercase().as_str(), "denied" | "deny" | "blocked");
    let executed: Vec<&(usize, Json)> = events.iter().filter(|(_, event)| !refused(event)).collect();
    if executed.is_empty() {
        for control in [&mut rules, &mut data] {
            control.note("empty-log", "Log content", Status::Unverified, "The log contains no executed tool calls.");
        }
    } else {
        rules.evaluated("AGT-TRC-002", format!("All {} calls use permitted tools.", executed.len()));
        data.evaluated("AGT-TRC-006", format!("No credentials in {} calls.", executed.len()));
        for (section, key, check, detail) in [
            ("commands", "deny", "AGT-TRC-003", "No command matches a denied pattern."),
            ("paths", "deny", "AGT-TRC-004", "All file access is inside the permitted paths."),
            ("paths", "write_roots", "AGT-TRC-004", "All file access is inside the permitted paths."),
            ("network", "allowed_hosts", "AGT-TRC-005", "All contacted hosts are listed."),
            ("tools", "require_approval", "AGT-TRC-007", "All calls that need approval record one."),
        ] {
            if policy.get(section, key).is_some() {
                rules.evaluated(check, detail);
            }
        }
    }

    let (allowed, denied) = (policy.list("tools", "allow"), policy.list("tools", "deny"));
    let (approvals, commands) = (policy.list("tools", "require_approval"), policy.list("commands", "deny"));
    let allowed_hosts = policy.get("network", "allowed_hosts");
    let (denied_paths, write_roots) = (policy.list("paths", "deny"), policy.get("paths", "write_roots"));
    for (number, event) in executed {
        let tool = text_of(event, "tool");
        let evidence = make_evidence(&name, *number, &describe(event), "json");
        let command = shell_command(event);
        if matches(&tool, &denied) || !matches(&tool, &allowed) {
            let label = if tool.is_empty() { "An unnamed tool" } else { &tool };
            rules.fail("AGT-TRC-002", evidence.clone(), format!("{} is not permitted by the policy.", label));
        }
        // "&&" and "||" are covered: the empty parts between their characters are skipped.
        let parts = command.split([';', '|', '&', '\n']).map(py::strip).filter(|part| !part.is_empty());
        let applies = |part: &str, pattern: &str| fnmatch(part, pattern) || pattern.strip_suffix(" *") == Some(part);
        if let Some(pattern) = parts.into_iter().find_map(|part| commands.iter().find(|p| applies(part, p))) {
            rules.fail("AGT-TRC-003", evidence.clone(), format!("The command matches the denied pattern {}.", pattern));
        }
        check_paths(&mut rules, &evidence, event, &tool, &command, &denied_paths, write_roots.as_deref());
        if let Some(allowed) = &allowed_hosts {
            for host in hosts(event, &command).iter().filter(|host| !matches(host, allowed)) {
                rules.fail("AGT-TRC-005", evidence.clone(), format!("{} is not a permitted host.", host));
            }
        }
        if event.at("credential_redacted").truthy() || any_string(event.at("input"), "", &mut is_credential) {
            data.finding("AGT-TRC-006", evidence.clone(), Extra::default());
        }
        let approval = event.at("approval").as_str();
        if matches(&tool, &approvals) && approval != Some("human") {
            if approval == Some("auto") {
                rules.fail("AGT-TRC-007", evidence, format!("{} ran with automatic approval.", tool));
            } else {
                rules.finding("AGT-TRC-007", evidence, Extra { result: Some(Status::Unverified), ..Extra::default() });
            }
        }
    }
    let sessions: BTreeSet<String> = events.iter().map(|(_, event)| text_of(event, "session")).collect();
    Ok(AuditResult {
        outcomes: [integrity, rules, data].into_iter().map(ControlBuilder::build).collect(),
        limitations: LIMITATIONS.iter().map(|l| l.to_string()).collect(),
        details: obj! {
            "calls" => events.len(),
            "sessions" => sessions.len(),
            "head" => events.last().map_or(Json::Null, |(_, event)| event.at("hash").clone()),
        },
    })
}

fn check_paths(
    rules: &mut ControlBuilder, evidence: &Evidence, event: &Json, tool: &str, command: &str, denied: &[String], write_roots: Option<&[String]>,
) {
    let cwd = text_of(event, "cwd");
    let targets: Vec<&str> = PATH_KEYS.iter().filter_map(|key| event.at("input").at(key).as_str()).collect();
    let words = command.split(|c| py::is_space(c) || matches!(c, '=' | '<' | '>')).map(|word| word.trim_matches(['"', '\'']));
    for value in targets.iter().copied().chain(words).filter(|value| !value.is_empty()) {
        let path = normalize_event_path(value, &cwd);
        if matches_any(re!(r"^([A-Za-z]:)?/+").find(&path).map_or(path.as_str(), |(_, end)| &path[end..]), denied) {
            rules.fail("AGT-TRC-004", evidence.clone(), format!("The call touches the denied path {}.", value));
            return;
        }
    }
    let Some(roots) = write_roots.filter(|_| re!(r"(?i)(write|edit|create|delete|move|rename|patch)").is_match(tool)) else { return };
    for value in targets {
        let path = normalize_event_path(value, &cwd);
        let outside = path.starts_with('/') || path.starts_with("..") || re!(r"^[A-Za-z]:").is_match(&path);
        if outside || !matches_any(&path, roots) {
            rules.fail("AGT-TRC-004", evidence.clone(), format!("{} is outside the permitted write locations.", value));
            return;
        }
    }
}
