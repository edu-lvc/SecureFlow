//! Agent hook that keeps a person in control of firewall edits.
//!
//! Reads the tool call that an agent is about to make (the `PreToolUse` format of Claude
//! Code) and decides whether it may continue, needs a person, or must stop. For a
//! confirmation the hook makes the preview itself, so the person approves the real effect
//! and not the agent's description.
//!
//! This is a guard rail for a cooperative agent, not a sandbox: a program that hides what it
//! does can still write files. Use file permissions or a separate account where that matters.

use super::config::Vendor;
use super::edit::{prepare_edit, EditResult};
use crate::args::{opt, parse_options, Args, Halt};
use crate::json::{parse, Json, Style};
use crate::obj;
use crate::py;
use crate::re;
use std::io::Read;
use std::path::{Path, PathBuf};

const MATCHER: &str = "Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit|mcp__.*";
/// Modes in which Claude Code can show a question. Every other mode, also a future one, is denied.
const ASKING_MODES: &[&str] = &["default", "plan", "acceptEdits", "auto"];
const MAX_REASON: usize = 5000;
const MENTION: &str =
    r"(?s)(?:edit|apply)-firewall(?:.*(?:--confirm|--allow)|[^\n;|&]*[$%])|write_edit|apply_plan|prepare_edit";
const SCRIPTS: &[&str] = &[".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs"];
const NOT_CONFIGS: &[&str] = &[".md", ".rst", ".py", ".js", ".ts", ".json", ".html", ".css"];
const READERS: &str = " cat bat less more head tail grep egrep fgrep rg ls dir file stat wc diff cmp sha256sum md5sum sed awk cut \
    sort uniq xmllint find test echo printf cd git jq get-content gc select-string get-filehash get-item get-childitem \
    compare-object measure-object test-path type true ";
const USE_EDITOR: &str = "This is a firewall configuration. Do not change it directly: write an edit request and preview it with \
    `secureflow edit-firewall --config <file> --edits <request.json>`.";

#[derive(PartialEq, Clone, Copy)]
pub enum Decision {
    Ask,
    Deny,
}

pub struct Verdict {
    decision: Decision,
    reason: String,
}

fn ask(reason: impl Into<String>) -> Option<Verdict> {
    Some(Verdict { decision: Decision::Ask, reason: reason.into() })
}
fn deny(reason: impl Into<String>) -> Option<Verdict> {
    Some(Verdict { decision: Decision::Deny, reason: reason.into() })
}

/// A verdict, or None when the call has nothing to do with firewall edits.
pub fn review_tool_call(data: &[u8]) -> Result<Option<Verdict>, String> {
    let wrong = |text: &str| Err(format!("ValueError: {}", text));
    let text = py::decode(data).map_err(|e| format!("UnicodeDecodeError: {}", e))?;
    let payload = parse(&text).map_err(|e| format!("JSONDecodeError: {}", e))?;
    if !payload.is_obj() {
        return wrong("the tool call must be an object");
    }
    let field = |data: &Json, name: &str| data.get(name).cloned().ok_or_else(|| format!("KeyError: '{}'", name));
    let (tool, input) = (field(&payload, "tool_name")?, field(&payload, "tool_input")?);
    let (Some(tool), true) = (tool.as_str(), input.is_obj()) else {
        return wrong("tool_name must be text and tool_input an object");
    };
    let cwd = match payload.at("cwd") {
        Json::Str(text) if !text.is_empty() => PathBuf::from(text),
        value if value.truthy() => return wrong("cwd must be text"),
        _ => std::env::current_dir().map_err(|e| format!("OSError: {}", e))?,
    };
    let verdict = if matches!(tool, "Bash" | "PowerShell") {
        let command = field(&input, "command")?;
        let Some(command) = command.as_str() else { return wrong("command must be text") };
        review_command(command, &cwd, tool == "PowerShell")
    } else if matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit") || writes(tool) {
        review_file_tool(&input, &cwd)
    } else {
        None
    };
    let asks = payload.get("permission_mode").is_none_or(|mode| mode.as_str().is_some_and(|m| ASKING_MODES.contains(&m)));
    Ok(verdict.map(|mut verdict| {
        if verdict.decision == Decision::Ask && !asks {
            verdict.decision = Decision::Deny;
            verdict.reason = format!(
                "This step needs a person, and the current permission mode does not ask one. Do not look for another way. \
                 Show the preview to the user and ask them to run the command in their own terminal.\n\n{}",
                clean(&verdict.reason)
            );
        }
        verdict.reason = clean(&verdict.reason);
        verdict
    }))
}

/// Whether the name of an MCP tool says that it changes something.
fn writes(tool: &str) -> bool {
    let name = tool.rsplit("__").next().unwrap_or_default();
    tool.starts_with("mcp__") && re!(r"(?i)write|edit|move|delete|remove|create|append|copy|rename|replace|patch|update").is_match(name)
}

// --- file tools ----------------------------------------------------------------------------

fn review_file_tool(data: &Json, cwd: &Path) -> Option<Verdict> {
    let keys = ["file_path", "notebook_path", "path", "source", "destination"];
    let paths: Vec<&str> = keys.iter().filter_map(|key| data.at(key).as_str()).collect();
    if paths.iter().any(|path| is_config(&resolve(path, cwd))) {
        return deny(USE_EDITOR);
    }
    let content = data.at("content").as_str()?;
    let other = paths.first().is_some_and(|path| NOT_CONFIGS.iter().any(|end| path.to_lowercase().ends_with(end)));
    if !other && Vendor::detect(content.as_bytes()).is_some() {
        return deny(USE_EDITOR);
    }
    None
}

/// The extension in lower case, with its dot.
fn suffix(path: &Path) -> String {
    let end = path.extension().map(|e| e.to_string_lossy().to_lowercase()).filter(|e| !e.is_empty());
    end.map_or_else(String::new, |e| format!(".{}", e))
}

fn is_config(path: &Path) -> bool {
    if NOT_CONFIGS.contains(&suffix(path).as_str()) || !path.is_file() {
        return false;
    }
    let mut start = Vec::new();
    let read = std::fs::File::open(path).and_then(|file| file.take(65536).read_to_end(&mut start));
    read.is_ok() && Vendor::detect(&start).is_some()
}

fn resolve(text: &str, cwd: &Path) -> PathBuf {
    if cfg!(windows) {
        // Git Bash notation
        if let Some(drive) = re!(r"^/([a-zA-Z])/([^\n]*)\z").captures(text) {
            return PathBuf::from(format!("{}:/{}", drive.g(1), drive.g(2)));
        }
    }
    cwd.join(expand_user(text))
}

/// `os.path.expanduser`
fn expand_user(text: &str) -> PathBuf {
    let plain = PathBuf::from(text);
    let Some(rest) = text.strip_prefix('~') else { return plain };
    let end = rest.find(|c| c == '/' || (cfg!(windows) && c == '\\')).unwrap_or(rest.len());
    let (user, rest) = rest.split_at(end);
    let home = if user.is_empty() {
        std::env::home_dir()
    } else if cfg!(windows) {
        // Other profiles are next to the one of the current user.
        let own = std::env::home_dir().filter(|home| {
            let current = py::env("USERNAME");
            current.as_deref() == Some(user) || home.file_name().map(|n| n.to_string_lossy().into_owned()) == current
        });
        own.map(|home| if py::env("USERNAME").as_deref() == Some(user) { home } else { home.with_file_name(user) })
    } else {
        let users = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let entry = users.lines().map(|line| line.split(':').collect::<Vec<_>>()).find(|entry| entry[0] == user);
        entry.and_then(|entry| entry.get(5).map(PathBuf::from))
    };
    home.map_or(plain, |home| PathBuf::from(format!("{}{}", py::display(&home).trim_end_matches('/'), rest)))
}

// --- commands ------------------------------------------------------------------------------

type Words = Vec<String>;

fn review_command(command: &str, cwd: &Path, powershell: bool) -> Option<Verdict> {
    let plain = command.replace(['"', '\'', '\\', '^', '`'], "");
    // Unbalanced quotes and here-documents have no segments.
    let segments = segments(command, powershell).unwrap_or_default();
    for (index, words) in segments.iter().enumerate() {
        let name = words.iter().position(|word| matches!(word.as_str(), "edit-firewall" | "apply-firewall"));
        let Some(name) = name.filter(|at| words[*at] == "edit-firewall") else { continue };
        if words.iter().any(|word| matches!(word.split('=').next(), Some("--confirm" | "--allow"))) {
            let place = directory(&segments[..index], cwd);
            let others = segments.iter().enumerate().any(|(i, item)| i != index && item.first().is_some_and(|word| word != "cd"));
            return review_edit(&words[name + 1..], place.as_deref(), others);
        }
    }
    if re!(MENTION).is_match(&plain) {
        return ask(
            "This command may write a firewall configuration, and its effect could not be previewed. \
             Approve it only if you know what it does.",
        );
    }
    segments.iter().enumerate().find_map(|(index, words)| {
        let here = directory(&segments[..index], cwd).unwrap_or_else(|| cwd.to_path_buf());
        review_words(words, &here)
    })
}

/// Split a command line into simple commands, each a list of words. None if a quote is open.
fn segments(command: &str, powershell: bool) -> Option<Vec<Words>> {
    let mut text = re!(r"[\\`]\r?\n").sub(command, |_| " ".into());
    if powershell {
        text = text.replace('\\', "/"); // PowerShell accepts both separators on every system
    }
    let mut result = Vec::new();
    for line in py::splitlines(&text) {
        let mut words = Vec::new();
        for word in split_words(line)? {
            if !word.is_empty() && word.chars().all(|c| ";|&()".contains(c)) {
                result.push(std::mem::take(&mut words));
            } else {
                words.push(word);
            }
        }
        result.push(words);
    }
    Some(result)
}

/// The words of one line as a POSIX shell sees them; a run of `;|&<>()` is a word of its own.
fn split_words(line: &str) -> Option<Words> {
    let special = |c: char| ";|&<>()".contains(c);
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.peek().copied() {
        if matches!(c, ' ' | '\t' | '\r' | '\n') {
            chars.next();
            continue;
        }
        let mut word = String::new();
        if special(c) {
            while let Some(c) = chars.next_if(|c| special(*c)) {
                word.push(c);
            }
            words.push(word);
            continue;
        }
        while let Some(c) = chars.next_if(|c| !special(*c) && !matches!(c, ' ' | '\t' | '\r' | '\n')) {
            match c {
                '\\' => word.push(chars.next()?),
                '\'' => loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                },
                '"' => loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => {
                            let c = chars.next()?;
                            if !matches!(c, '"' | '\\') {
                                word.push('\\');
                            }
                            word.push(c);
                        }
                        c => word.push(c),
                    }
                },
                c => word.push(c),
            }
        }
        words.push(word);
    }
    Some(words)
}

/// The directory after the preceding `cd` commands, or None if it is unknown.
fn directory(earlier: &[Words], cwd: &Path) -> Option<PathBuf> {
    let mut cwd = cwd.to_path_buf();
    for words in earlier {
        if words.first().is_some_and(|word| matches!(word.to_lowercase().as_str(), "cd" | "pushd" | "set-location" | "sl")) {
            if words.len() != 2 || re!(r"[$`%*]|^-").is_match(&words[1]) {
                return None;
            }
            cwd = resolve(&words[1], &cwd);
        }
    }
    Some(cwd)
}

fn review_words(words: &[String], cwd: &Path) -> Option<Verdict> {
    if words.iter().take(4).any(|word| re!(r"secureflow(-gate)?(\.py|\.exe)?\z").is_match(word)) {
        return None; // the other commands of SecureFlow never change their input
    }
    let first = words.first()?;
    let program = first.rsplit(['\\', '/']).next().unwrap_or_default().to_lowercase();
    let in_place = first == "sed" && words[1..].iter().any(|word| re!(r"^(?:-[a-zA-Z]*i|--in-place)").is_match(word));
    let reader = !program.is_empty() && READERS.contains(&format!(" {} ", program)) && !in_place;
    for (index, word) in words.iter().enumerate() {
        let path = resolve(word, cwd);
        let redirected = index > 0 && words[index - 1].contains('>') && words[index - 1].chars().all(|c| matches!(c, '>' | '&'));
        if (!reader || redirected) && is_config(&path) {
            let text = "This command may change the firewall configuration";
            return ask(format!("{} {} without the checks of edit-firewall. {}", text, word, USE_EDITOR));
        }
        if !reader && SCRIPTS.contains(&suffix(&path).as_str()) && script_confirms(&path) {
            return ask(format!("The script {} may write a firewall configuration. Read it before you approve.", word));
        }
    }
    None
}

fn script_confirms(path: &Path) -> bool {
    if !std::fs::metadata(path).is_ok_and(|data| data.is_file() && data.len() <= 1024 * 1024) {
        return false;
    }
    let text = std::fs::read(path).map(|data| py::newlines(String::from_utf8_lossy(&data).into_owned()));
    text.is_ok_and(|text| re!(MENTION).is_match(&text))
}

// --- confirmation --------------------------------------------------------------------------

/// The options of edit-firewall. An error means that the effect cannot be determined.
fn arguments(words: &[String]) -> py::Result<Args> {
    let end = words.iter().position(|word| word.contains('>')).unwrap_or(words.len());
    let words = &words[..end];
    if words.iter().any(|word| re!(r"[$`]|%\w+%").is_match(word)) {
        return Err("it contains variables or substitutions".into());
    }
    let mut options: Vec<_> =
        ["--config", "--edits", "--output", "--confirm", "--report", "--commands"].into_iter().map(|name| opt(name, "")).collect();
    options.push(opt("--vendor", "").default("auto"));
    options.push(opt("--allow", "").repeatable());
    let mut unknown = Vec::new();
    match parse_options(&options, false, false, words, &mut unknown) {
        Err(Halt::Error(message)) => Err(message.into()),
        Ok(args) if unknown.is_empty() => Ok(args),
        _ => Err(format!("unrecognized arguments: {}", unknown.join(" ")).into()),
    }
}

fn preview(words: &[String], cwd: Option<&Path>) -> py::Result<(EditResult, Args)> {
    let args = arguments(words)?;
    let (Some(cwd), Some(config), Some(edits)) = (cwd, args.set("--config"), args.set("--edits")) else {
        return Err("the files cannot be determined".into());
    };
    let request = parse(py::read_text(resolve(edits, cwd))?.trim_start_matches('\u{feff}'))?;
    let config = py::path_str(&py::display(resolve(config, cwd)));
    let result = prepare_edit(&config, &request, args.value("--vendor"), args.all("--allow"))?;
    Ok((result, args))
}

fn review_edit(words: &[String], cwd: Option<&Path>, others: bool) -> Option<Verdict> {
    let (result, args) = match preview(words, cwd) {
        Ok(found) => found,
        Err(error) => {
            return deny(format!(
                "The edit could not be previewed: {}. Use one plain command with literal file names and the hash from the preview.",
                error.0.trim_end_matches('.')
            ))
        }
    };
    if !result.ok() {
        let problems: Vec<String> = result.problems.iter().map(|p| format!("- {}: {}", p.str_at("code"), p.str_at("message"))).collect();
        return deny(format!("The edit is refused:\n{}", problems.join("\n")));
    }
    if args.set("--confirm").is_some_and(|hash| hash.to_lowercase() != result.sha256()) {
        return deny(
            "The hash does not belong to the current result. A file changed or the preview is old. \
             Make a new preview and show it to the user.",
        );
    }
    ask(summary(&result, &args, others))
}

fn summary(result: &EditResult, args: &Args, others: bool) -> String {
    let mut lines: Vec<String> = Vec::new();
    if args.set("--confirm").is_some() {
        lines.push("SecureFlow made this preview from the files.".into());
        let output = args.set("--output").unwrap_or("(no output given)");
        lines.push(format!("Writes {}. The original {} stays unchanged.", output, args.value("--config")));
    } else {
        lines.push("The agent wants to accept a refusal (preview only).".into());
    }
    if others {
        lines.push("CAUTION: the command line contains other commands that are not described here.".into());
    }
    if !result.vdom.is_empty() {
        lines.push(format!("FortiGate VDOM {}.", result.vdom));
    }
    lines.push("Changes:".into());
    list(&mut lines, &result.operations, 12, |item| {
        format!("- {} {}: {}", item.str_at("op"), item.str_at("id"), short(item.str_at("summary"), 260))
    });
    lines.push(if result.impact.is_empty() { "Traffic that changes: none of the compared flows." } else { "Traffic that changes:" }.into());
    list(&mut lines, &result.impact, 12, |flow| format!("- {}", describe_flow(flow)));
    list(&mut lines, &result.waived, 6, |item| {
        format!("Accepted refusal: {}: {}", item.str_at("code"), short(item.str_at("message"), 300))
    });
    list(&mut lines, &result.warnings, 6, |text| format!("Warning: {}", short(text, 300)));
    lines.join("\n")
}

/// `lan -> dmz tcp/443: block -> pass`
pub fn describe_flow(flow: &Json) -> String {
    let s = |key: &str| flow.str_at(key);
    let port = flow.at("port").as_int().filter(|p| *p != 0).map_or_else(String::new, |p| format!("/{}", p));
    format!("{} -> {} {}{}: {} -> {}", s("from"), s("to"), s("protocol"), port, s("before"), s("after"))
}

fn list<T>(lines: &mut Vec<String>, items: &[T], limit: usize, show: impl Fn(&T) -> String) {
    lines.extend(items.iter().take(limit).map(show));
    if items.len() > limit {
        lines.push(format!("- ... {} more; see the full preview", items.len() - limit));
    }
}

fn short(text: &str, limit: usize) -> String {
    let text = py::squeeze(text);
    let start = py::head(&text, limit);
    if start.len() == text.len() { text } else { format!("{}...", start) }
}

fn clean(text: &str) -> String {
    let text: String = text.chars().map(|c| if c == '\n' || py::printable(c) { c } else { ' ' }).collect();
    let start = py::head(&text, MAX_REASON);
    if start.len() == text.len() { text } else { format!("{}\n... (shortened)", start) }
}

pub fn hook_output(verdict: &Verdict) -> String {
    let output = obj! {
        "hookEventName" => "PreToolUse",
        "permissionDecision" => if verdict.decision == Decision::Ask { "ask" } else { "deny" },
        "permissionDecisionReason" => &verdict.reason,
    };
    obj! {"hookSpecificOutput" => output}.dump(&Style { indent: None, sort: false, ascii: true, item: ", ", key: ": " })
}

/// Settings for Claude Code. The command runs without a shell, so paths need no quoting.
pub fn hook_settings(command: &str) -> Json {
    let handler = obj! {
        "type" => "command",
        "command" => command,
        "args" => vec!["guard-firewall"],
        "timeout" => 120i64,
        "onFailure" => "block",
    };
    obj! {"hooks" => obj! {"PreToolUse" => vec![obj! {"matcher" => MATCHER, "hooks" => vec![handler]}]}}
}
