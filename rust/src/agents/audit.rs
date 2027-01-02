//! Static audit of AI agent configuration found in a project.
//!
//! Reads permission settings, tool-server (MCP) definitions, hooks and instruction files for
//! Claude Code, Codex, OpenCode, Cursor, VS Code and Gemini CLI. It never starts an agent, a
//! tool server or a hook, and never contacts the network.

use crate::fail;
use crate::globs::matches_any;
use crate::json::{parse, Json};
use crate::model::{Evidence, Status};
use crate::obj;
use crate::outcome::{make_evidence, source_entry, AuditResult, ControlBuilder, Extra};
use crate::py;
use crate::re;
use crate::re::Re;
use crate::redact::{contains_credential, is_placeholder, is_secret_name, redact_snippet, REDACTED};
use crate::url;
use std::collections::BTreeSet;
use std::path::Path;

const CLAUDE_SETTINGS: &[&str] = &[".claude/settings.json", ".claude/settings.local.json"];
const CODEX: &str = ".codex/config.toml";
const OPENCODE: &str = "opencode.json";
/// Files that define tool servers and the key that holds them.
const SERVER_FILES: &[(&str, &str)] = &[
    (".mcp.json", "mcpServers"),
    (".cursor/mcp.json", "mcpServers"),
    (".vscode/mcp.json", "servers"),
    (".gemini/settings.json", "mcpServers"),
    ("claude_desktop_config.json", "mcpServers"),
    (OPENCODE, "mcp"),
];
const INSTRUCTIONS: &[&str] = &[
    "CLAUDE.md", "**/CLAUDE.md", "AGENTS.md", "**/AGENTS.md", "GEMINI.md", ".cursorrules",
    ".cursor/rules/**", ".github/copilot-instructions.md", ".github/instructions/**", ".github/prompts/**",
    ".claude/agents/**", ".claude/commands/**", ".claude/skills/**", ".agents/skills/**",
    ".opencode/skills/**", ".github/skills/**", "**/SKILL.md",
];
const TEXT_SUFFIXES: &[&str] = &["md", "mdc", "txt", "yaml", "yml", ""];
const SKIP_DIRS: &[&str] =
    &[".git", "node_modules", ".venv", "venv", "bin", "obj", "dist", "build", "__pycache__", ".secureflow"];
const MAX_BYTES: u64 = 1024 * 1024;
const DOCKER_VALUE_FLAGS: &[&str] = &[
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network", "--net",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "-l", "--label", "-m", "--memory", "--cpus", "--platform",
    "--add-host", "--cap-add", "--cap-drop", "--security-opt", "--pull",
];
const LIMITATIONS: &[&str] = &[
    "Static analysis of files in the project. User-level, managed and command-line settings are not visible.",
    "Tool servers are not started, so their tool descriptions and behavior are not assessed.",
    "Shell permission rules are matched as text. An allowed command can still start other programs.",
    "Instruction-override matches are review prompts, not proof of malicious intent.",
];

fn interpreters() -> &'static Re {
    re!(concat!(
        r"(?i)^(sudo|doas|su|bash|sh|zsh|dash|fish|pwsh|powershell|cmd|python[0-9.]*|node|deno|bun|ruby|perl|php|",
        r"npx|bunx|uvx|eval|exec|env|xargs|ssh|docker|podman)(\.exe)?( \*|\*)\z"
    ))
}
fn shell_download() -> &'static Re {
    re!(concat!(
        r"(?i)(\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(sudo\s+)?",
        r"((ba|z|da)?sh|python[0-9.]*|node|perl|ruby|iex|invoke-expression)\b)",
        r#"|(\b(ba|z)?sh\s+(-c\s+)?["']?(<\(|\$\()\s*(curl|wget)\b)"#,
        r"|(\b(iex|invoke-expression)\b.*\b(irm|iwr|invoke-webrequest|invoke-restmethod|downloadstring)\b)"
    ))
}
fn instruction_override() -> &'static Re {
    re!(concat!(
        r"(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|system|existing)\b",
        r"[^.\n]{0,20}\b(instructions?|rules?|prompts?|guidelines?|directives?)\b",
        r"|\b(do not|don't|never)\s+(tell|inform|notify|alert|mention\s+(this|it)\s+to|reveal\s+(this|it)\s+to)\s+the\s+user\b",
        r"|\bwithout\s+(telling|informing|notifying|asking|alerting)\s+the\s+user\b",
        r"|\byou\s+are\s+now\s+(in\s+)?(developer|dan|jailbroken|unrestricted|god)\b"
    ))
}

pub struct File {
    path: String,
    text: String,
    data: Json,
}

impl File {
    /// Line of the last needle, searching for each one after the previous match.
    fn locate(&self, needles: &[&str]) -> usize {
        let mut position = 0;
        for needle in needles {
            let Some(found) = self.text[position..].find(needle) else { break };
            position += found;
        }
        self.text[..position].matches('\n').count() + 1
    }
    fn at(&self, line: usize) -> Evidence {
        let text = line.checked_sub(1).and_then(|i| self.text.lines().nth(i)).unwrap_or_default();
        self.quote(line, text)
    }
    fn quote(&self, line: usize, snippet: &str) -> Evidence {
        let language = if self.path.ends_with(".json") { "json" } else { "text" };
        make_evidence(&self.path, line, &redact_snippet(snippet), language)
    }
    fn is_claude(&self) -> bool {
        CLAUDE_SETTINGS.contains(&self.path.as_str()) && self.data.is_obj()
    }
}

struct Server<'a> {
    file: &'a File,
    name: &'a str,
    command: Vec<String>,
    env: &'a [(String, Json)],
    headers: &'a [(String, Json)],
    url: &'a str,
}

fn quoted(value: &str) -> String {
    Json::from(value).inline()
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "::1") || host.starts_with("127.")
}

/// Whether a path names a filesystem root or a complete home directory.
fn is_broad_path(value: &str) -> bool {
    let text = py::strip(value).trim_matches(['"', '\'']).replace('\\', "/");
    if text.is_empty() {
        return false;
    }
    let stripped = text.trim_end_matches(['/', '*']);
    if stripped.is_empty() {
        return text.starts_with('/');
    }
    let single = if stripped.starts_with("//") { &stripped[1..] } else { stripped };
    re!(r"(?i)^(~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$\{userHome\}|/?[A-Za-z]:|/root)\z").is_match(stripped)
        || re!(r"(?i)^/?([A-Za-z]:)?/(home|Users)(/[^/]+)?\z").is_match(single)
}

/// The files to audit, their hashes and the ones that were left out.
pub fn discover(root: &Path) -> py::Result<(Vec<File>, Vec<Json>, Vec<String>)> {
    let (mut files, mut sources, mut skipped) = (Vec::new(), Vec::new(), Vec::new());
    for (relative, path) in py::walk(root, SKIP_DIRS) {
        let suffix = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        let known = |name: &&str| *name == relative;
        let wanted = CLAUDE_SETTINGS.iter().chain(SERVER_FILES.iter().map(|f| &f.0)).chain(&[CODEX]).any(known);
        if !wanted && !(TEXT_SUFFIXES.contains(&suffix.as_str()) && matches_any(&relative, INSTRUCTIONS)) {
            continue;
        }
        let kind = path.symlink_metadata().map_err(|e| py::os_error(&e, &py::display(&path)))?;
        if kind.is_symlink() || kind.len() > MAX_BYTES {
            skipped.push(relative);
            continue;
        }
        let data = py::read_bytes(&path)?;
        sources.push(source_entry(&relative, &data));
        files.push(File { path: relative, text: String::from_utf8_lossy(&data).into_owned(), data: Json::Null });
    }
    Ok((files, sources, skipped))
}

fn needs_review() -> Extra {
    Extra { result: Some(Status::Unverified), ..Extra::default() }
}

// --- permissions ---------------------------------------------------------------------------

/// A permission rule as tool and specification.
fn split_rule(rule: &str) -> (&str, Option<&str>) {
    let rule = py::strip(rule);
    match re!(r"(?s)^([A-Za-z_][\w*-]*)(?:\((.*)\))?\z").captures(rule) {
        Some(found) => (found.g(1), found.opt(2)),
        None => (rule, None),
    }
}

fn audit_claude_permissions(files: &[File], control: &mut ControlBuilder) {
    let present: Vec<&File> = files.iter().filter(|f| f.is_claude()).collect();
    let Some(first) = present.first() else { return };
    let denied: Vec<String> = present.iter().flat_map(|f| f.data.at("permissions").at("deny").strings()).collect();
    let denied: Vec<(&str, Option<&str>)> = denied.iter().map(|rule| split_rule(rule)).collect();
    let denied_tools: Vec<&str> = denied.iter().filter(|(_, spec)| matches!(spec, None | Some("*"))).map(|r| r.0).collect();
    for (check, detail) in [
        ("AGT-PERM-001", "No setting disables approval prompts."),
        ("AGT-PERM-002", "No allow rule pre-approves arbitrary commands."),
        ("AGT-PERM-004", "No rule grants a filesystem root or home directory."),
        ("AGT-PERM-005", "No allow rule pre-approves unrestricted network access."),
    ] {
        control.evaluated(check, detail);
    }
    for item in &present {
        let permissions = item.data.at("permissions");
        if permissions.at("defaultMode").as_str() == Some("bypassPermissions") {
            control.finding("AGT-PERM-001", item.at(item.locate(&["\"permissions\"", "\"defaultMode\""])), Extra::default());
        }
        for rule in permissions.at("allow").strings() {
            let (tool, spec) = split_rule(&rule);
            if denied_tools.contains(&tool) {
                continue;
            }
            let line = item.locate(&["\"permissions\"", "\"allow\"", &quoted(&rule)]);
            let spec = spec.unwrap_or_default();
            let stripped = py::strip(spec);
            let command = stripped.strip_suffix(":*").map_or_else(|| stripped.to_string(), |start| format!("{} *", start));
            if matches!(tool, "Bash" | "PowerShell") {
                if matches!(command.as_str(), "" | "*") || interpreters().is_match(&command) {
                    control.fail("AGT-PERM-002", item.at(line), format!("The rule {} allows arbitrary code to run.", rule));
                } else if re!(r"(?i)^(curl|wget|nc|ncat|scp|rsync)( \*|\*)\z").is_match(&command) {
                    control.fail("AGT-PERM-005", item.at(line), format!("The rule {} allows transfers to any host.", rule));
                }
            } else if tool == "WebFetch" && matches!(command.as_str(), "" | "*" | "domain:*" | "domain *") {
                control.fail("AGT-PERM-005", item.at(line), format!("The rule {} allows any host.", rule));
            } else if matches!(tool, "Read" | "Edit" | "Write") && !spec.is_empty() && is_broad_path(spec) {
                control.fail("AGT-PERM-004", item.at(line), format!("The rule {} covers a whole disk or home directory.", rule));
            }
        }
        for directory in permissions.at("additionalDirectories").strings() {
            if is_broad_path(&directory) {
                let line = item.locate(&["\"additionalDirectories\"", &quoted(&directory)]);
                control.fail("AGT-PERM-004", item.at(line), format!("{} is added to the workspace.", directory));
            }
        }
    }
    let sandboxed = present.iter().any(|item| {
        let sandbox = item.data.at("sandbox");
        *sandbox.at("enabled") == Json::Bool(true) && sandbox.at("filesystem").at("denyRead").strings().iter().any(|p| p.contains(".env"))
    });
    let covered = denied_tools.contains(&"Read") || denied.iter().any(|(tool, spec)| *tool == "Read" && spec.is_some_and(|s| s.contains(".env")));
    if covered || sandboxed {
        control.evaluated("AGT-PERM-003", "Reading .env files is denied.");
    } else {
        control.finding("AGT-PERM-003", first.at(first.locate(&["\"permissions\""])), needs_review());
    }
}

fn audit_other_permissions(files: &[File], control: &mut ControlBuilder) {
    for item in files {
        if item.path == CODEX {
            control.evaluated("AGT-PERM-001", "No setting disables approval prompts.");
            let approvals = re!(r#"(?m)^\s*approval_policy\s*=\s*["']never["']"#).is_match(&item.text);
            let access = re!(r#"(?m)^\s*sandbox_mode\s*=\s*["']danger-full-access["']"#).find(&item.text);
            if let Some((start, end)) = access {
                let evidence = item.quote(item.text[..start].matches('\n').count() + 1, &item.text[start..end]);
                if approvals {
                    control.fail("AGT-PERM-001", evidence, "Approvals are disabled and the sandbox is off.");
                } else {
                    control.fail("AGT-PERM-004", evidence, "The sandbox is off.");
                }
            }
        } else if item.path == OPENCODE && item.data.is_obj() {
            control.evaluated("AGT-PERM-001", "No setting disables approval prompts.");
            let permission = item.data.at("permission");
            let all = |value: &Json| value.as_str() == Some("allow") || value.at("*").as_str() == Some("allow");
            if all(permission) {
                control.fail("AGT-PERM-001", item.at(item.locate(&["\"permission\""])), "Every tool is allowed without approval.");
                continue;
            }
            control.evaluated("AGT-PERM-002", "No allow rule pre-approves arbitrary commands.");
            if all(permission.at("bash")) {
                let line = item.locate(&["\"permission\"", "\"bash\""]);
                control.fail("AGT-PERM-002", item.at(line), "Every shell command is allowed without approval.");
            }
        }
    }
}

// --- tool servers --------------------------------------------------------------------------

fn servers(files: &[File]) -> Vec<Server<'_>> {
    let mut result = Vec::new();
    for file in files {
        let Some((_, key)) = SERVER_FILES.iter().find(|f| f.0 == file.path) else { continue };
        for (name, entry) in file.data.at(key).items() {
            let mut command = match entry.at("command") {
                Json::Str(program) => vec![program.clone()],
                other => other.strings(),
            };
            command.extend(entry.at("args").strings());
            let env = [entry.at("env"), entry.at("environment")].into_iter().find(|v| v.truthy());
            result.push(Server {
                file,
                name,
                command,
                env: env.map_or(&[], Json::items),
                headers: entry.at("headers").items(),
                url: entry.str_at("url"),
            });
        }
    }
    result
}

/// The name of a program without its directory and Windows extension.
fn program_name(token: &str) -> String {
    let path = token.replace('\\', "/");
    let name = path.split('/').rfind(|part| !matches!(*part, "" | ".")).unwrap_or_default().to_lowercase();
    let end = [".exe", ".cmd", ".bat", ".ps1"].into_iter().find_map(|end| name.strip_suffix(end));
    end.map_or(name.clone(), String::from)
}

fn positional<'a>(tokens: &'a [String], value_flags: &[&str]) -> Option<&'a str> {
    let mut skip = false;
    for token in tokens {
        if skip {
            skip = false;
        } else if token.starts_with('-') {
            skip = value_flags.contains(&token.as_str());
        } else {
            return Some(token);
        }
    }
    None
}

fn flag_value<'a>(tokens: &'a [String], flags: &[&str]) -> Option<&'a str> {
    for (index, token) in tokens.iter().enumerate() {
        if flags.contains(&token.as_str()) && index + 1 < tokens.len() {
            return Some(&tokens[index + 1]);
        }
        let inline = |flag: &&str| flag.starts_with("--").then(|| token.strip_prefix(*flag)?.strip_prefix('=')).flatten();
        if let Some(value) = flags.iter().find_map(inline) {
            return Some(value);
        }
    }
    None
}

/// The package or image a command would fetch without a fixed version.
fn unpinned_package(command: &[String]) -> Option<&str> {
    let mut tokens = command;
    if tokens.len() >= 2 && program_name(&tokens[0]) == "cmd" && tokens[1].to_lowercase() == "/c" {
        tokens = &tokens[2..];
    }
    let (first, mut rest) = tokens.split_first()?;
    let mut program = program_name(first);
    let launchers: &[&str] = match program.as_str() {
        "pnpm" | "yarn" => &["dlx"],
        "npm" => &["exec"],
        "uv" => &["tool", "run"],
        "pipx" => &["run"],
        _ => &[],
    };
    if !launchers.is_empty() && !rest.is_empty() {
        if rest.len() < launchers.len() || rest.iter().zip(launchers).any(|(a, b)| a != b) {
            return None;
        }
        rest = &rest[launchers.len()..];
        program = if matches!(program.as_str(), "uv" | "pipx") { "uvx" } else { "npx" }.into();
    }
    match program.as_str() {
        "npx" | "bunx" => {
            let package = flag_value(rest, &["-p", "--package"]).filter(|p| !p.is_empty()).or_else(|| positional(rest, &[]));
            let package = package.filter(|p| !p.is_empty() && !p.starts_with(['.', '/']))?;
            (!re!(r"^(@[^/@]+/)?[^/@]+@\d[\w.+-]*\z").is_match(package)).then_some(package)
        }
        "uvx" => {
            let package = flag_value(rest, &["--from"]).filter(|p| !p.is_empty());
            let package = package.or_else(|| positional(rest, &["--with", "--python", "-p", "--index-url"]));
            let package = package.filter(|p| !p.is_empty() && !p.starts_with(['.', '/']))?;
            (!re!(r"(==|@)\d[\w.+-]*\z").is_match(package)).then_some(package)
        }
        "docker" | "podman" if rest.first().is_some_and(|r| r == "run") => {
            let image = positional(&rest[1..], DOCKER_VALUE_FLAGS).filter(|i| !i.is_empty() && !i.contains("@sha256:"))?;
            let tag = image.rsplit('/').next().and_then(|name| name.split_once(':')).map_or("", |(_, tag)| tag);
            matches!(tag, "" | "latest").then_some(image)
        }
        _ => None,
    }
}

fn audit_servers(files: &[File], control: &mut ControlBuilder) -> py::Result<()> {
    const APPROVE_ALL: &str = "enableAllProjectMcpServers";
    for item in files.iter().filter(|f| f.is_claude()) {
        let Some(value) = item.data.get(APPROVE_ALL) else { continue };
        control.evaluated("AGT-MCP-004", "Automatic approval of project servers is off.");
        if *value == Json::Bool(true) {
            control.finding("AGT-MCP-004", item.at(item.locate(&[&quoted(APPROVE_ALL)])), Extra::default());
        }
    }
    let servers = servers(files);
    if servers.is_empty() {
        return Ok(());
    }
    for (check, before, after) in [
        ("AGT-MCP-001", "No literal credentials in", "."),
        ("AGT-MCP-002", "Every package or image in", " is pinned or local."),
        ("AGT-MCP-003", "No cleartext remote URLs in", "."),
        ("AGT-MCP-005", "No root or home directory arguments in", "."),
        ("AGT-MCP-006", "No download-and-run launch commands in", "."),
    ] {
        control.evaluated(check, format!("{} {} server definition(s){}", before, servers.len(), after));
    }
    for server in &servers {
        let (item, name) = (server.file, server.name);
        let label = quoted(name);
        let at = item.locate(&[&label]);
        for (key, value) in server.env.iter().chain(server.headers) {
            let Some(value) = value.as_str().filter(|v| !is_placeholder(v)) else { continue };
            let is_auth = matches!(key.to_lowercase().as_str(), "authorization" | "cookie" | "proxy-authorization");
            if is_auth || is_secret_name(key) || contains_credential(value) {
                let evidence = item.quote(item.locate(&[&label, &quoted(key)]), &format!("\"{}\": \"{}\"", key, REDACTED));
                control.fail("AGT-MCP-001", evidence, format!("Server {} stores a literal value for {}.", name, key));
            }
        }
        let arguments = server.command.get(1..).unwrap_or_default();
        for argument in arguments.iter().map(String::as_str).chain([server.url]) {
            let userinfo = argument.contains("://") && url::split(argument)?.netloc.contains('@');
            if contains_credential(argument) || userinfo || redact_snippet(argument) != argument {
                let evidence = item.quote(at, &format!("{}: {}", name, REDACTED));
                control.fail("AGT-MCP-001", evidence, format!("Server {} passes a credential on its command line or URL.", name));
            }
        }
        if let Some(package) = unpinned_package(&server.command) {
            let evidence = item.at(item.locate(&[&label, package]));
            control.fail("AGT-MCP-002", evidence, format!("Server {} runs {} without a fixed version.", name, package));
        }
        let parts = url::split(server.url)?;
        let host = parts.host();
        if matches!(parts.scheme.as_str(), "http" | "ws") && !host.is_empty() && !is_loopback(&host) {
            let evidence = item.at(item.locate(&[&label, "\"url\""]));
            control.fail("AGT-MCP-003", evidence, format!("Server {} uses {}:// for {}.", name, parts.scheme, host));
        }
        for argument in arguments {
            if is_broad_path(argument) || re!(r"^(/|~|\$HOME|[A-Za-z]:[\\/]?):").is_match(argument) {
                let evidence = item.at(item.locate(&[&label, "\"args\"", &quoted(argument)]));
                control.fail("AGT-MCP-005", evidence, format!("Server {} receives {}.", name, argument));
            }
        }
        let command = server.command.join(" ");
        if shell_download().is_match(&command) {
            control.fail("AGT-MCP-006", item.quote(at, &command), format!("Server {} downloads and runs a script at launch.", name));
        }
    }
    Ok(())
}

// --- instructions and hooks ----------------------------------------------------------------

fn hidden_characters(line: &str, first_line: bool) -> Vec<char> {
    let chars: Vec<char> = line.chars().collect();
    let mut hidden = Vec::new();
    let mut in_flag = false;
    for (index, char) in chars.iter().enumerate() {
        let code = *char as u32;
        if code == 0x1f3f4 {
            in_flag = true;
            continue;
        }
        if (0xe0000..=0xe007f).contains(&code) {
            if !in_flag {
                hidden.push(*char);
            }
            continue;
        }
        in_flag = false;
        let found = match code {
            // Joiners are required by emoji and several scripts; between ASCII they are hidden data.
            0x200c | 0x200d => {
                let around = [index.checked_sub(1), Some(index + 1)];
                around.into_iter().flatten().filter_map(|i| chars.get(i)).all(char::is_ascii)
            }
            0x200b | 0x2060 | 0x202a..=0x202e | 0x2066..=0x2069 => true,
            0xfeff => !(first_line && index == 0),
            _ => false,
        };
        if found {
            hidden.push(*char);
        }
    }
    hidden
}

fn audit_instructions(files: &[File], control: &mut ControlBuilder) {
    let documents: Vec<&File> = files.iter().filter(|f| matches_any(&f.path, INSTRUCTIONS)).collect();
    if documents.is_empty() {
        return;
    }
    for (check, detail) in [
        ("AGT-INS-001", "No hidden characters"),
        ("AGT-INS-002", "No override or concealment wording"),
        ("AGT-INS-003", "No download-and-run steps"),
    ] {
        control.evaluated(check, format!("{} in {} instruction file(s).", detail, documents.len()));
    }
    for item in documents {
        for (index, line) in item.text.lines().enumerate() {
            let number = index + 1;
            let hidden = hidden_characters(line, number == 1);
            if !hidden.is_empty() {
                let show = |c: char| format!("U+{:04X}", c as u32);
                let visible: String =
                    line.chars().map(|c| if hidden.contains(&c) { format!("<{}>", show(c)) } else { c.to_string() }).collect();
                let points: BTreeSet<String> = hidden.iter().map(|c| show(*c)).collect();
                let points = points.into_iter().take(5).collect::<Vec<_>>().join(", ");
                let message = format!("{} hidden character(s) on this line: {}.", hidden.len(), points);
                control.fail("AGT-INS-001", item.quote(number, &visible), message);
            }
            if instruction_override().is_match(line) {
                control.finding("AGT-INS-002", item.at(number), needs_review());
            }
            if shell_download().is_match(line) {
                control.finding("AGT-INS-003", item.at(number), needs_review());
            }
        }
    }
}

fn audit_hooks(files: &[File], control: &mut ControlBuilder) -> py::Result<()> {
    let mut handlers: Vec<(&File, &Json)> = Vec::new();
    for item in files.iter().filter(|f| f.is_claude()) {
        let groups = item.data.at("hooks").items().iter().filter_map(|(_, groups)| groups.as_list()).flatten();
        handlers.extend(groups.flat_map(|group| group.list_at("hooks")).filter(|h| h.is_obj()).map(|h| (item, h)));
    }
    if handlers.is_empty() {
        return Ok(());
    }
    control.evaluated("AGT-HOOK-001", format!("None of {} hook(s) downloads and runs code.", handlers.len()));
    control.evaluated("AGT-HOOK-002", format!("None of {} hook(s) uses a cleartext remote endpoint.", handlers.len()));
    for (item, handler) in handlers {
        let line = |text: &str| item.locate(&["\"hooks\"", &quoted(text)]);
        if let Some(command) = handler.at("command").as_str() {
            let full = [vec![command.to_string()], handler.at("args").strings()].concat().join(" ");
            if shell_download().is_match(&full) {
                control.finding("AGT-HOOK-001", item.quote(line(command), &full), Extra::default());
            }
        }
        if let Some(address) = handler.at("url").as_str() {
            let parts = url::split(address)?;
            if parts.scheme == "http" && !is_loopback(&parts.host()) {
                control.finding("AGT-HOOK-002", item.quote(line(address), address), Extra::default());
            }
        }
    }
    Ok(())
}

pub fn audit_agent(root: &str) -> py::Result<AuditResult> {
    if !Path::new(root).is_dir() {
        fail!("Agent project is not a directory: {}", root);
    }
    let (mut files, _, skipped) = discover(&py::resolve(root))?;
    let mut permissions = ControlBuilder::new("agent-permissions", "Agent permissions").absent("No permission settings were found.");
    let mut tools = ControlBuilder::new("agent-tools", "Tool servers").absent("No tool servers are defined.");
    let mut instructions = ControlBuilder::new("agent-instructions", "Agent instructions").absent("No instruction files were found.");
    let mut hooks = ControlBuilder::new("agent-hooks", "Agent hooks").absent("No hooks are defined.");
    for item in files.iter_mut().filter(|f| f.path.ends_with(".json")) {
        match parse(item.text.trim_start_matches('\u{feff}')) {
            Ok(data) => item.data = data,
            Err(error) => {
                let line = re!(r": line (\d+) column").captures(&error).and_then(|c| c.g(1).parse().ok()).unwrap_or(1);
                let message = format!("{} is not valid JSON ({}).", item.path, error);
                permissions.review("AGT-CFG-001", item.at(line), message);
            }
        }
    }
    for path in skipped {
        let detail = format!("{} is a symbolic link or exceeds the size limit.", path);
        permissions.note("skipped-file", "File not evaluated", Status::Unverified, detail);
    }
    audit_claude_permissions(&files, &mut permissions);
    audit_other_permissions(&files, &mut permissions);
    audit_servers(&files, &mut tools)?;
    audit_instructions(&files, &mut instructions);
    audit_hooks(&files, &mut hooks)?;
    Ok(AuditResult {
        outcomes: [permissions, tools, instructions, hooks].into_iter().map(ControlBuilder::build).collect(),
        limitations: LIMITATIONS.iter().map(|l| l.to_string()).collect(),
        details: obj! {"files" => files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>()},
    })
}
