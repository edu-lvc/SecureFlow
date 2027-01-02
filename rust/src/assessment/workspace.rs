//! Workspace configuration: what is assessed, and with which inputs.

use crate::dict::Dict;
use crate::fail;
use crate::firewall::config::{list_vdoms, Vendor};
use crate::json::{parse, Json};
use crate::obj;
use crate::py;
use crate::re;
use crate::rules::PROFILES;
use std::io::Read;
use std::path::{Path, PathBuf};

const WORKSPACE_SCHEMA: &str = "secureflow.workspace/v1";
pub const CONFIG_NAME: &str = "secureflow.json";
pub const DEFAULT_PROFILE: &str = "csharp-aspnetcore";

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Application,
    Firewall(Vendor),
    Wazuh,
    Agent,
    AgentTrace,
    AgentProbe,
}

/// Kinds with their identifier and label, in the order in which they are shown.
const KINDS: &[(Kind, &str, &str)] = &[
    (Kind::Application, "application", "Application source"),
    (Kind::Firewall(Vendor::PfSense), "pfsense", "pfSense configuration"),
    (Kind::Firewall(Vendor::OpnSense), "opnsense", "OPNsense configuration"),
    (Kind::Firewall(Vendor::FortiGate), "fortigate", "FortiGate configuration"),
    (Kind::Wazuh, "wazuh", "Wazuh configuration"),
    (Kind::Agent, "agent", "AI agent configuration"),
    (Kind::AgentTrace, "agent-trace", "AI agent tool-call log"),
    (Kind::AgentProbe, "agent-probe", "Prompt-injection probes"),
];

impl Kind {
    pub fn id(self) -> &'static str {
        KINDS.iter().find(|k| k.0 == self).map_or("", |k| k.1)
    }
}
/// The label of a kind that comes from a record, or the text itself if it is not known.
pub fn kind_label(id: &str) -> &str {
    KINDS.iter().find(|k| k.1 == id).map_or(id, |k| k.2)
}

pub struct Target {
    pub id: String,
    pub kind: Kind,
    pub declared_path: String,
    pub path: PathBuf,
    pub description: String,
    /// Rule profile of an application.
    pub profile: String,
    /// Policy of a tool-call log.
    pub policy: Option<PathBuf>,
    /// Log recorded while an agent read the probes.
    pub trace: Option<PathBuf>,
    /// Virtual domain of a FortiGate backup.
    pub vdom: String,
}

impl Target {
    pub fn new(id: &str, kind: Kind, declared: &str, path: PathBuf) -> Target {
        Target {
            id: id.into(), kind, declared_path: declared.into(), path, description: String::new(), profile: DEFAULT_PROFILE.into(),
            policy: None, trace: None, vdom: String::new(),
        }
    }
    /// Directory that evidence paths of this target are relative to.
    pub fn base(&self) -> &Path {
        let directory = matches!(self.kind, Kind::Application | Kind::Agent);
        if directory { &self.path } else { self.path.parent().unwrap_or(&self.path) }
    }
}

pub struct Workspace {
    pub root: PathBuf,
    pub name: String,
    pub targets: Vec<Target>,
    pub owner: String,
    pub scope: String,
    pub evidence_ttl_days: i64,
    /// Accepted risks.
    pub policy: Option<PathBuf>,
    pub profiles: Dict<Vec<String>>,
}

impl Workspace {
    /// A path as records show it: relative when it is inside the workspace.
    pub fn relative(&self, path: &Path) -> String {
        match path.strip_prefix(&self.root).map(py::posix) {
            Ok(inside) if inside.is_empty() => ".".into(),
            Ok(inside) => inside,
            Err(_) => py::posix(path),
        }
    }
    pub fn select(&self, profile: Option<&str>) -> py::Result<Vec<&Target>> {
        let Some(name) = profile else { return Ok(self.targets.iter().collect()) };
        let Some(members) = self.profiles.get(name) else {
            let names = self.profile_names().join(", ");
            fail!("Unknown profile {}. Available: {}", py::repr(name), if names.is_empty() { "none" } else { &names });
        };
        Ok(self.targets.iter().filter(|target| members.contains(&target.id)).collect())
    }
    pub fn profile_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.profiles.iter().map(|(name, _)| name.to_string()).collect();
        names.sort();
        names
    }
}

fn text(data: &Json, key: &str, label: &str, required: bool) -> py::Result<String> {
    match data.get(key).unwrap_or(&Json::Str(String::new())) {
        Json::Str(value) if !required || !py::strip(value).is_empty() => Ok(py::strip(value).into()),
        _ => fail!("{}: {} must be {}", label, key, if required { "a non-empty string" } else { "a string" }),
    }
}

fn resolve(root: &Path, value: &str, external: bool, label: &str) -> py::Result<PathBuf> {
    let path = py::resolve(root.join(value));
    if !external && !path.starts_with(root) {
        fail!("{}: {} is outside the workspace. Add \"external\": true to allow it.", label, value);
    }
    Ok(path)
}

fn unknown_keys(data: &Json, known: &[&str]) -> Option<String> {
    let mut unknown: Vec<&str> = data.items().iter().map(|(key, _)| key.as_str()).filter(|key| !known.contains(key)).collect();
    unknown.sort_unstable();
    (!unknown.is_empty()).then(|| unknown.join(", "))
}

fn parse_target(root: &Path, entry: &Json, index: usize) -> py::Result<Target> {
    let label = format!("targets[{}]", index);
    if !entry.is_obj() {
        fail!("{} must be an object", label);
    }
    let kind = text(entry, "kind", &label, true)?;
    let Some((kind, name, _)) = KINDS.iter().find(|k| k.1 == kind).copied() else {
        let names: Vec<&str> = KINDS.iter().map(|k| k.1).collect();
        fail!("{}: unknown kind {}. Available: {}", label, py::repr(&kind), names.join(", "));
    };
    let mut known = vec!["id", "kind", "path", "description", "external"];
    match kind {
        Kind::Application => known.push("profile"),
        Kind::AgentTrace => known.push("policy"),
        Kind::AgentProbe => known.push("trace"),
        Kind::Firewall(Vendor::FortiGate) => known.push("vdom"),
        _ => {}
    }
    if let Some(unknown) = unknown_keys(entry, &known) {
        fail!("{}: unknown keys for {}: {}", label, name, unknown);
    }
    let id = text(entry, "id", &label, true)?;
    if !re!(r"^[a-z0-9][a-z0-9_-]{0,47}\z").is_match(&id) {
        fail!("{}: id must use lowercase letters, digits, - and _ (48 characters at most)", label);
    }
    let external = match entry.get("external") {
        None => false,
        Some(Json::Bool(value)) => *value,
        Some(_) => fail!("{}: external must be true or false", label),
    };
    let declared = text(entry, "path", &label, true)?;
    let mut target = Target::new(&id, kind, &declared, resolve(root, &declared, external, &label)?);
    target.description = text(entry, "description", &label, false)?;
    if kind == Kind::Application && entry.get("profile").is_some() {
        target.profile = text(entry, "profile", &label, true)?;
        if !PROFILES.iter().any(|profile| profile.0 == target.profile) {
            fail!("{}: unknown application profile {}", label, py::repr(&target.profile));
        }
    }
    if kind == Kind::Firewall(Vendor::FortiGate) {
        target.vdom = text(entry, "vdom", &label, false)?;
    }
    let input = |key: &str| resolve(root, &text(entry, key, &label, true)?, external, &label);
    if kind == Kind::AgentTrace {
        target.policy = Some(input("policy")?);
    }
    if kind == Kind::AgentProbe {
        target.trace = Some(input("trace")?);
    }
    Ok(target)
}

pub fn load_workspace(path: &str) -> py::Result<Workspace> {
    let config = py::resolve(path);
    if !config.is_file() {
        fail!("No workspace configuration at {}. Run 'secureflow init' to create one.", py::path_str(path));
    }
    let content = py::read_bytes(&config)?;
    let content = py::decode(content.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&content)).map_err(|e| e.0);
    let data = content.and_then(|text| parse(&py::newlines(text)));
    let data = data.map_err(|e| format!("{} is not valid JSON: {}", py::file_name(&py::display(&config)), e))?;
    if data.at("schema_version").as_str() != Some(WORKSPACE_SCHEMA) {
        fail!("schema_version must be {}", WORKSPACE_SCHEMA);
    }
    let known = ["schema_version", "name", "owner", "scope", "evidence_ttl_days", "policy", "targets", "profiles"];
    if let Some(unknown) = unknown_keys(&data, &known) {
        fail!("Unknown workspace keys: {}", unknown);
    }
    let root = config.parent().unwrap_or(&config).to_path_buf();
    let entries = data.list_at("targets");
    if entries.is_empty() {
        fail!("targets must be a non-empty list");
    }
    let targets = entries.iter().enumerate().map(|(index, entry)| parse_target(&root, entry, index)).collect::<py::Result<Vec<_>>>()?;
    let mut ids: Vec<&str> = targets.iter().map(|target| target.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != targets.len() {
        fail!("Target ids must be unique");
    }
    let days = match data.get("evidence_ttl_days") {
        None => 30,
        Some(Json::Int(days)) if (1..=3650).contains(days) => *days,
        Some(_) => fail!("evidence_ttl_days must be a whole number from 1 to 3650"),
    };
    let mut profiles = Dict::default();
    if data.get("profiles").is_some_and(|p| !p.is_obj()) {
        fail!("profiles must be an object");
    }
    for (name, members) in data.at("profiles").items() {
        let list = members.as_list().map_or(&[][..], |m| m.as_slice());
        if list.is_empty() || !list.iter().all(|m| m.as_str().is_some_and(|id| ids.contains(&id))) {
            fail!("Profile {} must list existing target ids", name);
        }
        profiles.insert(name, members.strings());
    }
    let policy = text(&data, "policy", "workspace", false)?;
    Ok(Workspace {
        name: text(&data, "name", "workspace", true)?,
        owner: text(&data, "owner", "workspace", false)?,
        scope: text(&data, "scope", "workspace", false)?,
        policy: if policy.is_empty() { None } else { Some(resolve(&root, &policy, false, "policy")?) },
        root,
        targets,
        evidence_ttl_days: days,
        profiles,
    })
}

const IGNORED: &[&str] = &[".git", ".secureflow", "node_modules", "bin", "obj", ".venv", "venv", "dist", "build", "__pycache__"];
const AGENT_FILES: &[&str] = &[
    "CLAUDE.md", "AGENTS.md", ".mcp.json", "opencode.json", ".claude/settings.json", ".cursor/mcp.json", ".vscode/mcp.json",
    ".codex/config.toml",
];

/// Propose targets from recognizable files. Content is checked, not only names.
fn detect_targets(root: &Path) -> py::Result<Vec<Json>> {
    let mut found: Vec<Json> = Vec::new();
    let (mut agent, mut csharp) = (false, false);
    for (relative, path) in py::walk(root, IGNORED) {
        csharp |= relative.ends_with(".csproj");
        agent |= AGENT_FILES.contains(&relative.as_str());
        let size = std::fs::metadata(&path).ok().filter(|data| data.is_file()).map(|data| data.len());
        if !(relative.ends_with(".xml") || relative.ends_with(".conf")) || size.is_none_or(|size| size >= 32 * 1024 * 1024) {
            continue;
        }
        let mut head = Vec::new();
        let read = std::fs::File::open(&path).and_then(|file| file.take(4096).read_to_end(&mut head));
        read.map_err(|e| py::os_error(&e, &py::display(&path)))?;
        let wazuh = head.windows(14).any(|part| part == b"<ossec_config>");
        let Some(kind) = (if wazuh { Some(Kind::Wazuh.id()) } else { Vendor::detect(&head).map(Vendor::id) }) else { continue };
        let several = |names: &Vec<String>| names.len() > 1;
        let fortigate = kind == Vendor::FortiGate.id();
        let vdoms = if fortigate { Some(list_vdoms(&py::read_bytes(&path)?)).filter(several) } else { None };
        for vdom in vdoms.unwrap_or_else(|| vec![String::new()]) {
            let count = found.iter().filter(|item| item.str_at("kind") == kind).count();
            let id = if count == 0 { kind.to_string() } else { format!("{}-{}", kind, count + 1) };
            let target = obj! {"id" => id, "kind" => kind, "path" => &relative, "vdom" => vdom};
            found.push(target.without_empty("vdom"));
        }
    }
    if csharp {
        found.insert(0, obj! {"id" => "application", "kind" => "application", "path" => "."});
    }
    if agent || found.is_empty() {
        found.push(obj! {"id" => "agent", "kind" => "agent", "path" => "."});
    }
    Ok(found)
}

pub fn init_workspace(root: &Path, name: Option<&str>) -> py::Result<Json> {
    let target = root.join(CONFIG_NAME);
    if target.exists() {
        fail!("{} already exists", py::display(&target));
    }
    let folder = py::file_name(&py::resolved(root));
    let folder = if folder.is_empty() { "workspace" } else { &folder };
    let data = obj! {
        "schema_version" => WORKSPACE_SCHEMA,
        "name" => name.unwrap_or(folder),
        "owner" => "",
        "scope" => "",
        "evidence_ttl_days" => 30i64,
        "targets" => detect_targets(root)?,
    };
    py::write_text(&target, &(data.pretty() + "\n"))?;
    Ok(data)
}
