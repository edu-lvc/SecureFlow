//! Static audit of a Wazuh 4.x `ossec.conf` (manager or agent).
//!
//! Reads the file only. It does not contact a manager, an agent or the Wazuh API. Defaults
//! follow the Wazuh 4.14 reference.

use crate::fail;
use crate::firewall::config::{Config as Source, Node, Tree, Vendor, ROOT};
use crate::firewall::xml::{self, Document};
use crate::model::{Evidence, Status};
use crate::obj;
use crate::outcome::{read_input, AuditResult, ControlBuilder, Extra};
use crate::py;
use crate::re;
use std::collections::BTreeSet;

const LIMITATIONS: &[&str] = &[
    "Static analysis of one ossec.conf. Centralized agent.conf, internal options and runtime state are not visible.",
    "Settings that are absent are judged by the defaults of the Wazuh 4.14 reference; other versions may differ.",
    "Wazuh 5.x manager configuration uses a different layout and is not supported.",
];

struct Config {
    source: Source,
    blocks: Vec<Node>,
}

impl Config {
    fn load(path: &str) -> py::Result<Config> {
        let data = read_input(path, "Wazuh configuration")?;
        let text = String::from_utf8_lossy(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&data)).into_owned();
        if re!(r"(?i)<!DOCTYPE|<!ENTITY").is_match(&text) {
            fail!("DOCTYPE and entity declarations are not accepted in {}", path);
        }
        // ossec.conf may hold several root elements. The wrapper stays on the first line so
        // that evidence line numbers match the file.
        let body = re!(r"^\s*<\?xml[^>]*\?>").find(&text).map_or(text.as_str(), |(_, end)| &text[end..]);
        let text = format!("<secureflow>{}</secureflow>", body);
        let document = xml::parse(&text).map_err(|e| format!("Invalid XML in {}: {}", path, e))?;
        let blocks = document.all(ROOT, "ossec_config");
        if blocks.is_empty() {
            fail!("No <ossec_config> block in {}", path);
        }
        // Only the tree and the text matter for evidence; the vendor is not used.
        let source = Source { path: py::file_name(path), text, data, vendor: Vendor::PfSense, version: None, tree: Tree::Xml(document) };
        Ok(Config { source, blocks })
    }
    fn xml(&self) -> &Document {
        self.source.xml()
    }
    fn sections(&self, names: &[&str]) -> Vec<Node> {
        let d = self.xml();
        self.blocks.iter().flat_map(|block| d.children(*block)).copied().filter(|child| names.contains(&d.tag(*child))).collect()
    }
    /// Effective value and the section that sets it. Later sections win, as in Wazuh.
    fn value<'a>(&'a self, sections: &[Node], tag: &str, default: &'a str) -> (&'a str, Option<Node>) {
        let d = self.xml();
        let set = sections.iter().rev().map(|section| (d.get(*section, tag), Some(*section))).find(|(value, _)| !value.is_empty());
        set.unwrap_or((default, sections.last().copied()))
    }
    fn setting<'a>(&'a self, sections: &[Node], tag: &str, default: &'a str) -> &'a str {
        self.value(sections, tag, default).0
    }
    fn evidence(&self, node: Option<Node>) -> Evidence {
        self.source.evidence(node.unwrap_or(ROOT))
    }
}

fn review() -> Extra {
    Extra { result: Some(Status::Unverified), ..Extra::default() }
}

fn transport(config: &Config, control: &mut ControlBuilder) {
    let listeners = config.sections(&["remote"]);
    if let Some(first) = listeners.first() {
        control.evaluated("WZH-REM-001", "No syslog listener accepts arbitrary sources.");
        control.evaluated_with("WZH-REM-002", "Only the secure agent channel is used.", vec![config.evidence(Some(*first))]);
    }
    for listener in listeners {
        if config.setting(&[listener], "connection", "secure").to_lowercase() != "syslog" {
            continue;
        }
        let d = config.xml();
        let networks: Vec<&str> = d.all(listener, "allowed-ips").into_iter().map(|item| d.text(Some(item))).collect();
        if networks.is_empty() || networks.iter().any(|net| *net == "any" || net.ends_with("/0")) {
            control.finding("WZH-REM-001", config.evidence(Some(listener)), Extra::default());
        } else {
            control.finding("WZH-REM-002", config.evidence(Some(listener)), review());
        }
    }
    let clients = config.sections(&["client"]);
    if !clients.is_empty() {
        let (cipher, section) = config.value(&clients, "crypto_method", "aes");
        control.evaluated("WZH-REM-003", format!("The agent uses {}.", cipher));
        if cipher.to_lowercase() != "aes" {
            control.fail("WZH-REM-003", config.evidence(section), format!("crypto_method is {}.", cipher));
        }
    }
}

fn enrollment(config: &Config, control: &mut ControlBuilder) {
    let auth = config.sections(&["auth"]);
    if !auth.is_empty() && config.setting(&auth, "disabled", "no") != "yes" {
        let (password, section) = config.value(&auth, "use_password", "no");
        let authority = config.setting(&auth, "ssl_agent_ca", "");
        let detail = "Enrollment requires a password or a client certificate.";
        control.evaluated_with("WZH-ENR-001", detail, vec![config.evidence(section)]);
        if password != "yes" && authority.is_empty() {
            control.finding("WZH-ENR-001", config.evidence(section), Extra::default());
        }
    }
    let clients = config.sections(&["client"]);
    if let Some(last) = clients.last() {
        let blocks: Vec<Node> = clients.iter().flat_map(|client| config.xml().all(*client, "enrollment")).collect();
        if config.setting(&blocks, "enabled", "yes") != "no" {
            control.evaluated("WZH-ENR-002", "The agent verifies the manager certificate.");
            if config.setting(&blocks, "server_ca_path", "").is_empty() {
                control.finding("WZH-ENR-002", config.evidence(blocks.last().or(Some(last)).copied()), review());
            }
        }
    }
}

fn coverage(config: &Config, control: &mut ControlBuilder, manager: bool) {
    /// Check, sections, option, its value when off, its default and the name of the module.
    type Module = (&'static str, &'static [&'static str], &'static str, &'static str, &'static str, &'static str);
    const MODULES: &[Module] = &[
        ("WZH-MON-001", &["syscheck"], "disabled", "yes", "no", "File integrity monitoring"),
        ("WZH-MON-002", &["sca"], "enabled", "no", "yes", "Configuration assessment"),
        ("WZH-MON-003", &["vulnerability-detection", "vulnerability-detector"], "enabled", "no", "yes", "Vulnerability detection"),
        ("WZH-MON-004", &["rootcheck"], "disabled", "yes", "no", "Rootkit and anomaly detection"),
    ];
    for (check, tags, option, off, default, label) in MODULES {
        if *check == "WZH-MON-003" && !manager {
            continue;
        }
        let sections = config.sections(tags);
        if sections.is_empty() {
            let message = format!("{} has no <{}> section in this file.", label, tags[0]);
            control.review("WZH-CFG-001", config.evidence(config.blocks.first().copied()), message);
            continue;
        }
        let (value, section) = config.value(&sections, option, default);
        control.evaluated_with(check, format!("{} is enabled.", label), vec![config.evidence(section)]);
        if value.to_lowercase() == *off {
            control.finding(check, config.evidence(section), Extra::default());
        }
    }
}

fn retention(config: &Config, control: &mut ControlBuilder) {
    let sections = config.sections(&["global"]);
    let (output, section) = config.value(&sections, "jsonout_output", "yes");
    control.evaluated("WZH-EVT-001", "Alerts are written as JSON.");
    if output == "no" {
        control.finding("WZH-EVT-001", config.evidence(section), Extra::default());
    }
    control.evaluated("WZH-EVT-002", "Raw events are archived.");
    if !["logall", "logall_json"].iter().any(|name| config.setting(&sections, name, "no") == "yes") {
        control.finding("WZH-EVT-002", config.evidence(section.or(config.blocks.first().copied())), review());
    }
}

fn indexer(config: &Config, control: &mut ControlBuilder) {
    let sections = config.sections(&["indexer"]);
    if sections.is_empty() || config.setting(&sections, "enabled", "yes") == "no" {
        return;
    }
    control.evaluated_with("WZH-IDX-001", "Every indexer host uses HTTPS.", vec![config.evidence(sections.last().copied())]);
    let d = config.xml();
    for host in sections.iter().flat_map(|section| d.all(*section, "hosts/host")) {
        if d.text(Some(host)).to_lowercase().starts_with("http://") {
            control.finding("WZH-IDX-001", config.evidence(Some(host)), Extra::default());
        }
    }
}

fn cluster(config: &Config, control: &mut ControlBuilder) {
    let sections = config.sections(&["cluster"]);
    if sections.is_empty() || config.setting(&sections, "disabled", "no") == "yes" {
        return;
    }
    let (key, section) = config.value(&sections, "key", "");
    control.evaluated("WZH-CLU-001", "The cluster key has the required format.");
    if !re!(r"^[A-Za-z0-9_]{32}\z").is_match(key) || key.chars().collect::<BTreeSet<_>>().len() < 4 {
        let absent = "The cluster is enabled without a key.";
        let weak = "The cluster key is not a random 32-character value.";
        control.fail("WZH-CLU-001", config.evidence(section), if key.is_empty() { absent } else { weak });
    }
}

pub fn audit_wazuh(path: &str) -> py::Result<AuditResult> {
    let config = Config::load(path)?;
    // Agents declare <client>; every other ossec.conf belongs to a manager.
    let manager = config.sections(&["client"]).is_empty();
    let mut controls = Vec::new();
    let mut run = |id: &str, title: &str, absent: &str, audit: &dyn Fn(&mut ControlBuilder)| {
        let mut control = ControlBuilder::new(id, title);
        if !absent.is_empty() {
            control = control.absent(absent);
        }
        audit(&mut control);
        controls.push(control.build());
    };
    run("event-transport", "Event transport", "No listener or client is declared.", &|c| transport(&config, c));
    let absent = "The enrollment service is not declared or is disabled.";
    run("agent-enrollment", "Agent enrollment", absent, &|c| enrollment(&config, c));
    run("monitoring-coverage", "Monitoring coverage", "", &|c| coverage(&config, c, manager));
    if manager {
        run("event-retention", "Event output and retention", "", &|c| retention(&config, c));
        run("indexer-transport", "Indexer connection", "No indexer connection is configured.", &|c| indexer(&config, c));
        run("cluster-security", "Cluster security", "The cluster is not configured or is disabled.", &|c| cluster(&config, c));
    }
    Ok(AuditResult {
        outcomes: controls,
        limitations: LIMITATIONS.iter().map(|l| l.to_string()).collect(),
        details: obj! {"role" => if manager { "manager" } else { "agent" }},
    })
}
