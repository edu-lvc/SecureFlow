//! Local evidence store with a hash-chained ledger.
//!
//! Records live in `.secureflow/assessments`. `.secureflow/ledger.jsonl` has one line per
//! record; every line includes the hash of the record and of the previous line. With
//! `SECUREFLOW_SIGNING_KEY` set, lines also carry an HMAC, so rewriting the complete history
//! requires the key.

use super::runner::{collect_sources, policy_source, ASSESSMENT_SCHEMA};
use super::workspace::Workspace;
use crate::agents::trace::GENESIS;
use crate::fail;
use crate::json::{parse, Json};
use crate::model::Status;
use crate::obj;
use crate::py;
use crate::re;
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::path::PathBuf;

const KEY_VARIABLE: &str = "SECUREFLOW_SIGNING_KEY";

fn signing_key() -> py::Result<Option<Vec<u8>>> {
    match py::env(KEY_VARIABLE) {
        Some(key) if py::len(&key) < 32 => fail!("{} must have at least 32 characters", KEY_VARIABLE),
        key => Ok(key.map(String::into_bytes)),
    }
}

fn digest(data: &Json) -> String {
    py::sha256(data.canonical())
}

fn entry_hash(entry: &Json) -> String {
    let mut body = entry.clone();
    body.remove("hash");
    body.remove("signature");
    digest(&body)
}

/// Compare without stopping at the first difference.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |all, (x, y)| all | (x ^ y)) == 0
}

fn signature_state(entry: &Json, key: &[u8]) -> &'static str {
    let Some(signature) = entry.at("signature").as_str() else { return "missing" };
    let expected = py::hmac_sha256(key, entry.str_at("hash").as_bytes());
    if same(signature.as_bytes(), expected.as_bytes()) { "valid" } else { "invalid" }
}

/// Which records `latest` considers.
pub enum Scope<'a> {
    Any,
    Profile(&'a Json),
}

pub struct Store<'a> {
    pub workspace: &'a Workspace,
    root: PathBuf,
    ledger: PathBuf,
}

impl<'a> Store<'a> {
    pub fn new(workspace: &'a Workspace) -> Store<'a> {
        let root = workspace.root.join(".secureflow");
        Store { workspace, ledger: root.join("ledger.jsonl"), root }
    }

    // --- writing ---------------------------------------------------------------------------

    pub fn save(&self, record: &Json) -> py::Result<()> {
        let key = signing_key()?;
        let path = self.path(record.str_at("id"))?;
        py::make_parent(&path)?;
        let ignore = self.root.join(".gitignore");
        if !ignore.exists() {
            // Records describe weaknesses, so they stay out of version control by default.
            py::write_text(ignore, "*\n")?;
        }
        let _lock = py::FileLock::new(&self.ledger)?;
        let history = self.history()?;
        let last = history.last();
        let summary = record.at("summary");
        let mut entry = obj! {
            "seq" => last.map_or(0, |e| e.int_at("seq")) + 1,
            "id" => record.at("id"),
            "created_at" => record.at("created_at"),
            "profile" => record.at("profile"),
            "overall_status" => summary.at("overall_status"),
            "finding_count" => summary.at("finding_count"),
            "review_count" => summary.at("review_count"),
            "record_sha256" => digest(record),
            "prev" => last.map_or(GENESIS, |e| e.str_at("hash")),
        };
        entry.set("hash", entry_hash(&entry));
        if let Some(key) = key {
            entry.set("signature", py::hmac_sha256(&key, entry.str_at("hash").as_bytes()));
        }
        let temporary = path.with_extension("json.tmp");
        py::write_text(&temporary, &(record.pretty() + "\n"))?;
        std::fs::rename(&temporary, &path).map_err(|e| py::os_error(&e, &py::display(&path)))?;
        py::append_line(&self.ledger, &entry.inline())
    }

    // --- reading ---------------------------------------------------------------------------

    fn path(&self, id: &str) -> py::Result<PathBuf> {
        if !re!(r"^SFA-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\z").is_match(id) {
            fail!("Invalid assessment id: {}", id);
        }
        Ok(self.root.join("assessments").join(format!("{}.json", id)))
    }

    /// Ledger entries, oldest first.
    pub fn history(&self) -> py::Result<Vec<Json>> {
        if !self.ledger.is_file() {
            return Ok(vec![]);
        }
        let mut entries = Vec::new();
        for (index, line) in py::read_text(&self.ledger)?.lines().enumerate() {
            if py::strip(line).is_empty() {
                continue;
            }
            let Ok(entry) = parse(line) else { fail!("Ledger line {} is not valid JSON", index + 1) };
            let numbers = ["seq", "finding_count", "review_count"].iter().all(|key| entry.at(key).as_int().is_some());
            let texts = ["id", "created_at", "overall_status", "record_sha256", "prev", "hash"];
            if !numbers || !texts.iter().all(|key| entry.at(key).is_str()) {
                fail!("Ledger line {} is incomplete", index + 1);
            }
            entries.push(entry);
        }
        Ok(entries)
    }

    pub fn load(&self, id: &str) -> py::Result<Json> {
        let path = self.path(id)?;
        if !path.is_file() {
            fail!("Assessment not found: {}", id);
        }
        let data = py::read_bytes(&path)?;
        let record = py::decode(&data).map_err(|e| e.0).and_then(|text| parse(&text));
        let record = record.map_err(|_| format!("Assessment {} is not valid JSON", id))?;
        if record.at("schema_version").as_str() != Some(ASSESSMENT_SCHEMA) {
            fail!("Assessment {} has an unsupported schema", id);
        }
        Ok(record)
    }

    /// Newest id, optionally for one profile and older than another record.
    pub fn latest(&self, scope: Scope, before: Option<&str>) -> py::Result<Option<String>> {
        let mut entries = self.history()?;
        if let Some(position) = before.and_then(|id| entries.iter().position(|entry| entry.str_at("id") == id)) {
            entries.truncate(position);
        }
        let fits = |entry: &&Json| match &scope {
            Scope::Any => true,
            Scope::Profile(profile) => entry.at("profile") == *profile,
        };
        Ok(entries.iter().rev().find(fits).map(|entry| entry.str_at("id").to_string()))
    }

    // --- verification ----------------------------------------------------------------------

    /// Problems in the ledger; an empty list means the chain is intact.
    pub fn verify_chain(&self) -> py::Result<Vec<String>> {
        let key = signing_key()?;
        let mut problems = Vec::new();
        let (mut previous, mut expected) = (GENESIS.to_string(), 1);
        for entry in self.history()? {
            let (number, hash) = (entry.int_at("seq"), entry.str_at("hash"));
            if hash != entry_hash(&entry) {
                problems.push(format!("Entry {} was modified", number));
            }
            if entry.str_at("prev") != previous || number != expected {
                problems.push(format!("Entry {} does not follow the previous entry", number));
            }
            if key.as_ref().is_some_and(|key| signature_state(&entry, key) == "invalid") {
                problems.push(format!("Entry {} has an invalid signature", number));
            }
            previous = hash.to_string();
            expected = number.saturating_add(1);
        }
        Ok(problems)
    }

    /// Decide whether a stored result can still be relied on.
    ///
    /// TAMPERED: the record or ledger was altered. STALE: an input changed since. EXPIRED:
    /// older than the evidence lifetime. TRUSTED: none of these.
    pub fn verify(&self, id: &str) -> py::Result<Json> {
        let record = self.load(id)?;
        let mut problems = self.verify_chain()?;
        let entry = self.history()?.into_iter().find(|entry| entry.str_at("id") == id);
        let mut signature = "not_checked";
        match &entry {
            None => problems.push("The assessment is not in the ledger".into()),
            Some(entry) => {
                if entry.str_at("record_sha256") != digest(&record) {
                    problems.push("The assessment was modified after it was recorded".into());
                }
                if let Some(key) = signing_key()? {
                    signature = signature_state(entry, &key);
                    if signature == "missing" {
                        problems.push("The entry has no signature although a signing key is configured".into());
                    }
                }
            }
        }
        let mut sources: [Vec<String>; 3] = Default::default();
        let mut expired = false;
        if problems.is_empty() {
            sources = self.compare_sources(&record)?;
            let limit = record.str_at("expires_at");
            let Ok(limit) = DateTime::parse_from_rfc3339(limit) else { fail!("Invalid isoformat string: {}", py::repr(limit)) };
            expired = Utc::now() >= limit;
        }
        let verdict = if !problems.is_empty() {
            "TAMPERED"
        } else if sources.iter().any(|paths| !paths.is_empty()) {
            "STALE"
        } else if expired {
            "EXPIRED"
        } else {
            "TRUSTED"
        };
        let recorded = record.at("summary").get("overall_status").map_or_else(|| Status::Unverified.value().into(), Json::pystr);
        // Old evidence cannot support a PASS. A FAIL stays until a new assessment clears it.
        let keeps_status = verdict == "TRUSTED" || (verdict != "TAMPERED" && recorded == Status::Fail.value());
        let [changed, added, missing] = sources;
        Ok(obj! {
            "id" => id,
            "verdict" => verdict,
            "recorded_status" => &recorded,
            "effective_status" => if keeps_status { &recorded } else { Status::Unverified.value() },
            "problems" => problems,
            "signature" => signature,
            "sources" => obj! {"changed" => changed, "added" => added, "missing" => missing},
            "expired" => expired,
            "expires_at" => record.at("expires_at"),
            "entry_hash" => entry.map(|entry| entry.at("hash").clone()),
        })
    }

    /// The inputs that changed, were added and are missing since a record was made.
    fn compare_sources(&self, record: &Json) -> py::Result<[Vec<String>; 3]> {
        let (mut recorded, mut current) = (BTreeMap::new(), BTreeMap::new());
        let add = |map: &mut BTreeMap<String, String>, item: &Json| {
            map.insert(item.str_at("path").to_string(), item.str_at("sha256").to_string());
        };
        if record.at("policy").truthy() {
            add(&mut recorded, record.at("policy"));
        }
        if let Some(policy) = policy_source(self.workspace)? {
            add(&mut current, &policy);
        }
        for item in record.list_at("targets") {
            item.list_at("sources").iter().for_each(|source| add(&mut recorded, source));
            let target = self.workspace.targets.iter().find(|target| target.id == item.str_at("id"));
            let Some(target) = target.filter(|t| t.kind.id() == item.str_at("kind") && t.path.exists()) else { continue };
            // An input that can no longer be read shows up as missing.
            let sources = collect_sources(self.workspace, target).unwrap_or_default();
            sources.iter().for_each(|source| add(&mut current, source));
        }
        let only = |a: &BTreeMap<String, String>, b: &BTreeMap<String, String>| a.keys().filter(|k| !b.contains_key(*k)).cloned().collect();
        let changed = recorded.iter().filter(|(path, hash)| current.get(*path).is_some_and(|now| now != *hash)).map(|(path, _)| path.clone());
        Ok([changed.collect(), only(&current, &recorded), only(&recorded, &current)])
    }
}
