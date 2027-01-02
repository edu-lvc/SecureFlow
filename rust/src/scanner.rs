//! Safe, deterministic repository scanning. Links are never followed.

use crate::fail;
use crate::globs::{matches_any, normalize_path};
use crate::json::{Json, Style};
use crate::model::ScanFile;
use crate::py;
use std::path::Path;

const EXCLUDED_DIRS: &[&str] = &[
    ".git", ".hg", ".svn", ".opencode", ".claude", ".agents", ".cursor", ".codex", ".copilot", ".vs", ".idea", ".vscode", "node_modules",
    "bin", "obj", "dist", "build", "coverage", ".venv", "venv", "__pycache__", "vendor", ".secureflow", ".next", ".nuxt", "target", "out",
];
const EXCLUDED_GLOBS: &[&str] = &[
    ".secureflow/**",
    "**/.secureflow/**",
    ".github/skills/**",
    "**/.github/skills/**",
    ".github/copilot/skills/**",
    "**/.github/copilot/skills/**",
    "**/*.min.js",
    "**/*.min.css",
    "**/*.map",
    "**/*.lock",
    "**/package-lock.json",
    "**/pnpm-lock.yaml",
    "**/yarn.lock",
];
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

pub struct Skipped {
    pub path: String,
    pub reason: String,
}

pub struct Tree {
    pub files: Vec<ScanFile>,
    pub skipped: Vec<Skipped>,
    pub excludes: Vec<String>,
}

pub fn scan_tree(root: &str, extra: &[String]) -> py::Result<Tree> {
    let Ok(base) = std::fs::canonicalize(root) else { fail!("scan root does not exist: {}", root) };
    if !base.is_dir() {
        fail!("scan root is not a directory: {}", root);
    }
    let mut excludes: Vec<String> = EXCLUDED_GLOBS.iter().map(|g| g.to_string()).collect();
    for pattern in extra {
        let pattern = normalize_path(pattern);
        if !pattern.is_empty() && !excludes.contains(&pattern) {
            excludes.push(pattern);
        }
    }
    let mut tree = Tree { files: vec![], skipped: vec![], excludes };
    walk(&base, "", &mut tree);
    tree.files.sort_by(|a, b| a.relpath.cmp(&b.relpath));
    tree.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(tree)
}

fn walk(directory: &Path, prefix: &str, tree: &mut Tree) {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => {
            let path = if prefix.is_empty() { "." } else { prefix.trim_end_matches('/') };
            tree.skipped.push(Skipped { path: path.into(), reason: format!("unreadable directory: {}", error) });
            return;
        }
    };
    let mut names: Vec<_> = entries.flatten().collect();
    names.sort_by_key(|entry| entry.file_name());
    for entry in names {
        let name = py::display(entry.file_name());
        let rel = format!("{}{}", prefix, name);
        let path = entry.path();
        let mut skip = |reason: String| tree.skipped.push(Skipped { path: rel.clone(), reason });
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(error) => {
                skip(format!("stat failed: {}", error));
                continue;
            }
        };
        if kind.is_dir() {
            if !EXCLUDED_DIRS.contains(&name.as_str()) && !matches_any(&rel, &tree.excludes) {
                walk(&path, &format!("{}/", rel), tree);
            }
            continue;
        }
        if kind.is_symlink() {
            // A link to a directory is left out silently, like an excluded directory.
            if !path.is_dir() {
                skip("symlink not followed".into());
            }
            continue;
        }
        if matches_any(&rel, &tree.excludes) {
            continue;
        }
        let mut skip = |reason: String| tree.skipped.push(Skipped { path: rel.clone(), reason });
        let size = match entry.metadata() {
            Ok(data) if !data.is_file() => {
                skip("not a regular file".into());
                continue;
            }
            Ok(data) => data.len(),
            Err(error) => {
                skip(format!("stat failed: {}", error));
                continue;
            }
        };
        if size > MAX_FILE_BYTES {
            skip(format!("larger than {} bytes", MAX_FILE_BYTES));
            continue;
        }
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(error) => {
                skip(format!("read failed: {}", error));
                continue;
            }
        };
        if data[..data.len().min(8192)].contains(&0) {
            skip("binary content".into());
            continue;
        }
        let text = String::from_utf8_lossy(&data).into_owned();
        tree.files.push(ScanFile::new(rel, text, py::sha256(&data), data.len()));
    }
}

/// Hash of `[path, sha256, size]` rows, as compact JSON.
pub fn inventory_sha256(rows: Vec<Json>) -> String {
    py::sha256(Json::List(rows).dump(&Style { indent: None, sort: false, ascii: false, item: ",", key: ":" }))
}
pub fn inventory_rows(files: &[ScanFile]) -> Vec<Json> {
    files.iter().map(|f| Json::List(vec![(&f.relpath).into(), (&f.sha256).into(), f.size.into()])).collect()
}
