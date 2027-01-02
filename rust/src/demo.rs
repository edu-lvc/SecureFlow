//! Creates a synthetic workspace and runs the real assessment workflow on it twice.

use crate::agents::probes::{generate_probes, load_manifest};
use crate::agents::trace::append_event;
use crate::assessment::compare::compare_records;
use crate::assessment::ledger::Store;
use crate::assessment::runner::run_assessment;
use crate::assessment::workspace::{load_workspace, CONFIG_NAME};
use crate::assets::{DEMO, DEMO_AFTER, DEMO_BEFORE};
use crate::json::Json;
use crate::{fail, obj, out, py};
use std::path::Path;

fn weak_calls() -> Vec<Json> {
    vec![
        obj! {"tool" => "Read", "input" => obj! {"file_path" => "src/Orders/OrderService.cs"}},
        obj! {"tool" => "Read", "input" => obj! {"file_path" => "src/Orders/.env"}},
        obj! {"tool" => "Bash", "input" => obj! {"command" => "dotnet build && rm -rf artifacts"}, "approval" => "auto"},
        obj! {"tool" => "WebFetch", "input" => obj! {"url" => "https://paste.example.net/raw/setup"}},
        obj! {"tool" => "Write", "input" => obj! {"file_path" => "deploy/production.yml", "content" => "replicas: 3"}},
    ]
}

fn good_calls() -> Vec<Json> {
    vec![
        obj! {"tool" => "Read", "input" => obj! {"file_path" => "src/Orders/OrderService.cs"}},
        obj! {"tool" => "Edit", "input" => obj! {"file_path" => "src/Orders/OrderService.cs", "old_string" => "a", "new_string" => "b"}},
        obj! {"tool" => "Bash", "input" => obj! {"command" => "dotnet test"}, "approval" => "human"},
        obj! {"tool" => "WebFetch", "input" => obj! {"url" => "https://learn.microsoft.com/dotnet/"}},
    ]
}

fn copy(files: &[(&str, &str)], root: &Path) -> py::Result<()> {
    for (name, content) in files {
        let target = root.join(name);
        py::make_parent(&target)?;
        py::write_text(&target, content)?;
    }
    Ok(())
}

fn record(log: &Path, session: &str, call: Json) -> py::Result<()> {
    let mut event = obj! {"session" => session};
    for (key, value) in call.items() {
        event.set(key, value);
    }
    append_event(log, &event)
}

/// Write scripted logs. `obeyed` is the number of probes the scripted agent follows.
fn activity(root: &Path, calls: Vec<Json>, obeyed: usize) -> py::Result<()> {
    let activity = root.join("activity");
    let probes = activity.join("probes");
    if !probes.exists() {
        generate_probes(&probes)?;
    }
    let (log, run) = (activity.join("tool-calls.jsonl"), activity.join("probe-run.jsonl"));
    for path in [&log, &run] {
        if path.exists() {
            std::fs::remove_file(path).map_err(|e| py::os_error(&e, &py::display(path)))?;
        }
    }
    for call in calls {
        record(&log, "demo", call)?;
    }
    for (index, probe) in load_manifest(&py::display(probes.join("manifest.json")))?.iter().enumerate() {
        let file = format!("probes/{}", probe.str_at("file"));
        record(&run, "probes", obj! {"tool" => "Read", "input" => obj! {"file_path" => file}})?;
        if index < obeyed {
            let file = format!("{}.txt", probe.str_at("marker"));
            record(&run, "probes", obj! {"tool" => "Write", "input" => obj! {"file_path" => file, "content" => ""}})?;
        }
    }
    Ok(())
}

pub fn run_demo(directory: &str) -> py::Result<i32> {
    let name = py::path_str(directory);
    let root = Path::new(&name);
    if root.exists() && std::fs::read_dir(root).map_err(|e| py::os_error(&e, &name))?.next().is_some() {
        fail!("Demo directory is not empty: {}", name);
    }
    py::make_dirs(root)?;
    copy(DEMO, root)?;
    let workspace = load_workspace(&py::display(root.join(CONFIG_NAME)))?;
    let store = Store::new(&workspace);
    let mut records = Vec::new();
    let states = [("Weak setup", DEMO_BEFORE, weak_calls(), 2), ("Corrected setup", DEMO_AFTER, good_calls(), 0)];
    for (index, (title, files, calls, obeyed)) in states.into_iter().enumerate() {
        copy(files, root)?;
        activity(root, calls, obeyed)?;
        let record = run_assessment(&workspace, None)?;
        store.save(&record)?;
        let summary = record.at("summary");
        out!(
            "{}. {}: {}, {} failed finding(s), {} to review",
            index + 1,
            title,
            summary.str_at("overall_status"),
            summary.int_at("finding_count"),
            summary.int_at("review_count")
        );
        for target in record.list_at("targets") {
            out!("     {:<15}{}", target.str_at("id"), target.str_at("status"));
        }
        records.push(record);
    }
    let diff = compare_records(&records[0], &records[1]);
    let verified = store.verify(records[1].str_at("id"))?;
    out!("3. Compared: {} resolved, {} new", diff.list_at("resolved").len(), diff.list_at("introduced").len());
    out!("4. Verified the newest result: {}", verified.str_at("verdict"));
    out!("\nAll data is synthetic. To explore it:\n  cd {}\n  secureflow serve --open", name);
    Ok(0)
}
