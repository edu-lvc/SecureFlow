//! SecureFlow: independent, evidence-based verification for AI coding agents.

mod agents;
mod analyzers;
mod args;
mod assessment;
mod assets;
mod catalog;
mod claims;
mod cli;
mod csharp;
mod demo;
mod detections;
mod dict;
mod difflib;
mod engine;
mod firewall;
mod firewall_cli;
mod globs;
mod incident;
mod json;
mod model;
mod outcome;
mod platform_cli;
mod policy;
mod py;
mod re;
mod redact;
mod report;
mod rules;
mod scanner;
mod url;
mod wazuh;
mod web;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPORT_SCHEMA: &str = "secureflow.gate.report/v1";
pub const FIREWALL_REPORT_SCHEMA: &str = "secureflow.firewall.report/v1";

fn main() {
    let argv: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    // Nested documents and patterns recurse, and the main thread of Windows has a 1 MiB stack.
    let worker = std::thread::Builder::new().stack_size(64 << 20).spawn(move || cli::main(&argv)).expect("a thread");
    // An internal error must never look like a passed gate.
    std::process::exit(worker.join().unwrap_or(3));
}
