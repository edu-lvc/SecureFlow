//! Firewall audits: vendor adapters, a neutral model and what works on it.

pub mod analyzer;
pub mod changes;
pub mod config;
pub mod edit;
pub mod edit_fortigate;
pub mod edit_pf;
pub mod edit_values;
pub mod fortigate;
pub mod fortios;
pub mod guard;
pub mod ir;
pub mod pf;
pub mod remediation;
pub mod reports;
pub mod sets;
pub mod simulate;
pub mod xml;
pub mod xmledit;

use crate::fail;
use crate::py;
use config::{Config, Vendor};
use ir::Firewall;
use std::path::Path;

fn build(config: Config) -> py::Result<Firewall> {
    Ok(if config.vendor == Vendor::FortiGate { fortigate::build(config) } else { pf::build(config) })
}

/// Build the model from bytes, for a configuration that is not on disk.
pub fn build_firewall(path: &str, data: Vec<u8>, vendor: Vendor, vdom: &str) -> py::Result<Firewall> {
    build(Config::parse(path, data, vendor, vdom)?)
}

/// Read a configuration. `vendor` is an identifier or `auto`; `vdom` selects one virtual
/// domain of a FortiGate backup.
pub fn load_firewall(path: &str, vendor: &str, vdom: &str) -> py::Result<Firewall> {
    let found = if vendor != "auto" {
        let Some(vendor) = Vendor::parse(vendor) else { fail!("Unsupported firewall vendor: {}", vendor) };
        vendor
    } else {
        if !Path::new(path).is_file() {
            fail!("Configuration file not found: {}", path);
        }
        let Some(vendor) = Vendor::detect(&py::read_bytes(path)?) else {
            let names: Vec<&str> = Vendor::ALL.iter().map(|v| v.product()).collect();
            fail!("Could not recognize the firewall configuration in {}. Supported: {}.", path, names.join(", "));
        };
        vendor
    };
    if !vdom.is_empty() && found != Vendor::FortiGate {
        fail!("VDOMs only exist on FortiGate.");
    }
    build(Config::read(path, found, vdom)?)
}
