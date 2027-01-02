//! Incident response templates.

use crate::assets::INCIDENT;
use crate::fail;
use crate::py;

/// Write the templates into `output` and return their names.
pub fn init_incident(output: &str, force: bool) -> py::Result<Vec<&'static str>> {
    let destination = py::resolve(output);
    if destination.exists() && !force {
        fail!("Destination already exists: {} (use --force to overwrite)", py::display(&destination));
    }
    py::make_dirs(&destination)?;
    for (name, text) in INCIDENT {
        py::write_text(destination.join(name), text)?;
    }
    Ok(INCIDENT.iter().map(|(name, _)| *name).collect())
}
