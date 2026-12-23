//! What is installed: a line per tool, and which are missing or too old.

use std::path::Path;

use crate::sops::display_version;
use crate::tools::{
    self, AGE_POST_QUANTUM, AGE_TAG_HELPERS, ONE_PASSWORD_STORE, Package, Requirement,
    SOPS_POST_QUANTUM, Status, Tool, Version, YUBIKEY_TAG,
};
use crate::ui::Ui;

/// What every kind of key sopsy makes needs, strictest first for each tool, and
/// age before the YubiKey plugin whose keys depend on it.
const KEY_REQUIREMENTS: [Requirement; 4] = [
    SOPS_POST_QUANTUM,
    AGE_TAG_HELPERS,
    AGE_POST_QUANTUM,
    YUBIKEY_TAG,
];

/// A tool too old for `requirement`, at version `found`.
pub(super) struct Outdated {
    pub(super) requirement: Requirement,
    pub(super) found: Version,
}

/// Probe each dependency, print a ✔/⚠ line, and return the ones not on `PATH`.
pub(super) fn report_and_collect_missing(ui: &Ui) -> Vec<&'static Package> {
    let mut missing = Vec::new();
    for tool in super::packages() {
        match crate::hardware_guard::find_on_path(tool.name) {
            Some(path) => report_installed(ui, tool.name, &path),
            None => {
                ui.warn(format!("{} is not installed", tool.name));
                missing.push(tool);
            }
        }
    }
    missing
}

/// Print a ⚠ line for each tool too old for some kind of key, or whose version
/// cannot be read, and return the outdated ones.
pub(super) fn report_outdated(ui: &Ui) -> Vec<Outdated> {
    let mut outdated: Vec<Outdated> = Vec::new();
    let mut reported: Vec<Tool> = Vec::new();
    for requirement in KEY_REQUIREMENTS {
        if reported.contains(&requirement.tool) {
            continue;
        }
        let status = requirement.status();
        // A missing tool was reported by name.
        if matches!(status, Status::Missing | Status::Met) {
            continue;
        }
        reported.push(requirement.tool);
        outdated.extend(report_unmet(ui, requirement, &status));
    }
    outdated
}

/// Print a ⚠ line when `requirement` is not met, and return the tool when it is
/// outdated.
pub(super) fn report_unmet(ui: &Ui, requirement: Requirement, status: &Status) -> Option<Outdated> {
    if let Some(problem) = requirement.problem(status) {
        ui.warn(problem);
    }
    match *status {
        Status::Outdated(found) => Some(Outdated { requirement, found }),
        _ => None,
    }
}

/// The least version of `tool` that serves every kind of key. A requirement
/// that a helper on `PATH` decides sets none.
fn minimum_version(tool: Tool) -> Option<Version> {
    KEY_REQUIREMENTS
        .iter()
        .chain([&ONE_PASSWORD_STORE])
        .filter(|requirement| requirement.tool == tool && !requirement.is_decided_by_helpers())
        .map(|requirement| requirement.minimum)
        .max()
}

/// `sops 3.13.3 found at /opt/homebrew/bin/sops (minimum 3.12.0)`, and a
/// warning for a copy that hides a newer Homebrew one. `path` is where `name`
/// is on `PATH`; a checked tool shows the copy sopsy runs. Shared with
/// `sopsy doctor`.
pub(crate) fn report_installed(ui: &Ui, name: &str, path: &Path) {
    let tool = Tool::named(name);
    let path = tool
        .and_then(Tool::path)
        .unwrap_or_else(|| path.to_path_buf());
    let version = tools::version_at(name, &path).ok();
    let minimum = tool
        .and_then(minimum_version)
        .map(|minimum| format!(" (minimum {})", display_version(minimum)))
        .unwrap_or_default();
    let shown = version.map_or_else(|| "(version unknown)".to_string(), display_version);
    ui.success(format!(
        "{name} {shown} found at {}{minimum}",
        path.display()
    ));
    let Some(version) = version else {
        return;
    };
    let Some(package) = Package::named(name) else {
        return;
    };
    match tools::newer_homebrew_copy(package, &path, version) {
        Ok(Some(hidden)) => ui.warn(hidden.message()),
        Ok(None) => {}
        Err(err) => ui.warn(format!("could not ask Homebrew about {name}: {err}")),
    }
}
