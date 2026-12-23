//! The external tools sopsy depends on: which versions its features need,
//! whether the installed ones will do, and how to upgrade the ones that are
//! too old.
//!
//! An older tool never stops a command that can work with it. A version is
//! read only when it matters: before making a key, or when the repository
//! lists a recipient that needs a newer tool. See
//! `docs/decisions/decisions-on-tool-versions.md`.

mod catalog;
mod hidden_copy;
mod install_choice;
mod installer;
mod manifest;
mod repository;
mod requirement;
mod tool;
mod upgrade;

pub use catalog::Package;
pub use hidden_copy::{HiddenCopy, newer_homebrew_copy};
pub use install_choice::Installers;
pub use installer::Installer;
pub use manifest::{record_install, record_upgrade, written_path as manifest_written};
pub use repository::{encrypting_needs, own_key_needs, owns_tag_key, rekeying_needs, requirements};
pub use requirement::{
    AGE_POST_QUANTUM, AGE_TAG_HELPERS, ENCLAVE_TAG, ONE_PASSWORD_STORE, Requirement,
    SOPS_POST_QUANTUM, Status, YUBIKEY_TAG, key_requirements, tag_helpers_for,
};
pub use tool::{Tool, Version, version_at, version_of};
pub use upgrade::{Upgrade, confirm, upgrade_outdated};

use crate::error::Result;
use crate::sops::display_version;
use crate::ui::{Ui, stderr};

/// What [`ensure`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The requirement is met, perhaps after an upgrade.
    Met,
    /// It is not, for this reason, which also says what the user can do.
    Unmet(String),
    /// The tool's version cannot be read, for this reason.
    Unknown(String),
}

/// Check `requirement`, and offer to upgrade an outdated tool. Notices go to
/// stderr, so a command whose stdout is data stays clean; the reason in the
/// outcome is for the caller to print, with what follows from it. Fails only
/// when the user cancels the prompt (see [`upgrade_outdated`]), which ends the
/// command.
pub fn ensure(ui: &Ui, requirement: &Requirement) -> Result<Outcome> {
    let status = requirement.status();
    let found = match status {
        Status::Met => return Ok(Outcome::Met),
        Status::Outdated(found) => found,
        Status::Unreadable(_) => {
            return Ok(Outcome::Unknown(
                requirement.problem(&status).unwrap_or_default(),
            ));
        }
        Status::Missing | Status::HelperMissing(..) => {
            return Ok(Outcome::Unmet(
                requirement.problem(&status).unwrap_or_default(),
            ));
        }
    };
    warn_about_hidden_copy(requirement.tool, found);
    let upgrade = upgrade_outdated(ui, requirement, found)?;
    if let Upgrade::Upgraded(now) = upgrade {
        stderr::success(format!(
            "upgraded {} to {}",
            requirement.tool.name(),
            display_version(now)
        ));
    }
    Ok(match upgrade.problem(requirement, found) {
        None => Outcome::Met,
        Some(problem) => Outcome::Unmet(problem),
    })
}

/// Warn when the outdated copy of `tool` hides a newer Homebrew one. A `brew`
/// that fails here fails again in the upgrade, which reports it.
fn warn_about_hidden_copy(tool: Tool, found: Version) {
    if let Some(path) = tool.path()
        && let Ok(Some(hidden)) = newer_homebrew_copy(tool.package(), &path, found)
    {
        stderr::warn(hidden.message());
    }
}
