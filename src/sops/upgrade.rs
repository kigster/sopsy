//! Upgrading a sops too old for post-quantum age keys, with Homebrew.
//!
//! Shared by `sopsy deps` and the startup check ([`crate::preflight`]), so
//! both ask alike and report the same outcomes. sops is upgraded only with
//! consent: `-y/--yes` or `SOPSY_ASSUME_YES`, or a yes at a terminal. Without
//! a terminal or `--yes` it is left alone.

use super::{
    POST_QUANTUM_SINCE, display_version, resolved_path, version, version_supports_post_quantum,
};
use crate::brew;
use crate::error::{Error, Result};
use crate::ui::{Ui, stderr};

/// The Homebrew formula that installs sops.
pub const SOPS_FORMULA: &str = "sops";

/// The command that upgrades it.
pub const UPGRADE_COMMAND: &str = "brew upgrade sops";

/// How an attempt to upgrade an outdated sops ended.
#[derive(Debug)]
pub enum Upgrade {
    /// sops now reads post-quantum keys.
    Upgraded((u32, u32, u32)),
    /// Homebrew ran, but sops is still this old version.
    StillOutdated((u32, u32, u32)),
    /// The user said no, or gave no consent without a terminal.
    Declined,
    /// Homebrew is missing or did not install the sops on `PATH`.
    NotManaged,
    /// Homebrew failed, or the upgraded sops could not report its version.
    Failed(Error),
}

/// `sops 3.11.0 is older than 3.12.0, which post-quantum age keys need`.
pub fn outdated_message(found: (u32, u32, u32)) -> String {
    format!(
        "sops {} is older than {}, which post-quantum age keys need",
        display_version(found),
        display_version(POST_QUANTUM_SINCE)
    )
}

/// Whether to upgrade sops `found`: yes with `--yes`/`SOPSY_ASSUME_YES`, the
/// user's answer at a terminal (default yes), and no otherwise.
pub fn confirm(ui: &Ui, found: (u32, u32, u32)) -> Result<bool> {
    if ui.consents_to_tool_upgrade() {
        return Ok(true);
    }
    if !ui.is_interactive() {
        return Ok(false);
    }
    ui.confirm(
        &format!(
            "{}. Upgrade it now with `{UPGRADE_COMMAND}`?",
            outdated_message(found)
        ),
        "--yes",
        true,
    )
}

/// Upgrade sops `found` with Homebrew when Homebrew installed it and the user
/// consents (see [`confirm`]). Notices go to stderr. Every failure, the
/// prompt's included, is an [`Upgrade::Failed`] outcome for the caller to
/// report.
pub fn upgrade_outdated(ui: &Ui, found: (u32, u32, u32)) -> Upgrade {
    let managed = match resolved_path() {
        Some(path) => brew::manages(SOPS_FORMULA, &path),
        None => Ok(false),
    };
    match managed {
        Ok(true) => {}
        Ok(false) => return Upgrade::NotManaged,
        Err(err) => return Upgrade::Failed(err),
    }
    // A prompt that cannot be shown (no controlling terminal) is a failed
    // upgrade, not a failed command: `sopsy decrypt` must still run.
    match confirm(ui, found) {
        Ok(true) => {}
        Ok(false) => return Upgrade::Declined,
        Err(err) => return Upgrade::Failed(err),
    }
    stderr::info(format!(
        "{}; running `{UPGRADE_COMMAND}`",
        outdated_message(found)
    ));
    if let Err(err) = brew::upgrade(SOPS_FORMULA) {
        return Upgrade::Failed(err);
    }
    match version() {
        Ok(now) if version_supports_post_quantum(now) => Upgrade::Upgraded(now),
        Ok(now) => Upgrade::StillOutdated(now),
        Err(err) => Upgrade::Failed(Error::Validation(format!(
            "`{UPGRADE_COMMAND}` ran, but the sops version could not be read: {err}"
        ))),
    }
}
