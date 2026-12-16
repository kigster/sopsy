//! What a rewriting command does when discovery is incomplete: warn and go on,
//! or refuse unless `-y/--yes` accepts a glob-only re-key.

use std::path::{Path, PathBuf};

use super::{Discovery, LinkPolicy, discover_encrypted_files};
use crate::error::{Error, Result};
use crate::ui::Ui;

/// What a rewriting command does when discovery cannot follow the
/// `.sops.yaml` creation rules and falls back to the globs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fallback {
    /// Warn and re-key the glob matches. For commands that grant access
    /// (`recipient add`, `approve`): a missed file is visible, since the new
    /// member cannot open it.
    Warn,
    /// Refuse unless `-y/--yes` accepts the glob-only re-key. For commands
    /// that revoke or rotate (`recipient remove`, `rotate-data-key`): a missed
    /// file keeps the old keys without anyone noticing.
    RequireYes,
}

/// [`discover_encrypted_files`], warning about every skipped path on `ui`.
/// For the commands that are about to rewrite the files it returns.
pub(crate) fn discover_and_warn(
    ui: &Ui,
    repo: &Path,
    globs: &[String],
    fallback: Fallback,
) -> Result<Vec<PathBuf>> {
    let Discovery {
        files,
        skipped,
        warnings,
    } = discover_encrypted_files(repo, globs, LinkPolicy::from_ui(ui));
    for warning in &warnings {
        ui.warn(warning);
    }
    if !warnings.is_empty() && fallback == Fallback::RequireYes && !ui.accepts_fallback() {
        return Err(fallback_refused(&warnings));
    }
    for skip in &skipped {
        ui.warn(skip.describe(repo));
    }
    Ok(files)
}

/// Refuse, before a revoking or rotating command changes anything, when its
/// re-key would miss files and `-y/--yes` has not accepted that. Checking up
/// front means a refusal needs no rollback and generates no key. Without a
/// refusal it prints nothing: the re-key itself reports what it skips.
pub(crate) fn refuse_incomplete_rekey(ui: &Ui, repo: &Path, globs: &[String]) -> Result<()> {
    if ui.accepts_fallback() {
        return Ok(());
    }
    let warnings = discover_encrypted_files(repo, globs, LinkPolicy::from_ui(ui)).warnings;
    if warnings.is_empty() {
        return Ok(());
    }
    for warning in &warnings {
        ui.warn(warning);
    }
    Err(fallback_refused(&warnings))
}

/// The refusal [`Fallback::RequireYes`] raises for discovery `warnings`.
fn fallback_refused(warnings: &[String]) -> Error {
    Error::Validation(format!(
        "{}; secrets sopsy cannot reach would keep the old keys. Fix that, or pass \
         -y/--yes to re-key only the files it can reach",
        warnings.join("; ")
    ))
}
