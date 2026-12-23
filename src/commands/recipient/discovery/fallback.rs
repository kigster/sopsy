//! What a rewriting command does before it re-keys: refuse when discovery met
//! a symlink, and, when discovery is incomplete, warn and go on or refuse
//! unless `-y/--yes` accepts a glob-only re-key.

use std::path::{Path, PathBuf};

use super::{Discovery, discover_encrypted_files};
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

/// [`discover_encrypted_files`] for a command about to rewrite the files it
/// returns: refuses when discovery met a symlink, applies `fallback` to its
/// warnings, and warns about every skipped path on `ui`.
pub(crate) fn discover_and_warn(
    ui: &Ui,
    repo: &Path,
    globs: &[String],
    fallback: Fallback,
) -> Result<Vec<PathBuf>> {
    let discovery = discover_encrypted_files(repo, globs);
    discovery.refuse_links(repo)?;
    let Discovery {
        files,
        skipped,
        warnings,
        ..
    } = discovery;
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

/// [`preflight_rekey`] for a command that re-keys with a key the user already
/// has: a `SOPSY_KEYS_FILE` that supplies none is refused too, when there is a
/// file that needs it. `recipient rotate` adds a key to that file first, so it does not ask.
pub(crate) fn preflight_rekey_with_own_key(
    ui: &Ui,
    repo: &Path,
    globs: &[String],
    fallback: Fallback,
) -> Result<()> {
    preflight_rekey(ui, repo, globs, fallback)?;
    let files = discover_encrypted_files(repo, globs).files;
    crate::keystore::ensure_named_keys_open(files.iter().map(PathBuf::as_path))
}

/// Refuse, before a re-keying command changes anything, when discovery meets
/// a symlink (sopsy works on real files only), or when the re-key would miss
/// files under [`Fallback::RequireYes`] and `-y/--yes` has not accepted that.
/// Checking up front means a refusal needs no rollback and generates no key.
/// Without a refusal it prints nothing: the re-key itself reports what it
/// skips.
pub(crate) fn preflight_rekey(
    ui: &Ui,
    repo: &Path,
    globs: &[String],
    fallback: Fallback,
) -> Result<()> {
    let discovery = discover_encrypted_files(repo, globs);
    discovery.refuse_links(repo)?;
    if fallback == Fallback::Warn || ui.accepts_fallback() || discovery.warnings.is_empty() {
        return Ok(());
    }
    for warning in &discovery.warnings {
        ui.warn(warning);
    }
    Err(fallback_refused(&discovery.warnings))
}

/// The refusal [`Fallback::RequireYes`] raises for discovery `warnings`.
fn fallback_refused(warnings: &[String]) -> Error {
    Error::Validation(format!(
        "{}; secrets sopsy cannot reach would keep the old keys. Fix that, or pass \
         -y/--yes to re-key only the files it can reach",
        warnings.join("; ")
    ))
}
