//! What may reach the editor of `sopsy edit`.
//!
//! `sops` starts the editor with its own environment. For a damaged keys file,
//! and for one that has to be reordered, that environment holds identities in
//! `SOPS_AGE_KEY`. A reordered file holds hardware handles only, and so must a
//! damaged one for the editor to start.

use std::path::Path;

use super::backups::Backups;
use super::contents::Identity;
use super::{damaged, file_order, line_numbers};
use crate::error::{Error, Result};
use crate::shell_words;

/// Refuse to edit when a damaged keys file at `path` would put a private key in
/// the editor's environment. Silent otherwise. For use before anything starts.
pub(super) fn ensure_no_private_key(path: &Path) -> Result<()> {
    match damaged::read(path) {
        Some(file) => admit(path, &file.usable),
        None => Ok(()),
    }
}

/// Refuse `identities`, which are about to go into the environment of the
/// editor, when one of them may be a private key.
pub(super) fn admit(path: &Path, identities: &[Identity]) -> Result<()> {
    if file_order::are_hardware_handles(identities) {
        return Ok(());
    }
    // Only a damaged file puts anything else there.
    let malformed = damaged::read(path).map_or_else(Vec::new, |file| file.malformed_lines);
    Err(refusal(path, &malformed))
}

/// The error, which names lines and never what is on them.
fn refusal(path: &Path, malformed: &[usize]) -> Error {
    let lines = line_numbers(malformed);
    let restore = newest_backup_of(path)
        .and_then(|name| shell_words::argument(&name))
        .map(|name| {
            format!(
                " Or restore a backup, which turns a damaged line into a comment: run \
                 `sopsy keys restore {name}`, or `sopsy keys restore` to list them."
            )
        })
        .unwrap_or_default();
    Error::Validation(format!(
        "{} is damaged ({lines}), and sops rejects all of a damaged file. sopsy would then have \
         to pass the keys in it to sops in SOPS_AGE_KEY, a private key among them, and your \
         editor and its plugins would inherit that, so nothing was edited. Correct {lines} of \
         the file, or put `#` in front of what is not a key.{restore} Then run `sopsy edit` \
         again. Other commands still work",
        path.display()
    ))
}

/// The name of the newest backup of the keys file at `path`.
fn newest_backup_of(path: &Path) -> Option<String> {
    let backups = Backups::of_user().ok()?.list_of(path).ok()?;
    backups.first().map(|backup| backup.name.clone())
}
