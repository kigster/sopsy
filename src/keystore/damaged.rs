//! A keys file with a malformed line, all of which `sops` rejects.

use std::path::Path;

use super::contents::{self, Identity};
use super::files;

/// What is wrong with such a file, and what is still good in it.
pub(super) struct Damaged {
    /// The numbers of the malformed lines.
    pub(super) malformed_lines: Vec<usize>,
    /// The identities sopsy can pass on.
    pub(super) usable: Vec<Identity>,
}

/// The keys file at `path`, when it has a malformed line.
pub(super) fn read(path: &Path) -> Option<Damaged> {
    let contents = files::read(path).ok()??;
    let identities = contents::identities(&contents);
    let malformed_lines: Vec<usize> = identities
        .iter()
        .filter(|identity| identity.entry.flaw.is_some())
        .map(|identity| identity.entry.line)
        .collect();
    (!malformed_lines.is_empty()).then(|| Damaged {
        malformed_lines,
        usable: identities.into_iter().filter(Identity::is_usable).collect(),
    })
}
