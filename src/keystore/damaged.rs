//! A keys file with a malformed line, all of which `sops` rejects.

use std::path::Path;

use super::contents::{self, Identity};
use super::files;
use super::identity::Flaw;

/// The identities `sops` is to get in `SOPS_AGE_KEY` in place of a keys file,
/// and why it cannot have the file. One read gives both.
#[derive(Default)]
pub(super) struct Handover {
    /// The malformed lines of the file, by number; none when it is not damaged.
    pub(super) malformed: Vec<(usize, Flaw)>,
    /// The identities sopsy can pass on.
    pub(super) usable: Vec<Identity>,
}

impl Handover {
    /// The numbers of the malformed lines.
    pub(super) fn malformed_lines(&self) -> Vec<usize> {
        self.malformed.iter().map(|(line, _)| *line).collect()
    }
}

/// The keys file at `path`, when it has a malformed line.
pub(super) fn read(path: &Path) -> Option<Handover> {
    let contents = files::read(path).ok()??;
    let identities = contents::identities(&contents);
    let malformed: Vec<(usize, Flaw)> = identities
        .iter()
        .filter_map(|identity| Some((identity.entry.line, identity.entry.flaw?)))
        .collect();
    (!malformed.is_empty()).then(|| Handover {
        malformed,
        usable: identities.into_iter().filter(Identity::is_usable).collect(),
    })
}
