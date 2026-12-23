//! Telling whether an executable was replaced.

use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Enough to tell one executable from the one that replaces it: Homebrew keeps
/// each version at a path of its own, and Cargo writes a new file at the same
/// path.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FileState {
    resolved: PathBuf,
    length: u64,
    modified: Option<SystemTime>,
}

impl FileState {
    /// The file `path` leads to, as it is now.
    pub(crate) fn of(path: &Path) -> io::Result<Self> {
        let metadata = path.metadata()?;
        Ok(Self {
            resolved: path.canonicalize()?,
            length: metadata.len(),
            modified: metadata.modified().ok(),
        })
    }

    /// A file that need not exist.
    #[cfg(test)]
    pub(crate) fn fake(resolved: &str) -> Self {
        Self {
            resolved: resolved.into(),
            length: 1,
            modified: None,
        }
    }
}
