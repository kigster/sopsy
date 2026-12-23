//! How discovery reports the paths it left alone.

use std::path::{Path, PathBuf};

/// Why discovery left a path alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SkipReason {
    /// A regular file with more than one hard link: its other names may live
    /// outside the repository, and `sops` would rewrite them too.
    HardLink,
    /// A file larger than the [`Limits`] of a survey.
    ///
    /// [`Limits`]: super::Limits
    TooLarge,
    /// A path a creation rule covers that could not be inspected.
    Unreadable,
}

/// A path discovery left alone, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Skipped {
    /// The path as discovery reached it.
    pub(crate) path: PathBuf,
    /// Why it was left alone.
    pub(crate) reason: SkipReason,
}

impl Skipped {
    /// A one-line explanation for the operator, with `path` shown relative to
    /// `repo`.
    pub(crate) fn describe(&self, repo: &Path) -> String {
        let shown = relative(repo, &self.path);
        match &self.reason {
            SkipReason::Unreadable => {
                format!("skipping `{shown}`: it could not be read")
            }
            SkipReason::TooLarge => format!("skipping `{shown}`: it is too large to look at"),
            SkipReason::HardLink => format!(
                "skipping `{shown}`: it has other hard links, which may live outside \
                 the repository"
            ),
        }
    }
}

/// `path` relative to `repo` for display, or as given when it is elsewhere.
pub(super) fn relative(repo: &Path, path: &Path) -> String {
    path.strip_prefix(repo)
        .unwrap_or(path)
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_skip_explains_itself() {
        let repo = Path::new("/repo");
        let describe = |reason| {
            Skipped {
                path: repo.join("a.encrypted"),
                reason,
            }
            .describe(repo)
        };
        let hard = describe(SkipReason::HardLink);
        assert!(hard.contains("`a.encrypted`") && hard.contains("hard links"));
        assert!(describe(SkipReason::Unreadable).contains("could not be read"));
    }
}
