//! Which links discovery may follow, and how it reports the paths it refused.

use std::path::{Path, PathBuf};

use crate::ui::Ui;

/// Which links discovery may follow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum LinkPolicy {
    /// Follow a symlink only to a git-tracked file inside the repository, and
    /// skip files with more than one hard link. The default.
    #[default]
    RepoOnly,
    /// Follow every symlink and accept hard links (`--external-symlinks`).
    AllowExternal,
}

impl LinkPolicy {
    /// The policy the global `--[no-]external-symlinks` flag selected.
    pub(crate) fn from_ui(ui: &Ui) -> Self {
        if ui.follows_external_symlinks() {
            Self::AllowExternal
        } else {
            Self::RepoOnly
        }
    }
}

/// Why discovery left a path alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SkipReason {
    /// A symlink that resolves outside the repository.
    ExternalSymlink,
    /// A symlink to a file inside the repository that git does not track.
    UntrackedSymlinkTarget(PathBuf),
    /// A symlink whose target does not exist.
    BrokenSymlink,
    /// A regular file with more than one hard link.
    HardLink,
    /// A path a creation rule covers that could not be inspected.
    Unreadable,
}

/// A path discovery refused, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Skipped {
    /// The path as the glob reached it.
    pub(crate) path: PathBuf,
    /// Why it was refused.
    pub(crate) reason: SkipReason,
}

impl Skipped {
    /// A one-line explanation for the operator, with `path` shown relative to
    /// `repo`.
    pub(crate) fn describe(&self, repo: &Path) -> String {
        let shown = relative(repo, &self.path);
        match &self.reason {
            SkipReason::ExternalSymlink => format!(
                "skipping `{shown}`: it is a symlink that leaves the repository \
                 (pass --external-symlinks to follow it)"
            ),
            SkipReason::UntrackedSymlinkTarget(target) => format!(
                "skipping `{shown}`: it links to `{}`, which git does not track \
                 (commit it, or pass --external-symlinks)",
                relative(repo, target)
            ),
            SkipReason::BrokenSymlink => {
                format!("skipping `{shown}`: it is a symlink to nothing")
            }
            SkipReason::Unreadable => {
                format!("skipping `{shown}`: it could not be read")
            }
            SkipReason::HardLink => format!(
                "skipping `{shown}`: it has other hard links, which may live outside \
                 the repository (pass --external-symlinks to include it)"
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
        let external = describe(SkipReason::ExternalSymlink);
        assert!(external.contains("`a.encrypted`") && external.contains("--external-symlinks"));
        let untracked = describe(SkipReason::UntrackedSymlinkTarget(repo.join("b.yaml")));
        assert!(untracked.contains("`b.yaml`") && untracked.contains("does not track"));
        assert!(describe(SkipReason::BrokenSymlink).contains("symlink to nothing"));
        assert!(describe(SkipReason::HardLink).contains("hard links"));
    }

    #[test]
    fn the_policy_follows_the_global_flag() {
        let ui = Ui::new(false, false, false);
        assert_eq!(LinkPolicy::from_ui(&ui), LinkPolicy::RepoOnly);
        let ui = ui.with_external_symlinks(true);
        assert_eq!(LinkPolicy::from_ui(&ui), LinkPolicy::AllowExternal);
    }
}
