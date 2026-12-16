//! Whether sopsy will re-key a file `encrypt -o` writes, and what to tell the
//! user when it will not.
//!
//! Membership changes and `rotate-data-key` re-key the files `.sopsy.yml`'s
//! `encrypted_globs` select, and the `*.encrypted` files git lists that a
//! `.sops.yaml` creation rule covers. `encrypt -o` writes any name, so it compares the
//! destination with that set and warns when the two disagree.

use std::path::{Path, PathBuf};

use crate::commands::recipient::globs_select;
use crate::config::Config;
use crate::git;
use crate::sops::CreationRules;
use crate::sops::{FileType, suffix};
use crate::ui::Ui;

/// How a destination relates to the repository's managed set.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Standing {
    /// Selected, and named `<name>.<ext>.encrypted`: nothing to say.
    Managed,
    /// Selected by a glob, but no creation rule covers the name, so re-keying
    /// it would fail.
    SelectedButMisnamed,
    /// Not selected: membership changes will not re-key it.
    Unmanaged { ignored: bool },
    /// Not inside a sopsy repository: nothing is re-keyed anywhere.
    NoRepository,
    /// `.sops.yaml` could not be read, so the answer is unknown.
    UnreadableRules(String),
}

/// Warn about `destination` when sopsy will not, or cannot, re-key it.
pub(super) fn warn_if_unmanaged(ui: &Ui, destination: &Path, file_type: FileType) {
    let conventional = suffix::ends_with_encrypted(destination);
    let shown = destination.display();
    let standing = standing(destination, conventional);
    match standing {
        Standing::Managed => {}
        Standing::SelectedButMisnamed => ui.warn(format!(
            "`.sopsy.yml` encrypted_globs select `{shown}`, but no `.sops.yaml` creation \
             rule covers that name, so membership changes will fail on it; name it `{}`",
            suggested_name(destination).display()
        )),
        Standing::NoRepository if conventional => {}
        Standing::UnreadableRules(err) => ui.warn(format!(
            "cannot read .sops.yaml ({err}), so sopsy cannot tell whether membership \
             changes will re-key `{shown}`"
        )),
        Standing::Unmanaged { .. } | Standing::NoRepository => {
            ui.warn(format!(
                "`{shown}` is outside sopsy's managed set: membership changes and \
                 `rotate-data-key` will not re-key it"
            ));
            if standing == (Standing::Unmanaged { ignored: true }) {
                ui.warn(format!(
                    "git ignores `{shown}`, so it will not be committed"
                ));
            }
            if !conventional {
                ui.info(format!(
                    "decrypt it with `sopsy decrypt --type {} {shown}`; \
                     prefer `<name>.<ext>.encrypted`",
                    file_type.as_sops_type()
                ));
            }
        }
    }
}

/// Classify `destination` against the repository it lands in.
fn standing(destination: &Path, conventional: bool) -> Standing {
    let Some((repo, rel)) = locate(destination) else {
        return Standing::NoRepository;
    };
    let Ok(config) = Config::load_from_dir(&repo) else {
        return Standing::NoRepository;
    };
    let rel_text = rel.to_string_lossy();
    let ignored = git::is_ignored(&repo, &rel).unwrap_or(false);
    let rule_covers = match CreationRules::load(&repo) {
        Ok(rules) => rules.is_some_and(|rules| rules.covers(&rel_text)),
        Err(err) => return Standing::UnreadableRules(err.to_string()),
    };
    // Discovery follows the rules only for `*.encrypted` names git lists.
    let discovered = rule_covers && conventional && !ignored;
    match (
        globs_select(&config.encrypted_globs, &rel_text),
        conventional,
    ) {
        (true, true) => Standing::Managed,
        (true, false) if rule_covers => Standing::Managed,
        (true, false) => Standing::SelectedButMisnamed,
        (false, _) if discovered => Standing::Managed,
        (false, _) => Standing::Unmanaged { ignored },
    }
}

/// The repository root holding `destination`, and its path relative to it.
fn locate(destination: &Path) -> Option<(PathBuf, PathBuf)> {
    let parent = match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = std::fs::canonicalize(parent).ok()?;
    let repo = std::fs::canonicalize(git::repo_root(&parent).ok()?).ok()?;
    let rel = parent
        .strip_prefix(&repo)
        .ok()?
        .join(destination.file_name()?);
    Some((repo, rel))
}

/// The conventional name for `path`: a `.encrypted` infix moves to the end
/// (`app.encrypted.yaml` → `app.yaml.encrypted`); otherwise it is appended.
fn suggested_name(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(text) if text.contains(".encrypted.") => PathBuf::from(format!(
            "{}{}",
            text.replacen(".encrypted.", ".", 1),
            suffix::ENCRYPTED_SUFFIX
        )),
        _ => suffix::with_encrypted_suffix(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_name_moves_an_infix_to_the_end() {
        assert_eq!(
            suggested_name(Path::new("config/app.encrypted.yaml")),
            PathBuf::from("config/app.yaml.encrypted")
        );
        assert_eq!(
            suggested_name(Path::new("backup.bin")),
            PathBuf::from("backup.bin.encrypted")
        );
    }

    #[test]
    fn suggested_name_leaves_directories_alone() {
        assert_eq!(
            suggested_name(Path::new("archive.encrypted.v1/app.encrypted.yaml")),
            PathBuf::from("archive.encrypted.v1/app.yaml.encrypted")
        );
    }

    #[test]
    fn outside_a_repository_nothing_is_managed() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            standing(&dir.path().join("x.encrypted"), true),
            Standing::NoRepository
        );
    }
}
