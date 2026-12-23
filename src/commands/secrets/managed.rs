//! Whether sopsy will re-key a file `encrypt -o` writes, and what to tell the
//! user when it will not.
//!
//! Membership changes and `rotate-data-key` re-key the files `.sopsy.yml`'s
//! `encrypted_globs` select, and the `*.encrypted` files git lists that a
//! `.sops.yaml` creation rule covers, never through a symlink. `encrypt -o`
//! writes any name, so it compares the destination with that set and warns
//! when the two disagree. It also picks the name sops matches against the
//! creation rules, so encryption and re-keying choose the same rule.

use std::path::{Component, Path, PathBuf};

use crate::commands::recipient::{globs_select, is_hard_linked};
use crate::config::{CONFIG_FILE_NAME, Config};
use crate::error::{Error, Result};
use crate::git;
use crate::shell_words;
use crate::sops::CreationRules;
use crate::sops::{FileType, suffix};
use crate::ui::{Ui, printable};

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
    /// Selected, but a file with other hard links, which discovery skips.
    HardLinked,
    /// Selected, but reached through a symlinked directory, which discovery
    /// refuses: sopsy works on real files only. Holds the real path.
    ThroughLink(PathBuf),
    /// Not inside a sopsy repository: nothing is re-keyed anywhere.
    NoRepository,
    /// `.sopsy.yml`, `.sops.yaml` or git failed, so the answer is unknown.
    Unknown(String),
}

/// The name sops matches against `.sops.yaml` to pick `destination`'s
/// recipients: the destination itself when it ends in `.encrypted` or a
/// creation rule covers it, so re-keying it later picks the same rule;
/// otherwise the destination with `.encrypted` appended, so a path-scoped rule
/// still applies. The suffix check is case-sensitive, like the rules.
///
/// A symlinked `.sops.yaml` in the destination's repository is refused, never
/// read; any other trouble reading it leaves the name to the suffix rule, and
/// [`warn_if_unmanaged`] reports it.
pub(super) fn recipient_name(destination: &Path) -> Result<PathBuf> {
    if named_encrypted(destination) {
        return Ok(destination.to_path_buf());
    }
    let covered = match locate(destination).ok().flatten() {
        Some(place) => match CreationRules::load(&place.repo) {
            Ok(rules) => rules.is_some_and(|rules| rules.covers(&place.rel.to_string_lossy())),
            Err(err @ (Error::Symlink(_) | Error::Symlinks(_))) => return Err(err),
            Err(_) => false,
        },
        None => false,
    };
    Ok(if covered {
        destination.to_path_buf()
    } else {
        suffix::with_encrypted_suffix(destination)
    })
}

/// Warn about `destination` when sopsy will not, or cannot, re-key it, and
/// say which name picked the recipients when it is not the destination's.
/// A symlinked `.sopsy.yml`, `.sopsy.sha` or `.sops.yaml` in its repository
/// is an error, not a warning: sopsy works on real files only.
pub(super) fn warn_if_unmanaged(
    ui: &Ui,
    destination: &Path,
    file_type: FileType,
    recipient_name: &Path,
) -> Result<()> {
    let conventional = named_encrypted(destination);
    let shown = destination.display();
    if recipient_name != destination {
        ui.info(format!(
            "no .sops.yaml creation rule covers `{shown}`, so sops picked its recipients \
             by the rule for `{}`",
            recipient_name.display()
        ));
    }
    let standing = standing(destination, conventional)?;
    match &standing {
        Standing::Managed => {}
        Standing::SelectedButMisnamed => ui.warn(format!(
            "`.sopsy.yml` encrypted_globs select `{shown}`, but no `.sops.yaml` creation \
             rule covers that name, so membership changes will fail on it; name it `{}`",
            suggested_name(destination).display()
        )),
        Standing::HardLinked => ui.warn(format!(
            "`{shown}` is a file with more than one hard link, so membership changes and \
             `rotate-data-key` skip it"
        )),
        Standing::ThroughLink(real) => ui.warn(format!(
            "`{shown}` is reached through a symlinked directory, and sopsy works on real \
             files only: membership changes and `rotate-data-key` refuse the link. Use \
             its real path `{}`",
            real.display()
        )),
        Standing::NoRepository if conventional => {}
        Standing::Unknown(reason) => ui.warn(format!(
            "{reason}, so sopsy cannot tell whether membership changes will re-key `{shown}`"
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
                ui.info("prefer `<name>.<ext>.encrypted` for files sopsy should manage");
            }
        }
    }
    // sopsy reads a file's format from its name. When the name reads as
    // another format, decrypting it needs --type and re-keying it fails.
    let read_as = FileType::from_path(destination);
    if read_as != file_type {
        let held = file_type.as_sops_type();
        let command = match shell_words::path_argument(destination) {
            Some(path) => format!("sopsy decrypt --type {held} {path}"),
            None => format!("sopsy decrypt --type {held}"),
        };
        ui.info(format!(
            "`{}` holds {held} data but its name reads as {}: decrypt it with `{command}`, and \
             give it a matching extension so membership changes can re-key it",
            printable(shown),
            read_as.as_sops_type(),
        ));
    }
    Ok(())
}

/// Classify `destination` against the repository it lands in. A symlinked
/// config file is an error; any other failure is [`Standing::Unknown`].
fn standing(destination: &Path, conventional: bool) -> Result<Standing> {
    let Place { repo, rel, real } = match locate(destination) {
        Ok(Some(place)) => place,
        Ok(None) => return Ok(Standing::NoRepository),
        Err(err) => {
            return Ok(Standing::Unknown(format!(
                "git cannot read the repository ({err})"
            )));
        }
    };
    if std::fs::symlink_metadata(repo.join(CONFIG_FILE_NAME)).is_err() {
        return Ok(Standing::NoRepository);
    }
    let config = match Config::load_from_dir(&repo) {
        Ok(config) => config,
        Err(err @ (Error::Symlink(_) | Error::Symlinks(_))) => return Err(err),
        Err(err) => {
            return Ok(Standing::Unknown(format!(
                "cannot load {CONFIG_FILE_NAME} ({err})"
            )));
        }
    };
    // git refuses a path beyond a symlink, so ask about the real one.
    let ignored = match git::is_ignored(&repo, &real) {
        Ok(ignored) => ignored,
        Err(err) => {
            return Ok(Standing::Unknown(format!(
                "git cannot check `.gitignore` ({err})"
            )));
        }
    };
    let rel_text = rel.to_string_lossy();
    let rule_covers = match CreationRules::load(&repo) {
        Ok(rules) => rules.is_some_and(|rules| rules.covers(&rel_text)),
        Err(err @ (Error::Symlink(_) | Error::Symlinks(_))) => return Err(err),
        Err(err) => {
            return Ok(Standing::Unknown(format!("cannot read .sops.yaml ({err})")));
        }
    };
    // Discovery follows the rules only for `*.encrypted` names git lists.
    let discovered = rule_covers && conventional && !ignored;
    let standing = match (
        globs_select(&config.encrypted_globs, &rel_text),
        conventional,
    ) {
        (true, true) => Standing::Managed,
        (true, false) if rule_covers => Standing::Managed,
        (true, false) => Standing::SelectedButMisnamed,
        (false, _) if discovered => Standing::Managed,
        (false, _) => Standing::Unmanaged { ignored },
    };
    Ok(match standing {
        Standing::Managed if rel != real => Standing::ThroughLink(real),
        Standing::Managed if is_hard_linked(destination) => Standing::HardLinked,
        other => other,
    })
}

/// Whether the file name ends in a lowercase `.encrypted`, the suffix the
/// creation rules `init` writes match.
fn named_encrypted(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(suffix::ENCRYPTED_SUFFIX))
}

/// Where a destination lands in its repository.
struct Place {
    /// The canonical repository root.
    repo: PathBuf,
    /// The path relative to `repo` as written: through a symlinked directory's
    /// alias when the path reaches `repo` that way (which discovery refuses).
    rel: PathBuf,
    /// The path relative to `repo` with every directory link resolved, which
    /// is the path git knows.
    real: PathBuf,
}

/// The repository `destination` lands in, `None` outside one, or git's error
/// when git cannot tell (an unreadable or untrusted repository).
fn locate(destination: &Path) -> Result<Option<Place>> {
    let parent = match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Ok(canonical_parent) = std::fs::canonicalize(parent) else {
        return Ok(None);
    };
    let root = match git::repo_root(&canonical_parent) {
        Ok(root) => root,
        Err(Error::NotAGitRepo) => return Ok(None),
        Err(err) => return Err(err),
    };
    Ok(place_in(destination, parent, &canonical_parent, &root))
}

/// Where `destination`, whose parent `parent` canonicalizes to
/// `canonical_parent`, lands in the repository rooted at `root`.
fn place_in(
    destination: &Path,
    parent: &Path,
    canonical_parent: &Path,
    root: &Path,
) -> Option<Place> {
    let repo = std::fs::canonicalize(root).ok()?;
    let name = destination.file_name()?;
    let real = canonical_parent.strip_prefix(&repo).ok()?.join(name);
    let written = std::env::current_dir().ok()?.join(parent);
    let rel = written
        .ancestors()
        .find(|ancestor| std::fs::canonicalize(ancestor).ok().as_deref() == Some(repo.as_path()))
        .and_then(|ancestor| written.strip_prefix(ancestor).ok())
        .filter(|below| {
            below
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        })
        .map_or_else(|| real.clone(), |below| below.join(name));
    Some(Place { repo, rel, real })
}

/// The conventional name for `path`: a `.encrypted` infix in the file name
/// moves to the end (`app.encrypted.yaml` → `app.yaml.encrypted`); otherwise
/// `.encrypted` is appended. Directories are left alone.
fn suggested_name(path: &Path) -> PathBuf {
    match path.file_name().and_then(|name| name.to_str()) {
        Some(name) if name.contains(".encrypted.") => path.with_file_name(format!(
            "{}{}",
            name.replacen(".encrypted.", ".", 1),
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
    #[serial_test::serial]
    fn outside_a_repository_nothing_is_managed() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            standing(&dir.path().join("x.encrypted"), true).unwrap(),
            Standing::NoRepository
        );
    }
}
