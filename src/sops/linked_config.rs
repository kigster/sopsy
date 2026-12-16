//! The `.sops.yaml` sops will read must be a real file when it lies in a
//! repository (issues #95 and #99).
//!
//! sops looks for `.sops.yaml` in its working directory and then each one
//! above it, and reads the first it finds, on every run. sopsy finds that same
//! file. When it is a symlink, sopsy refuses it if it lies at or below the git
//! root of either:
//!
//! - the file being worked on, so a path argument into a repository is
//!   checked against that repository;
//! - the working directory, since that is where sops finds the config, so a
//!   link in the repository you stand in is refused even when the file you
//!   name lives elsewhere.
//!
//! A `.sops.yaml` above both roots, or anywhere when neither is in a
//! repository, is the user's own file (a dotfile manager's `~/.sops.yaml`,
//! say) and may be a symlink, like the per-user keys file.

use std::path::{Path, PathBuf};

use super::SOPS_CONFIG_FILE;
use crate::error::{Error, Result};

/// Refuse the `.sops.yaml` sops will find from `start`, its working
/// directory, when it is a symlink inside the repository of `file` or of
/// `start`. `file` is the file sops will work on, or a directory in the
/// repository being worked on.
pub(crate) fn refuse_linked_config(start: &Path, file: &Path) -> Result<()> {
    let Some(config) = config_sops_reads(start) else {
        return Ok(());
    };
    if crate::fs_guard::symlink_target(&config).is_none() {
        return Ok(());
    }
    let anchors = [existing_directory_of(file), start.to_path_buf()];
    if anchors
        .iter()
        .any(|anchor| lies_in_repository(&config, anchor))
    {
        return crate::fs_guard::require_real_repo_file(&config);
    }
    Ok(())
}

/// The `.sops.yaml` sops reads when run in `start`: the first one in `start`
/// or a directory above it, link or not.
fn config_sops_reads(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .map(|dir| dir.join(SOPS_CONFIG_FILE))
        .find(|path| path.symlink_metadata().is_ok())
}

/// Whether `config` lies at or below the git root of the repository holding
/// `anchor`. Outside any repository it does not. When git cannot tell (a
/// broken repository, git missing), it does: a link is refused rather than
/// followed on a guess.
fn lies_in_repository(config: &Path, anchor: &Path) -> bool {
    match crate::git::repo_root(anchor) {
        Ok(root) => {
            let config_dir = config.parent().unwrap_or(Path::new("."));
            real_path(config_dir).starts_with(real_path(&root))
        }
        Err(Error::NotAGitRepo) => false,
        Err(_) => true,
    }
}

/// `path` with every link in it resolved, so the git root and the config's
/// directory compare alike (macOS `/var` is `/private/var`); `path` itself
/// when it cannot be resolved.
fn real_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The directory git should look from for `path`: `path` itself when it is a
/// directory, else its parent, walked up to the nearest directory that
/// exists, so a path still to be created is placed in its repository.
fn existing_directory_of(path: &Path) -> PathBuf {
    let start = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(Path::new(""))
    };
    start
        .ancestors()
        .map(|dir| {
            if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            }
        })
        .find(|dir| dir.is_dir())
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    fn git_init(dir: &Path) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// A directory holding a real `shared.yaml` and `.sops.yaml` linked to
    /// it, plus `a/b`.
    fn linked_tree() -> (assert_fs::TempDir, PathBuf) {
        let dir = assert_fs::TempDir::new().unwrap();
        let nested = dir.path().join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(dir.path().join("shared.yaml"), "").unwrap();
        symlink("shared.yaml", dir.path().join(SOPS_CONFIG_FILE)).unwrap();
        (dir, nested)
    }

    #[test]
    fn sops_reads_the_first_config_above_its_directory() {
        let (dir, nested) = linked_tree();
        assert_eq!(
            config_sops_reads(&nested),
            Some(dir.path().join(SOPS_CONFIG_FILE))
        );
        std::fs::write(dir.path().join("a").join(SOPS_CONFIG_FILE), "").unwrap();
        assert_eq!(
            config_sops_reads(&nested),
            Some(dir.path().join("a").join(SOPS_CONFIG_FILE))
        );
    }

    /// Issue #99: outside any repository a linked config is the user's own.
    #[test]
    fn a_linked_config_outside_any_repository_passes() {
        let (_dir, nested) = linked_tree();
        assert!(refuse_linked_config(&nested, &nested.join("x.encrypted")).is_ok());
    }

    /// Issue #99: a linked config above the repository's root passes; at its
    /// root it is refused, whether the repository is the file's or the
    /// working directory's.
    #[test]
    fn a_linked_config_is_refused_only_inside_a_repository() {
        let (dir, nested) = linked_tree();
        git_init(&nested);
        let file = nested.join(".env.encrypted");
        assert!(refuse_linked_config(&nested, &file).is_ok());

        git_init(dir.path());
        let outside = assert_fs::TempDir::new().unwrap();
        let elsewhere = outside.path().join(".env.encrypted");
        let err = refuse_linked_config(dir.path(), &elsewhere).unwrap_err();
        assert!(matches!(err, Error::Symlink(_)), "{err:?}");
        // From the nested repository the config is above its root, but the
        // file named lives in the outer one, at whose root the link sits.
        assert!(refuse_linked_config(&nested, &file).is_ok());
        let err = refuse_linked_config(&nested, &dir.path().join("x")).unwrap_err();
        assert!(matches!(err, Error::Symlink(_)), "{err:?}");
    }

    /// A real config, or none, always passes.
    #[test]
    fn a_real_config_or_none_passes() {
        let dir = assert_fs::TempDir::new().unwrap();
        git_init(dir.path());
        assert!(refuse_linked_config(dir.path(), dir.path()).is_ok());
        std::fs::write(dir.path().join(SOPS_CONFIG_FILE), "").unwrap();
        assert!(refuse_linked_config(dir.path(), dir.path()).is_ok());
    }

    #[test]
    fn a_missing_file_is_placed_in_the_nearest_existing_directory() {
        let dir = assert_fs::TempDir::new().unwrap();
        assert_eq!(
            existing_directory_of(&dir.path().join("gone/deeper/x")),
            dir.path()
        );
        assert_eq!(existing_directory_of(dir.path()), dir.path());
        assert_eq!(existing_directory_of(Path::new("x")), Path::new("."));
    }
}
