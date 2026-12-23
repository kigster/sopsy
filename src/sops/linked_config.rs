//! The `.sops.yaml` sops will read must be a real file when it lies in a
//! repository (issues #95 and #99).
//!
//! sops looks for `.sops.yaml` in its working directory and then each one
//! above it, and reads the first it finds, on every run. sopsy finds that same
//! file. When it is a symlink, sopsy asks git about the directory holding it:
//! inside any repository (the one you work in, an outer one you stand below
//! in a nested clone or a submodule, or one git cannot read) the link is
//! refused. Outside every repository it is the user's own file (a dotfile
//! manager's `~/.sops.yaml`, say) and may be a symlink, like the per-user
//! keys file.

use std::path::{Path, PathBuf};

use super::SOPS_CONFIG_FILE;
use crate::error::{Error, Result};

/// Refuse the `.sops.yaml` sops will find from `start`, its working
/// directory, when it is a symlink inside a repository.
pub(crate) fn refuse_linked_config(start: &Path) -> Result<()> {
    let Some(config) = config_sops_reads(start) else {
        return Ok(());
    };
    if crate::fs_guard::symlink_target(&config).is_none() {
        return Ok(());
    }
    let directory = config.parent().unwrap_or(Path::new("."));
    if lies_in_repository(directory) {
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

/// Whether `directory` lies in a repository. It does when git finds one, and
/// when git cannot tell: it fails for another reason than "not a git
/// repository" (git missing, an unsafe repository), or says so while a
/// `.git` file or directory sits at or above `directory` (a gitfile pointing
/// nowhere, a broken `.git`). A link is refused rather than followed on a
/// guess.
fn lies_in_repository(directory: &Path) -> bool {
    match crate::git::repo_root(directory) {
        Ok(_) => true,
        Err(Error::NotAGitRepo) => has_git_entry_above(directory),
        Err(_) => true,
    }
}

/// Whether a `.git` file or directory, link or not, exists in `directory` or
/// one above it.
fn has_git_entry_above(directory: &Path) -> bool {
    let absolute = std::fs::canonicalize(directory).unwrap_or_else(|_| directory.to_path_buf());
    absolute
        .ancestors()
        .any(|dir| dir.join(".git").symlink_metadata().is_ok())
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

    fn refused(start: &Path) -> bool {
        match refuse_linked_config(start) {
            Ok(()) => false,
            Err(Error::Symlink(_)) => true,
            Err(other) => panic!("{other:?}"),
        }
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

    /// Issue #99: a linked config above every repository is the user's own,
    /// even from inside a repository below it.
    #[test]
    #[serial_test::serial]
    fn a_linked_config_outside_every_repository_passes() {
        let (_dir, nested) = linked_tree();
        assert!(!refused(&nested));
        git_init(&nested);
        assert!(!refused(&nested));
    }

    /// Review of #101: a linked config inside a repository is refused, also
    /// from a repository nested below it.
    #[test]
    #[serial_test::serial]
    fn a_linked_config_inside_a_repository_is_refused() {
        let (dir, nested) = linked_tree();
        git_init(dir.path());
        assert!(refused(dir.path()));
        assert!(refused(&nested));
        git_init(&nested);
        assert!(refused(&nested));
    }

    /// Review of #101: a `.git` git cannot follow still marks a repository.
    #[test]
    #[serial_test::serial]
    fn a_linked_config_beside_a_broken_git_entry_is_refused() {
        let (dir, nested) = linked_tree();
        std::fs::write(dir.path().join(".git"), "gitdir: /nonexistent\n").unwrap();
        assert!(refused(&nested));
        assert!(has_git_entry_above(&nested));
    }

    /// A real config, or none, always passes.
    #[test]
    #[serial_test::serial]
    fn a_real_config_or_none_passes() {
        let dir = assert_fs::TempDir::new().unwrap();
        git_init(dir.path());
        assert!(!refused(dir.path()));
        std::fs::write(dir.path().join(SOPS_CONFIG_FILE), "").unwrap();
        assert!(!refused(dir.path()));
    }
}
