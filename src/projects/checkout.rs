//! Finds the main checkout of a repository by reading `.git` as git does,
//! since a git process would cost more than the rest of the check.
//!
//! The layout is described in <https://git-scm.com/docs/gitrepository-layout>.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::git::path_from_bytes;
use crate::regular_file;

/// Far more than the one path a `.git` file or `commondir` holds.
const SIZE_LIMIT: u64 = 64 * 1024;

/// The root of the main checkout of the repository that holds `start`, an
/// absolute path. In a linked worktree that is the checkout it was added from.
/// `None` outside a repository, and when the main checkout cannot be told, as
/// for a worktree of a bare repository.
pub(super) fn main_checkout(start: &Path) -> Option<PathBuf> {
    for directory in start.ancestors() {
        let git = directory.join(".git");
        match std::fs::metadata(&git) {
            Ok(entry) if entry.is_dir() && is_git_directory(&git) => {
                return Some(directory.to_path_buf());
            }
            Ok(entry) if entry.is_dir() => {}
            Ok(_) => return main_checkout_of_git_file(directory, &git),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

/// The main checkout when `directory` holds a `.git` *file*, which names the
/// git directory. Only a linked worktree's git directory has a `commondir`; a
/// submodule or a `--separate-git-dir` checkout is its own main checkout.
fn main_checkout_of_git_file(directory: &Path, git_file: &Path) -> Option<PathBuf> {
    let contents = regular_file::read(git_file, SIZE_LIMIT).ok()?;
    let git_directory = directory.join(path_line(contents.strip_prefix(b"gitdir: ")?));
    match regular_file::read(&git_directory.join("commondir"), SIZE_LIMIT) {
        Ok(common) => {
            let common = std::fs::canonicalize(git_directory.join(path_line(&common))).ok()?;
            let root = common.parent()?;
            (common.file_name()? == ".git").then(|| root.to_path_buf())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            is_git_directory(&git_directory).then(|| directory.to_path_buf())
        }
        Err(_) => None,
    }
}

/// Git skips a `.git` directory without a `HEAD` and looks further up.
fn is_git_directory(directory: &Path) -> bool {
    directory.join("HEAD").symlink_metadata().is_ok()
}

fn path_line(line: &[u8]) -> PathBuf {
    let end = line
        .iter()
        .rposition(|byte| !matches!(byte, b'\n' | b'\r'))
        .map_or(0, |last| last + 1);
    path_from_bytes(&line[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::TempDir;
    use std::process::Command;

    fn git(directory: &Path, args: &[&str]) {
        let output = Command::new("git")
            .arg("-C")
            .arg(directory)
            .args(["-c", "user.name=Ada", "-c", "user.email=ada@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(["-c", "protocol.file.allow=always"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
    }

    /// A temp directory by its canonical path, as `current_dir` reports it.
    fn sandbox() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        (dir, root)
    }

    fn repository(root: &Path, name: &str) -> PathBuf {
        let path = root.join(name);
        std::fs::create_dir(&path).unwrap();
        git(&path, &["init", "-q"]);
        git(&path, &["commit", "-q", "--allow-empty", "-m", "First"]);
        path
    }

    #[test]
    #[serial_test::serial]
    fn a_subdirectory_belongs_to_its_repository() {
        let (_dir, root) = sandbox();
        let main = repository(&root, "main");
        let deep = main.join("a/b");
        // A `.git` directory that is no repository is passed over, as git does.
        std::fs::create_dir_all(deep.join(".git")).unwrap();
        assert_eq!(main_checkout(&deep), Some(main.clone()));
        assert_eq!(main_checkout(&main), Some(main));
        assert_eq!(main_checkout(&root), None);
    }

    #[test]
    #[serial_test::serial]
    fn a_linked_worktree_belongs_to_the_main_checkout() {
        let (_dir, root) = sandbox();
        let main = repository(&root, "main");
        git(&main, &["worktree", "add", "-q", "../linked"]);
        std::fs::create_dir(root.join("linked/sub")).unwrap();
        assert_eq!(main_checkout(&root.join("linked/sub")), Some(main));
    }

    #[test]
    #[serial_test::serial]
    fn a_worktree_of_a_bare_repository_has_no_main_checkout() {
        let (_dir, root) = sandbox();
        repository(&root, "main");
        git(&root, &["clone", "-q", "--bare", "main", "bare.git"]);
        git(
            &root.join("bare.git"),
            &["worktree", "add", "-q", "../linked"],
        );
        assert_eq!(main_checkout(&root.join("linked")), None);
    }

    #[test]
    #[serial_test::serial]
    fn a_submodule_is_its_own_project() {
        let (_dir, root) = sandbox();
        repository(&root, "library");
        let main = repository(&root, "main");
        git(&main, &["submodule", "--quiet", "add", "../library", "lib"]);
        assert_eq!(main_checkout(&main.join("lib")), Some(main.join("lib")));
    }

    /// Reading one of these as a file would wait forever, or never end.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_pipe_or_device_in_place_of_a_git_file_is_not_waited_for() {
        use regular_file::tests::{in_time, make_fifo};
        let (_dir, root) = sandbox();
        let project = |name: &str| {
            let path = root.join(name);
            std::fs::create_dir(&path).unwrap();
            path
        };
        let piped = project("piped");
        make_fifo(&piped.join(".git"));
        let endless = project("endless");
        std::os::unix::fs::symlink("/dev/zero", endless.join(".git")).unwrap();
        let linked = project("linked");
        make_fifo(&project("git-directory").join("commondir"));
        std::fs::write(linked.join(".git"), "gitdir: ../git-directory\n").unwrap();
        for path in [piped, endless, linked] {
            let name = path.clone();
            let found = in_time(move || main_checkout(&path));
            assert_eq!(found, None, "{}", name.display());
        }
    }

    #[test]
    fn a_broken_git_file_names_no_checkout() {
        let (_dir, root) = sandbox();
        for contents in ["nonsense", "gitdir: /nonexistent/sopsy\n", "gitdir: "] {
            std::fs::write(root.join(".git"), contents).unwrap();
            assert_eq!(main_checkout(&root), None, "{contents:?}");
        }
    }
}
