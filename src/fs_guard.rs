//! sopsy works on real files only (issue #95).
//!
//! Every file sopsy reads or writes in a repository, or names on the command
//! line, must not be a symbolic link: an encrypted file, a plaintext input or
//! output, a backup, `.sopsy.yml`, `.sopsy.sha`, `.sops.yaml` and the
//! `.gitignore` sopsy edits. A symlink is refused with an error that names the
//! link and the real file at the end of it, never followed.
//!
//! Only the last component of a path is checked: a path that reaches a real
//! file through a linked directory (macOS `/var`, a linked home) is the real
//! file. Hard links are real files. The per-user age keys file outside the
//! repository is the one exception and never comes here (see `keystore`).

use std::path::{Component, Path, PathBuf};

use crate::error::{Error, Result};

/// How many links [`symlink_target`] follows before it stops, as the kernel
/// does with `ELOOP`.
const MAX_LINK_HOPS: usize = 40;

/// Refuse `path` when it is a symbolic link, dangling or not, with
/// [`Error::Symlink`] naming the link and the real file it leads to, both
/// relative to the current directory when they are below it. A missing path
/// is fine: it is a destination sopsy will create.
pub(crate) fn require_real_file(path: &Path) -> Result<()> {
    match symlink_target(path) {
        Some(target) => Err(Error::Symlink {
            link: below_cwd(path),
            target: below_cwd(&target),
        }),
        None => Ok(()),
    }
}

/// `path` relative to the current directory when it lies below it, so a
/// repository file reads `.sops.yaml` rather than its absolute path.
fn below_cwd(path: &Path) -> PathBuf {
    let Ok(cwd) = std::env::current_dir() else {
        return path.to_path_buf();
    };
    let canonical = std::fs::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
    [cwd, canonical]
        .iter()
        .find_map(|base| path.strip_prefix(base).ok())
        .filter(|rel| !rel.as_os_str().is_empty())
        .map_or_else(|| path.to_path_buf(), Path::to_path_buf)
}

/// The file at the end of the symlink `path`, or `None` when `path` is not a
/// symlink (or does not exist). Relative links are resolved against the
/// link's directory and the result is tidied lexically, so a link given as
/// `alias.env` reads back as `.env`, not as an absolute path. A chain of
/// links is followed to its end, so the name returned is a file the caller
/// can pass instead.
pub(crate) fn symlink_target(path: &Path) -> Option<PathBuf> {
    let mut current = path.to_path_buf();
    let mut hops = 0;
    while let Ok(next) = std::fs::read_link(&current) {
        current = match current.parent() {
            Some(parent) if next.is_relative() => parent.join(next),
            _ => next,
        };
        hops += 1;
        if hops == MAX_LINK_HOPS {
            break;
        }
    }
    (hops > 0).then(|| tidy(&current))
}

/// `path` without `.` segments, and with each `dir/..` pair folded away
/// where `dir` is a plain name. Display only: it does not consult the disk.
fn tidy(path: &Path) -> PathBuf {
    let mut parts: Vec<Component> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if matches!(parts.last(), Some(Component::Normal(_))) => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.iter().collect()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_real_file_or_a_missing_path_passes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("real.env");
        std::fs::write(&file, "A=1\n").unwrap();
        assert!(require_real_file(&file).is_ok());
        assert!(require_real_file(&dir.path().join("missing")).is_ok());
        assert!(require_real_file(dir.path()).is_ok());
    }

    #[test]
    fn a_hard_link_is_a_real_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("real.env");
        std::fs::write(&file, "A=1\n").unwrap();
        std::fs::hard_link(&file, dir.path().join("twin.env")).unwrap();
        assert!(require_real_file(&dir.path().join("twin.env")).is_ok());
    }

    #[test]
    fn a_symlink_is_refused_naming_its_target() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("shared")).unwrap();
        std::fs::write(dir.path().join("shared/app.env"), "A=1\n").unwrap();
        let link = dir.path().join("alias.env");
        symlink("shared/app.env", &link).unwrap();
        let err = require_real_file(&link).unwrap_err();
        match &err {
            Error::Symlink { link: l, target } => {
                assert_eq!(l, &link);
                assert_eq!(target, &dir.path().join("shared/app.env"));
            }
            other => panic!("{other:?}"),
        }
        let text = err.to_string();
        assert!(text.contains("is a symlink to"), "{text}");
        assert!(text.contains("real files only"), "{text}");
    }

    #[test]
    fn a_relative_link_reads_back_relative() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        symlink("../b.env", dir.path().join("a/link.env")).unwrap();
        // A dangling link is a link too.
        assert_eq!(
            symlink_target(&dir.path().join("a/link.env")),
            Some(dir.path().join("b.env"))
        );
        assert_eq!(tidy(Path::new("./x/../.env")), PathBuf::from(".env"));
        assert_eq!(tidy(Path::new("../a/./b")), PathBuf::from("../a/b"));
    }

    #[test]
    fn a_chain_is_followed_to_its_end_and_a_loop_stops() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("real"), "").unwrap();
        symlink("real", dir.path().join("one")).unwrap();
        symlink("one", dir.path().join("two")).unwrap();
        assert_eq!(
            symlink_target(&dir.path().join("two")),
            Some(dir.path().join("real"))
        );
        symlink("loop-b", dir.path().join("loop-a")).unwrap();
        symlink("loop-a", dir.path().join("loop-b")).unwrap();
        assert!(symlink_target(&dir.path().join("loop-a")).is_some());
    }
}
