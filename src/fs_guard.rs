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
//! file. Hard links are real files. Files outside the repository that only
//! the user controls may be symlinks: the per-user age keys file never comes
//! here (see `keystore`), and a `.sops.yaml` outside every repository is let
//! through by `sops::refuse_linked_config` (#99).

use std::fs::File;
use std::path::{Component, Path, PathBuf};

use crate::error::{Error, RefusedLink, Result, SymlinkFix};

mod standard_input;

/// How many links [`symlink_target`] follows before it stops, as the kernel
/// does with `ELOOP`.
const MAX_LINK_HOPS: usize = 40;

/// Refuse `path`, a command's argument or destination, when it is a symbolic
/// link, dangling or not. The [`Error::Symlink`] names the link and the real
/// file to pass instead, both relative to the current directory when they are
/// below it. A missing path is fine: it is a destination sopsy will create.
pub(crate) fn require_real_file(path: &Path) -> Result<()> {
    refuse_one(path, SymlinkFix::UseTarget)
}

/// Refuse `path`, a file sopsy finds in a repository by name (`.sopsy.yml`,
/// `.sops.yaml`, `.gitignore`, …), when it is a symbolic link. The fix it
/// names is to replace the link with the file.
pub(crate) fn require_real_repo_file(path: &Path) -> Result<()> {
    refuse_one(path, SymlinkFix::ReplaceLink)
}

/// The refusal for `link`, a symlink found in `repo`, with both paths
/// relative to `repo` where they lie inside it; `None` when `link` is not a
/// symlink. Discovery and `check` word their refusals with it.
pub(crate) fn repo_link(repo: &Path, link: &Path) -> Option<RefusedLink> {
    let target = symlink_target(link)?;
    let shown = |path: &Path| path.strip_prefix(repo).unwrap_or(path).to_path_buf();
    Some(RefusedLink {
        link: shown(link),
        target: shown(&target),
        fix: fix_for(link, SymlinkFix::ReplaceLink),
    })
}

/// `Ok` for no refusals, [`Error::Symlink`] for one, [`Error::Symlinks`] for
/// several.
pub(crate) fn refuse(mut links: Vec<RefusedLink>) -> Result<()> {
    match links.len() {
        0 => Ok(()),
        1 => Err(Error::Symlink(links.remove(0))),
        _ => Err(Error::Symlinks(links)),
    }
}

/// Open `path` for writing, created or truncated, without ever following a
/// symlink there, even one swapped in after the path was vetted: on Unix it
/// is opened with `O_NOFOLLOW`. A `private` file is created mode 0600, and an
/// existing one is narrowed to 0600 through the open descriptor before the
/// caller writes to it.
pub(crate) fn create_real_file(path: &Path, private: bool) -> Result<File> {
    let file = open_without_following(path, private, SymlinkFix::UseTarget)?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_MODE))?;
    }
    Ok(file)
}

/// Replace the contents of `path`, a file sopsy finds in a repository by
/// name (`.sopsy.yml`, `.sopsy.sha`, `.sops.yaml`, the `.gitignore` it
/// edits), without ever following a symlink there, even one swapped in after
/// the path was vetted (`O_NOFOLLOW`, as in [`create_real_file`]). These
/// files are committed, so their mode is left alone: an existing file keeps
/// its own, and a new one gets the mode `std::fs::write` would give it (0644
/// under the usual umask), never 0600.
pub(crate) fn write_real_repo_file(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    use std::io::Write;
    open_without_following(path, false, SymlinkFix::ReplaceLink)?.write_all(contents.as_ref())?;
    Ok(())
}

/// Open `path` for writing, created or truncated, with `O_NOFOLLOW` on Unix. A
/// repository file must be a regular one, which is checked without waiting.
/// A new `private` file is created 0600. A link there is refused with `fix`.
fn open_without_following(path: &Path, private: bool, fix: SymlinkFix) -> Result<File> {
    // A file of the repository is a regular one. A pipe in its place would make
    // the open wait for ever, or take the contents.
    let is_repo_file = fix == SymlinkFix::ReplaceLink;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(!is_repo_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let waiting = if is_repo_file { libc::O_NONBLOCK } else { 0 };
        options.custom_flags(libc::O_NOFOLLOW | waiting);
        if private {
            options.mode(PRIVATE_MODE);
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    #[cfg(all(test, unix))]
    race::before_open(path);
    let not_regular = || {
        Error::Validation(format!(
            "{} is not a regular file",
            below_cwd(path).display()
        ))
    };
    let file = options.open(path).or_else(|err| {
        // `O_NOFOLLOW` fails with `ELOOP` on a link: name it properly.
        refuse_one(path, fix)?;
        // A pipe nobody reads from fails with `ENXIO`.
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if is_repo_file && !metadata.is_file() => Err(not_regular()),
            _ => Err(Error::from(err)),
        }
    })?;
    if is_repo_file {
        if !file.metadata()?.is_file() {
            return Err(not_regular());
        }
        file.set_len(0)?;
    }
    Ok(file)
}

/// A test-only seam between a write site's own checks and the open, where a
/// racing process would swap in a link. Tests use it to pin that every write
/// site opens through [`open_without_following`]: a site that writes another
/// way never reaches the seam.
#[cfg(all(test, unix))]
pub(crate) mod race {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    type Hook = Box<dyn FnMut(&Path)>;

    thread_local! {
        static BEFORE_OPEN: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Called by [`super::open_without_following`] right before it opens
    /// `path`.
    pub(super) fn before_open(path: &Path) {
        BEFORE_OPEN.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(path);
            }
        });
    }

    /// Run `body`, and the first time it opens `target` through `fs_guard`,
    /// replace `target` with a symlink to `victim` just before the open.
    /// Returns what `body` returned and whether the swap happened.
    pub(crate) fn swap_in_link<T>(
        target: &Path,
        victim: &Path,
        body: impl FnOnce() -> T,
    ) -> (T, bool) {
        let swapped = Rc::new(Cell::new(false));
        let (target, victim): (PathBuf, PathBuf) = (target.to_path_buf(), victim.to_path_buf());
        let seen = Rc::clone(&swapped);
        BEFORE_OPEN.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                if path == target && !seen.get() {
                    let _ = std::fs::remove_file(path);
                    std::os::unix::fs::symlink(&victim, path).unwrap();
                    seen.set(true);
                }
            }));
        });
        let result = body();
        BEFORE_OPEN.with(|hook| *hook.borrow_mut() = None);
        (result, swapped.get())
    }
}

/// Owner read and write only.
#[cfg(unix)]
const PRIVATE_MODE: u32 = 0o600;

fn refuse_one(path: &Path, fix: SymlinkFix) -> Result<()> {
    if fix == SymlinkFix::UseTarget && standard_input::is_named_by(path) {
        return Err(standard_input::refusal(path));
    }
    match symlink_target(path) {
        Some(target) => Err(Error::Symlink(RefusedLink {
            link: below_cwd(path),
            target: below_cwd(&target),
            fix: fix_for(path, fix),
        })),
        None => Ok(()),
    }
}

/// `fix`, unless the link at `link` leads to nothing, when the only fix is to
/// remove it, or is a repository link to a directory, which is replaced with
/// the directory rather than a file.
fn fix_for(link: &Path, fix: SymlinkFix) -> SymlinkFix {
    match std::fs::metadata(link) {
        Err(_) => SymlinkFix::RemoveLink,
        Ok(target) if target.is_dir() && fix == SymlinkFix::ReplaceLink => {
            SymlinkFix::ReplaceDirectoryLink
        }
        Ok(_) => fix,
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
    #[serial_test::serial]
    fn a_symlink_is_refused_naming_its_target() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("shared")).unwrap();
        std::fs::write(dir.path().join("shared/app.env"), "A=1\n").unwrap();
        let link = dir.path().join("alias.env");
        symlink("shared/app.env", &link).unwrap();
        let err = require_real_file(&link).unwrap_err();
        match &err {
            Error::Symlink(refused) => {
                assert_eq!(refused.link, link);
                assert_eq!(refused.target, dir.path().join("shared/app.env"));
                assert_eq!(refused.fix, SymlinkFix::UseTarget);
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

    #[test]
    #[serial_test::serial]
    fn a_repository_file_or_a_dangling_link_gets_its_own_fix() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shared.yml"), "").unwrap();
        symlink("shared.yml", dir.path().join(".sopsy.yml")).unwrap();
        symlink("nowhere", dir.path().join("gone")).unwrap();
        let fix = |result: Result<()>| match result {
            Err(Error::Symlink(refused)) => refused.fix,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            fix(require_real_repo_file(&dir.path().join(".sopsy.yml"))),
            SymlinkFix::ReplaceLink
        );
        assert_eq!(
            fix(require_real_file(&dir.path().join("gone"))),
            SymlinkFix::RemoveLink
        );
        let refused = repo_link(dir.path(), &dir.path().join(".sopsy.yml")).unwrap();
        assert_eq!(refused.link, PathBuf::from(".sopsy.yml"));
        assert_eq!(refused.target, PathBuf::from("shared.yml"));
        assert!(repo_link(dir.path(), &dir.path().join("shared.yml")).is_none());
    }

    #[test]
    fn refuse_keeps_one_link_or_lists_several() {
        let link = |name: &str| RefusedLink {
            link: PathBuf::from(name),
            target: PathBuf::from("real"),
            fix: SymlinkFix::ReplaceLink,
        };
        assert!(refuse(Vec::new()).is_ok());
        assert!(matches!(refuse(vec![link("a")]), Err(Error::Symlink(_))));
        let err = refuse(vec![link("a"), link("b")]).unwrap_err();
        assert!(matches!(err, Error::Symlinks(ref all) if all.len() == 2));
        assert_eq!(err.to_string().lines().count(), 3, "{err}");
    }

    /// The mode a file gets from `std::fs::write` in `dir`: what a new
    /// committed file should get, whatever the umask.
    fn default_mode(dir: &Path) -> u32 {
        let probe = dir.join("probe-default-mode");
        std::fs::write(&probe, "").unwrap();
        let mode = file_mode(&probe);
        std::fs::remove_file(probe).unwrap();
        mode
    }

    fn file_mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Issue #100: a link swapped in after the path was checked is refused at
    /// the open, not written through, and named as a repository file.
    #[test]
    #[serial_test::serial]
    fn write_real_repo_file_refuses_a_link_made_after_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim.yml");
        std::fs::write(&victim, "KEEP").unwrap();
        let path = dir.path().join(".sopsy.yml");
        require_real_repo_file(&path).unwrap();
        symlink(&victim, &path).unwrap();
        match write_real_repo_file(&path, "NEW") {
            Err(Error::Symlink(refused)) => assert_eq!(refused.fix, SymlinkFix::ReplaceLink),
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");

        let dangling = dir.path().join(".sopsy.sha");
        symlink(dir.path().join("nowhere"), &dangling).unwrap();
        assert!(matches!(
            write_real_repo_file(&dangling, "NEW"),
            Err(Error::Symlink(_))
        ));
        assert!(!dir.path().join("nowhere").exists());
    }

    /// Review of #102: a link swapped in between the caller's check and the
    /// open is refused at the open. A helper that re-checks and then writes
    /// through `std::fs::write` would follow it.
    #[test]
    #[serial_test::serial]
    fn write_real_repo_file_refuses_a_link_swapped_in_before_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "KEEP").unwrap();
        let path = dir.path().join(".sops.yaml");
        std::fs::write(&path, "OLD").unwrap();
        let (result, swapped) = race::swap_in_link(&path, &victim, || {
            require_real_repo_file(&path)?;
            write_real_repo_file(&path, "NEW")
        });
        assert!(swapped);
        assert!(matches!(result, Err(Error::Symlink(_))), "{result:?}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");
    }

    /// With and without a reader at its other end.
    #[test]
    #[serial_test::serial]
    fn write_real_repo_file_refuses_a_pipe_at_once() {
        use crate::regular_file::tests::{in_time, make_fifo};
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join(".sopsy.sha");
        make_fifo(&fifo);
        for has_reader in [false, true] {
            let reader = has_reader.then(|| {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo)
                    .unwrap()
            });
            let path = fifo.clone();
            let err = in_time(move || write_real_repo_file(&path, "NEW")).unwrap_err();
            assert!(err.to_string().contains("not a regular file"), "{err}");
            drop(reader);
        }
    }

    /// Issue #100: committed files keep their mode, and a new one gets the
    /// same mode `std::fs::write` would give it, never 0600.
    #[test]
    fn write_real_repo_file_keeps_each_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o644, 0o640, 0o664] {
            let path = dir.path().join(format!("file-{mode:o}"));
            std::fs::write(&path, "OLD CONTENT").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            write_real_repo_file(&path, "NEW").unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"NEW");
            assert_eq!(file_mode(&path), mode, "{}", path.display());
        }
        let fresh = dir.path().join(".gitignore");
        write_real_repo_file(&fresh, ".env\n").unwrap();
        assert_eq!(file_mode(&fresh), default_mode(dir.path()));
        assert_ne!(file_mode(&fresh), PRIVATE_MODE);
    }

    /// Issue #100: a link to a directory is named as a directory, not a file.
    #[test]
    #[serial_test::serial]
    fn a_link_to_a_directory_says_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("shared")).unwrap();
        std::fs::write(dir.path().join("shared.yml"), "").unwrap();
        symlink("shared", dir.path().join("config")).unwrap();
        symlink("shared.yml", dir.path().join(".sopsy.yml")).unwrap();
        let text = |link: &str| {
            repo_link(dir.path(), &dir.path().join(link))
                .unwrap()
                .to_string()
        };
        let directory = text("config");
        assert!(
            directory.ends_with("replace the link with the directory it points at"),
            "{directory}"
        );
        let file = text(".sopsy.yml");
        assert!(
            file.ends_with("replace the link with the file it points at"),
            "{file}"
        );
        let refused = require_real_repo_file(&dir.path().join("config")).unwrap_err();
        assert!(
            refused.to_string().contains("the directory it points at"),
            "{refused}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn create_real_file_refuses_a_link_and_keeps_its_target() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "KEEP").unwrap();
        let link = dir.path().join("out");
        symlink(&victim, &link).unwrap();
        assert!(matches!(
            create_real_file(&link, true),
            Err(Error::Symlink(_))
        ));
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");

        let real = dir.path().join("real");
        std::fs::write(&real, "OLD CONTENT").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
        create_real_file(&real, true)
            .unwrap()
            .write_all(b"NEW")
            .unwrap();
        assert_eq!(std::fs::read(&real).unwrap(), b"NEW");
        let mode = std::fs::metadata(&real).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
