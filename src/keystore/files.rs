//! Reading a keys file safely, and replacing it in one step.

use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::regular_file;

/// More than any real keys file, encrypted ones included.
const SIZE_LIMIT: u64 = 1 << 20;

/// How many links [`target`] follows, as many as Linux does.
const LINK_LIMIT: usize = 40;

/// The contents of `path`, or `None` when it does not exist.
///
/// Anything but a regular file is refused before it is opened: even opening a
/// pipe would take the keys in it from `sops`. The open file is checked again.
pub(crate) fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let not_regular = || io::Error::new(ErrorKind::InvalidInput, "not a regular file");
    let contents = match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => regular_file::read(path, SIZE_LIMIT),
        Ok(_) => Err(not_regular()),
        Err(err) => Err(err),
    };
    match contents {
        Ok(contents) => Ok(Some(contents)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// The file at the end of the symlinks at `path`, whether or not it exists.
pub(crate) fn target(path: &Path) -> io::Result<PathBuf> {
    let mut target = path.to_path_buf();
    for _ in 0..LINK_LIMIT {
        match std::fs::read_link(&target) {
            Ok(next) => {
                let directory = target.parent().unwrap_or(Path::new(""));
                target = directory.join(next);
            }
            // Not a link, or nothing there.
            Err(err) if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::NotFound) => {
                return Ok(target);
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::other("too many symlinks"))
}

/// How the name of a temporary file starts, beside a keys file and beside its
/// backups.
pub(super) const TEMPORARY_PREFIX: &str = ".sopsy-";

/// A change takes far less, so an older temporary file is not in use.
const LEFTOVER_AGE: Duration = Duration::from_secs(60);

/// The temporary files in `directory` that a killed sopsy left there. None when
/// it cannot be read.
pub(super) fn leftovers(directory: &Path) -> Vec<PathBuf> {
    let is_old = |entry: &std::fs::DirEntry| -> Option<bool> {
        let metadata = entry.metadata().ok()?;
        let age = metadata.modified().ok()?.elapsed().ok()?;
        Some(metadata.is_file() && age > LEFTOVER_AGE)
    };
    let mut found: Vec<PathBuf> = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            name.to_string_lossy().starts_with(TEMPORARY_PREFIX) && is_old(entry) == Some(true)
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

/// New contents for a file, on disk beside it but not yet in its place.
pub(crate) struct Replacement {
    file: tempfile::NamedTempFile,
    target: PathBuf,
}

impl Replacement {
    /// Write `contents`, readable by this user only, to a temporary file beside
    /// `target`, and wait until it is on the disk.
    pub(crate) fn write(target: &Path, contents: &[u8]) -> io::Result<Self> {
        let mut file = tempfile::Builder::new()
            .prefix(TEMPORARY_PREFIX)
            .tempfile_in(directory_of(target))?;
        file.write_all(contents)?;
        file.as_file().sync_all()?;
        Ok(Self {
            file,
            target: target.to_path_buf(),
        })
    }

    /// Put it in place of the target.
    pub(crate) fn replace(self) -> io::Result<()> {
        self.file.persist(&self.target)?;
        sync_directory_of(&self.target);
        Ok(())
    }

    /// Put it where the target does not exist yet. Fails with
    /// [`ErrorKind::AlreadyExists`] when it does by now.
    pub(super) fn create(self) -> io::Result<()> {
        self.file.persist_noclobber(&self.target)?;
        sync_directory_of(&self.target);
        Ok(())
    }
}

/// Fail when [`Replacement`] could not write the file at the end of the
/// symlinks at `path`. Tries it with an empty one, which is removed again.
pub(super) fn check_writable(path: &Path) -> io::Result<()> {
    Replacement::write(&target(path)?, b"").map(drop)
}

pub(super) fn directory_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Make a rename survive a power cut. Some file systems refuse; the rename is
/// done all the same.
fn sync_directory_of(path: &Path) {
    #[cfg(unix)]
    if let Ok(directory) = std::fs::File::open(directory_of(path)) {
        let _ = directory.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn only_a_regular_file_of_a_sane_size_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        assert_eq!(read(&path).unwrap(), None);
        std::fs::write(&path, "x").unwrap();
        assert_eq!(read(&path).unwrap(), Some(b"x".to_vec()));
        assert_eq!(
            read(dir.path()).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            read(Path::new("/dev/zero")).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        std::fs::File::create(&path)
            .unwrap()
            .set_len(SIZE_LIMIT + 1)
            .unwrap();
        assert_eq!(read(&path).unwrap_err().kind(), ErrorKind::FileTooLarge);
    }

    /// Nobody writes to the pipe, so a plain open would never return.
    #[test]
    #[serial_test::serial]
    fn a_pipe_is_refused_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe");
        regular_file::tests::make_fifo(&pipe);
        assert_eq!(read(&pipe).unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn target_follows_links_to_a_file_that_may_not_exist() {
        let dir = tempfile::tempdir().unwrap();
        let [first, second, missing] = ["first", "second", "missing"].map(|n| dir.path().join(n));
        symlink("second", &first).unwrap();
        symlink(&missing, &second).unwrap();
        assert_eq!(target(&first).unwrap(), missing);
        let endless = dir.path().join("endless");
        symlink(&endless, &endless).unwrap();
        assert!(target(&endless).is_err());
    }

    #[test]
    fn checking_that_a_file_can_be_written_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        check_writable(&path).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        symlink(dir.path().join("gone/keys.txt"), &path).unwrap();
        assert_eq!(
            check_writable(&path).unwrap_err().kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn a_replacement_is_private_and_never_overwrites_when_creating() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        Replacement::write(&path, b"one").unwrap().create().unwrap();
        let err = Replacement::write(&path, b"two")
            .unwrap()
            .create()
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        Replacement::write(&path, b"three")
            .unwrap()
            .replace()
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"three");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
