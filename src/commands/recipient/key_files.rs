//! The two files a break-glass key is written to, for the operator to store.
//!
//! They must not outlive the ceremony, however it ends. And sopsy deletes only
//! what it wrote: a file that holds something else now is somebody's data.

use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::ceremony::with_suffix;
use crate::error::{Error, Result};
use crate::secret_memory::wipe;
use crate::ui::{Ui, stderr};

/// More than any key file sopsy writes.
const LARGEST_KEY_FILE: u64 = 64 * 1024;

/// The files on disk now, for the signal handler, which runs no destructors.
static ON_DISK: Mutex<Vec<KeyFile>> = Mutex::new(Vec::new());

fn on_disk() -> MutexGuard<'static, Vec<KeyFile>> {
    ON_DISK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a ceremony that ends early leaves the operator with.
pub(super) const INTERRUPTED: &str = "stopped before the key was registered, and no recipient was \
     added. A copy you already stored opens nothing: do not keep it";

/// A file, and what sopsy writes to it.
struct KeyFile {
    path: PathBuf,
    contents: Vec<u8>,
    is_private: bool,
    /// The [`KeyFiles`] it belongs to.
    owner: usize,
}

/// What is at the path of a [`KeyFile`] now.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    /// Nothing: the operator, or something else, removed the file.
    Nothing,
    /// All that sopsy wrote.
    Whole,
    /// The beginning of it: a write that failed half-way.
    Part,
    /// Something else, or something that cannot be read.
    Other,
}

impl KeyFile {
    fn found(&self) -> Found {
        match std::fs::symlink_metadata(&self.path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Found::Nothing,
            Ok(metadata) if metadata.is_file() => {}
            _ => return Found::Other,
        }
        let Ok(mut now) = crate::regular_file::read(&self.path, LARGEST_KEY_FILE) else {
            return Found::Other;
        };
        let found = if now == self.contents {
            Found::Whole
        } else if self.contents.starts_with(&now) {
            Found::Part
        } else {
            Found::Other
        };
        wipe(&mut now);
        found
    }

    /// Delete the file if it holds what sopsy wrote. Say so when it stays, since
    /// it may be a private key in plaintext. Returns whether it is gone.
    fn delete_if_ours(&self) -> bool {
        let path = self.path.display();
        match self.found() {
            Found::Nothing => true,
            Found::Whole | Found::Part => match std::fs::remove_file(&self.path) {
                Ok(()) => true,
                Err(err) if err.kind() == ErrorKind::NotFound => true,
                Err(err) => {
                    stderr::warn(if self.is_private {
                        format!(
                            "could not delete {path}: {err}. It holds the private break-glass \
                             key in plaintext: delete it yourself"
                        )
                    } else {
                        format!("could not delete {path}: {err}")
                    });
                    false
                }
            },
            Found::Other => {
                stderr::warn(format!(
                    "{path} is not what sopsy wrote, so sopsy left it there. If it holds a \
                     private key, store it and delete it yourself"
                ));
                false
            }
        }
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        wipe(&mut self.contents);
    }
}

/// Install a one-shot SIGINT/SIGTERM/SIGHUP handler that deletes every file in
/// [`ON_DISK`], then exits. Idempotent: installed at most once per process.
///
/// `ctrlc` runs the handler on its own thread rather than in raw async-signal
/// context, so file I/O and locking here are safe.
fn arm_signal_cleanup() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        // Best-effort: if a handler is somehow already installed, dropping
        // `KeyFiles` still covers every exit without a signal.
        let _ = ctrlc::set_handler(|| {
            let files = on_disk();
            for file in files.iter() {
                file.delete_if_ours();
            }
            if !files.is_empty() {
                stderr::warn(INTERRUPTED);
            }
            // 128 + SIGINT(2): conventional "terminated by Ctrl-C" exit status.
            std::process::exit(130);
        });
    });
}

/// `ctrlc` does not catch Ctrl-\: pass it on as a Ctrl-C.
#[cfg(unix)]
extern "C" fn interrupt(_signal: libc::c_int) {
    // SAFETY: `raise` is async-signal-safe.
    unsafe { libc::raise(libc::SIGINT) };
}

/// Both halves of a break-glass key on disk, until this is dropped: on every
/// return, error and panic. SIGKILL alone leaves them there.
pub(super) struct KeyFiles {
    pub(super) private: PathBuf,
    pub(super) public: PathBuf,
    id: usize,
    #[cfg(unix)]
    _quit: crate::signals::Handlers,
}

impl KeyFiles {
    /// The paths for `output`. Refuses existing files unless `overwrite`, and a
    /// symlinked public half always.
    pub(super) fn paths(output: &Path, overwrite: bool) -> Result<(PathBuf, PathBuf)> {
        let private = with_suffix(output, "private");
        let public = with_suffix(output, "public");
        crate::fs_guard::require_real_file(&public)?;
        for path in [&private, &public] {
            if path.exists() && !overwrite {
                return Err(already_exists(path));
            }
        }
        Ok((private, public))
    }

    /// Write both halves. Each is registered for deletion before its first
    /// byte, so a failure part-way through leaves no private key behind.
    ///
    /// Without `overwrite`, a file that appeared since [`Self::paths`] looked is
    /// refused, not replaced: it may be the only copy of another run's key.
    pub(super) fn write(
        (private, public): (PathBuf, PathBuf),
        identity: &str,
        public_key: &str,
        overwrite: bool,
    ) -> Result<Self> {
        arm_signal_cleanup();
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let files = Self {
            private,
            public,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            #[cfg(unix)]
            _quit: crate::signals::Handlers::install(&[libc::SIGQUIT], interrupt),
        };
        let public_line = format!("{public_key}\n");
        for (path, contents, is_private) in [
            (&files.private, identity, true),
            (&files.public, public_line.as_str(), false),
        ] {
            let mut file = {
                // Held, so that a signal finds the file registered or not made.
                let mut on_disk = on_disk();
                let file = create(path, is_private, overwrite)?;
                on_disk.push(KeyFile {
                    path: path.clone(),
                    contents: contents.as_bytes().to_vec(),
                    is_private,
                    owner: files.id,
                });
                file
            };
            file.write_all(contents.as_bytes())?;
        }
        Ok(files)
    }

    /// Delete both files, now that the operator says they are stored.
    ///
    /// The private one must still be there and hold the key sopsy made.
    /// Otherwise nobody can tell which key was stored, or whether one was: another
    /// run, or a clean-up tool, may have taken the only copy.
    pub(super) fn delete_stored(self, ui: &Ui) -> Result<()> {
        let mut on_disk = on_disk();
        for file in on_disk.iter().filter(|file| file.owner == self.id) {
            let path = file.path.display();
            match file.found() {
                Found::Whole => {}
                Found::Nothing if !file.is_private => {}
                Found::Nothing => {
                    return Err(Error::Validation(format!(
                        "cannot find {path}, and sopsy did not delete it, so it cannot tell \
                         whether you have the key. No recipient was added. If you moved the \
                         file, that key opens nothing: do not keep it. Run this again for a new \
                         key, and copy the file instead"
                    )));
                }
                Found::Part | Found::Other => {
                    return Err(Error::Validation(format!(
                        "{path} no longer holds the key sopsy made, so the key you stored may be \
                         another one. No recipient was added. Run this again for a new key"
                    )));
                }
            }
        }
        let files: Vec<KeyFile> = on_disk
            .extract_if(.., |file| file.owner == self.id)
            .collect();
        let kept = files.iter().filter(|file| !file.delete_if_ours()).count();
        if kept > 0 {
            return Err(Error::Validation(
                "the key files could not be deleted, so no recipient was added. The key you \
                 stored opens nothing: do not keep it, and run this again for a new key"
                    .into(),
            ));
        }
        ui.success("removed the local key files");
        Ok(())
    }
}

impl Drop for KeyFiles {
    fn drop(&mut self) {
        on_disk().retain(|file| {
            let mine = file.owner == self.id;
            if mine {
                file.delete_if_ours();
            }
            !mine
        });
    }
}

/// Create the key file at `path`, empty. An existing one is an error, unless
/// `overwrite`.
///
/// A private one is readable and writable by its owner only (unix). The mode is
/// part of the `open` call, so the key is never on disk with the permissions a
/// permissive umask would give it, not even for the moment between a write and a
/// later `chmod`. With `overwrite` an old file is removed first and created
/// fresh: a planted symlink is replaced, never followed, and a looser mode is
/// not inherited. The public half is not secret, and keeps the default mode.
fn create(path: &Path, is_private: bool, overwrite: bool) -> Result<File> {
    if overwrite && !is_private {
        return crate::fs_guard::create_real_file(path, false);
    }
    if overwrite {
        match std::fs::remove_file(path) {
            Err(err) if err.kind() != ErrorKind::NotFound => return Err(err.into()),
            _ => {}
        }
    }
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if is_private {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    options.open(path).map_err(|err| match err.kind() {
        ErrorKind::AlreadyExists => already_exists(path),
        _ => err.into(),
    })
}

fn already_exists(path: &Path) -> Error {
    Error::Validation(format!(
        "{} already exists (pass --overwrite to replace it). It may be the only copy of a key \
         that another run just made",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_private_key(path: &Path, identity: &str) -> Result<()> {
        create(path, true, true)?.write_all(identity.as_bytes())?;
        Ok(())
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn write_private_key_creates_an_owner_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bg.private");
        write_private_key(&path, "AGE-SECRET-KEY-1TEST\n").unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "AGE-SECRET-KEY-1TEST\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_private_key_does_not_inherit_an_existing_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bg.private");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_key(&path, "new").unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    }

    #[cfg(unix)]
    #[test]
    fn write_private_key_replaces_a_symlink_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "untouched").unwrap();
        let path = dir.path().join("bg.private");
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();

        write_private_key(&path, "AGE-SECRET-KEY-1TEST\n").unwrap();

        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "untouched");
        assert!(!std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(mode(&path), 0o600);
    }

    fn key_file(dir: &Path) -> KeyFile {
        KeyFile {
            path: dir.join("bg.private"),
            contents: b"AGE-SECRET-KEY-1TEST\n".to_vec(),
            is_private: true,
            owner: usize::MAX,
        }
    }

    #[test]
    fn a_file_is_told_from_what_sopsy_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let file = key_file(dir.path());
        assert_eq!(file.found(), Found::Nothing);
        for (contents, found) in [
            ("AGE-SECRET-KEY-1TEST\n", Found::Whole),
            ("AGE-SECRET", Found::Part),
            ("AGE-SECRET-KEY-1OTHER\n", Found::Other),
        ] {
            std::fs::write(&file.path, contents).unwrap();
            assert_eq!(file.found(), found, "{contents}");
        }
        std::fs::remove_file(&file.path).unwrap();
        std::fs::create_dir(&file.path).unwrap();
        assert_eq!(file.found(), Found::Other);
    }

    #[test]
    fn only_what_sopsy_wrote_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let file = key_file(dir.path());
        std::fs::write(&file.path, "AGE-SECRET").unwrap();
        assert!(file.delete_if_ours());
        assert!(!file.path.exists(), "half a key was left behind");
        std::fs::write(&file.path, "the only copy of something else").unwrap();
        assert!(!file.delete_if_ours());
        assert!(file.path.exists());
    }

    #[test]
    fn stored_files_are_deleted_unless_they_changed() {
        let ui = Ui::new(false, false, false);
        let dir = tempfile::tempdir().unwrap();
        let write = || {
            let paths = KeyFiles::paths(&dir.path().join("bg"), true).unwrap();
            KeyFiles::write(paths, "AGE-SECRET-KEY-1TEST\n", "age1test", true).unwrap()
        };
        let left = || std::fs::read_dir(dir.path()).unwrap().count();

        write().delete_stored(&ui).unwrap();
        assert_eq!(left(), 0);

        // The public half can be made again; the private one cannot.
        let files = write();
        std::fs::remove_file(&files.public).unwrap();
        files.delete_stored(&ui).unwrap();
        let files = write();
        std::fs::remove_file(&files.private).unwrap();
        let err = files.delete_stored(&ui).unwrap_err().to_string();
        assert!(err.contains("cannot find"), "{err}");
        assert!(err.contains("No recipient was added"), "{err}");
        assert_eq!(left(), 0);

        // Another key is there now: it stays, and the public half sopsy wrote
        // goes.
        let files = write();
        let private = files.private.clone();
        std::fs::write(&private, "AGE-SECRET-KEY-1OTHER\n").unwrap();
        let err = files.delete_stored(&ui).unwrap_err().to_string();
        assert!(err.contains("No recipient was added"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&private).unwrap(),
            "AGE-SECRET-KEY-1OTHER\n"
        );
        assert_eq!(left(), 1);
    }

    /// Both runs looked before either wrote.
    #[test]
    fn a_second_run_does_not_replace_the_key_of_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("bg");
        let look = || KeyFiles::paths(&output, false).unwrap();
        let (first, second) = (look(), look());
        let first = KeyFiles::write(first, "AGE-SECRET-KEY-1FIRST\n", "age1a", false).unwrap();
        let second = KeyFiles::write(second, "AGE-SECRET-KEY-1SECOND\n", "age1b", false);
        let err = second.err().unwrap().to_string();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&first.private).unwrap(),
            "AGE-SECRET-KEY-1FIRST\n"
        );
    }
}
