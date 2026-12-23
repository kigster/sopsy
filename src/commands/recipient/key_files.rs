//! The two files a break-glass key is written to, for the operator to store.
//!
//! They must not outlive the ceremony, however it ends. And sopsy deletes only
//! what it wrote: a file that holds something else now is somebody's data.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::ceremony::with_suffix;
use crate::error::{Error, Result};
use crate::secret_memory::wipe;
use crate::ui::{Ui, stderr};

/// More than any key file sopsy writes.
const LARGEST_KEY_FILE: u64 = 64 * 1024;

/// The files on disk now, for the signal handler, which runs no destructors.
static ON_DISK: Mutex<Vec<KeyFile>> = Mutex::new(Vec::new());

/// A file, and what sopsy writes to it.
struct KeyFile {
    path: PathBuf,
    contents: Vec<u8>,
}

/// What is at the path of a [`KeyFile`] now.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    /// Nothing: the operator moved the file away.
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

    /// Delete the file if it holds what sopsy wrote, and say so if it does not.
    fn delete_if_ours(&self) {
        match self.found() {
            Found::Nothing => {}
            Found::Whole | Found::Part => {
                let _ = std::fs::remove_file(&self.path);
            }
            Found::Other => stderr::warn(format!(
                "{} is not what sopsy wrote, so sopsy left it there. If it holds a private key, \
                 store it and delete it yourself",
                self.path.display()
            )),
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
            if let Ok(files) = ON_DISK.lock() {
                files.iter().for_each(KeyFile::delete_if_ours);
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
                return Err(Error::Validation(format!(
                    "{} already exists (pass --overwrite to replace it)",
                    path.display()
                )));
            }
        }
        Ok((private, public))
    }

    /// Write both halves. They are registered for deletion before the first
    /// write, so a failure part-way through leaves no private key behind.
    pub(super) fn write(
        (private, public): (PathBuf, PathBuf),
        identity: &str,
        public_key: &str,
    ) -> Result<Self> {
        arm_signal_cleanup();
        let public_line = format!("{public_key}\n");
        if let Ok(mut on_disk) = ON_DISK.lock() {
            for (path, contents) in [(&private, identity), (&public, &public_line)] {
                on_disk.push(KeyFile {
                    path: path.clone(),
                    contents: contents.as_bytes().to_vec(),
                });
            }
        }
        let files = Self {
            private,
            public,
            #[cfg(unix)]
            _quit: crate::signals::Handlers::install(&[libc::SIGQUIT], interrupt),
        };
        // The private key is owner-only from the moment the file is created.
        write_private_key(&files.private, identity)?;
        // The public half is not secret: it keeps the default mode. It is opened
        // without following a link swapped in after the check in `paths`.
        std::io::Write::write_all(
            &mut crate::fs_guard::create_real_file(&files.public, false)?,
            public_line.as_bytes(),
        )?;
        Ok(files)
    }

    /// Delete both files, now that the operator stored them. If either holds
    /// something else, neither the operator nor sopsy can be sure what was
    /// stored: that file stays, and it is an error.
    pub(super) fn delete_stored(self, ui: &Ui) -> Result<()> {
        let on_disk = ON_DISK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ours = |path: &&PathBuf| {
            on_disk
                .iter()
                .filter(|file| &&file.path == path)
                .all(|file| matches!(file.found(), Found::Whole | Found::Nothing))
        };
        let paths = [&self.private, &self.public];
        if let Some(changed) = paths.into_iter().find(|path| !ours(path)) {
            return Err(Error::Validation(format!(
                "{} no longer holds the key sopsy made, so the key you stored may be another \
                 one. No recipient was added. Run this again for a new key",
                changed.display()
            )));
        }
        let moved = paths.into_iter().filter(|path| !path.exists()).count();
        for path in paths {
            match std::fs::remove_file(path) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            }
        }
        if moved == 0 {
            ui.success("removed the local key files");
        } else {
            ui.success("the local key files are gone (you moved them, or some of them)");
        }
        Ok(())
    }
}

impl Drop for KeyFiles {
    fn drop(&mut self) {
        let mut on_disk = ON_DISK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        on_disk.retain(|file| {
            let mine = file.path == self.private || file.path == self.public;
            if mine {
                file.delete_if_ours();
            }
            !mine
        });
    }
}

/// Create the private-key file at `path`, readable and writable by its owner
/// only (unix).
///
/// The mode is part of the `open` call, so the key is never on disk with the
/// permissions a permissive umask would give it, not even for the moment
/// between a write and a later `chmod`. A path that already exists (reachable
/// only with `--overwrite`) is removed first and created fresh: a planted symlink is
/// replaced, never followed, and an old file's looser mode is not inherited.
fn write_private_key(path: &Path, identity: &str) -> std::io::Result<()> {
    use std::io::Write;

    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(identity.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        file.delete_if_ours();
        assert!(!file.path.exists(), "half a key was left behind");
        std::fs::write(&file.path, "the only copy of something else").unwrap();
        file.delete_if_ours();
        assert!(file.path.exists());
    }

    #[test]
    fn stored_files_are_deleted_unless_they_changed() {
        let ui = Ui::new(false, false, false);
        let dir = tempfile::tempdir().unwrap();
        let write = || {
            let paths = KeyFiles::paths(&dir.path().join("bg"), true).unwrap();
            KeyFiles::write(paths, "AGE-SECRET-KEY-1TEST\n", "age1test").unwrap()
        };
        let left = || std::fs::read_dir(dir.path()).unwrap().count();

        write().delete_stored(&ui).unwrap();
        assert_eq!(left(), 0);

        // The operator moved the private half instead of copying it.
        let files = write();
        std::fs::remove_file(&files.private).unwrap();
        files.delete_stored(&ui).unwrap();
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
}
