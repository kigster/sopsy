//! Dated copies of the keys file, made before sopsy changes it.
//!
//! They are not encrypted: a hardware key's handle is useless without the
//! hardware. A plaintext private key is not, so it is left out. See
//! `docs/decisions/decisions-on-keys-file-backups.md`.

use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use super::contents::{self, Entry};
use super::{files, identity, restrict};
use crate::error::{Error, Result};

/// The directory of the backups in sopsy's per-user directory.
const DIRECTORY_NAME: &str = "keys-backups";

/// How many backups of each keys file are kept.
const KEPT: usize = 20;

/// Every backup is named `keys-<time>.txt`, so names sort by age.
const NAME_PREFIX: &str = "keys-";
const NAME_SUFFIX: &str = ".txt";

/// How the first line of a backup starts; the path of the keys file follows.
const HEADER: &str = "# sopsy backup of ";

/// The line that stands for a plaintext private key.
pub(super) const LEFT_OUT: &str =
    "# sopsy left out a plaintext private key here: backups never hold one";

/// Taken while a keys file is changed.
const LOCK_FILE_NAME: &str = ".lock";
const LOCK_PATIENCE: Duration = Duration::from_secs(10);

/// The directory that holds the backups and the lock.
#[derive(Debug, Clone)]
pub(super) struct Backups {
    directory: PathBuf,
    /// A backup that is never removed.
    in_use: Option<PathBuf>,
}

/// A copy of a keys file as it was before a change.
#[derive(Debug, Clone)]
pub struct Backup {
    /// Its file name, which `sopsy keys restore` takes.
    pub name: String,
    /// When it was made.
    pub taken: SystemTime,
    /// The keys file it is a copy of.
    pub source: String,
    /// Where it is.
    pub path: PathBuf,
    /// The copy itself, without sopsy's first line.
    pub(super) contents: Vec<u8>,
}

impl Backup {
    /// Whether it is a copy of the keys file in use now.
    pub fn is_of_current_file(&self) -> bool {
        self.source == source_name(&super::keys_file())
    }

    /// The identities in it.
    pub fn entries(&self) -> Vec<Entry> {
        contents::identities(&self.contents)
            .into_iter()
            .map(|identity| identity.entry)
            .collect()
    }
}

/// A backup sopsy just made.
#[derive(Debug, Clone)]
pub struct Saved {
    /// Where the copy is.
    pub path: PathBuf,
    /// The lines of the keys file that hold a plaintext private key, which the
    /// copy lacks.
    pub left_out: Vec<usize>,
}

impl Backups {
    /// The user's own backups. Fails when no home directory is known.
    pub(super) fn of_user() -> Result<Self> {
        let directory = crate::user_files::path(DIRECTORY_NAME).ok_or_else(|| {
            Error::Validation(
                "no home directory to keep backups of the keys file in, so sopsy does not change \
                 it: set HOME"
                    .into(),
            )
        })?;
        Ok(Self::in_directory(directory))
    }

    pub(super) fn in_directory(directory: PathBuf) -> Self {
        Self {
            directory,
            in_use: None,
        }
    }

    /// These backups, of which the one at `in_use` stays however old it is.
    pub(super) fn keeping(self, in_use: &Path) -> Self {
        Self {
            in_use: Some(in_use.to_path_buf()),
            ..self
        }
    }

    /// Where the backups are.
    pub(super) fn directory(&self) -> &Path {
        &self.directory
    }

    /// Wait until no other sopsy changes a keys file. The lock ends when the
    /// returned file is dropped, or sopsy stops for any reason.
    pub(super) fn lock(&self) -> Result<File> {
        self.lock_for(LOCK_PATIENCE)
    }

    fn lock_for(&self, patience: Duration) -> Result<File> {
        self.prepare()?;
        let mut options = File::options();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(self.directory.join(LOCK_FILE_NAME))?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::Error(err)) => return Err(err.into()),
                Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < patience => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(Error::Validation(
                        "another sopsy is still changing the keys file; try again".into(),
                    ));
                }
            }
        }
    }

    /// Save `contents`, those of the keys file `source`, and remove the oldest
    /// backups of it beyond [`KEPT`].
    pub(super) fn save(&self, source: &Path, contents: &[u8]) -> Result<Saved> {
        self.prepare()?;
        let source = source_name(source);
        let (copy, left_out) = without_secret_keys(contents);
        let mut file = tempfile::Builder::new()
            .prefix(files::TEMPORARY_PREFIX)
            .tempfile_in(&self.directory)?;
        file.write_all(format!("{HEADER}{source}\n").as_bytes())?;
        file.write_all(&copy)?;
        file.as_file().sync_all()?;
        let path = self.persist_under_a_new_name(file)?;
        self.remove_oldest(&source, &path);
        Ok(Saved { path, left_out })
    }

    /// Every backup, newest first. A file that is not one is skipped, and so is
    /// one that cannot be read.
    pub(super) fn list(&self) -> io::Result<Vec<Backup>> {
        let entries = match std::fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut backups: Vec<Backup> = entries
            .filter_map(|entry| read_backup(&entry.ok()?.path()))
            .collect();
        backups.sort_by(|one, other| other.name.cmp(&one.name));
        Ok(backups)
    }

    /// Every backup of the keys file `source`, newest first.
    pub(super) fn list_of(&self, source: &Path) -> io::Result<Vec<Backup>> {
        let source = source_name(source);
        let mut backups = self.list()?;
        backups.retain(|backup| backup.source == source);
        Ok(backups)
    }

    fn prepare(&self) -> Result<()> {
        crate::real_home_guard::refuse_write(&self.directory.join(LOCK_FILE_NAME))?;
        crate::user_files::create_private_directory(&self.directory)?;
        restrict(&self.directory, 0o700);
        Ok(())
    }

    fn persist_under_a_new_name(&self, mut file: tempfile::NamedTempFile) -> io::Result<PathBuf> {
        loop {
            let path = self.directory.join(name_at(SystemTime::now()));
            match file.persist_noclobber(&path) {
                Ok(_) => return Ok(path),
                Err(err) if err.error.kind() == ErrorKind::AlreadyExists => file = err.file,
                Err(err) => return Err(err.error),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The backup at `newest` stays, even when the clock went back and its name
    /// is not the last. A failure is ignored: a backup too many does no harm.
    fn remove_oldest(&self, source: &str, newest: &Path) {
        let others = self.list().unwrap_or_default().into_iter();
        for old in others
            .filter(|backup| backup.source == source && backup.path != newest)
            .skip(KEPT - 1)
            .filter(|backup| Some(&backup.path) != self.in_use.as_ref())
        {
            let _ = std::fs::remove_file(old.path);
        }
    }
}

/// The path of a keys file as one line of text.
fn source_name(source: &Path) -> String {
    std::path::absolute(source)
        .unwrap_or_else(|_| source.to_path_buf())
        .to_string_lossy()
        .replace(char::is_control, "?")
}

fn name_at(time: SystemTime) -> String {
    let time = humantime::format_rfc3339_millis(time).to_string();
    format!("{NAME_PREFIX}{}{NAME_SUFFIX}", time.replace(':', "-"))
}

/// The time in the name of a backup, such as `keys-2026-12-23T01-50-00.000Z.txt`.
fn time_in(name: &str) -> Option<SystemTime> {
    let time = name.strip_prefix(NAME_PREFIX)?.strip_suffix(NAME_SUFFIX)?;
    let (date, clock) = time.split_once('T')?;
    humantime::parse_rfc3339(&format!("{date}T{}", clock.replace('-', ":"))).ok()
}

fn read_backup(path: &Path) -> Option<Backup> {
    let name = path.file_name()?.to_str()?;
    let taken = time_in(name)?;
    let contents = files::read(path).ok()??;
    let end = contents.iter().position(|&byte| byte == b'\n')?;
    let source = std::str::from_utf8(&contents[..end])
        .ok()?
        .strip_prefix(HEADER)?;
    Some(Backup {
        name: name.to_string(),
        taken,
        source: source.to_string(),
        path: path.to_path_buf(),
        contents: contents[end + 1..].to_vec(),
    })
}

/// `contents` with [`LEFT_OUT`] for each line that holds a secret key, and the
/// numbers of those lines.
fn without_secret_keys(contents: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let mut copy = Vec::with_capacity(contents.len());
    let mut left_out = Vec::new();
    for (index, line) in contents.split_inclusive(|&byte| byte == b'\n').enumerate() {
        if identity::holds_secret_key(&String::from_utf8_lossy(line)) {
            left_out.push(index + 1);
            copy.extend_from_slice(LEFT_OUT.as_bytes());
            copy.push(b'\n');
        } else {
            copy.extend_from_slice(line);
        }
    }
    (copy, left_out)
}

#[cfg(test)]
mod tests {
    use super::super::identity::{sample_handle, sample_secret_key};
    use super::*;

    fn backups() -> (tempfile::TempDir, Backups) {
        let dir = tempfile::tempdir().unwrap();
        let backups = Backups::in_directory(dir.path().join("sopsy/keys-backups"));
        (dir, backups)
    }

    #[test]
    fn a_backup_is_the_file_without_its_secret_keys() {
        let (_dir, backups) = backups();
        let (handle, secret) = (sample_handle("SE", 1), sample_secret_key(2));
        let contents = format!("# sopsy: ada\n{handle}\n{secret}\n# {secret}\n");
        let saved = backups
            .save(Path::new("/keys.txt"), contents.as_bytes())
            .unwrap();
        assert_eq!(saved.left_out, [3, 4]);
        let raw = std::fs::read_to_string(&saved.path).unwrap();
        assert!(!raw.contains("AGE-SECRET-KEY"), "{raw}");
        assert_eq!(
            raw,
            format!(
                "# sopsy backup of /keys.txt\n# sopsy: ada\n{handle}\n{LEFT_OUT}\n{LEFT_OUT}\n"
            )
        );
        let listed = backups.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].source, "/keys.txt");
        assert_eq!(listed[0].entries()[0].label.as_deref(), Some("ada"));
        assert!(listed[0].taken.elapsed().unwrap() < Duration::from_secs(60));
    }

    #[cfg(unix)]
    #[test]
    fn backups_are_private_even_in_a_directory_that_was_not() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let (_dir, backups) = backups();
        std::fs::create_dir_all(backups.directory()).unwrap();
        restrict(backups.directory(), 0o755);
        let saved = backups.save(Path::new("/keys.txt"), b"x\n").unwrap();
        assert_eq!(mode(&saved.path), 0o600);
        assert_eq!(mode(backups.directory()), 0o700);
    }

    #[test]
    fn the_newest_twenty_of_each_keys_file_are_kept() {
        let (_dir, backups) = backups();
        let other = backups.save(Path::new("/other.txt"), b"x\n").unwrap();
        let first = backups.save(Path::new("/keys.txt"), b"first\n").unwrap();
        for _ in 0..KEPT {
            backups.save(Path::new("/keys.txt"), b"x\n").unwrap();
        }
        assert_eq!(backups.list_of(Path::new("/keys.txt")).unwrap().len(), KEPT);
        assert!(!first.path.exists());
        assert!(other.path.exists());
    }

    #[test]
    fn a_backup_in_use_stays_beyond_the_twenty() {
        let (_dir, backups) = backups();
        let save = |backups: &Backups| backups.save(Path::new("/keys.txt"), b"x\n").unwrap();
        let oldest = save(&backups).path;
        for _ in 1..KEPT {
            save(&backups);
        }
        save(&backups.clone().keeping(&oldest));
        assert!(oldest.exists());
        assert_eq!(backups.list().unwrap().len(), KEPT + 1);
        save(&backups);
        assert!(!oldest.exists());
        assert_eq!(backups.list().unwrap().len(), KEPT);
    }

    /// After the clock went back, the new backup sorts before the old ones.
    #[test]
    fn a_new_backup_is_never_the_one_removed() {
        let (_dir, backups) = backups();
        backups.save(Path::new("/keys.txt"), b"x\n").unwrap();
        for day in 10..10 + KEPT {
            std::fs::write(
                backups
                    .directory()
                    .join(format!("keys-2999-01-{day}T00-00-00.000Z.txt")),
                format!("{HEADER}/keys.txt\n"),
            )
            .unwrap();
        }
        let saved = backups.save(Path::new("/keys.txt"), b"new\n").unwrap();
        assert!(saved.path.exists());
        assert_eq!(backups.list().unwrap().len(), KEPT);
    }

    #[test]
    fn files_that_are_not_backups_are_left_alone() {
        let (_dir, backups) = backups();
        assert!(backups.list().unwrap().is_empty());
        backups.prepare().unwrap();
        for (name, contents) in [
            ("notes.txt", "x"),
            ("keys-yesterday.txt", "# sopsy backup of /keys.txt\n"),
            ("keys-2026-12-23T01-50-00.000Z.txt", "no header\n"),
            ("keys-2026-12-23T01-50-01.000Z.txt", "no line end"),
        ] {
            std::fs::write(backups.directory().join(name), contents).unwrap();
        }
        assert!(backups.list().unwrap().is_empty());
    }

    #[test]
    fn a_second_lock_waits_and_then_gives_up() {
        let (_dir, backups) = backups();
        let held = backups.lock().unwrap();
        let err = backups.lock_for(Duration::from_millis(50)).unwrap_err();
        assert!(err.to_string().contains("another sopsy"), "{err}");
        drop(held);
        // A process that another test starts holds the lock too until it execs.
        backups.lock().unwrap();
    }
}
