//! What `sopsy doctor` says about the keys file and its backups.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::backups::Backups;
use super::contents::{self, Entry};
use super::{files, folder};

/// The state of the keys file. It never holds an identity, only where one is.
#[derive(Debug)]
pub struct Health {
    /// The keys file.
    pub path: PathBuf,
    /// Its entries, or `None` when there is no file.
    pub entries: Option<Vec<Entry>>,
    /// Whether it is encrypted with a passphrase, which hides its entries.
    pub is_encrypted: bool,
    /// The lines that hold the same identity, for each one listed twice.
    pub duplicates: Vec<Vec<usize>>,
    /// Files and directories of sopsy's that other users can get at, with their
    /// mode.
    pub exposed: Vec<(PathBuf, u32)>,
    /// The folder of the keys file, with its mode, when other users can write
    /// there and it is not the default one. sopsy leaves its mode alone.
    pub open_folder: Option<(PathBuf, u32)>,
    /// Temporary files that a killed sopsy left behind. One beside the keys file
    /// may be a full copy of it.
    pub leftovers: Vec<PathBuf>,
    /// How many backups of it there are.
    pub backup_count: usize,
    /// When the newest and the oldest of them were made.
    pub backup_times: Option<(SystemTime, SystemTime)>,
}

/// Examine the keys file and its backups, changing nothing.
pub fn health() -> std::io::Result<Health> {
    examine(&super::keys_file(), Backups::of_user().ok().as_ref())
}

fn examine(path: &Path, backups: Option<&Backups>) -> std::io::Result<Health> {
    let contents = files::read(path)?;
    let entries = contents.as_deref().map(|contents| {
        contents::identities(contents)
            .into_iter()
            .map(|identity| identity.entry)
            .collect()
    });
    let mut exposed: Vec<(PathBuf, u32)> = Vec::new();
    let mut open_folder = None;
    if contents.is_some() {
        // Others may look into the directory, but not put a file there.
        let open = path.parent().and_then(|parent| exposure(parent, 0o022));
        match open {
            Some(open) if folder::is_own(&open.0) => exposed.push(open),
            open => open_folder = open,
        }
        exposed.extend(exposure(path, 0o077));
    }
    exposed.extend(backups.and_then(|backups| exposure(backups.directory(), 0o077)));
    let saved = match backups {
        Some(backups) => backups.list_of(path)?,
        None => Vec::new(),
    };
    let contents = contents.unwrap_or_default();
    let mut leftovers = files::leftovers(files::directory_of(&files::target(path)?));
    if let Some(backups) = backups {
        leftovers.extend(files::leftovers(backups.directory()));
    }
    Ok(Health {
        path: path.to_path_buf(),
        entries,
        is_encrypted: contents::is_encrypted(&contents),
        duplicates: duplicates(&contents),
        exposed,
        open_folder,
        leftovers,
        backup_count: saved.len(),
        backup_times: saved
            .first()
            .zip(saved.last())
            .map(|(newest, oldest)| (newest.taken, oldest.taken)),
    })
}

fn duplicates(contents: &[u8]) -> Vec<Vec<usize>> {
    let mut lines_of: Vec<(String, Vec<usize>)> = Vec::new();
    for identity in contents::identities(contents) {
        match lines_of
            .iter_mut()
            .find(|(text, _)| text == identity.text())
        {
            Some((_, lines)) => lines.push(identity.entry.line),
            None => lines_of.push((identity.text().to_string(), vec![identity.entry.line])),
        }
    }
    lines_of
        .into_iter()
        .map(|(_, lines)| lines)
        .filter(|lines| lines.len() > 1)
        .collect()
}

/// `path` with its mode, when it exists and gives others any of `forbidden`.
fn exposure(path: &Path, forbidden: u32) -> Option<(PathBuf, u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
        (mode & forbidden != 0).then(|| (path.to_path_buf(), mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, forbidden);
        None
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::identity::{Flaw, sample_handle};
    use super::super::restrict;
    use super::*;

    #[test]
    fn a_missing_file_is_not_a_problem() {
        let dir = tempfile::tempdir().unwrap();
        let health = examine(&dir.path().join("keys.txt"), None).unwrap();
        assert!(health.entries.is_none() && health.exposed.is_empty());
        assert!(!health.is_encrypted && health.duplicates.is_empty());
        assert_eq!(health.backup_count, 0);
    }

    #[test]
    fn every_problem_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sops/keys.txt");
        std::fs::create_dir(path.parent().unwrap()).unwrap();
        let handle = sample_handle("SE", 1);
        std::fs::write(&path, format!("{handle}\nbad\n {handle}\n")).unwrap();
        restrict(&path, 0o640);
        restrict(path.parent().unwrap(), 0o775);
        let backups = Backups::in_directory(dir.path().join("backups"));
        for _ in 0..2 {
            backups.save(&path, b"x\n").unwrap();
        }
        restrict(backups.directory(), 0o750);
        // Only the old ones are left behind; a new one may be in use.
        let old = [
            path.with_file_name(".sopsy-old"),
            backups.directory().join(".sopsy-old"),
        ];
        for file in &old {
            let file = std::fs::File::create(file).unwrap();
            file.set_modified(SystemTime::now() - std::time::Duration::from_secs(3600))
                .unwrap();
        }
        std::fs::write(path.with_file_name(".sopsy-new"), "").unwrap();

        let health = examine(&path, Some(&backups)).unwrap();
        assert_eq!(health.open_folder.map(|(_, mode)| mode), Some(0o775));
        let flaws: Vec<_> = health.entries.unwrap().iter().map(|e| e.flaw).collect();
        assert_eq!(
            flaws,
            [
                None,
                Some(Flaw::NotAnIdentity),
                Some(Flaw::SurroundedBySpaces)
            ]
        );
        assert_eq!(health.duplicates, [[1, 3]]);
        let modes: Vec<u32> = health.exposed.iter().map(|(_, mode)| *mode).collect();
        assert_eq!(modes, [0o640, 0o750]);
        assert_eq!(health.leftovers, old);
        assert_eq!(health.backup_count, 2);
        let (newest, oldest) = health.backup_times.unwrap();
        assert!(newest > oldest);
    }

    /// sopsy closes this one itself on the next save.
    #[test]
    #[serial_test::serial]
    fn the_default_folder_is_among_the_exposed() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_support::EnvGuard::new()
            .remove("XDG_CONFIG_HOME")
            .set("HOME", home.path());
        let path = super::super::default_keys_file();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "").unwrap();
        restrict(&path, 0o600);
        restrict(path.parent().unwrap(), 0o775);
        let health = examine(&path, None).unwrap();
        assert_eq!(health.exposed, [(path.parent().unwrap().into(), 0o775)]);
        assert!(health.open_folder.is_none());
    }
}
