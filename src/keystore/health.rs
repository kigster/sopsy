//! What `sopsy doctor` says about the keys file and its backups.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::backups::Backups;
use super::contents::{self, Entry};
use super::files;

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
    /// Files and directories that other users can get at, with their mode.
    pub exposed: Vec<(PathBuf, u32)>,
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
    if contents.is_some() {
        // Others may look into the directory, but not put a file there.
        exposed.extend(path.parent().and_then(|parent| exposure(parent, 0o022)));
        exposed.extend(exposure(path, 0o077));
    }
    exposed.extend(backups.and_then(|backups| exposure(backups.directory(), 0o077)));
    let saved = match backups {
        Some(backups) => backups.list_of(path)?,
        None => Vec::new(),
    };
    let contents = contents.unwrap_or_default();
    Ok(Health {
        path: path.to_path_buf(),
        entries,
        is_encrypted: contents::is_encrypted(&contents),
        duplicates: duplicates(&contents),
        exposed,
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

        let health = examine(&path, Some(&backups)).unwrap();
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
        assert_eq!(modes, [0o775, 0o640, 0o750]);
        assert_eq!(health.backup_count, 2);
        let (newest, oldest) = health.backup_times.unwrap();
        assert!(newest > oldest);
    }
}
