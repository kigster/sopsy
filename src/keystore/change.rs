//! Changing the keys file so that no entry is ever lost: a backup first, the
//! new file in one step, and one sopsy at a time.

use std::io::ErrorKind;
use std::path::Path;

use super::backups::{Backups, Saved};
use super::files::{self, Replacement};
use crate::error::{Error, Result};

/// How often a change starts again when another program changed the file.
const ATTEMPTS: usize = 5;

/// Makes the new contents of a file from the old, or `None` to leave it alone.
type Edit<'a> = &'a dyn Fn(&[u8]) -> Result<Option<Vec<u8>>>;

/// Replace the contents of the keys file at `path` with what `edit` makes of
/// them, or leave it alone when `edit` returns `None`. A symlink stays, and the
/// file it leads to is replaced.
///
/// `edit` sees no contents when there is no file, and may run more than once.
/// Returns the backup made of the old contents, if there were any. Without a
/// backup nothing changes.
pub(super) fn change(
    path: &Path,
    find_backups: &dyn Fn() -> Result<Backups>,
    edit: Edit,
) -> Result<Option<Saved>> {
    let cannot_read = |err| Error::Validation(format!("cannot read {}: {err}", path.display()));
    let cannot_back_up = |err, backups: &Backups| {
        Error::Validation(format!(
            "cannot keep a backup of {} in {}, so sopsy did not change it: {err}",
            path.display(),
            backups.directory().display()
        ))
    };
    let target = files::target(path).map_err(cannot_read)?;
    crate::real_home_guard::refuse_write(&target)?;
    for _ in 0..ATTEMPTS {
        // A file is created without the lock: only one run can create it.
        let backups = match files::read(&target).map_err(cannot_read)? {
            Some(_) => Some(find_backups()?),
            None => None,
        };
        let _lock = match &backups {
            Some(backups) => Some(backups.lock().map_err(|err| cannot_back_up(err, backups))?),
            None => None,
        };
        let before = files::read(&target).map_err(cannot_read)?;
        if before.is_some() != backups.is_some() {
            continue;
        }
        let Some(after) = edit(before.as_deref().unwrap_or_default())? else {
            return Ok(None);
        };
        let replacement = Replacement::write(&target, &after)?;
        let (Some(backups), Some(before)) = (backups, before) else {
            match replacement.create() {
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                created => return Ok(created.map(|()| None)?),
            }
        };
        let saved = if before.is_empty() {
            None
        } else {
            let saved = backups.save(path, &before);
            Some(saved.map_err(|err| cannot_back_up(err, &backups))?)
        };
        // An editor or a plugin does not take the lock.
        if files::read(&target).map_err(cannot_read)?.as_ref() == Some(&before) {
            replacement.replace()?;
            return Ok(saved);
        }
    }
    Err(Error::Validation(format!(
        "{} keeps changing, so sopsy did not change it; try again",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::super::contents::append;
    use super::*;
    use std::cell::Cell;
    use std::path::PathBuf;

    struct Fixture {
        dir: tempfile::TempDir,
        keys: PathBuf,
    }

    impl Fixture {
        fn new(contents: Option<&str>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let keys = dir.path().join("keys.txt");
            if let Some(contents) = contents {
                std::fs::write(&keys, contents).unwrap();
            }
            Self { dir, keys }
        }

        fn backups(&self) -> Backups {
            Backups::in_directory(self.dir.path().join("backups"))
        }

        fn change(&self, edit: Edit) -> Result<Option<Saved>> {
            change(&self.keys, &|| Ok(self.backups()), edit)
        }

        fn read(&self) -> String {
            std::fs::read_to_string(&self.keys).unwrap()
        }
    }

    fn add_line(contents: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(Some(append(contents, "new\n")))
    }

    #[test]
    fn the_old_contents_are_saved_first() {
        let fixture = Fixture::new(Some("old\n"));
        let saved = fixture.change(&add_line).unwrap().unwrap();
        assert_eq!(fixture.read(), "old\nnew\n");
        assert!(
            std::fs::read_to_string(saved.path)
                .unwrap()
                .ends_with("\nold\n")
        );
    }

    #[test]
    fn a_new_or_empty_file_needs_no_backup() {
        for contents in [None, Some("")] {
            let fixture = Fixture::new(contents);
            assert!(fixture.change(&add_line).unwrap().is_none());
            assert_eq!(fixture.read(), "new\n");
            assert!(fixture.backups().list().unwrap().is_empty());
        }
    }

    #[test]
    fn nothing_changes_without_an_edit() {
        let fixture = Fixture::new(Some("old\n"));
        assert!(fixture.change(&|_| Ok(None)).unwrap().is_none());
        assert_eq!(fixture.read(), "old\n");
        assert!(fixture.backups().list().unwrap().is_empty());
    }

    #[test]
    fn without_a_backup_the_file_is_not_changed() {
        let fixture = Fixture::new(Some("old\n"));
        std::fs::write(fixture.dir.path().join("backups"), "in the way").unwrap();
        let err = fixture.change(&add_line).unwrap_err().to_string();
        assert!(err.contains("did not change it"), "{err}");
        let no_home = || Err(Error::Validation("no home".into()));
        assert!(change(&fixture.keys, &no_home, &add_line).is_err());
        assert_eq!(fixture.read(), "old\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_stays_and_its_target_is_replaced() {
        let fixture = Fixture::new(None);
        let target = fixture.dir.path().join("dotfiles.txt");
        std::fs::write(&target, "old\n").unwrap();
        std::os::unix::fs::symlink("dotfiles.txt", &fixture.keys).unwrap();
        fixture.change(&add_line).unwrap();
        assert!(fixture.keys.is_symlink());
        assert_eq!(std::fs::read_to_string(target).unwrap(), "old\nnew\n");
    }

    /// Another program writes the file while sopsy prepares its own version.
    #[test]
    fn a_change_made_meanwhile_is_kept() {
        for contents in [None, Some("old\n")] {
            let fixture = Fixture::new(contents);
            let first_time = Cell::new(true);
            fixture
                .change(&|contents| {
                    if first_time.replace(false) {
                        std::fs::write(&fixture.keys, "theirs\n").unwrap();
                    }
                    add_line(contents)
                })
                .unwrap();
            assert_eq!(fixture.read(), "theirs\nnew\n");
        }
    }

    #[test]
    fn a_file_that_never_rests_is_given_up_on() {
        let fixture = Fixture::new(Some("0"));
        let count = Cell::new(0);
        let err = fixture
            .change(&|contents| {
                count.set(count.get() + 1);
                std::fs::write(&fixture.keys, count.get().to_string()).unwrap();
                add_line(contents)
            })
            .unwrap_err();
        assert!(err.to_string().contains("keeps changing"), "{err}");
        assert_eq!(fixture.read(), ATTEMPTS.to_string());
    }

    #[test]
    fn changes_from_many_threads_are_all_kept() {
        let fixture = Fixture::new(None);
        let (keys, backups) = (&fixture.keys, fixture.backups());
        std::thread::scope(|scope| {
            for number in 0..12 {
                let backups = backups.clone();
                scope.spawn(move || {
                    let line = format!("{number}\n");
                    change(keys, &|| Ok(backups.clone()), &|contents| {
                        Ok(Some(append(contents, &line)))
                    })
                    .unwrap();
                });
            }
        });
        let mut numbers: Vec<u32> = fixture.read().lines().map(|n| n.parse().unwrap()).collect();
        numbers.sort_unstable();
        assert_eq!(numbers, (0..12).collect::<Vec<_>>());
    }
}
