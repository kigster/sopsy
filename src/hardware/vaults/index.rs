//! The vault index: which vault holds the secret of which public key.
//!
//! One line per key, `<vault-id> <public_key> [<locator>]`, in
//! `vaults.txt` in sopsy's own directory ([`crate::user_files`]). `#` starts a
//! comment. It holds no secret.
//!
//! sopsy 2.3 and older kept `sopsy-keychain.txt` beside the user's keys file, one
//! public key per line. Its
//! keys are copied here the first time the index is read, and again whenever an
//! older sopsy adds one. That file is left alone, so an older sopsy still works.
//!
//! Every change is made under a lock and replaces the file in one step, so a
//! reader never sees half a file and two writers never drop each other's line.

use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::VaultKind;
use crate::error::{Error, Result};
use crate::keystore::{Replacement, keys_file, link_target, read_regular_file};
use crate::user_files;

const INDEX_NAME: &str = "vaults.txt";
const LEGACY_KEYCHAIN_INDEX_NAME: &str = "sopsy-keychain.txt";
const LOCK_NAME: &str = "vaults.lock";

/// How often a change starts again when another program changed the file.
const ATTEMPTS: usize = 5;

/// One key and the vault that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IndexEntry {
    /// The vault.
    pub vault: VaultKind,
    /// The age recipient.
    pub public_key: String,
    /// What the vault needs to find the key, when the public key is not
    /// enough. Only that vault's adapter reads it.
    pub locator: Option<String>,
}

impl IndexEntry {
    /// Read one line. `None` for a comment, a blank line, or a vault this
    /// sopsy does not know (a newer one wrote it).
    fn parse(line: &str) -> Option<Self> {
        let (vault_id, rest) = line.trim().split_once(char::is_whitespace)?;
        let vault = VaultKind::ALL
            .into_iter()
            .find(|vault| vault.id() == vault_id)?;
        let mut parts = rest.trim_start().splitn(2, char::is_whitespace);
        Some(Self {
            vault,
            public_key: parts.next()?.to_string(),
            locator: parts.next().map(|locator| locator.trim().to_string()),
        })
    }

    fn to_line(&self) -> String {
        let mut line = format!("{} {}", self.vault.id(), self.public_key);
        if let Some(locator) = &self.locator {
            line.push(' ');
            line.push_str(locator);
        }
        line
    }
}

/// The index file's path; `None` when sopsy has no directory of its own, without
/// a home directory say.
fn index_file() -> Option<PathBuf> {
    user_files::path(INDEX_NAME)
}

/// Every key in the index, after copying over any the old keychain index has.
pub(super) fn entries() -> Result<Vec<IndexEntry>> {
    let contents = match index_file() {
        Some(path) => read_or_empty(&path)?,
        None => String::new(),
    };
    let missing = legacy_lines_missing_from(&contents)?;
    if missing.is_empty() {
        return Ok(parse(&contents));
    }
    // Reading must work even where nothing can be written, such as a
    // read-only home directory, so a failed copy is not an error.
    let merged = update(|_| {}).map_or_else(|_| append(contents, &missing), |(_, merged)| merged);
    Ok(parse(&merged))
}

/// Add `entry`, with `label` as a comment, and return the index file's path.
/// An entry that is already there is left as it is.
pub(super) fn register(label: &str, entry: &IndexEntry) -> Result<PathBuf> {
    let (path, _) = update(|contents| {
        if !parse(contents).contains(entry) {
            let label = label.replace(char::is_control, " ");
            *contents = append(
                std::mem::take(contents),
                &[format!("# sopsy: {label}"), entry.to_line()],
            );
        }
    })?;
    Ok(path)
}

/// Change the index under its lock, copying the old keychain index first.
/// Returns the index file's path and its new contents.
///
/// No line is ever lost: `change` gets everything the file holds, the file is
/// replaced in one step, and the change starts again when a program that does
/// not take the lock, such as an editor, wrote to it meanwhile.
fn update(change: impl Fn(&mut String)) -> Result<(PathBuf, String)> {
    let path = index_file().ok_or_else(|| {
        Error::Validation(
            "no home directory to keep sopsy's list of vault keys in: set SOPSY_CONFIG_DIR to an \
             absolute path"
                .into(),
        )
    })?;
    user_files::prepare_directory_of(&path)?;
    let lock = File::options()
        .create(true)
        .append(true)
        .open(path.with_file_name(LOCK_NAME))?;
    lock.lock()?;

    // A dotfile manager may link this file elsewhere: replace the file at the
    // end of the link, not the link.
    let target = link_target(&path)?;
    crate::real_home_guard::refuse_write(&target)?;
    for _ in 0..ATTEMPTS {
        let before = read_or_empty(&target)?;
        let mut contents = append(before.clone(), &legacy_lines_missing_from(&before)?);
        change(&mut contents);
        if contents == before {
            return Ok((path, contents));
        }
        let replacement = Replacement::write(&target, contents.as_bytes())?;
        if read_or_empty(&target)? == before {
            replacement.replace()?;
            return Ok((path, contents));
        }
    }
    Err(Error::Validation(format!(
        "another program keeps changing {}, so sopsy left it alone",
        path.display()
    )))
}

/// The old keychain index as lines of this one, comments included, without
/// the keys `contents` already lists. Empty when no key is missing.
fn legacy_lines_missing_from(contents: &str) -> Result<Vec<String>> {
    let legacy = read_or_empty(&keys_file().with_file_name(LEGACY_KEYCHAIN_INDEX_NAME))?;
    let known = parse(contents);
    let mut lines = Vec::new();
    let mut comments = Vec::new();
    for line in legacy.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.starts_with('#') {
            comments.push(line.to_string());
            continue;
        }
        let entry = IndexEntry {
            vault: VaultKind::Keychain,
            public_key: line.to_string(),
            locator: None,
        };
        if known.contains(&entry) {
            comments.clear();
        } else {
            lines.append(&mut comments);
            lines.push(entry.to_line());
        }
    }
    Ok(lines)
}

fn parse(contents: &str) -> Vec<IndexEntry> {
    contents.lines().filter_map(IndexEntry::parse).collect()
}

fn append(mut contents: String, lines: &[String]) -> String {
    for line in lines {
        if !contents.is_empty() && !contents.ends_with('\n') {
            contents.push('\n');
        }
        contents.push_str(line);
        contents.push('\n');
    }
    contents
}

/// A missing file is empty; one that cannot be read is an error, because
/// writing over it would lose what it holds.
fn read_or_empty(path: &Path) -> Result<String> {
    let cannot_read =
        |reason: String| Error::Validation(format!("could not read {}: {reason}", path.display()));
    match read_regular_file(path) {
        Ok(contents) => String::from_utf8(contents.unwrap_or_default())
            .map_err(|err| cannot_read(err.to_string())),
        // A file is where the directory would be.
        Err(err) if err.kind() == ErrorKind::NotADirectory => Ok(String::new()),
        Err(err) => Err(cannot_read(err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;

    /// Point sopsy at a new directory for both files.
    fn home() -> (tempfile::TempDir, EnvGuard) {
        let dir = tempfile::tempdir().unwrap();
        let env = EnvGuard::with_user_files_in(dir.path());
        (dir, env)
    }

    fn entry(vault: VaultKind, public_key: &str, locator: Option<&str>) -> IndexEntry {
        IndexEntry {
            vault,
            public_key: public_key.into(),
            locator: locator.map(String::from),
        }
    }

    fn read(dir: &tempfile::TempDir, name: &str) -> String {
        std::fs::read_to_string(dir.path().join(name)).unwrap()
    }

    #[test]
    fn lines_round_trip_and_the_rest_is_skipped() {
        let in_keychain = entry(VaultKind::Keychain, "age1a", None);
        let in_1password = entry(
            VaultKind::OnePassword,
            "age1b",
            Some("op://v/i/f account=ada"),
        );
        let contents = format!(
            "# sopsy: ada\n{}\n\n  {}  \n# keychain age1no\nfuturevault age1c x\nage1bare\n",
            in_keychain.to_line(),
            in_1password.to_line()
        );
        assert_eq!(parse(&contents), [in_keychain, in_1password]);
    }

    #[test]
    #[serial_test::serial]
    fn registering_twice_keeps_one_line_and_one_safe_comment() {
        let (dir, _env) = home();
        let added = entry(VaultKind::OnePassword, "age1b", Some("op://v/i/password"));
        for _ in 0..2 {
            let path = register("ada\nkeychain age1evil", &added).unwrap();
            assert_eq!(path, dir.path().join(INDEX_NAME));
        }
        assert_eq!(
            read(&dir, INDEX_NAME),
            "# sopsy: ada keychain age1evil\n1password age1b op://v/i/password\n"
        );
        assert_eq!(entries().unwrap(), [added]);
    }

    #[test]
    #[serial_test::serial]
    fn the_old_keychain_index_is_copied_on_first_read() {
        let (dir, _env) = home();
        let old = "# sopsy: ada\nage1a\n\n# sopsy: alan\nage1b";
        std::fs::write(dir.path().join(LEGACY_KEYCHAIN_INDEX_NAME), old).unwrap();
        let expected = ["age1a", "age1b"].map(|key| entry(VaultKind::Keychain, key, None));
        for _ in 0..2 {
            assert_eq!(entries().unwrap(), expected);
            assert_eq!(
                read(&dir, INDEX_NAME),
                "# sopsy: ada\nkeychain age1a\n# sopsy: alan\nkeychain age1b\n"
            );
        }
        assert_eq!(read(&dir, LEGACY_KEYCHAIN_INDEX_NAME), old);
    }

    /// An older sopsy keeps writing its own index; its new key joins ours, and
    /// lines this sopsy does not understand stay.
    #[test]
    #[serial_test::serial]
    fn a_key_an_older_sopsy_adds_later_is_picked_up() {
        let (dir, _env) = home();
        std::fs::write(
            dir.path().join(INDEX_NAME),
            "keychain age1a\nfuturevault age1f somewhere",
        )
        .unwrap();
        std::fs::write(
            dir.path().join(LEGACY_KEYCHAIN_INDEX_NAME),
            "# sopsy: ada\nage1a\n# sopsy: alan\nage1b\n",
        )
        .unwrap();
        assert_eq!(entries().unwrap().len(), 2);
        assert_eq!(
            read(&dir, INDEX_NAME),
            "keychain age1a\nfuturevault age1f somewhere\n# sopsy: alan\nkeychain age1b\n"
        );
    }

    #[test]
    #[serial_test::serial]
    fn writers_at_the_same_time_lose_no_line() {
        let (dir, _env) = home();
        std::fs::write(dir.path().join(LEGACY_KEYCHAIN_INDEX_NAME), "age1old\n").unwrap();
        std::thread::scope(|scope| {
            for writer in 0..8 {
                scope.spawn(move || {
                    let key = format!("age1n{writer}");
                    register("ada", &entry(VaultKind::Keychain, &key, None)).unwrap();
                });
                scope.spawn(|| entries().unwrap());
            }
        });
        assert_eq!(entries().unwrap().len(), 9);
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_directory_that_cannot_be_written_still_reads() {
        let (dir, _env) = home();
        std::fs::write(dir.path().join(LEGACY_KEYCHAIN_INDEX_NAME), "age1a\n").unwrap();
        // A directory where the lock file goes makes every write fail, for
        // root too.
        std::fs::create_dir(dir.path().join(LOCK_NAME)).unwrap();
        assert_eq!(
            entries().unwrap(),
            [entry(VaultKind::Keychain, "age1a", None)]
        );
        assert!(!dir.path().join(INDEX_NAME).exists());
        assert!(register("ada", &entry(VaultKind::Keychain, "age1b", None)).is_err());
    }

    #[test]
    #[serial_test::serial]
    fn an_unreadable_index_is_never_written_over() {
        let (dir, _env) = home();
        std::fs::write(dir.path().join(INDEX_NAME), [0xff, 0xfe]).unwrap();
        let err = register("ada", &entry(VaultKind::Keychain, "age1a", None)).unwrap_err();
        assert!(err.to_string().contains("could not read"), "{err}");
        assert!(entries().is_err());
        assert_eq!(
            std::fs::read(dir.path().join(INDEX_NAME)).unwrap(),
            [0xff, 0xfe]
        );
    }

    #[test]
    #[serial_test::serial]
    fn without_a_directory_the_old_index_is_read_and_a_new_key_refused() {
        let (dir, env) = home();
        // A relative directory names none.
        let _env = env.set(user_files::CONFIG_DIR_ENV, "relative");
        std::fs::write(dir.path().join(LEGACY_KEYCHAIN_INDEX_NAME), "age1a\n").unwrap();
        let old = entry(VaultKind::Keychain, "age1a", None);
        assert_eq!(entries().unwrap(), [old]);
        let err = register("ada", &entry(VaultKind::Keychain, "age1b", None)).unwrap_err();
        assert!(err.to_string().contains("SOPSY_CONFIG_DIR"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_linked_index_stays_linked_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _env) = home();
        let dotfiles = tempfile::tempdir().unwrap();
        let real = dotfiles.path().join("vaults");
        std::fs::write(&real, "").unwrap();
        let link = dir.path().join(INDEX_NAME);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        register("ada", &entry(VaultKind::Keychain, "age1a", None)).unwrap();
        assert!(link.is_symlink());
        assert!(
            std::fs::read_to_string(&real)
                .unwrap()
                .contains("keychain age1a")
        );
        let mode = std::fs::metadata(&real).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// An editor does not take the lock. What it wrote while sopsy worked stays.
    #[test]
    #[serial_test::serial]
    fn a_line_another_program_adds_meanwhile_is_kept() {
        let (dir, _env) = home();
        let index = dir.path().join(INDEX_NAME);
        let runs = std::cell::Cell::new(0);
        update(|contents| {
            if runs.replace(runs.get() + 1) == 0 {
                std::fs::write(&index, "keychain age1editor\n").unwrap();
            }
            contents.push_str("keychain age1ours\n");
        })
        .unwrap();
        assert_eq!(runs.get(), 2);
        assert_eq!(
            read(&dir, INDEX_NAME),
            "keychain age1editor\nkeychain age1ours\n"
        );

        // One that never stops writing is left in peace.
        let err = update(|contents| {
            runs.set(runs.get() + 1);
            std::fs::write(&index, runs.get().to_string()).unwrap();
            contents.push('x');
        })
        .unwrap_err();
        assert!(err.to_string().contains("keeps changing"), "{err}");
        assert_eq!(read(&dir, INDEX_NAME), runs.get().to_string());
    }
}
