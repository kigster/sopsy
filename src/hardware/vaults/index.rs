//! Which vault holds the secret of which public key.
//!
//! Two lists, neither with a secret in it. `#` starts a comment.
//!
//! - `sopsy-keychain.txt`, beside the user's keys file, has the keys in the OS
//!   keyring, one public key per line. Older versions of sopsy read and write
//!   it too, so versions can be mixed.
//! - `vaults.txt` has the keys in every other vault, one line each:
//!   `<vault-id> <public_key> [<locator>]`. It is in sopsy's own directory
//!   ([`crate::user_files`]).
//!
//! When the user names a keys file with `SOPSY_KEYS_FILE`, both are beside that
//! file and nowhere else: that variable says exactly which keys to use, and a
//! mistyped path must not fall back to others.
//!
//! No line is ever lost: a change gets everything the file holds, only adds to
//! it, and replaces the file in one step.

use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::VaultKind;
use crate::error::{Error, Result};
use crate::keystore::{self, Replacement, keys_file, link_target, read_regular_file};
use crate::user_files;

pub(super) const KEYCHAIN_LIST: &str = "sopsy-keychain.txt";
pub(super) const VAULTS_LIST: &str = "vaults.txt";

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
    /// Read one line of `vaults.txt`. `None` for a comment, a blank line, or a
    /// vault this sopsy does not know (a newer one wrote it).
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
        if self.vault == VaultKind::Keychain {
            return self.public_key.clone();
        }
        let mut line = format!("{} {}", self.vault.id(), self.public_key);
        if let Some(locator) = &self.locator {
            line.push(' ');
            line.push_str(locator);
        }
        line
    }
}

/// The file that lists the keys in `vault`; `None` when sopsy has no directory of
/// its own, without a home directory say.
fn list_of(vault: VaultKind) -> Option<PathBuf> {
    if vault == VaultKind::Keychain {
        Some(keys_file().with_file_name(KEYCHAIN_LIST))
    } else if keystore::is_keys_file_named() {
        Some(keys_file().with_file_name(VAULTS_LIST))
    } else {
        user_files::path(VAULTS_LIST)
    }
}

/// Every key in the lists that count now.
pub(super) fn entries() -> Result<Vec<IndexEntry>> {
    let mut entries = Vec::new();
    let mut read = Vec::new();
    for vault in VaultKind::ALL {
        let Some(path) = list_of(vault).filter(|path| !read.contains(path)) else {
            continue;
        };
        entries.extend(parse(vault, &read_or_empty(&path)?));
        read.push(path);
    }
    Ok(entries)
}

/// The keys in the list at `path`, whether or not it counts now.
pub(super) fn entries_at(path: &Path) -> Result<Vec<IndexEntry>> {
    let is_keychain_list = path.file_name().is_some_and(|name| name == KEYCHAIN_LIST);
    let vault = if is_keychain_list {
        VaultKind::Keychain
    } else {
        // Its lines name their vault themselves.
        VaultKind::OnePassword
    };
    Ok(parse(vault, &read_or_empty(path)?))
}

/// Add `entry`, with `label` as a comment, and return the path of the list. An
/// entry that is already there is left as it is.
pub(super) fn register(label: &str, entry: &IndexEntry) -> Result<PathBuf> {
    update(entry.vault, |contents| {
        if !parse(entry.vault, contents).contains(entry) {
            let label = label.replace(char::is_control, " ");
            append(contents, &format!("# sopsy: {label}"));
            append(contents, &entry.to_line());
        }
    })
}

/// Fail when [`register`] could not add a key in `vault`. Goes as far as
/// writing a temporary file beside the list. It may create the directory, or
/// repair one its owner cannot use, and changes nothing else.
pub(super) fn ensure_can_register(vault: VaultKind) -> Result<()> {
    let (_, target) = prepare_list_of(vault, keystore::make_directory_usable)?;
    let current = read_or_empty(&target)?;
    Replacement::write(&target, current.as_bytes()).map_err(|err| {
        Error::Validation(format!(
            "sopsy could not add a new key to {}, so none was made: {err}",
            target.display()
        ))
    })?;
    Ok(())
}

/// The path of the list for `vault`, and the file at the end of the symlinks
/// there, in a directory that exists. `prepare_beside_keys_file` does that for a
/// list beside the keys file, whose directory may not be sopsy's own.
fn prepare_list_of(
    vault: VaultKind,
    prepare_beside_keys_file: impl Fn(&Path) -> Result<()>,
) -> Result<(PathBuf, PathBuf)> {
    let path = list_of(vault).ok_or_else(|| {
        Error::Validation(
            "no home directory to keep sopsy's list of vault keys in: set SOPSY_CONFIG_DIR to an \
             absolute path"
                .into(),
        )
    })?;
    if path.parent() == keys_file().parent() {
        prepare_beside_keys_file(&path)?;
    } else {
        user_files::prepare_directory_of(&path)?;
    }
    // A dotfile manager may link this file elsewhere: replace the file at the
    // end of the link, not the link.
    let target = link_target(&path)?;
    crate::real_home_guard::refuse_write(&target)?;
    Ok((path, target))
}

/// Change the list for `vault` and return its path.
///
/// `change` starts again when a program that takes no lock, such as an editor
/// or sopsy 2.3, wrote to the file meanwhile.
fn update(vault: VaultKind, change: impl Fn(&mut String)) -> Result<PathBuf> {
    let (path, target) = prepare_list_of(vault, keystore::prepare_directory_of)?;
    // The directory itself is locked, so no lock file is left beside the
    // user's keys file. Some network file systems cannot do that; the check
    // before the replacement still holds there.
    let _lock = File::open(directory_of(&target))
        .and_then(|directory| directory.lock().map(|()| directory))
        .ok();
    for _ in 0..ATTEMPTS {
        let before = read_or_empty(&target)?;
        let mut contents = before.clone();
        change(&mut contents);
        if contents == before {
            return Ok(path);
        }
        let replacement = Replacement::write(&target, contents.as_bytes())?;
        if read_or_empty(&target)? == before {
            replacement.replace()?;
            return Ok(path);
        }
    }
    Err(Error::Validation(format!(
        "another program keeps changing {}, so sopsy left it alone",
        path.display()
    )))
}

/// The directory `path` is in. The parent of a bare file name is empty, which
/// names no directory to open.
fn directory_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// The keys in `contents`, the list for `vault`.
fn parse(vault: VaultKind, contents: &str) -> Vec<IndexEntry> {
    let lines = contents.lines().map(str::trim);
    if vault != VaultKind::Keychain {
        return lines.filter_map(IndexEntry::parse).collect();
    }
    lines
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|public_key| IndexEntry {
            vault,
            public_key: public_key.to_string(),
            locator: None,
        })
        .collect()
}

fn append(contents: &mut String, line: &str) {
    if !contents.is_empty() && !contents.ends_with('\n') {
        contents.push('\n');
    }
    contents.push_str(line);
    contents.push('\n');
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
    use crate::keystore::KEYS_FILE_ENV;
    use crate::test_support::EnvGuard;
    use VaultKind::{Keychain, OnePassword};

    /// Point sopsy at a new directory: both lists are beside the named keys file.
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
        let in_1password = entry(OnePassword, "age1b", Some("op://v/i/f account=ada"));
        let contents = format!(
            "# sopsy: ada\n\n  {}  \n# 1password age1no\nfuturevault age1c x\nage1bare\n",
            in_1password.to_line()
        );
        assert_eq!(parse(OnePassword, &contents), [in_1password]);

        let in_keychain = entry(Keychain, "age1a", None);
        let contents = format!("# sopsy: ada\n\n  {}  \n# age1no\n", in_keychain.to_line());
        assert_eq!(parse(Keychain, &contents), [in_keychain]);
    }

    /// The bytes sopsy 2.3 writes, so that it reads them too.
    #[test]
    #[serial_test::serial]
    fn a_keychain_key_is_listed_as_an_older_sopsy_does() {
        let (dir, _env) = home();
        std::fs::write(dir.path().join(KEYCHAIN_LIST), "# sopsy: alan\nage1old").unwrap();
        let path = register("ada", &entry(Keychain, "age1a", None)).unwrap();
        assert_eq!(path, dir.path().join(KEYCHAIN_LIST));
        assert_eq!(
            read(&dir, KEYCHAIN_LIST),
            "# sopsy: alan\nage1old\n# sopsy: ada\nage1a\n"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    #[serial_test::serial]
    fn registering_twice_keeps_one_line_and_one_safe_comment() {
        let (dir, _env) = home();
        let added = entry(OnePassword, "age1b", Some("op://v/i/password"));
        for _ in 0..2 {
            register("ada\n1password age1evil", &added).unwrap();
        }
        assert_eq!(
            read(&dir, VAULTS_LIST),
            "# sopsy: ada 1password age1evil\n1password age1b op://v/i/password\n"
        );
        assert_eq!(entries().unwrap(), [added]);
    }

    /// Without `SOPSY_KEYS_FILE` the list is sopsy's own; with it, only what is
    /// beside that file counts.
    #[test]
    #[serial_test::serial]
    fn a_named_keys_file_has_a_list_of_its_own() {
        let (dir, env) = home();
        let keys_file = dir.path().join("named/keys.txt");
        let config = dir.path().join("config");
        let env = env
            .set(user_files::CONFIG_DIR_ENV, &config)
            .remove(KEYS_FILE_ENV)
            .set(keystore::SOPS_AGE_KEY_FILE_ENV, dir.path().join("keys.txt"));
        let own = entry(OnePassword, "age1own", Some("op://v/own/password"));
        assert_eq!(register("ada", &own).unwrap(), config.join(VAULTS_LIST));

        let _env = env.set(KEYS_FILE_ENV, &keys_file);
        assert_eq!(entries().unwrap(), []);
        let named = entry(OnePassword, "age1named", Some("op://v/named/password"));
        assert_eq!(
            register("ada", &named).unwrap(),
            keys_file.with_file_name(VAULTS_LIST)
        );
        assert_eq!(entries().unwrap(), [named]);
    }

    #[test]
    #[serial_test::serial]
    fn writers_at_the_same_time_lose_no_line() {
        let (_dir, _env) = home();
        std::thread::scope(|scope| {
            for writer in 0..8 {
                scope.spawn(move || {
                    let key = format!("age1n{writer}");
                    register("ada", &entry(Keychain, &key, None)).unwrap();
                });
                scope.spawn(|| entries().unwrap());
            }
        });
        assert_eq!(entries().unwrap().len(), 8);
    }

    /// `SOPSY_KEYS_FILE=keys.txt` puts the lists in the working directory.
    #[test]
    #[serial_test::serial]
    fn a_change_waits_for_the_lock_wherever_the_list_is() {
        let (dir, env) = home();
        let env = env.enter(dir.path());
        for keys_file in [dir.path().join("keys.txt"), PathBuf::from("keys.txt")] {
            let _env = EnvGuard::new().set(KEYS_FILE_ENV, &keys_file);
            let lock = File::open(dir.path()).unwrap();
            lock.lock().unwrap();
            let (sender, done) = std::sync::mpsc::channel();
            let key = format!("age1n{}", keys_file.components().count());
            let writer = std::thread::spawn(move || {
                register("ada", &entry(Keychain, &key, None)).unwrap();
                sender.send(()).unwrap();
            });
            let waited = done.recv_timeout(std::time::Duration::from_millis(300));
            assert!(waited.is_err(), "{} ignores the lock", keys_file.display());
            lock.unlock().unwrap();
            writer.join().unwrap();
        }
        assert_eq!(entries().unwrap().len(), 2);
        drop(env);
    }

    #[test]
    #[serial_test::serial]
    fn a_list_that_cannot_be_read_is_reported_early_and_never_written_over() {
        let (dir, _env) = home();
        for vault in VaultKind::ALL {
            let list = list_of(vault).unwrap();
            std::fs::write(&list, [0xff, 0xfe]).unwrap();
            for err in [
                ensure_can_register(vault).unwrap_err(),
                register("ada", &entry(vault, "age1a", None)).unwrap_err(),
                entries().unwrap_err(),
            ] {
                assert!(err.to_string().contains("could not read"), "{err}");
            }
            assert_eq!(std::fs::read(&list).unwrap(), [0xff, 0xfe]);
            std::fs::remove_file(&list).unwrap();
            ensure_can_register(vault).unwrap();
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[test]
    #[serial_test::serial]
    fn without_a_directory_only_the_keychain_works() {
        let (dir, env) = home();
        // A relative directory names none.
        let _env = env
            .set(user_files::CONFIG_DIR_ENV, "relative")
            .remove(KEYS_FILE_ENV)
            .set(keystore::SOPS_AGE_KEY_FILE_ENV, dir.path().join("keys.txt"));
        let kept = entry(Keychain, "age1a", None);
        register("ada", &kept).unwrap();
        assert_eq!(entries().unwrap(), [kept]);
        let err = ensure_can_register(OnePassword).unwrap_err();
        assert!(err.to_string().contains("SOPSY_CONFIG_DIR"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_linked_list_stays_linked_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _env) = home();
        let dotfiles = tempfile::tempdir().unwrap();
        let real = dotfiles.path().join("vaults");
        std::fs::write(&real, "").unwrap();
        let link = dir.path().join(VAULTS_LIST);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        register("ada", &entry(OnePassword, "age1a", None)).unwrap();
        assert!(link.is_symlink());
        assert!(std::fs::read_to_string(&real).unwrap().contains("age1a"));
        let mode = std::fs::metadata(&real).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// An editor does not take the lock. What it wrote while sopsy worked stays.
    #[test]
    #[serial_test::serial]
    fn a_line_another_program_adds_meanwhile_is_kept() {
        let (dir, _env) = home();
        let list = dir.path().join(KEYCHAIN_LIST);
        let runs = std::cell::Cell::new(0);
        update(Keychain, |contents| {
            if runs.replace(runs.get() + 1) == 0 {
                std::fs::write(&list, "age1editor\n").unwrap();
            }
            contents.push_str("age1ours\n");
        })
        .unwrap();
        assert_eq!(runs.get(), 2);
        assert_eq!(read(&dir, KEYCHAIN_LIST), "age1editor\nage1ours\n");

        // One that never stops writing is left in peace.
        let err = update(Keychain, |contents| {
            runs.set(runs.get() + 1);
            std::fs::write(&list, runs.get().to_string()).unwrap();
            contents.push('x');
        })
        .unwrap_err();
        assert!(err.to_string().contains("keeps changing"), "{err}");
        assert_eq!(read(&dir, KEYCHAIN_LIST), runs.get().to_string());
    }
}
