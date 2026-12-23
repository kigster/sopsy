//! The keys file the user names with `SOPSY_KEYS_FILE`.
//!
//! Naming one means: use this one. But `sops` also reads its own default keys
//! file, whatever `SOPS_AGE_KEY_FILE` says, and nothing turns that off:
//! <https://github.com/getsops/sops/blob/v3.13.3/age/keysource.go>. So when the
//! named file supplies no key, `sops` would decrypt with another one and say
//! nothing. sopsy stops before that.

use std::ffi::OsString;
use std::fs::File;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Once;

use super::{KEYS_FILE_ENV, SOPS_AGE_KEY_ENV, contents, files, keys_file, line_numbers};
use crate::access::EncryptedFile;
use crate::error::{Error, Result};
use crate::hardware::vaults;
use crate::key_command;

/// The value of [`KEYS_FILE_ENV`]. An empty one counts as unset.
pub(super) fn named() -> Option<OsString> {
    std::env::var_os(KEYS_FILE_ENV).filter(|name| !name.is_empty())
}

/// Variables in which the user gives `sops` a key by another route. A key
/// command counts too, when it is not sopsy's own.
const OTHER_ROUTES: [&str; 3] = [
    SOPS_AGE_KEY_ENV,
    "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
    "SOPS_AGE_SSH_PRIVATE_KEY_CMD",
];

/// Fail when the user names a keys file that supplies no key, no key in a vault
/// is listed beside it, and they gave `sops` no key by another route.
pub(crate) fn ensure_named_keys() -> Result<()> {
    if named().is_none()
        || OTHER_ROUTES
            .iter()
            .any(|name| std::env::var_os(name).is_some())
        || key_command::is_users_own()
    {
        return Ok(());
    }
    let path = keys_file();
    let Some(problem) = problem_with(&path) else {
        return Ok(());
    };
    if vaults::hold_a_key()? {
        if problem.is_worth_a_warning {
            warn_once(&path, &problem);
        }
        return Ok(());
    }
    Err(Error::Validation(format!(
        "{KEYS_FILE_ENV} names {}, which {}. Correct the path, or unset {KEYS_FILE_ENV} to use \
         your default keys. `sopsy init` and `sopsy join` add a new key to the file",
        path.display(),
        problem.what
    )))
}

/// [`ensure_named_keys`] before `sops` opens `files`. One that also lists a key
/// no keys file supplies, such as a PGP key, is left to `sops`.
pub(crate) fn ensure_named_keys_open<'a>(files: impl IntoIterator<Item = &'a Path>) -> Result<()> {
    let checked = ensure_named_keys();
    if checked.is_err() && files.into_iter().all(opens_without_a_keys_file) {
        return Ok(());
    }
    checked
}

/// False for a file sopsy cannot look into, such as a pipe.
fn opens_without_a_keys_file(file: &Path) -> bool {
    EncryptedFile::read(file).is_some_and(|file| file.opens_without_a_keys_file())
}

fn warn_once(path: &Path, problem: &Problem) {
    static WARNING: Once = Once::new();
    WARNING.call_once(|| {
        crate::ui::stderr::warn(format!(
            "{KEYS_FILE_ENV} names {}, which {}; sopsy goes on with your vault keys",
            path.display(),
            problem.what
        ));
    });
}

struct Problem {
    /// Completes "the file, which …".
    what: String,
    /// Whether it is odd even when every key is in a vault.
    is_worth_a_warning: bool,
}

fn problem_with(path: &Path) -> Option<Problem> {
    let unusable = |what: String| {
        Some(Problem {
            what,
            is_worth_a_warning: true,
        })
    };
    let without_key = |what: &str| {
        Some(Problem {
            what: what.into(),
            is_worth_a_warning: false,
        })
    };
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == ErrorKind::NotFound => return without_key("does not exist"),
        Err(err) => return unusable(format!("cannot be read ({err})")),
    };
    if metadata.is_dir() {
        return unusable("is a directory".into());
    }
    // A pipe, such as bash's `<(…)`, can be read only once: leave it to sops.
    if !metadata.is_file() {
        return None;
    }
    if let Err(err) = File::open(path) {
        return unusable(format!("cannot be read ({err})"));
    }
    // One too large for sopsy to look into is for sops to judge.
    let contents = files::read(path).ok().flatten()?;
    if contents::is_encrypted(&contents) {
        return None;
    }
    let identities = contents::identities(&contents);
    if identities.iter().any(contents::Identity::is_usable) {
        return None;
    }
    if identities.is_empty() {
        return without_key("holds no valid key");
    }
    let malformed: Vec<usize> = identities.iter().map(|found| found.entry.line).collect();
    without_key(&format!(
        "holds no valid key (malformed: {}; `sopsy doctor` has the details)",
        line_numbers(&malformed)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;

    fn check(path: &Path) -> std::result::Result<(), String> {
        let _env = EnvGuard::with_user_files_in(path.parent().unwrap())
            .remove(SOPS_AGE_KEY_ENV)
            .set(KEYS_FILE_ENV, path);
        ensure_named_keys().map_err(|err| err.to_string())
    }

    #[test]
    #[serial_test::serial]
    fn a_named_file_must_supply_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("named.txt");
        assert!(check(&path).unwrap_err().contains("does not exist"));
        for (contents, supplies_a_key) in [
            ("", false),
            ("# age1qada\n", false),
            ("AGE-PLUGIN-SE-1BROKEN\n", false),
            ("AGE-PLUGIN-SE-1VESKKEGWFK8LM\n", true),
            ("broken\nAGE-PLUGIN-SE-1VESKKEGWFK8LM\n", true),
            ("-----BEGIN AGE ENCRYPTED FILE-----\n", true),
        ] {
            std::fs::write(&path, contents).unwrap();
            let result = check(&path);
            assert_eq!(result.is_ok(), supplies_a_key, "{contents:?}: {result:?}");
            if let Err(message) = result {
                assert!(message.contains("holds no valid key"), "{message}");
                assert!(message.contains(&path.display().to_string()), "{message}");
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn a_vault_key_stands_in_for_the_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sopsy-keychain.txt"), "age1qada\n").unwrap();
        assert_eq!(check(&dir.path().join("missing.txt")), Ok(()));
        let directory = dir.path().join("directory");
        std::fs::create_dir(&directory).unwrap();
        assert_eq!(check(&directory), Ok(()));
        std::fs::remove_file(dir.path().join("sopsy-keychain.txt")).unwrap();
        assert!(check(&directory).unwrap_err().contains("is a directory"));
    }

    /// Opening it would wait for a writer, and reading it would empty it.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_pipe_is_left_to_sops() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        assert_eq!(check(&pipe), Ok(()));
    }

    #[test]
    #[serial_test::serial]
    fn a_literal_key_or_an_empty_name_turns_the_check_off() {
        let dir = tempfile::tempdir().unwrap();
        let missing =
            EnvGuard::with_user_files_in(dir.path()).set(SOPS_AGE_KEY_ENV, "a key of the user's");
        assert!(ensure_named_keys().is_ok());
        let _env = missing.remove(SOPS_AGE_KEY_ENV).set(KEYS_FILE_ENV, "");
        assert!(ensure_named_keys().is_ok());
    }
}
