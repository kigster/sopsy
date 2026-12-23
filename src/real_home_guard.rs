//! Keeps tests and debug builds away from the developer's own per-user files:
//! the keys file, what sopsy keeps beside it, and sopsy's own settings.
//!
//! `sops` drops every identity in a keys file that has one malformed line, so
//! a test that saves a fake key there locks its developer out of their secrets.
//!
//! - A unit test may use such a file only in the temp directory, and panics
//!   otherwise. That holds for a path the developer exported too.
//! - A debug build, which the integration tests start, refuses to write where
//!   sopsy looks by default. It does write to a file named on purpose, with
//!   `SOPSY_KEYS_FILE` for instance.
//! - A release build is not affected.
//!
//! Pass every per-user path through [`assert_test_path`] where it is resolved,
//! and through [`refuse_write`] before it is written.
//!
//! The real home comes from the user database, so a test that changes `HOME`
//! cannot confuse the guard.

use std::path::Path;
#[cfg(any(test, debug_assertions))]
use std::path::{Component, PathBuf};

use crate::error::Result;

/// Panic in a unit test when `path` is not in the temp directory.
#[cfg(test)]
pub(crate) fn assert_test_path(path: &Path) {
    assert!(
        is_in_temp_dir(path) && !is_developers_own(path),
        "a unit test resolved a per-user file outside the temp directory ({}): point sopsy at a \
         file in a temp dir first, for a keys file with SOPSY_KEYS_FILE",
        path.display()
    );
}

/// Only unit tests panic.
#[cfg(not(test))]
pub(crate) fn assert_test_path(_path: &Path) {}

/// Fail in a debug build when `path` is one of the developer's own files. Call it
/// before every write there, and before making a key that would be saved there.
#[cfg(any(test, debug_assertions))]
pub(crate) fn refuse_write(path: &Path) -> Result<()> {
    if is_developers_own(path) {
        return Err(crate::error::Error::Validation(format!(
            "a debug build of sopsy refuses to write to {}: point \
             SOPSY_KEYS_FILE and SOPSY_CONFIG_DIR elsewhere, or use a release build",
            path.display()
        )));
    }
    Ok(())
}

/// A release build writes wherever the user's keys file is.
#[cfg(not(any(test, debug_assertions)))]
pub(crate) fn refuse_write(_path: &Path) -> Result<()> {
    Ok(())
}

/// Where sops and sopsy keep per-user files: below the home directory, and below
/// the configuration directory that `XDG_CONFIG_HOME` can move.
#[cfg(any(test, debug_assertions))]
const IN_HOME: [&str; 2] = [
    "Library/Application Support/sops/age",
    "Library/Application Support/sopsy",
];
#[cfg(any(test, debug_assertions))]
const IN_CONFIG: [&str; 2] = ["sops/age", "sopsy"];

#[cfg(any(test, debug_assertions))]
fn is_developers_own(path: &Path) -> bool {
    let Some(home) = real_home() else {
        return false;
    };
    let variable = |name| std::env::var_os(name).map(PathBuf::from);
    let config = developers_config(&home, variable("HOME"), variable("XDG_CONFIG_HOME"));
    is_below(path, &per_user_directories(&home, config.as_deref()))
}

/// The `XDG_CONFIG_HOME` of the developer whose home is `real_home`. A test that
/// sets its own also gives sopsy another `HOME`, or keeps it in the temp
/// directory; that one is `None`.
#[cfg(any(test, debug_assertions))]
fn developers_config(
    real_home: &Path,
    home: Option<PathBuf>,
    config: Option<PathBuf>,
) -> Option<PathBuf> {
    let is_inherited = home.is_none_or(|home| home == real_home);
    config.filter(|config| is_inherited && config.is_absolute() && !is_in_temp_dir(config))
}

#[cfg(any(test, debug_assertions))]
fn per_user_directories(home: &Path, config: Option<&Path>) -> Vec<PathBuf> {
    let default_config = home.join(".config");
    IN_HOME
        .iter()
        .map(|directory| home.join(directory))
        .chain(
            [Some(default_config.as_path()), config]
                .into_iter()
                .flatten()
                .flat_map(|config| IN_CONFIG.map(|directory| config.join(directory))),
        )
        .collect()
}

#[cfg(any(test, debug_assertions))]
fn is_below(path: &Path, directories: &[PathBuf]) -> bool {
    let real = real_path(path);
    directories.iter().any(|directory| {
        path.starts_with(directory)
            || real.as_deref().is_some_and(|real| {
                real_path(directory).is_some_and(|directory| real.starts_with(directory))
            })
    })
}

#[cfg(any(test, debug_assertions))]
pub(crate) fn is_in_temp_dir(path: &Path) -> bool {
    match (real_path(path), std::env::temp_dir().canonicalize()) {
        (Some(path), Ok(temp)) => path.starts_with(temp),
        _ => false,
    }
}

/// `path` with every symlink resolved, also when its last parts do not exist
/// yet. `None` when it cannot be told: a dangling link, or `..` after a missing
/// directory.
#[cfg(any(test, debug_assertions))]
fn real_path(path: &Path) -> Option<PathBuf> {
    let path = std::path::absolute(path).ok()?;
    let existing = path
        .ancestors()
        .find(|ancestor| ancestor.symlink_metadata().is_ok())?;
    let missing = path.strip_prefix(existing).ok()?;
    if missing
        .components()
        .any(|part| part == Component::ParentDir)
    {
        return None;
    }
    Some(existing.canonicalize().ok()?.join(missing))
}

/// The home directory the user database gives this user, whatever `HOME` says.
#[cfg(all(unix, any(test, debug_assertions)))]
fn real_home() -> Option<PathBuf> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0; 16 * 1024];
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call, `buffer` with its length.
    let status = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            entry.as_mut_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        )
    };
    if status != 0 || found.is_null() {
        return None;
    }
    // SAFETY: the call succeeded, so `found` points at `entry`, whose strings
    // are in `buffer`; both outlive this copy.
    let home = unsafe { CStr::from_ptr((*found).pw_dir) };
    Some(OsStr::from_bytes(home.to_bytes()).into())
}

#[cfg(all(not(unix), any(test, debug_assertions)))]
fn real_home() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(Into::into)
}

/// Where sopsy keeps the developer's own list files, for tests that check they
/// are refused.
#[cfg(test)]
pub(crate) fn developers_config_directory() -> PathBuf {
    real_home().unwrap().join(".config/sopsy")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_files() -> Vec<PathBuf> {
        per_user_directories(&real_home().unwrap(), None)
            .into_iter()
            .map(|directory| directory.join("keys.txt"))
            .collect()
    }

    fn assert_panics(path: &Path) {
        let panic = std::panic::catch_unwind(|| assert_test_path(path))
            .expect_err(&path.display().to_string());
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.contains("SOPSY_KEYS_FILE"), "{message}");
    }

    /// Not only the default places: an exported `SOPSY_KEYS_FILE` or
    /// `XDG_CONFIG_HOME` can put the developer's file anywhere.
    #[test]
    #[serial_test::serial]
    fn a_unit_test_panics_outside_the_temp_dir() {
        for file in real_files() {
            assert_panics(&file);
        }
        for file in [
            "/custom/keys.txt",
            "/custom/config/sops/age/keys.txt",
            "/custom/config/sopsy/projects.csv",
            "keys.txt",
        ] {
            assert_panics(Path::new(file));
        }
    }

    /// Checked by asking to prepare the directory, which writes nothing.
    #[test]
    fn a_debug_build_refuses_to_write_the_developers_files() {
        for file in real_files() {
            let index = file.with_file_name("sopsy-keychain.txt");
            for path in [file, index] {
                let err = crate::keystore::prepare_directory_of(&path).unwrap_err();
                assert!(err.to_string().contains("refuses to write"), "{err}");
            }
        }
    }

    #[test]
    fn a_debug_build_knows_a_moved_configuration_directory() {
        let real = Path::new("/home/ada");
        let config = |home: Option<&str>, config: &Path| {
            developers_config(real, home.map(PathBuf::from), Some(config.into()))
        };
        let moved = Path::new("/custom/config");
        assert_eq!(config(Some("/home/ada"), moved).as_deref(), Some(moved));
        assert_eq!(config(None, moved).as_deref(), Some(moved));
        // These are a test's own.
        assert_eq!(config(Some("/custom/home"), moved), None);
        assert_eq!(config(Some("/home/ada"), &std::env::temp_dir()), None);

        let directories = per_user_directories(real, Some(moved));
        for file in [
            "/custom/config/sops/age/keys.txt",
            "/custom/config/sopsy/projects.csv",
            "/home/ada/.config/sops/age/keys.txt",
        ] {
            assert!(is_below(Path::new(file), &directories), "{file}");
        }
        assert!(!is_below(Path::new("/custom/config/other"), &directories));
    }

    #[test]
    fn a_temp_dir_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        for directory in per_user_directories(dir.path(), None) {
            let file = directory.join("keys.txt");
            assert_test_path(&file);
            assert!(refuse_write(&file).is_ok());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_dots_do_not_lead_out_of_the_temp_dir() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/", &link).unwrap();
        assert_panics(&link.join("custom/keys.txt"));
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink("/custom/keys.txt", &dangling).unwrap();
        assert_panics(&dangling);
        assert_panics(&dir.path().join("missing/../../../../../../../../keys.txt"));
    }
}
