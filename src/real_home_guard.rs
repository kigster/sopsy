//! Keeps tests and debug builds away from the developer's own keys files.
//!
//! `sops` drops every identity in a keys file that has one malformed line, so
//! a test that saves a fake key there locks its developer out of their secrets.
//!
//! - A unit test that lets a path resolve to the real directory panics, so a
//!   missing override is found by the first run on any machine.
//! - A debug build, which the integration tests start, refuses to write there.
//! - A release build is not affected.
//!
//! The real home comes from the user database, so a test that changes `HOME`
//! cannot confuse the guard.

use std::path::Path;

use crate::error::Result;

/// Panic in a unit test when `path` is beside the developer's real keys file.
#[cfg(test)]
pub(crate) fn assert_not_real(path: &Path) {
    assert!(
        !is_beside_real_keys_file(path),
        "a unit test resolved the real keys directory ({}): set SOPSY_KEYS_FILE to a file in a \
         temp dir first",
        path.display()
    );
}

/// Only unit tests panic.
#[cfg(not(test))]
pub(crate) fn assert_not_real(_path: &Path) {}

/// Fail in a debug build when `path` is beside the developer's real keys file.
/// Call it before every write there.
#[cfg(any(test, debug_assertions))]
pub(crate) fn refuse_write(path: &Path) -> Result<()> {
    if is_beside_real_keys_file(path) {
        return Err(crate::error::Error::Validation(format!(
            "a debug build of sopsy refuses to write to {}: set SOPSY_KEYS_FILE to another file, \
             or use a release build",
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

/// Where `sops` keeps keys below a home directory, on macOS and elsewhere.
#[cfg(any(test, debug_assertions))]
const KEYS_DIRECTORIES: [&str; 2] = ["Library/Application Support/sops/age", ".config/sops/age"];

#[cfg(any(test, debug_assertions))]
fn is_beside_real_keys_file(path: &Path) -> bool {
    real_home().is_some_and(|home| {
        KEYS_DIRECTORIES
            .iter()
            .any(|directory| path.parent() == Some(&home.join(directory)))
    })
}

/// The home directory the user database gives this user, whatever `HOME` says.
#[cfg(all(unix, any(test, debug_assertions)))]
fn real_home() -> Option<std::path::PathBuf> {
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
fn real_home() -> Option<std::path::PathBuf> {
    std::env::var_os("USERPROFILE").map(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_files() -> [std::path::PathBuf; 2] {
        let home = real_home().unwrap();
        KEYS_DIRECTORIES.map(|directory| home.join(directory).join("keys.txt"))
    }

    #[test]
    fn a_unit_test_that_resolves_a_real_file_panics() {
        for file in real_files() {
            let panic = std::panic::catch_unwind(|| assert_not_real(&file)).unwrap_err();
            let message = panic.downcast_ref::<String>().unwrap();
            assert!(message.contains("set SOPSY_KEYS_FILE"), "{message}");
        }
    }

    /// Checked by asking to prepare the directory, which writes nothing.
    #[test]
    fn a_debug_build_refuses_to_write_beside_a_real_file() {
        for file in real_files() {
            let index = file.with_file_name("sopsy-keychain.txt");
            for path in [file, index] {
                let err = crate::keystore::prepare_directory_of(&path).unwrap_err();
                assert!(err.to_string().contains("refuses to write"), "{err}");
            }
        }
    }

    #[test]
    fn a_temp_dir_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        for directory in KEYS_DIRECTORIES {
            let file = dir.path().join(directory).join("keys.txt");
            assert_not_real(&file);
            assert!(refuse_write(&file).is_ok());
        }
    }
}
