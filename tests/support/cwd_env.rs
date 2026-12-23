//! A guard for the process's working directory and environment.

// The one place under `tests/` that may change them; see `clippy.toml`.
#![allow(clippy::disallowed_methods)]

use std::env;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::thread;

use super::private_home::{self, KEY_VARIABLES};

/// Changes the working directory and environment variables of the test process
/// and puts both back when dropped, so a panicking test cannot strand the next.
///
/// Each change is recorded as it is made, so a panic halfway through setup
/// restores what had changed by then. Guards may nest.
///
/// Rules for the caller:
///
/// - Every test in the file that reads or changes the working directory or
///   environment is `#[serial]`, not only those that use the guard: both belong
///   to the whole process, and `#[serial]` excludes only other `#[serial]` tests.
/// - Declare the guard *after* the `TempDir` it enters. Locals drop in reverse
///   order, so the working directory is restored before the directory is
///   deleted. The guard fails the test when the order is wrong.
/// - To restore before the end of the test, `drop` the guard.
#[must_use = "the working directory and environment are restored when the guard drops"]
pub struct CwdEnvGuard {
    original_cwd: PathBuf,
    /// The value each changed variable had, `None` when it was unset.
    original_vars: Vec<(OsString, Option<OsString>)>,
}

impl CwdEnvGuard {
    #[track_caller]
    pub fn new() -> Self {
        assert!(
            serial_test::is_locked_serially(None),
            "a test that changes the environment or working directory must be #[serial]"
        );
        let mut guard = Self {
            original_cwd: env::current_dir().expect("the working directory should exist"),
            original_vars: Vec::new(),
        };
        // sopsy runs in this process here, so it must not see the developer's
        // own keys either.
        for name in KEY_VARIABLES {
            guard.remove_var(name);
        }
        for (name, value) in private_home::variables() {
            guard.set_var(name, value);
        }
        guard
    }

    #[track_caller]
    pub fn set_current_dir(&mut self, dir: impl AsRef<Path>) {
        let dir = dir.as_ref();
        if let Err(error) = env::set_current_dir(dir) {
            panic!("cannot enter {}: {error:?}", dir.display());
        }
    }

    pub fn set_var(&mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) {
        let name = name.as_ref();
        let original = env::var_os(name);
        // SAFETY: every test in the file that reads or changes the environment
        // is `#[serial]`, so no other thread uses it now.
        unsafe { env::set_var(name, value) };
        self.record(name, original);
    }

    pub fn remove_var(&mut self, name: impl AsRef<OsStr>) {
        let name = name.as_ref();
        let original = env::var_os(name);
        // SAFETY: see `set_var`.
        unsafe { env::remove_var(name) };
        self.record(name, original);
    }

    /// Remember that `name` was `original`, unless an earlier change already
    /// did. Called once the change succeeded: `std` panics on an invalid name,
    /// and restoring that name in `drop` would panic again and abort.
    fn record(&mut self, name: &OsStr, original: Option<OsString>) {
        if !self.original_vars.iter().any(|(known, _)| known == name) {
            self.original_vars.push((name.into(), original));
        }
    }
}

impl Drop for CwdEnvGuard {
    fn drop(&mut self) {
        for (name, original) in &self.original_vars {
            // SAFETY: see `set_var`.
            unsafe {
                match original {
                    Some(value) => env::set_var(name, value),
                    None => env::remove_var(name),
                }
            }
        }
        let cwd_was_deleted = env::current_dir().is_err();
        let restored = env::set_current_dir(&self.original_cwd);
        // A second panic while unwinding would abort the whole test binary.
        if thread::panicking() {
            if let Err(error) = restored {
                eprintln!(
                    "CwdEnvGuard cannot restore the working directory {}: {error}",
                    self.original_cwd.display()
                );
            }
        } else {
            restored.expect("the original working directory should still exist");
            assert!(
                !cwd_was_deleted,
                "the working directory was deleted before the guard restored it: \
                 declare the CwdEnvGuard after the TempDir"
            );
        }
    }
}
