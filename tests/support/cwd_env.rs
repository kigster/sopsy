//! A guard for the process's working directory and environment.

use std::env;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::thread;

/// Changes the working directory and environment variables of the test process
/// and puts both back when dropped, so a panicking test cannot strand the next.
///
/// Each original value is recorded before it is changed, so a panic halfway
/// through setup restores what had changed by then. Guards may nest.
///
/// Rules for the caller:
///
/// - The test is `#[serial]`: the working directory and environment belong to
///   the whole process.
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
    pub fn new() -> Self {
        Self {
            original_cwd: env::current_dir().expect("the working directory should exist"),
            original_vars: Vec::new(),
        }
    }

    pub fn set_current_dir(&mut self, dir: impl AsRef<Path>) {
        env::set_current_dir(dir).unwrap();
    }

    pub fn set_var(&mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) {
        self.record(name.as_ref());
        // SAFETY: every test that uses the guard is `#[serial]`.
        unsafe { env::set_var(name, value) };
    }

    pub fn remove_var(&mut self, name: impl AsRef<OsStr>) {
        self.record(name.as_ref());
        // SAFETY: see `set_var`.
        unsafe { env::remove_var(name) };
    }

    /// Remember the value of `name`, unless an earlier change already did.
    fn record(&mut self, name: &OsStr) {
        if !self.original_vars.iter().any(|(known, _)| known == name) {
            self.original_vars.push((name.into(), env::var_os(name)));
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
        if !thread::panicking() {
            restored.expect("the original working directory should still exist");
            assert!(
                !cwd_was_deleted,
                "the working directory was deleted before the guard restored it: \
                 declare the CwdEnvGuard after the TempDir"
            );
        }
    }
}
