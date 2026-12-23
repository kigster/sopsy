//! Keeps debug and test builds away from the developer's own package managers
//! and 1Password account.
//!
//! sopsy upgrades outdated tools with Homebrew or Cargo. A test that runs it
//! with `--yes` and forgets a fake would change the machine it runs on, so only
//! a release build looks `brew`, `cargo` and `op` up on `PATH`. Any other build runs
//! just the binary its `SOPSY_*_BIN` override names.

use std::ffi::OsString;

/// The installer to run: the binary `override_env` names, else `name` from
/// `PATH` in a release build, and a path that cannot exist in any other.
pub(crate) fn installer_binary(override_env: &str, name: &str) -> OsString {
    std::env::var_os(override_env).unwrap_or_else(|| default_binary(name))
}

#[cfg(not(any(test, debug_assertions)))]
fn default_binary(name: &str) -> OsString {
    OsString::from(name)
}

#[cfg(any(test, debug_assertions))]
fn default_binary(name: &str) -> OsString {
    OsString::from(format!("/nonexistent/sopsy-debug-build-never-runs-{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;

    #[test]
    #[serial_test::serial]
    fn a_test_build_runs_only_an_explicit_installer() {
        const NAME: &str = "SOPSY_BREW_BIN";
        let _env = EnvGuard::new().remove(NAME);
        let default = installer_binary(NAME, "brew");
        assert!(which::which(&default).is_err(), "{default:?}");
        let _fake = EnvGuard::new().set(NAME, "/bin/echo");
        assert_eq!(installer_binary(NAME, "brew"), "/bin/echo");
    }
}
