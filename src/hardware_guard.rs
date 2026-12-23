//! Keeps unit tests away from the tools that reach a hardware key or a vault.
//!
//! On a developer's machine they are real: a test that forgets a fake could
//! raise a Touch ID prompt or read the login keychain. A unit test therefore
//! gets a stand-in that refuses, unless the tool it finds is a fake in the temp
//! directory or one a `SOPSY_*_BIN` override names. Other builds are not
//! affected.
//!
//! `support::sopsy()` does the same for the integration tests.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

/// The tools a test may only fake.
#[cfg(test)]
pub(crate) const HARDWARE_TOOLS: [&str; 6] = [
    "age-plugin-se",
    "age-plugin-yubikey",
    "op",
    "secret-tool",
    "security",
    "ykman",
];

/// The tool to run: the binary `override_env` names, else `name` from `PATH`.
pub(crate) fn tool_binary(override_env: &str, name: &str) -> OsString {
    std::env::var_os(override_env).unwrap_or_else(|| default_binary(name))
}

/// Where the tool `name` is on `PATH`.
pub(crate) fn find_on_path(name: &str) -> Option<PathBuf> {
    guarded(name, which::which(name).ok()?)
}

/// Have the tools that `command` starts by itself found on a guarded `PATH`:
/// `sops` runs the plugin of every identity in the keys file.
#[cfg(not(test))]
pub(crate) fn protect(_command: &mut Command) {}

#[cfg(test)]
pub(crate) fn protect(command: &mut Command) {
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let directories = std::iter::once(refusing_tools()).chain(std::env::split_paths(&inherited));
    command.env("PATH", std::env::join_paths(directories).unwrap());
}

#[cfg(not(test))]
fn default_binary(name: &str) -> OsString {
    OsString::from(name)
}

/// A name `PATH` lacks stays as it is, so the tool is missing as usual.
#[cfg(test)]
fn default_binary(name: &str) -> OsString {
    find_on_path(name).map_or_else(|| name.into(), Into::into)
}

#[cfg(not(test))]
fn guarded(_name: &str, found: PathBuf) -> Option<PathBuf> {
    Some(found)
}

#[cfg(test)]
fn guarded(name: &str, found: PathBuf) -> Option<PathBuf> {
    let is_allowed =
        !HARDWARE_TOOLS.contains(&name) || crate::real_home_guard::is_in_temp_dir(&found);
    Some(if is_allowed {
        found
    } else {
        refusing_tools().join(name)
    })
}

#[cfg(test)]
fn refusing_tools() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/refusing-tools")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::{EnvGuard, write_sh_script};

    /// Never runs what it finds unless it is the stand-in.
    #[test]
    fn a_real_hardware_tool_is_replaced_by_the_refusal() {
        for name in HARDWARE_TOOLS {
            let found = guarded(name, format!("/usr/bin/{name}").into()).unwrap();
            assert_eq!(found, refusing_tools().join(name));
            let output = Command::new(found).arg("--version").output().unwrap();
            assert_eq!(output.status.code(), Some(97), "{name}");
        }
        let sops = PathBuf::from("/usr/bin/sops");
        assert_eq!(guarded("sops", sops.clone()), Some(sops), "stays allowed");
    }

    #[test]
    #[serial_test::serial]
    fn a_fake_or_an_override_is_used_and_a_missing_tool_stays_missing() {
        const OVERRIDE: &str = "SOPSY_YKMAN_BIN";
        let dir = tempfile::tempdir().unwrap();
        let fake = write_sh_script(dir.path(), "ykman", "exit 0");
        let _env = EnvGuard::new().set("PATH", dir.path()).remove(OVERRIDE);
        assert_eq!(find_on_path("ykman"), Some(fake.clone()));
        assert_eq!(tool_binary(OVERRIDE, "ykman"), fake);
        assert_eq!(find_on_path("age-plugin-se"), None);
        assert_eq!(tool_binary(OVERRIDE, "age-plugin-se"), "age-plugin-se");
        let _named = EnvGuard::new().set(OVERRIDE, "/custom/ykman");
        assert_eq!(tool_binary(OVERRIDE, "ykman"), "/custom/ykman");
    }

    #[test]
    #[serial_test::serial]
    fn sops_finds_the_refusals_first() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys.txt");
        let _env = crate::test_support::KeysFileEnv::set(crate::keystore::KEYS_FILE_ENV, &keys);
        let command = crate::sops::command().unwrap();
        let path = command
            .get_envs()
            .find_map(|(name, value)| (name == "PATH").then_some(value?))
            .expect("sops has a PATH of its own");
        assert_eq!(std::env::split_paths(path).next(), Some(refusing_tools()));
    }
}
