//! A home directory that belongs to the tests, so that no test reads or writes
//! the developer's own keys, whatever it forgets to override.

use std::path::PathBuf;

use assert_cmd::Command;

/// Variables that would point sopsy or sops at the developer's keys.
pub const KEY_VARIABLES: [&str; 5] = [
    "SOPSY_KEYS_FILE",
    "SOPS_AGE_KEY_FILE",
    "SOPS_AGE_KEY",
    "SOPS_AGE_KEY_CMD",
    "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
];

/// The home directory of this test process, in Cargo's target directory.
pub fn path() -> PathBuf {
    let home =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("home-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    home
}

/// The variables that move every per-user file into [`path`].
pub fn variables() -> [(&'static str, PathBuf); 2] {
    let home = path();
    [("XDG_CONFIG_HOME", home.join(".config")), ("HOME", home)]
}

/// The compiled `sopsy` with a home of its own and none of the developer's key
/// settings. Every test starts sopsy through this.
///
/// It leaves `SOPSY_KEYS_FILE` unset rather than pointing it into that home:
/// it would win over the `SOPS_AGE_KEY_FILE` many tests set, and without it the
/// keys file is in the private home anyway.
pub fn sopsy() -> Command {
    let mut command = Command::new(binary());
    command.envs(variables());
    for name in KEY_VARIABLES {
        command.env_remove(name);
    }
    command
}

/// The compiled `sopsy`, for a test that starts it through another program and
/// passes [`variables`] itself.
pub fn binary() -> PathBuf {
    assert_cmd::cargo::cargo_bin("sopsy")
}
