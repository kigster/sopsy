//! A home directory that belongs to the tests, so that no test reads or writes
//! the developer's own keys, whatever it forgets to override. Nor can one reach
//! the developer's own package managers, hardware keys or vaults.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use assert_cmd::Command;

/// Variables that would point sopsy or sops at the developer's keys, or at
/// sopsy's own files. The latter wins over [`variables`].
pub const KEY_VARIABLES: [&str; 7] = [
    "SOPSY_WITHHELD_KEYS_FILE",
    "SOPSY_CONFIG_DIR",
    "SOPSY_KEYS_FILE",
    "SOPS_AGE_KEY_FILE",
    "SOPS_AGE_KEY",
    "SOPS_AGE_KEY_CMD",
    "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
];

/// The home directory of this test process, in Cargo's target directory. It
/// starts empty.
pub fn path() -> PathBuf {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let homes = Path::new(env!("CARGO_TARGET_TMPDIR"));
        remove_finished(homes);
        let home = homes.join(format!("{PREFIX}{}", std::process::id()));
        // A process with the same id may have left one.
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        home
    })
    .clone()
}

const PREFIX: &str = "home-";

/// Remove the homes of test processes that have ended: a static is never
/// dropped, so none removes its own. Another process may be doing the same.
pub fn remove_finished(homes: &Path) {
    for entry in std::fs::read_dir(homes).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let process = name
            .to_str()
            .and_then(|name| name.strip_prefix(PREFIX))
            .and_then(|process| process.parse().ok());
        if process.is_some_and(has_ended) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(unix)]
fn has_ended(process: i32) -> bool {
    // SAFETY: signal 0 only asks whether the process exists.
    process > 0
        && unsafe { libc::kill(process, 0) } == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(not(unix))]
fn has_ended(_process: i32) -> bool {
    false
}

/// The overrides that name the package managers sopsy upgrades tools with.
pub const INSTALLER_VARIABLES: [&str; 2] = ["SOPSY_BREW_BIN", "SOPSY_CARGO_BIN"];

/// A stand-in for both that refuses and says so.
pub fn refusing_installer() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/refuse-installer.sh")
}

/// No 1Password: an `op` that refuses, and no program running.
const NO_ONE_PASSWORD: [(&str, &str); 2] = [
    ("SOPSY_OP_BIN", "refuse-op.sh"),
    ("SOPSY_PROCESS_LIST_BIN", "no-programs.sh"),
];

/// The tools that reach a hardware key or a vault. A test may only fake them: a
/// real one could raise a Touch ID prompt.
pub const HARDWARE_TOOLS: [&str; 6] = [
    "age-plugin-se",
    "age-plugin-yubikey",
    "op",
    "secret-tool",
    "security",
    "ykman",
];

/// A directory with a stand-in for each of [`HARDWARE_TOOLS`] that refuses and
/// says so.
pub fn refusing_tools() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/refusing-tools")
}

/// The `PATH` of the tests: the refusals, then the developer's own. It covers
/// the plugins `sops` starts by itself too. A test that puts fakes first adds
/// this after them.
pub fn search_path() -> String {
    let inherited = std::env::var("PATH").unwrap_or_default();
    let refusals = refusing_tools().display().to_string();
    if inherited.split(':').next() == Some(&refusals) {
        return inherited;
    }
    format!("{refusals}:{inherited}")
}

/// The variables that move every per-user file into [`path`], and put the
/// refusals in the place of the hardware tools. The keychain has its own, since
/// macOS keeps `security` in `/usr/bin`, which many tests have on `PATH`.
pub fn variables() -> [(&'static str, PathBuf); 4] {
    let home = path();
    [
        ("XDG_CONFIG_HOME", home.join(".config")),
        ("HOME", home),
        ("PATH", search_path().into()),
        ("SOPSY_KEYCHAIN_BIN", refusing_tools().join("security")),
    ]
}

/// The compiled `sopsy` with a home of its own and none of the developer's key
/// settings, and no `brew`, `cargo` or hardware tool: a test that needs one sets
/// a fake. Every test starts sopsy through this.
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
    for name in INSTALLER_VARIABLES {
        command.env(name, refusing_installer());
    }
    for (name, stand_in) in NO_ONE_PASSWORD {
        let support = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support");
        command.env(name, support.join(stand_in));
    }
    command
}

/// The compiled `sopsy`, for a test that starts it through another program and
/// passes [`variables`] itself.
pub fn binary() -> PathBuf {
    assert_cmd::cargo::cargo_bin("sopsy")
}
