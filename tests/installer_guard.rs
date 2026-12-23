//! No test may reach a real `brew` or `cargo`: sopsy upgrades tools with them,
//! so a forgotten fake would change the machine the tests run on.
//!
//! The stand-ins here take the place of the real installers on `PATH`, log
//! every call and claim to own outdated tools, which is all sopsy needs to
//! upgrade them under `--yes`.

#![cfg(unix)]

mod support;

use std::path::Path;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;
use support::private_home::{INSTALLER_VARIABLES, refusing_installer};

/// A machine whose sops is Homebrew's and whose YubiKey plugin is Cargo's, both
/// too old. `brew` and `cargo` on `PATH` log to `calls.log`.
fn machine_with_old_tools() -> TempDir {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::create_dir_all(root.join("cargo/bin")).unwrap();
    support::write_executable(root.join("bin/sops"), "#!/bin/sh\necho 'sops 3.11.0'\n");
    support::write_executable(
        root.join("cargo/bin/age-plugin-yubikey"),
        "#!/bin/sh\necho 'age-plugin-yubikey 0.5.1'\n",
    );
    let log = root.join("calls.log").display().to_string();
    support::write_executable(
        root.join("bin/brew"),
        format!(
            "#!/bin/sh\necho \"brew $*\" >> '{log}'\n\
             case \"$1\" in\nlist) echo 'sops 3.11.0';;\n--prefix) echo '{}';;\nesac\n",
            root.join("bin").display()
        ),
    );
    support::write_executable(
        root.join("bin/cargo"),
        format!(
            "#!/bin/sh\necho \"cargo $*\" >> '{log}'\n\
             printf 'age-plugin-yubikey v0.5.1:\\n    age-plugin-yubikey\\n'\n"
        ),
    );
    dir
}

/// `sopsy --yes` on that machine, with no installer override at all.
fn sopsy_without_fakes(root: &Path) -> Command {
    let mut command = support::sopsy();
    command
        .current_dir(root)
        .env(
            "PATH",
            format!(
                "{0}/cargo/bin:{0}/bin:/usr/bin:/bin",
                root.to_string_lossy()
            ),
        )
        .env("HOME", root)
        .env("CARGO_HOME", root.join("cargo"))
        .env("SOPSY_KEYS_FILE", root.join("keys.txt"))
        .env_remove("CARGO_INSTALL_ROOT")
        .env_remove("SOPSY_BREW_BIN")
        .env_remove("SOPSY_CARGO_BIN")
        .env_remove("SOPSY_SOPS_BIN")
        .env_remove("SOPSY_AGE_KEYGEN_BIN")
        .env_remove("SOPSY_AGE_PLUGIN_YUBIKEY_BIN")
        .arg("--yes");
    command
}

/// The debug build under test ignores installers on `PATH`, whoever starts it.
#[cfg(debug_assertions)]
#[test]
fn sopsy_without_fakes_never_reaches_an_installer_on_path() {
    let machine = machine_with_old_tools();
    for arguments in [&["deps"][..], &["deps", "--dry-run"], &["types"]] {
        // `deps` fails here (tools are missing and there is no Homebrew).
        let _ = sopsy_without_fakes(machine.path()).args(arguments).output();
        let calls = std::fs::read_to_string(machine.path().join("calls.log")).unwrap_or_default();
        assert_eq!(calls, "", "sopsy {arguments:?} ran an installer");
    }
}

/// Every test starts sopsy through this helper (see `tests/private_home.rs`), so
/// the guard also holds when a test binary is run without Cargo.
#[test]
fn a_spawned_sopsy_gets_the_refusal_for_both_installers() {
    let command = support::sopsy();
    for name in INSTALLER_VARIABLES {
        let (_, value) = command
            .get_envs()
            .find(|(known, _)| *known == name)
            .unwrap_or_else(|| panic!("{name} is inherited"));
        assert_eq!(value, Some(refusing_installer().as_os_str()), "{name}");
    }
}

/// Under `cargo test`, whatever the profile, both overrides name a stand-in that
/// refuses loudly.
#[test]
fn cargo_test_points_both_installers_at_the_refusal() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    Command::new(refusing_installer())
        .args(["install", "something"])
        .assert()
        .code(97)
        .stderr(predicate::str::contains("REFUSED"));

    let config = std::fs::read_to_string(root.join(".cargo/config.toml")).unwrap();
    for name in INSTALLER_VARIABLES {
        assert!(
            config.contains(&format!(
                "{name} = {{ value = \"tests/support/refuse-installer.sh\", relative = true }}"
            )),
            "{name} is not guarded in .cargo/config.toml"
        );
    }
}
