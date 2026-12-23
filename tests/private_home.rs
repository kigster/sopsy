//! No test may reach the developer's own keys: one fake key saved in a real
//! keys file makes `sops` drop every identity in it.
//!
//! `src/real_home_guard.rs` covers the unit tests, and refuses writes from any
//! debug build.

mod support;

use std::path::Path;

use support::cwd_env::CwdEnvGuard;
use support::private_home::{self, KEY_VARIABLES};

fn is_private(path: &Path) -> bool {
    path.starts_with(env!("CARGO_TARGET_TMPDIR"))
}

/// Without any override, a spawned sopsy keeps its keys in the private home.
#[test]
fn a_spawned_sopsy_has_a_private_home() {
    let command = support::sopsy();
    let value = |name: &str| {
        command
            .get_envs()
            .find(|(known, _)| *known == name)
            .unwrap_or_else(|| panic!("{name} is inherited"))
            .1
    };
    for name in ["HOME", "XDG_CONFIG_HOME"] {
        assert!(is_private(Path::new(value(name).unwrap())), "{name}");
    }
    for name in KEY_VARIABLES {
        assert_eq!(value(name), None, "{name} is not removed");
    }
}

#[test]
#[serial_test::serial]
fn sopsy_in_the_test_process_has_a_private_home() {
    let _guard = CwdEnvGuard::new();
    assert!(is_private(&sopsy::keystore::keys_file()));
}

/// The rule that makes the first test cover them all: only the shared helper
/// knows where the binary is.
#[test]
fn every_test_starts_sopsy_through_the_helper() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    // Spelled in pieces, so that this file does not match itself.
    let needles = [["cargo", "bin("].join("_"), ["CARGO_BIN", "EXE"].join("_")];
    for entry in std::fs::read_dir(tests).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|extension| extension == "rs") {
            let source = std::fs::read_to_string(&path).unwrap();
            assert!(
                !needles.iter().any(|needle| source.contains(needle)),
                "{} starts sopsy itself; use support::sopsy()",
                path.display()
            );
        }
    }
    assert!(is_private(&private_home::path()));
}

#[cfg(unix)]
#[test]
fn the_homes_of_finished_processes_are_removed() {
    let homes = assert_fs::TempDir::new().unwrap();
    let mut finished = std::process::Command::new("true").spawn().unwrap();
    finished.wait().unwrap();
    let home_of = |process: u32| homes.path().join(format!("home-{process}"));
    let (old, own) = (home_of(finished.id()), home_of(std::process::id()));
    let other = homes.path().join("home-made");
    for directory in [&old, &own, &other] {
        std::fs::create_dir(directory).unwrap();
        std::fs::write(directory.join("keys.txt"), "").unwrap();
    }
    private_home::remove_finished(homes.path());
    assert!(!old.exists());
    assert!(own.exists() && other.exists());
}
