//! No test may reach a real hardware key or vault: `sops` starts the plugin of
//! every identity in the keys file, and `age-plugin-se` can then raise a Touch
//! ID prompt on the developer's Mac.
//!
//! Nothing here runs a tool before it is known to be the refusal, so the tests
//! are safe also when they fail. `src/hardware_guard.rs` covers the unit tests.

#![cfg(unix)]

mod support;

use std::path::Path;

use assert_cmd::Command;
use serial_test::serial;
use support::cwd_env::CwdEnvGuard;
use support::private_home::{HARDWARE_TOOLS, refusing_tools};

fn environment_of(command: &Command, name: &str) -> String {
    command
        .get_envs()
        .find(|(known, _)| *known == name)
        .and_then(|(_, value)| value)
        .unwrap_or_else(|| panic!("{name} is inherited"))
        .to_string_lossy()
        .into_owned()
}

fn assert_refusals_come_first(path: &str) {
    let first = path.split(':').next().unwrap();
    assert_eq!(Path::new(first), refusing_tools(), "{path}");
}

#[test]
fn every_hardware_tool_has_a_refusal() {
    for tool in HARDWARE_TOOLS {
        Command::new(refusing_tools().join(tool))
            .arg("--version")
            .assert()
            .code(97)
            .stderr(predicates::str::contains(format!(
                "REFUSED: a test tried to run a real {tool} (--version)"
            )));
    }
}

#[test]
fn a_spawned_sopsy_finds_the_refusals_first() {
    let command = support::sopsy();
    assert_refusals_come_first(&environment_of(&command, "PATH"));
    let keychain = environment_of(&command, "SOPSY_KEYCHAIN_BIN");
    assert_eq!(Path::new(&keychain), refusing_tools().join("security"));
}

#[test]
#[serial]
fn sopsy_in_the_test_process_finds_the_refusals_first() {
    let _guard = CwdEnvGuard::new();
    assert_refusals_come_first(&std::env::var("PATH").unwrap());
}

/// The call that made this guard necessary: the real `sops`, a keys file with a
/// Secure Enclave handle, and no fake.
#[test]
fn a_plugin_started_by_sops_is_the_refusal() {
    let dir = support::encrypted_dotenv("NAME=value\n");
    let handle = "AGE-PLUGIN-SE-1VESKKEFS3385X7";
    std::fs::write(dir.path().join("key.txt"), format!("{handle}\n")).unwrap();
    let log = dir.path().join("refused.log");
    let mut command = support::sopsy_in(dir.path());
    assert_refusals_come_first(&environment_of(&command, "PATH"));
    command
        .env("SOPSY_TEST_REFUSED_LOG", &log)
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .failure();
    assert_eq!(
        std::fs::read_to_string(&log).unwrap_or_default(),
        "age-plugin-se --age-plugin=identity-v1\n"
    );
}

/// A test that extended the inherited `PATH` would lose the refusals.
#[test]
fn every_test_builds_its_path_from_the_guarded_one() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    // Spelled in pieces, so that this file does not match itself.
    let needles = [
        ["var(\"", "PATH\")"].concat(),
        ["var_os(\"", "PATH\")"].concat(),
    ];
    for entry in std::fs::read_dir(tests).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "rs")
            || path.ends_with("hardware_guard.rs")
        {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        assert!(
            !needles.iter().any(|needle| source.contains(needle)),
            "{} reads the inherited PATH; use private_home::search_path()",
            path.display()
        );
    }
}
