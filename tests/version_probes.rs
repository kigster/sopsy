//! Asking a tool for its version never hangs sopsy, neither on an online check
//! nor on a tool that does not answer. Everything runs on a [`Machine`] of
//! fakes.

#![cfg(unix)]

mod support;

use std::time::{Duration, Instant};

use assert_cmd::Command;
use predicates::str::contains;
use support::machine::Machine;

/// Longer than any test here may take.
const FOR_EVER: &str = "600";
const PATIENCE: Duration = Duration::from_secs(90);

/// Make `sops --version` hang when the shell test `condition` holds.
fn sops_hangs_when(machine: &Machine, condition: &str) {
    let sops = machine.path("homebrew/opt/sops/bin/sops");
    let answers = sops.with_file_name("answers");
    std::fs::rename(&sops, &answers).unwrap();
    support::write_executable(
        &sops,
        format!(
            "#!/bin/sh\n[ \"$1\" = --version ] && {condition} && exec sleep {FOR_EVER}\n\
             exec '{}' \"$@\"\n",
            answers.display()
        ),
    );
}

/// sopsy, waiting 3 seconds for a tool instead of 10.
fn impatient(machine: &Machine, arguments: &[&str]) -> Command {
    let mut command = machine.command(arguments);
    command
        .env("SOPSY_TOOL_ANSWER_SECONDS", "3")
        .timeout(PATIENCE);
    command
}

/// As behind a proxy that never answers: sops asks GitHub for its latest release
/// unless the variable is set.
#[test]
fn no_command_starts_the_online_check_of_sops() {
    let init = [
        "init",
        "--skip-deps",
        "--no-emergency-keys",
        "--allow-stores=any",
        "--age-public-key=age1qmine",
    ];
    for arguments in [
        &["deps"][..],
        &["deps", "--upgrade"],
        &["doctor"],
        &["decrypt", ".env.encrypted"],
        &init,
    ] {
        let machine = Machine::new();
        sops_hangs_when(&machine, "[ \"$SOPS_DISABLE_VERSION_CHECK\" != 1 ]");
        if arguments != init {
            machine.repository_lists("age1qmine");
        }
        let started = Instant::now();
        machine
            .command(arguments)
            .arg("--yes")
            .env_remove("SOPS_DISABLE_VERSION_CHECK")
            .timeout(PATIENCE)
            .assert()
            .success();
        // Shorter than the time limit, so nothing ran into it.
        assert!(
            started.elapsed() < Duration::from_secs(9),
            "{arguments:?}: {:?}",
            started.elapsed()
        );
        if arguments == init {
            let config = std::fs::read_to_string(machine.path("repo/.sopsy.yml")).unwrap();
            assert!(config.contains("sops_version: 3.13.3"), "{config}");
        }
    }
}

#[test]
fn a_sops_that_never_answers_has_an_unreadable_version() {
    let machine = Machine::new();
    let asked = machine.path("asked");
    sops_hangs_when(&machine, &format!("echo >> '{}'", asked.display()));
    impatient(&machine, &["deps", "--yes"])
        .assert()
        .success()
        .stdout(contains("sops (version unknown) found at"))
        .stdout(contains("`sops --version` did not answer within 3 seconds"));
    // `deps` needs the version more than once, and waits only once.
    assert_eq!(std::fs::read_to_string(asked).unwrap(), "\n");
    assert!(machine.upgrades().is_empty(), "{:?}", machine.upgrades());
}

/// Cargo puts the new executable at the path of the old one, which never
/// answered.
#[test]
fn an_upgrade_of_a_silent_tool_tells_the_new_version() {
    let machine = Machine::new();
    let plugin = machine.cargo_plugin();
    let upgraded = machine.path("upgraded");
    std::fs::rename(&plugin, &upgraded).unwrap();
    support::write_executable(&plugin, format!("#!/bin/sh\nexec sleep {FOR_EVER}\n"));
    let cargo = machine.path("cargo-fake");
    let installs = machine.path("cargo-installs");
    std::fs::rename(&cargo, &installs).unwrap();
    support::write_executable(
        &cargo,
        format!(
            "#!/bin/sh\n[ \"$2\" = --list ] || mv '{}' '{}'\nexec '{}' \"$@\"\n",
            upgraded.display(),
            plugin.display(),
            installs.display()
        ),
    );
    impatient(&machine, &["deps", "--upgrade", "--yes"])
        .assert()
        .success()
        .stdout(contains(
            "upgraded age-plugin-yubikey: unknown version → 0.6.0",
        ));
    let manifest = std::fs::read_to_string(machine.path("config/sopsy/deps-manifest.csv")).unwrap();
    let row = manifest
        .lines()
        .find(|line| line.contains("age-plugin-yubikey"))
        .unwrap();
    assert!(row.contains(",0.6.0,"), "{row}");
}
