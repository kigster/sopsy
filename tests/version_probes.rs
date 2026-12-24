//! Asking a tool for its version never hangs sopsy, neither on an online check
//! nor on a tool that does not answer. Everything runs on a [`Machine`] of
//! fakes.

#![cfg(unix)]

mod support;

use std::path::Path;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;
use support::machine::Machine;

/// Longer than any test here may take.
const FOR_EVER: &str = "600";
const PATIENCE: Duration = Duration::from_secs(90);

/// Make `sops --version` hang when the shell test `condition` holds.
fn sops_hangs_when(machine: &Machine, condition: &str) {
    hangs_when(
        &machine.path("homebrew/opt/sops/bin/sops"),
        "--version",
        condition,
    );
}

/// Make `tool` hang on `argument` when the shell test `condition` holds.
fn hangs_when(tool: &Path, argument: &str, condition: &str) {
    let answers = tool.with_file_name("answers");
    std::fs::rename(tool, &answers).unwrap();
    support::write_executable(
        tool,
        format!(
            "#!/bin/sh\n[ \"$1\" = {argument} ] && {condition} && exec sleep {FOR_EVER}\n\
             exec '{}' \"$@\"\n",
            answers.display()
        ),
    );
}

/// A shell test that holds the first time only: a slow first start.
fn first_time(machine: &Machine) -> String {
    let started = machine.path("started");
    format!("[ ! -f '{0}' ] && : > '{0}'", started.display())
}

/// sopsy, waiting 3 seconds for a tool instead of 10.
fn impatient(machine: &Machine, arguments: &[&str]) -> Command {
    let mut command = machine.command(arguments);
    command
        .env("SOPSY_TOOL_ANSWER_SECONDS", "3")
        .timeout(PATIENCE);
    command
}

/// Check every case at the same time. Each waits seconds for a silent tool and
/// has a [`Machine`] of its own.
fn at_once<Case: Sync>(cases: &[Case], check: impl Fn(&Case) + Sync) {
    std::thread::scope(|scope| {
        let check = &check;
        for case in cases {
            scope.spawn(move || check(case));
        }
    });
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
        machine.owns_a_key();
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

const NEW_KEYCHAIN_KEY: [&str; 4] = ["recipient", "keygen", "--store", "keychain"];
const NEW_YUBIKEY_KEY: [&str; 4] = ["recipient", "keygen", "--store", "yubikey"];

#[test]
fn a_silent_sops_stops_a_new_key_instead_of_making_it_classic() {
    at_once(&[&[][..], &["--pq"]], |flags| {
        let machine = Machine::new();
        sops_hangs_when(&machine, "true");
        impatient(&machine, &[&NEW_KEYCHAIN_KEY[..], flags].concat())
            .assert()
            .failure()
            .stderr(contains("sopsy asks again before it makes a key"))
            .stderr(contains(
                "`sops --version` did not answer within 3 seconds, twice. No key was made; \
                 try again, or pass --no-pq for a classic key",
            ))
            .stderr(contains("upgrade it").not());
        assert!(!machine.log("age-keygen").contains("-pq"), "{flags:?}");
    });
}

#[test]
fn a_silent_sops_does_not_stop_a_classic_key() {
    // Any sops reads a classic key.
    let machine = Machine::new();
    sops_hangs_when(&machine, "true");
    impatient(&machine, &[&NEW_KEYCHAIN_KEY[..], &["--no-pq"]].concat())
        .assert()
        .success()
        .stdout(contains("age1classic"));
}

/// Run `arguments` with a sops that answers `answers` times and then never
/// again. Returns whether a key was made; it must not be a classic one.
fn makes_a_key_with_a_sops_that_answers(answers: usize, arguments: &[&str]) -> bool {
    let machine = Machine::new();
    // For the commands that add a recipient to a repository.
    machine.repository_lists("age1qmine");
    machine.owns_a_key();
    std::fs::write(
        machine.path("repo/.sopsy.yml"),
        "recipients:\n- name: me\n  public_key: age1qmine\n  state: active\n",
    )
    .unwrap();
    let asked = machine.path("asked");
    sops_hangs_when(
        &machine,
        &format!(
            "echo >> '{0}' && [ $(wc -l < '{0}') -gt {answers} ]",
            asked.display()
        ),
    );
    let output = impatient(&machine, arguments)
        .env("SOPSY_ASSUME_YES", "1")
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() || errors.contains("No key was made; try again"),
        "{arguments:?}, {answers}: {errors}"
    );
    assert!(
        !machine.log("age-keygen").contains("-pq=false"),
        "{arguments:?}, {answers}"
    );
    output.status.success()
}

/// The version is read several times, and any of them may be the slow one.
#[test]
fn a_sops_that_falls_silent_later_never_gives_a_classic_key() {
    let commands: [&[&str]; 3] = [
        &NEW_KEYCHAIN_KEY,
        &["recipient", "ci", "--pipe-to", "cat > ../stored"],
        &["recipient", "break-glass", "-o", "bg"],
    ];
    at_once(&commands, |arguments| {
        let results: Vec<bool> = std::thread::scope(|scope| {
            let runs: Vec<_> = (1..=6)
                .map(|answers| {
                    scope.spawn(move || makes_a_key_with_a_sops_that_answers(answers, arguments))
                })
                .collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        // It is asked fewer than six times, so every one of them was tried.
        assert_eq!(
            (results[0], results[5]),
            (false, true),
            "{arguments:?}: {results:?}"
        );
    });
}

#[test]
fn a_slow_first_start_of_sops_does_not_weaken_a_key() {
    let machine = Machine::new();
    sops_hangs_when(&machine, &first_time(&machine));
    impatient(&machine, &NEW_KEYCHAIN_KEY)
        .assert()
        .success()
        .stdout(contains("age1pq1hybrid"));

    // An old sops that starts slowly is explained as any other old one.
    let machine = Machine::new();
    machine.homebrew("sops", "sops", "3.11.0");
    sops_hangs_when(&machine, &first_time(&machine));
    impatient(&machine, &NEW_KEYCHAIN_KEY)
        .assert()
        .success()
        .stderr(contains("new keys are classic X25519, not post-quantum"))
        .stderr(contains("sops 3.11.0"))
        .stdout(contains("age1classic"));
}

#[test]
fn a_silent_yubikey_plugin_is_asked_again_before_a_key_is_made() {
    let plugin = "homebrew/opt/age-plugin-yubikey/bin/age-plugin-yubikey";
    at_once(&[&[][..], &["--pq"]], |flags| {
        let machine = Machine::new();
        hangs_when(&machine.path(plugin), "--version", "true");
        impatient(&machine, &[&NEW_YUBIKEY_KEY[..], flags].concat())
            .assert()
            .failure()
            .stderr(contains(
                "`age-plugin-yubikey --version` did not answer within 3 seconds, twice. \
                 No key was made; try again",
            ));
        assert!(!machine.log("age-plugin-yubikey").contains("--generate"));
    });
}

#[test]
fn the_helper_is_still_checked_once_a_yubikey_plugin_answers() {
    let plugin = "homebrew/opt/age-plugin-yubikey/bin/age-plugin-yubikey";
    // Once it answers, the helper its keys need is still checked.
    let machine = Machine::new();
    machine.without_helpers();
    hangs_when(&machine.path(plugin), "--version", &first_time(&machine));
    impatient(&machine, &NEW_YUBIKEY_KEY)
        .assert()
        .success()
        .stderr(contains("This machine cannot encrypt to the key"))
        .stdout(contains("age1tagpq1qnew"));
}

const NEW_ENCLAVE_KEY: [&str; 4] = ["recipient", "keygen", "--store", "enclave"];
const ENCLAVE_PLUGIN: &str = "homebrew/opt/age-plugin-se/bin/age-plugin-se";

#[test]
fn a_silent_enclave_plugin_is_asked_again_before_a_key_is_made() {
    let cases = [&[][..], &["--pq"], &["--", "--recipient-type=tag"]];
    at_once(&cases, |flags| {
        let machine = Machine::new();
        machine.enclave("0.3.0");
        hangs_when(&machine.path(ENCLAVE_PLUGIN), "--version", "true");
        impatient(&machine, &[&NEW_ENCLAVE_KEY[..], flags].concat())
            .assert()
            .failure()
            .stderr(contains(
                "`age-plugin-se --version` did not answer within 3 seconds, twice. \
                 No key was made; try again, or pass --no-pq for a classic key",
            ));
        assert!(!machine.log("age-plugin-se").contains("keygen"));
    });
}

#[test]
fn a_slow_or_silent_enclave_plugin_does_not_stop_every_key() {
    // A slow first start does not weaken the key.
    let machine = Machine::new();
    machine.enclave("0.3.0");
    hangs_when(
        &machine.path(ENCLAVE_PLUGIN),
        "--version",
        &first_time(&machine),
    );
    impatient(&machine, &NEW_ENCLAVE_KEY)
        .assert()
        .success()
        .stdout(contains("age1tagpq1qnew"));
    // An `age1se1…` key does not depend on the version.
    let machine = Machine::new();
    machine.enclave("0.3.0");
    hangs_when(&machine.path(ENCLAVE_PLUGIN), "--version", "true");
    impatient(&machine, &[&NEW_ENCLAVE_KEY[..], &["--no-pq"]].concat())
        .assert()
        .success()
        .stdout(contains("age1se1qnew"));
}

const WAITING: &str = "waiting for `sops --version`";

#[test]
fn decrypt_prints_only_the_secrets_while_it_waits() {
    let machine = Machine::new();
    machine.repository_lists("age1qmine");
    machine.owns_a_key();
    sops_hangs_when(&machine, "true");
    impatient(&machine, &["decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout("A=1\n")
        .stderr(contains(WAITING).not());
}

/// stdout is a file and stderr a terminal, as in `sopsy decrypt x > file`.
#[test]
fn a_terminal_is_told_what_sopsy_waits_for() {
    let machine = Machine::new();
    machine.repository_lists("age1qmine");
    machine.owns_a_key();
    sops_hangs_when(&machine, "true");
    let sopsy = impatient(&machine, &[]);
    let line = format!(
        "'{}' decrypt .env.encrypted > ../stdout",
        support::private_home::binary().display()
    );
    let mut on_a_terminal = std::process::Command::new("script");
    if cfg!(target_os = "linux") {
        on_a_terminal.args(["-qec", &line, "/dev/null"]);
    } else {
        on_a_terminal.args(["-q", "/dev/null", "sh", "-c", &line]);
    }
    let output = on_a_terminal
        .envs(
            sopsy
                .get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        )
        .current_dir(machine.path("repo"))
        .stdin(std::process::Stdio::null())
        .output()
        .expect("script(1) should be installed");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert_eq!(shown.matches(WAITING).count(), 1, "{shown}");
    let decrypted = std::fs::read_to_string(machine.path("stdout")).unwrap();
    assert_eq!(decrypted, "A=1\n");
}
