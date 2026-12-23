//! Integration tests for `sopsy deps --upgrade`, and for which package manager
//! installs a missing tool. Everything runs on a [`Machine`] of fakes.

#![cfg(unix)]

mod support;

use predicates::prelude::*;
use predicates::str::contains;
use support::machine::Machine;

const UPGRADE: [&str; 2] = ["deps", "--upgrade"];

/// What `brew` and then `cargo` were told to install or upgrade.
fn changes(machine: &Machine) -> Vec<String> {
    let made_by = |manager: &str| -> Vec<String> {
        machine
            .log(manager)
            .lines()
            .filter(|line| line.starts_with("install ") || line.starts_with("upgrade "))
            .filter(|line| *line != "install --list")
            .map(|line| format!("{manager} {line}"))
            .collect()
    };
    [made_by("brew"), made_by("cargo")].concat()
}

/// `PATH` with these of the machine's directories first.
fn path_of(machine: &Machine, directories: &[&str]) -> String {
    directories
        .iter()
        .map(|directory| format!("{}:", machine.path(directory).display()))
        .collect::<String>()
        + "/usr/bin:/bin"
}

#[test]
fn upgrade_brings_every_tool_to_its_latest_release_without_asking() {
    let machine = Machine::new();
    machine.homebrew("ykman", "ykman", "5.9.2");
    machine.remove("age-plugin-se");
    machine.homebrew("age-plugin-se", "age-plugin-se", "9.0.0");
    machine.cargo_plugin();
    // No terminal and no `--yes`: the flag is the consent.
    machine
        .piped(&UPGRADE)
        .success()
        .stdout(contains("upgraded sops: 3.13.3 → 9.0.0"))
        .stdout(contains("upgraded age: 1.4.0 → 9.0.0"))
        .stdout(contains("upgraded age-plugin-yubikey: 0.5.1 → 0.6.0"))
        .stdout(contains("Cargo compiles it from source"));
    let mut expected = vec!["brew upgrade sops", "brew upgrade age"];
    if sopsy::commands::deps::dependencies().contains(&"age-plugin-se") {
        expected.push("brew upgrade age-plugin-se");
    }
    expected.extend(["brew upgrade ykman", "cargo install --locked yubikey-crate"]);
    assert_eq!(changes(&machine), expected);

    machine
        .piped(&UPGRADE)
        .success()
        .stdout(contains("sops 9.0.0 is already the latest"));
}

#[test]
fn upgrade_dry_run_prints_the_exact_commands() {
    let machine = Machine::new();
    machine.cargo_plugin();
    machine.remove("ykman");
    machine
        .piped(&["deps", "--upgrade", "--dry-run"])
        .success()
        .stdout(contains("would run: brew install ykman"))
        .stdout(contains("would run: brew upgrade sops"))
        .stdout(contains("would run: brew upgrade age\n"))
        .stdout(contains("would run: cargo install --locked yubikey-crate"));
    assert!(changes(&machine).is_empty(), "{:?}", changes(&machine));
}

#[test]
fn upgrade_and_check_contradict_each_other() {
    let machine = Machine::new();
    machine
        .piped(&["deps", "--upgrade", "--check"])
        .code(2)
        .stderr(contains("cannot be used with"));
}

#[test]
fn upgrade_skips_what_it_cannot_upgrade_and_says_why() {
    let machine = Machine::new();
    let sops = machine.by_hand("sops", "3.13.3");
    machine.remove("ykman");
    machine.by_hand("ykman", "6.0.0");
    machine
        .piped(&UPGRADE)
        .success()
        .stdout(contains(format!(
            "skipped sops at {}: sopsy cannot tell how it was installed; get a new one from \
             https://github.com/getsops/sops/releases",
            sops.display()
        )))
        .stdout(contains("left ykman alone: 6.0.0-beta.0 is a pre-release"));
    let made = changes(&machine);
    assert!(
        !made
            .iter()
            .any(|line| line.contains("ykman") || line.ends_with(" sops")),
        "{made:?}"
    );
}

#[test]
fn a_tool_cargo_built_from_another_source_is_named_as_such() {
    let machine = Machine::new();
    let plugin = machine.cargo_plugin();
    support::write_executable(
        machine.path("cargo-fake"),
        "#!/bin/sh\nprintf 'age-plugin-yubikey v0.5.1 (https://example.com/fork#1a2b3c):\\n    \
         age-plugin-yubikey\\n'\n",
    );
    machine.piped(&UPGRADE).success().stdout(contains(format!(
        "skipped age-plugin-yubikey at {}: Cargo built it from https://example.com/fork#1a2b3c",
        plugin.display()
    )));
}

/// A terminal to give sopsy as its stdin, where Homebrew would ask.
fn terminal() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut controller, mut terminal) = (0, 0);
    // SAFETY: `openpty` fills both descriptors, which nothing else owns.
    unsafe {
        let opened = libc::openpty(
            &mut controller,
            &mut terminal,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        assert_eq!(opened, 0, "{}", std::io::Error::last_os_error());
        (
            OwnedFd::from_raw_fd(controller),
            OwnedFd::from_raw_fd(terminal),
        )
    }
}

#[test]
fn homebrew_never_asks_a_question_of_its_own() {
    for arguments in [
        &["deps", "--upgrade"][..],
        &["deps", "--yes"],
        &["init", "--no-generate", "--yes"],
    ] {
        let machine = Machine::new();
        machine.homebrew("sops", "sops", "3.11.0");
        machine.remove("ykman");
        let (_controller, terminal) = terminal();
        let command = machine.command(&[]);
        let mut sopsy = std::process::Command::new(support::private_home::binary());
        for (name, value) in command.get_envs() {
            match value {
                Some(value) => sopsy.env(name, value),
                None => sopsy.env_remove(name),
            };
        }
        sopsy
            .env_remove("HOMEBREW_NO_ASK")
            .current_dir(machine.path("repo"))
            .args(arguments)
            .stdin(terminal)
            .output()
            .unwrap();
        let calls = machine.log("brew.questions");
        for action in ["install", "upgrade"] {
            assert!(calls.contains(action), "no {action}: {calls}");
        }
        for call in calls.lines() {
            assert!(
                call.ends_with(" terminal=no no-ask=1"),
                "{arguments:?}: {call}"
            );
        }
    }
}

/// A preview shows every command and fails as the real run would.
#[test]
fn a_failed_lookup_does_not_stop_the_dry_run() {
    let machine = Machine::new();
    machine.homebrew("ykman", "ykman", "5.9.2");
    machine.homebrew("sops", "sops", "3.11.0");
    machine.cargo_plugin();
    // As rustup without a default toolchain does.
    support::write_executable(machine.path("cargo-fake"), "#!/bin/sh\nexit 1\n");
    machine
        .piped(&["deps", "--upgrade", "--dry-run"])
        .failure()
        .stdout(contains("would run: brew upgrade sops"))
        .stdout(contains("would run: brew upgrade ykman"))
        .stderr(contains("could not upgrade age-plugin-yubikey"))
        .stderr(contains("`cargo install --list` failed"));
    machine
        .piped(&["deps", "--dry-run"])
        .failure()
        .stdout(contains("would run: brew upgrade sops"))
        .stderr(contains("could not upgrade age-plugin-yubikey"));
    assert!(changes(&machine).is_empty(), "{:?}", changes(&machine));

    machine
        .piped(&UPGRADE)
        .failure()
        .stdout(contains("upgraded ykman"))
        .stderr(contains("could not upgrade age-plugin-yubikey"));
}

/// The preview holds the YubiKey plugin back exactly when the real run does.
#[test]
fn the_dry_run_and_the_real_run_agree_on_the_plugin() {
    let current_age = |_: &Machine| {};
    let unmanaged_age = |machine: &Machine| drop(machine.by_hand("age-keygen", "1.3.1"));
    let old_age = |machine: &Machine| machine.homebrew("age", "age-keygen", "1.3.1");
    let no_age = |machine: &Machine| machine.remove("age");
    let own_key = |machine: &Machine| {
        machine.repository_lists("age1tag1qmine");
        machine.owns_yubikey_key("age1tag1qmine");
    };
    type Prepare<'a> = &'a dyn Fn(&Machine);
    let cases: [(&str, Prepare, bool); 5] = [
        ("a current age without helpers", &current_age, true),
        ("an old age sopsy cannot upgrade", &unmanaged_age, true),
        ("an old age that is upgraded first", &old_age, false),
        ("no age, which is installed first", &no_age, false),
        ("a key that needs the newer plugin", &own_key, false),
    ];
    for (name, prepare, is_held_back) in cases {
        let machine = Machine::new();
        machine.without_helpers();
        machine.cargo_plugin();
        prepare(&machine);
        let stays = contains("age-plugin-yubikey stays at 0.5.1");
        let command = "cargo install --locked yubikey-crate";
        let preview = machine.piped(&["deps", "--dry-run"]);
        let real = machine.with_yes(&["deps"]);
        let would_run = contains(format!("would run: {command}"));
        if is_held_back {
            preview.stdout(stays.clone()).stdout(would_run.not());
            real.stdout(stays);
        } else {
            preview.stdout(would_run).stdout(stays.clone().not());
            real.stdout(stays.not());
        }
        assert_eq!(
            changes(&machine).iter().any(|line| line == command),
            !is_held_back,
            "{name}: {:?}",
            changes(&machine)
        );
    }
}

#[test]
fn one_failed_upgrade_does_not_stop_the_others() {
    let machine = Machine::new();
    machine.cargo_plugin();
    std::fs::write(machine.path("brew.broken"), "").unwrap();
    machine
        .piped(&UPGRADE)
        .failure()
        .stdout(contains("upgraded age-plugin-yubikey: 0.5.1 → 0.6.0"))
        .stderr(contains("2 failures"))
        .stderr(contains("could not upgrade sops"))
        .stderr(contains("could not upgrade age:"));
}

#[test]
fn a_missing_tool_comes_from_the_package_manager_first_on_path() {
    // `ykman`'s crate has only pre-releases, so Homebrew installs it either way.
    for (directories, expected) in [
        (
            ["cargo/bin", "homebrew/bin", "bin"],
            &[
                "brew install ykman",
                "cargo install --locked age-plugin-yubikey",
            ][..],
        ),
        (
            ["homebrew/bin", "cargo/bin", "bin"],
            &["brew install age-plugin-yubikey ykman"],
        ),
    ] {
        let machine = Machine::new();
        machine.remove("age-plugin-yubikey");
        machine.remove("ykman");
        machine
            .command(&["deps"])
            .env("PATH", path_of(&machine, &directories))
            .assert()
            .success()
            .stdout(contains("hides").not())
            .stdout(contains("not on PATH").not());
        assert_eq!(changes(&machine), expected);
    }
}

#[test]
fn an_older_copy_that_still_comes_first_is_pointed_out() {
    let machine = Machine::new();
    machine.remove("age");
    let old = machine.by_hand("age-keygen", "1.3.2");
    machine.piped(&["deps"]).success().stdout(contains(format!(
        "{} hides the age just installed in {}",
        old.display(),
        machine.path("homebrew/bin").display()
    )));
}

#[test]
fn without_homebrew_only_rust_tools_can_be_installed() {
    let machine = Machine::new();
    for tool in ["age-plugin-yubikey", "ykman"] {
        machine.remove(tool);
    }
    std::fs::remove_file(machine.path("brew")).unwrap();
    machine
        .piped(&["deps"])
        .failure()
        .stdout(contains("installed: age-plugin-yubikey"))
        .stderr(contains("cannot install ykman"))
        .stderr(contains("https://brew.sh"));
    machine
        .piped(&["deps", "--dry-run"])
        .failure()
        .stderr(contains("cannot install ykman"));
    assert_eq!(
        changes(&machine),
        ["cargo install --locked age-plugin-yubikey"]
    );
}

#[test]
fn a_tool_installed_off_path_is_pointed_out() {
    let machine = Machine::new();
    machine.remove("ykman");
    let links = machine.path("links");
    std::fs::create_dir(&links).unwrap();
    for tool in ["sops", "age", "age-keygen", "age-plugin-yubikey"] {
        std::os::unix::fs::symlink(machine.path("homebrew/bin").join(tool), links.join(tool))
            .unwrap();
    }
    machine
        .command(&["deps"])
        .env("PATH", path_of(&machine, &["links", "bin"]))
        .assert()
        .success()
        .stdout(contains(format!(
            "ykman is installed but not on PATH; add {} to it",
            machine.path("homebrew/bin").display()
        )));
}

#[test]
fn init_installs_missing_tools_by_the_same_rule() {
    let machine = Machine::new();
    machine.remove("age-plugin-yubikey");
    machine
        .with_yes(&["init", "--no-generate"])
        .failure()
        .stdout(contains(
            "running: cargo install --locked age-plugin-yubikey",
        ))
        .stdout(contains("can take minutes"));
    assert_eq!(
        changes(&machine),
        ["cargo install --locked age-plugin-yubikey"]
    );
}

#[test]
fn init_carries_on_when_an_installation_fails() {
    let machine = Machine::new();
    machine.remove("age-plugin-yubikey");
    std::fs::write(machine.path("cargo.broken"), "").unwrap();
    machine
        .with_yes(&["init", "--no-generate"])
        .failure()
        .stdout(contains(
            "`cargo install --locked age-plugin-yubikey` failed; carrying on",
        ))
        .stderr(contains("no recipient key available"));
}
