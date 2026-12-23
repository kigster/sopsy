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
            "skipped sops at {}: neither Homebrew nor Cargo installed it; get a new one from \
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
