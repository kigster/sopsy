//! Integration tests for `deps-manifest.csv`, the record of what sopsy
//! installed and upgraded. Everything runs on a [`Machine`] of fakes, which
//! keeps its manifest in its own config directory.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};

use predicates::prelude::*;
use predicates::str::contains;
use support::machine::Machine;

const HEADER: &str =
    "timestamp,action,tool,version,previous_version,installer,package,path,sopsy_version";

fn manifest_of(machine: &Machine) -> PathBuf {
    machine.path("config/sopsy/deps-manifest.csv")
}

/// The manifest's rows without their timestamp and sopsy version, both checked
/// here, as is the header.
fn rows(machine: &Machine) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(manifest_of(machine)) else {
        return Vec::new();
    };
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(HEADER));
    lines
        .map(|line| {
            let (timestamp, rest) = line.split_once(',').unwrap();
            assert!(
                timestamp.len() == "2026-01-02T03:04:05Z".len() && timestamp.ends_with('Z'),
                "{line}"
            );
            let (row, version) = rest.rsplit_once(',').unwrap();
            assert_eq!(version, env!("CARGO_PKG_VERSION"));
            row.to_string()
        })
        .collect()
}

/// A row for the copy of `tool` in `directory`.
fn row(machine: &Machine, start: &str, directory: &str, tool: &str) -> String {
    format!("{start},{}", machine.path(directory).join(tool).display())
}

#[test]
fn deps_records_each_tool_it_installs_or_upgrades() {
    let machine = Machine::new();
    machine.homebrew("sops", "sops", "3.11.0");
    machine.remove("age-plugin-yubikey");
    machine.remove("ykman");
    machine
        .with_yes(&["deps"])
        .success()
        .stdout(contains(format!("recorded in {}", manifest_of(&machine).display())).count(1));
    assert_eq!(
        rows(&machine),
        [
            row(
                &machine,
                "install,ykman,9.0.0,,homebrew,ykman",
                "homebrew/bin",
                "ykman"
            ),
            row(
                &machine,
                "install,age-plugin-yubikey,0.6.0,,cargo,age-plugin-yubikey",
                "cargo/bin",
                "age-plugin-yubikey"
            ),
            row(
                &machine,
                "upgrade,sops,9.0.0,3.11.0,homebrew,sops",
                "homebrew/bin",
                "sops"
            ),
        ]
    );
}

#[test]
fn upgrade_records_only_what_changed() {
    let machine = Machine::new();
    machine.homebrew("sops", "sops", "9.0.0");
    machine.cargo_plugin();
    machine.piped(&["deps", "--upgrade"]).success();
    let expected = [
        row(
            &machine,
            "upgrade,age,9.0.0,1.4.0,homebrew,age",
            "homebrew/bin",
            "age",
        ),
        row(
            &machine,
            "upgrade,age-plugin-yubikey,0.6.0,0.5.1,cargo,yubikey-crate",
            "cargo/bin",
            "age-plugin-yubikey",
        ),
    ];
    assert_eq!(rows(&machine), expected);

    // Everything is the latest now, so there is nothing to record or mention.
    machine
        .piped(&["deps", "--upgrade"])
        .success()
        .stdout(contains("recorded in").not());
    assert_eq!(rows(&machine), expected);
}

#[test]
fn the_offers_outside_deps_are_recorded_too() {
    // The startup check.
    let machine = Machine::new();
    machine.homebrew("sops", "sops", "3.11.0");
    machine.repository_lists("age1qmine");
    machine.owns_a_key();
    machine
        .with_yes(&["decrypt", ".env.encrypted"])
        .success()
        .stdout("A=1\n");
    assert_eq!(
        rows(&machine),
        [row(
            &machine,
            "upgrade,sops,9.0.0,3.11.0,homebrew,sops",
            "homebrew/bin",
            "sops"
        )]
    );

    // Before a key is made.
    let machine = Machine::new();
    machine.cargo_plugin();
    machine
        .with_yes(&["recipient", "keygen", "--store", "yubikey"])
        .success();
    assert_eq!(
        rows(&machine),
        [row(
            &machine,
            "upgrade,age-plugin-yubikey,0.6.0,0.5.1,cargo,yubikey-crate",
            "cargo/bin",
            "age-plugin-yubikey"
        )]
    );

    // `init`, which fails afterwards: the tool is installed all the same.
    let machine = Machine::new();
    machine.remove("ykman");
    machine
        .with_yes(&["init", "--no-generate"])
        .failure()
        .stderr(contains("no recipient key available"));
    assert_eq!(
        rows(&machine),
        [row(
            &machine,
            "install,ykman,9.0.0,,homebrew,ykman",
            "homebrew/bin",
            "ykman"
        )]
    );
}

#[test]
fn what_did_not_happen_is_not_recorded() {
    let machine = Machine::new();
    machine.homebrew("sops", "sops", "3.11.0");
    machine.piped(&["deps"]).success(); // No terminal and no `--yes`.
    machine.remove("ykman");
    machine.with_yes(&["deps", "--dry-run"]).success();
    machine.piped(&["deps", "--upgrade", "--dry-run"]).success();
    machine.piped(&["deps", "--check"]).failure();
    std::fs::write(machine.path("brew.broken"), "").unwrap();
    machine
        .with_yes(&["deps"])
        .failure()
        .stdout(contains("recorded in").not());
    assert!(!manifest_of(&machine).exists(), "{:?}", rows(&machine));
}

#[test]
fn a_tool_installed_before_the_command_failed_is_recorded() {
    let machine = Machine::new();
    machine.remove("age");
    machine.remove("ykman");
    std::fs::write(machine.path("brew.broken.ykman"), "").unwrap();
    machine.with_yes(&["deps"]).failure();
    assert_eq!(
        rows(&machine),
        [row(
            &machine,
            "install,age,9.0.0,,homebrew,age",
            "homebrew/bin",
            "age"
        )]
    );
}

/// Homebrew upgrades a tool and then fails to link it; Cargo fails late too.
#[test]
fn an_upgrade_is_recorded_even_when_the_command_then_fails() {
    // `deps` offers the upgrade, and `deps --upgrade` just does it.
    for arguments in [&["deps", "--yes"][..], &["deps", "--upgrade"]] {
        let machine = Machine::new();
        machine.homebrew("sops", "sops", "3.11.0");
        machine.homebrew("age", "age", "9.0.0");
        machine.homebrew("age", "age-keygen", "9.0.0");
        machine.cargo_plugin();
        for failure in ["brew.unlinked", "cargo.fails-late"] {
            std::fs::write(machine.path(failure), "").unwrap();
        }
        machine
            .piped(arguments)
            .failure()
            .stdout(contains("recorded in"))
            .stderr(contains("could not upgrade sops"))
            .stderr(contains("could not upgrade age-plugin-yubikey"));
        assert_eq!(
            rows(&machine),
            [
                row(
                    &machine,
                    "upgrade,sops,9.0.0,3.11.0,homebrew,sops",
                    "homebrew/opt/sops/bin",
                    "sops"
                ),
                row(
                    &machine,
                    "upgrade,age-plugin-yubikey,0.6.0,0.5.1,cargo,yubikey-crate",
                    "cargo/bin",
                    "age-plugin-yubikey"
                ),
            ],
            "{arguments:?}"
        );
    }
}

#[test]
fn an_unreadable_version_alone_is_no_upgrade() {
    let machine = Machine::new();
    machine.homebrew("ykman", "ykman", "unknown");
    std::fs::write(machine.path("brew.current"), "").unwrap();
    for _ in 0..2 {
        machine
            .piped(&["deps", "--upgrade"])
            .success()
            .stdout(contains("recorded in").not());
    }
    assert!(!manifest_of(&machine).exists(), "{:?}", rows(&machine));
}

/// `brew install` succeeds for a tool the user already has off `PATH`, but
/// sopsy did not install that one.
#[test]
fn a_copy_that_was_already_there_is_not_sopsys() {
    let machine = Machine::new();
    machine.homebrew("ykman", "ykman", "5.9.2");
    std::fs::remove_file(machine.path("bin/ykman")).unwrap();
    let links = machine.path("links");
    std::fs::create_dir(&links).unwrap();
    for tool in ["sops", "age", "age-keygen", "age-plugin-yubikey"] {
        std::os::unix::fs::symlink(machine.path("homebrew/bin").join(tool), links.join(tool))
            .unwrap();
    }
    let search_path = format!(
        "{}:{}:/usr/bin:/bin",
        links.display(),
        machine.path("bin").display()
    );
    machine
        .command(&["deps", "--yes"])
        .env("PATH", search_path)
        .assert()
        .success()
        .stdout(contains("ykman is installed but not on PATH"));
    assert!(rows(&machine).is_empty(), "{:?}", rows(&machine));
}

/// Another program's rows, or none: sopsy goes by the copy on `PATH`.
#[test]
fn the_manifest_decides_nothing_and_keeps_what_it_holds() {
    let machine = Machine::new();
    machine.remove("ykman");
    let manifest = manifest_of(&machine);
    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    let old =
        format!("{HEADER}\n2026-01-02T03:04:05Z,install,ykman,5.9.2,,homebrew,ykman,/x,2.3.0\n");
    std::fs::write(&manifest, &old).unwrap();
    machine.with_yes(&["deps"]).success();
    let text = std::fs::read_to_string(&manifest).unwrap();
    let added = text.strip_prefix(&old).expect("the old rows stay");
    assert!(added.contains(",install,ykman,9.0.0,"), "{added}");
    assert_eq!(added.lines().count(), 1);
}

#[test]
fn a_manifest_that_cannot_be_written_is_only_a_warning() {
    for directory in ["/dev/null/sopsy", "relative"] {
        let machine = Machine::new();
        machine.homebrew("sops", "sops", "3.11.0");
        machine.remove("ykman");
        machine
            .command(&["deps", "--yes"])
            .env("SOPSY_CONFIG_DIR", directory)
            .assert()
            .success()
            .stdout(contains("installed: ykman"))
            .stdout(contains("upgraded sops to 9.0.0"))
            .stdout(contains("recorded in").not())
            .stderr(contains("could not be recorded in deps-manifest.csv").count(1));
        assert!(!machine.path("repo").join(directory).exists());
    }
}

/// `support::sopsy()` gives every test a config directory of its own, so none
/// can add a row to the developer's manifest.
#[test]
fn a_test_without_a_config_directory_writes_in_its_private_home() {
    let machine = Machine::new();
    machine.homebrew("sops", "sops", "3.11.0");
    let private = support::private_home::path().join(".config");
    assert!(private.starts_with(Path::new(env!("CARGO_TARGET_TMPDIR"))));
    let command = machine.command(&[]);
    let mut sopsy = support::sopsy();
    for (name, value) in command.get_envs() {
        if let Some(value) = value.filter(|_| name != "XDG_CONFIG_HOME" && name != "HOME") {
            sopsy.env(name, value);
        }
    }
    let manifest = private.join("sopsy/deps-manifest.csv");
    sopsy
        .args(["deps", "--yes"])
        .assert()
        .success()
        .stdout(contains(format!("recorded in {}", manifest.display())));
    assert!(manifest.is_file());
}
