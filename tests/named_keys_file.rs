//! A `SOPSY_KEYS_FILE` that supplies no key stops sopsy before `sops` runs.
//! `sops` reads its own default keys file as well, so it would decrypt with that
//! one, and a mistyped path would go unnoticed (#32).
//!
//! Real `sops` and `age`. The key that opens the repository is in the default
//! keys file of a private home.

#![cfg(unix)]

mod support;

use std::path::PathBuf;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;
use tempfile::TempDir;

/// Every command that needs the private key, with a change it would make.
const COMMANDS: [&[&str]; 8] = [
    &["decrypt", ".env.encrypted"],
    &["run", "--", "true"],
    &["dotenv", "decrypt", ".env.encrypted"],
    &["edit", ".env.encrypted"],
    &["set", "ADDED", "yes"],
    &["unset", "PASSWORD"],
    &["rotate-data-key"],
    &["recipient", "add", "bob", "--public-key", BOB],
];
const BOB: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

struct Repository {
    dir: TempDir,
}

impl Repository {
    fn new() -> Self {
        let repository = Self {
            dir: TempDir::new().unwrap(),
        };
        let root = repository.path("");
        std::fs::create_dir_all(root.join("repo")).unwrap();
        for keys in repository.default_keys_files() {
            std::fs::create_dir_all(keys.parent().unwrap()).unwrap();
        }
        let [keys, other_platform] = repository.default_keys_files();
        let made = StdCommand::new("age-keygen")
            .arg("-o")
            .arg(&keys)
            .status()
            .unwrap();
        assert!(made.success());
        std::fs::copy(&keys, other_platform).unwrap();
        let public = StdCommand::new("age-keygen")
            .arg("-y")
            .arg(&keys)
            .output()
            .unwrap();
        let public = String::from_utf8(public.stdout).unwrap();
        let git = StdCommand::new("git")
            .args(["init", "-q"])
            .arg(repository.path("repo"))
            .status()
            .unwrap();
        assert!(git.success());
        std::fs::write(repository.path("repo/.env"), "PASSWORD=hunter2\n").unwrap();
        repository
            .sopsy(None)
            .args([
                "init",
                "--age-public-key",
                public.trim(),
                "--allow-stores",
                "any",
            ])
            .args(["--no-emergency-keys", "--skip-deps"])
            .assert()
            .success();
        repository
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Where `sops` looks by itself, on macOS and on Linux.
    fn default_keys_files(&self) -> [PathBuf; 2] {
        [
            "home/Library/Application Support/sops/age/keys.txt",
            "home/.config/sops/age/keys.txt",
        ]
        .map(|name| self.path(name))
    }

    fn sopsy(&self, keys_file: Option<&str>) -> Command {
        let mut command = support::sopsy();
        command
            .current_dir(self.path("repo"))
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("home/.config"))
            .env("EDITOR", "true")
            .arg("--non-interactive");
        if let Some(name) = keys_file {
            command.env("SOPSY_KEYS_FILE", self.path(name));
        }
        command
    }

    /// Every file a command could change.
    fn contents(&self) -> Vec<Vec<u8>> {
        [".env.encrypted", ".sops.yaml", ".sopsy.yml"]
            .map(|name| std::fs::read(self.path("repo").join(name)).unwrap())
            .to_vec()
    }
}

#[test]
fn no_command_falls_back_to_the_default_keys_file() {
    let repository = Repository::new();
    std::fs::create_dir(repository.path("directory")).unwrap();
    std::fs::write(repository.path("empty.txt"), "# nothing yet\n").unwrap();
    std::fs::write(repository.path("broken.txt"), "AGE-PLUGIN-SE-1BROKEN\n").unwrap();
    let before = repository.contents();
    for (keys_file, problem) in [
        ("missing.txt", "does not exist"),
        ("missing/keys.txt", "does not exist"),
        ("directory", "is a directory"),
        ("empty.txt", "holds no valid key"),
        ("broken.txt", "holds no valid key"),
    ] {
        for arguments in COMMANDS {
            repository
                .sopsy(Some(keys_file))
                .args(arguments)
                .assert()
                .append_context("command", format!("{keys_file}: {arguments:?}"))
                .failure()
                .stdout(contains("hunter2").not())
                .stderr(contains(format!(
                    "SOPSY_KEYS_FILE names {}, which {problem}",
                    repository.path(keys_file).display()
                )));
            assert!(
                before == repository.contents(),
                "{arguments:?} changed a file"
            );
        }
    }
}

/// The same commands work with the default file, so nothing else stopped them.
#[test]
fn without_the_variable_every_command_uses_the_default_keys_file() {
    let repository = Repository::new();
    for arguments in COMMANDS {
        // `sops` itself calls an edit that changed nothing a failure.
        if arguments[0] != "edit" {
            let mut command = repository.sopsy(None);
            command.args(arguments).assert().success();
        }
    }
}

#[test]
fn an_unreadable_file_is_named() {
    use std::os::unix::fs::PermissionsExt;
    let repository = Repository::new();
    let locked = repository.path("locked.txt");
    std::fs::copy(&repository.default_keys_files()[0], &locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Nothing is unreadable to root.
    if std::fs::read(&locked).is_ok() {
        return;
    }
    repository
        .sopsy(Some("locked.txt"))
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .failure()
        .stderr(contains("locked.txt, which cannot be read"));
}

/// These need no private key, or make one.
#[test]
fn commands_that_need_no_key_yet_go_on() {
    let repository = Repository::new();
    std::fs::write(repository.path("repo/.env"), "PASSWORD=hunter3\n").unwrap();
    repository
        .sopsy(Some("missing.txt"))
        .args(["encrypt", ".env"])
        .assert()
        .success();
    repository
        .sopsy(Some("missing.txt"))
        .arg("doctor")
        .assert()
        .stdout(contains("missing.txt, which does not exist").and(contains("no keys file").not()));
    repository
        .sopsy(Some("missing.txt"))
        .env(
            "SOPSY_KEYCHAIN_BIN",
            support::fake_keyring::install(repository.dir.path()),
        )
        .args(["join", "alan", "--store", "keychain"])
        .assert()
        .success();
}
