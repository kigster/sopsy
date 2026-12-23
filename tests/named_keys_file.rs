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

/// A repository whose key is not in the default keys file, so only the route a
/// test gives can open it. Returns where the key is.
fn repository_without_default_key() -> (Repository, PathBuf) {
    let repository = Repository::new();
    let [keys, other_platform] = repository.default_keys_files();
    let elsewhere = repository.path("elsewhere.txt");
    std::fs::rename(keys, &elsewhere).unwrap();
    std::fs::remove_file(other_platform).unwrap();
    (repository, elsewhere)
}

/// The user gave `sops` these keys on purpose, whatever `SOPSY_KEYS_FILE` names.
#[test]
fn a_key_given_by_another_variable_is_used() {
    let (repository, elsewhere) = repository_without_default_key();
    let literal = std::fs::read_to_string(&elsewhere).unwrap();
    for (variable, value) in [
        ("SOPS_AGE_KEY", literal.lines().last().unwrap().to_string()),
        ("SOPS_AGE_KEY_CMD", format!("cat '{}'", elsewhere.display())),
    ] {
        for arguments in [
            &["decrypt", ".env.encrypted"][..],
            &["run", "--", "printenv", "PASSWORD"],
        ] {
            repository
                .sopsy(Some("missing.txt"))
                .env(variable, &value)
                .args(arguments)
                .assert()
                .append_context("variable", variable)
                .success()
                .stdout(contains("hunter2"));
        }
    }
}

/// `SOPSY_KEYS_FILE` wins over this one, so it does not help. Nor does sopsy's
/// own key command, which an editor of `sopsy edit` passes on.
#[test]
fn what_is_not_another_route_still_stops() {
    let (repository, elsewhere) = repository_without_default_key();
    let own_command = format!("'{}' vault-key", support::private_home::binary().display());
    for (variable, value) in [
        ("SOPS_AGE_KEY_FILE", elsewhere.display().to_string()),
        ("SOPS_AGE_KEY_CMD", own_command),
    ] {
        repository
            .sopsy(Some("missing.txt"))
            .env(variable, value)
            .args(["decrypt", ".env.encrypted"])
            .assert()
            .failure()
            .stderr(contains("missing.txt, which does not exist"));
    }
}

/// An SSH key opens a file by either of `sops`'s variables, and from `~/.ssh`
/// without one: a keys file cannot hold it.
#[test]
fn an_ssh_key_is_used() {
    let (repository, _) = repository_without_default_key();
    let ssh = repository.path("home/.ssh");
    std::fs::create_dir(&ssh).unwrap();
    let key = ssh.join("id_ed25519");
    let made = StdCommand::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "ada", "-f"])
        .arg(&key)
        .status()
        .unwrap();
    assert!(made.success());
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let encrypted = StdCommand::new("sops")
        .args(["encrypt", "--age", public.trim()])
        .args([
            "--input-type",
            "dotenv",
            "--output-type",
            "dotenv",
            "../repo/.env",
        ])
        // Where no `.sops.yaml` has a say.
        .current_dir(repository.path("home"))
        .output()
        .unwrap();
    assert!(encrypted.status.success(), "{encrypted:?}");
    std::fs::write(repository.path("repo/.env.encrypted"), encrypted.stdout).unwrap();

    let decrypt = |variable: Option<(&str, String)>| {
        let mut command = repository.sopsy(Some("missing.txt"));
        command.envs(variable).args(["decrypt", ".env.encrypted"]);
        command.assert().success().stdout(contains("hunter2"));
    };
    decrypt(None);
    let elsewhere = repository.path("ssh-key");
    std::fs::rename(&key, &elsewhere).unwrap();
    let path = elsewhere.display().to_string();
    decrypt(Some((
        "SOPS_AGE_SSH_PRIVATE_KEY_CMD",
        format!("cat '{path}'"),
    )));
    decrypt(Some(("SOPS_AGE_SSH_PRIVATE_KEY_FILE", path)));
}

/// `sops` opens these with a PGP key or a cloud service, played by a fake `sops`
/// that opens everything. Beside such a file, one that lists age keys only still
/// stops a re-key.
#[test]
fn a_file_with_another_kind_of_key_is_left_to_sops() {
    let repository = Repository::new();
    let sops = repository.path("fake-sops");
    support::write_executable(
        &sops,
        "#!/bin/sh\ncase \"$*\" in\n\
         --version*) echo 'sops 3.13.3';;\n\
         filestatus*) echo '{\"encrypted\":true}';;\n\
         *--decrypt*json*) echo '{\"PASSWORD\":\"hunter2\"}';;\n\
         *--decrypt*) echo 'PASSWORD=hunter2';;\n\
         rotate*) ;;\n\
         *) echo \"unexpected: $*\" >&2; exit 98;;\nesac\n",
    );
    let age = format!("sops_age__list_0__map_enc=x\nsops_age__list_0__map_recipient={BOB}\n");
    let sopsy = |file: &str, arguments: &[&str]| {
        let mut command = repository.sopsy(Some("missing.txt"));
        command
            .env("SOPSY_SOPS_BIN", &sops)
            .args(arguments)
            .arg(file)
            .assert()
            .append_context("file", file.to_string())
    };
    for (name, contents) in [
        (
            "pgp.env.encrypted",
            "A=x\nsops_pgp__list_0__map_enc=x\nsops_mac=x\n".to_string(),
        ),
        (
            "pgp-and-age.env.encrypted",
            format!("A=x\n{age}sops_pgp__list_0__map_enc=x\nsops_mac=x\n"),
        ),
        (
            "kms.env.encrypted",
            format!("A=x\n{age}sops_kms__list_0__map_arn=x\nsops_mac=x\n"),
        ),
        (
            "vault.yaml.encrypted",
            "a: x\nsops:\n    hc_vault:\n        - enc: x\n    mac: x\n".to_string(),
        ),
        (
            "gcp.json.encrypted",
            "{\"sops\":{\"gcp_kms\":[{\"enc\":\"x\"}],\"mac\":\"x\"}}".to_string(),
        ),
    ] {
        std::fs::write(repository.path("repo").join(name), contents).unwrap();
        sopsy(name, &["decrypt"])
            .success()
            .stdout(contains("hunter2"));
        sopsy(name, &["rotate-data-key"]).success();
    }
    std::fs::write(
        repository.path("repo/age.env.encrypted"),
        format!("A=x\n{age}sops_mac=x\n"),
    )
    .unwrap();
    for arguments in [&["decrypt"][..], &["rotate-data-key", "pgp.env.encrypted"]] {
        sopsy("age.env.encrypted", arguments)
            .failure()
            .stderr(contains("missing.txt, which does not exist"));
    }
}

/// As before 2.4.0, but no longer without a word.
#[test]
fn a_keychain_key_beside_an_unusable_path_works_with_a_warning() {
    let (repository, _) = repository_without_default_key();
    let keyring = support::fake_keyring::install(repository.dir.path());
    std::fs::create_dir(repository.path("own")).unwrap();
    let sopsy = |keys_file: &str| {
        let mut command = repository.sopsy(Some(keys_file));
        command.env("SOPSY_KEYCHAIN_BIN", &keyring);
        command
    };
    std::fs::remove_dir_all(repository.path("repo")).unwrap();
    std::fs::create_dir(repository.path("repo")).unwrap();
    let git = StdCommand::new("git")
        .args(["init", "-q"])
        .arg(repository.path("repo"))
        .status();
    assert!(git.unwrap().success());
    std::fs::write(repository.path("repo/.env"), "PASSWORD=hunter2\n").unwrap();
    sopsy("own/keys.txt")
        .args(["init", "--allow-stores", "any", "--store", "keychain"])
        .args(["--no-emergency-keys", "--skip-deps"])
        .assert()
        .success();
    std::fs::create_dir(repository.path("own/keys.txt")).unwrap();
    sopsy("own/keys.txt")
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout(contains("hunter2"))
        .stderr(contains(
            "is a directory; sopsy goes on with your vault keys",
        ));
}
