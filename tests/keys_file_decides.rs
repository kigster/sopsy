//! `SOPSY_KEYS_FILE` says exactly which keys sopsy uses: the file it names, and
//! the keys in a vault that are listed beside that file. Keys listed anywhere
//! else do not count, so a mistyped path fails instead of decrypting with a key
//! the user did not name (#32).
//!
//! Real `sops` and `age`, with a fake keyring and a fake `op`.

#![cfg(unix)]

mod support;

use std::path::PathBuf;

use assert_cmd::Command;
use predicates::str::contains;
use support::fake_op::FakeOp;
use support::sandbox::Sandbox;

/// A member with a home directory of their own.
struct Member {
    sandbox: Sandbox,
    op: FakeOp,
}

/// What a keys file holds, apart from the key in the vault.
#[derive(Debug, Clone, Copy)]
enum KeysFile {
    Missing,
    WithoutIdentity,
    OfSomeoneElse,
}

impl Member {
    /// The key is made with `SOPSY_KEYS_FILE` set to `keys_file`, or unset.
    fn new(store: &str, keys_file: Option<&str>) -> Self {
        let sandbox = Sandbox::new();
        let op = FakeOp::install(&sandbox.path().join("op"));
        let member = Self { sandbox, op };
        member
            .sopsy(keys_file)
            .args(["init", "--allow-stores", "any", "--store", store])
            .args(["--no-emergency-keys", "--skip-deps"])
            .assert()
            .success();
        member
    }

    fn path(&self, name: &str) -> PathBuf {
        self.sandbox.path().join(name)
    }

    fn sopsy(&self, keys_file: Option<&str>) -> Command {
        let mut command = self.sandbox.sopsy();
        self.op.attach(&mut command);
        command
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("home/.config"))
            .env_remove("SOPSY_CONFIG_DIR")
            .env_remove("SOPSY_KEYS_FILE");
        if let Some(name) = keys_file {
            command.env("SOPSY_KEYS_FILE", self.path(name));
        }
        command
    }

    fn write(&self, name: &str, kind: KeysFile) {
        let contents = match kind {
            KeysFile::Missing => return,
            KeysFile::WithoutIdentity => "# nothing yet\n".to_string(),
            KeysFile::OfSomeoneElse => {
                let made = std::process::Command::new("age-keygen").output().unwrap();
                assert!(made.status.success());
                String::from_utf8(made.stdout).unwrap()
            }
        };
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
}

/// Where the key was made, what is read from, and whether that decrypts.
fn assert_table(store: &str) {
    use KeysFile::{Missing, OfSomeoneElse, WithoutIdentity};
    let (default, ada, bob) = (None, Some("ada/keys.txt"), Some("bob/keys.txt"));
    for (made_in, read_from, holding, decrypts) in [
        (default, default, Missing, true),
        // The list of vault keys is beside the named file.
        (ada, ada, Missing, true),
        (ada, ada, OfSomeoneElse, true),
        // It is not.
        (default, bob, Missing, false),
        (default, bob, WithoutIdentity, false),
        (default, bob, OfSomeoneElse, false),
        (ada, bob, Missing, false),
        (ada, bob, OfSomeoneElse, false),
        // A key made for a named file belongs to that file only.
        (ada, default, Missing, false),
    ] {
        let row = format!("{store}: made in {made_in:?}, read from {read_from:?} ({holding:?})");
        let member = Member::new(store, made_in);
        if let Some(name) = read_from {
            member.write(name, holding);
        }
        let result = member
            .sopsy(read_from)
            .args(["decrypt", ".env.encrypted"])
            .assert()
            .append_context("row", row);
        if decrypts {
            result.success().stdout(contains("PASSWORD=hunter2"));
        } else {
            result.failure();
        }
    }
}

#[test]
fn the_named_keys_file_decides_which_keychain_keys_count() {
    assert_table("keychain");
}

#[test]
fn the_named_keys_file_decides_which_1password_keys_count() {
    assert_table("1password");
}
