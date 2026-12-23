//! No hardware key is made that sopsy could not save afterwards, and none is
//! refused that it could: for every command that makes one, in both hardware
//! stores. The fake plugins log what they were asked for.

#![cfg(unix)]

mod support;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use assert_cmd::assert::Assert;
use predicates::prelude::*;
use predicates::str::contains;
use support::machine::Machine;

/// A command that makes a hardware key.
type MakesAKey = fn(member: &str) -> Vec<&str>;

const COMMANDS: [MakesAKey; 4] = [
    |member| vec!["init", "--no-emergency-keys", "-n", member],
    |member| vec!["join", member],
    // Names the key after `$USER`.
    |_| vec!["recipient", "keygen"],
    |member| vec!["recipient", "rotate", member],
];

const STORES: [&str; 2] = ["enclave", "yubikey"];

/// Where a run keeps its keys file, below the home directory.
const KEYS_FILE: &str = "age/keys.txt";

/// Run `check` for every command and store, each on a machine of its own.
fn for_every_key(check: impl Fn(&Run)) {
    for command in COMMANDS {
        for store in STORES {
            check(&Run {
                machine: Machine::new(),
                command,
                store,
            });
        }
    }
}

struct Run {
    machine: Machine,
    command: MakesAKey,
    store: &'static str,
}

impl Run {
    fn path(&self, name: &str) -> PathBuf {
        self.machine.path(name)
    }

    /// Make a key for `member`, saved in `keys_file`.
    fn make_key(&self, member: &str, keys_file: &Path) -> Assert {
        let arguments = [&(self.command)(member)[..], &["-s", self.store]].concat();
        if arguments[0] != "init" {
            // Another member is there too: `join` may not add a second `member`.
            let listed = if arguments[0] == "join" {
                "admin"
            } else {
                member
            };
            self.machine.repository_lists("age1se1qold");
            std::fs::write(
                self.path("repo/.sopsy.yml"),
                format!(
                    "recipients:\n  - name: {listed:?}\n    public_key: age1se1qold\n    \
                     username: {member:?}\n"
                ),
            )
            .unwrap();
        }
        let plugin = self.path("fake-enclave");
        support::write_executable(
            &plugin,
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\n\
                 [ -f \"$HOME/plugin-fails\" ] && exit 1\n\
                 echo '# public key: age1se1qnew'\necho AGE-PLUGIN-SE-1VESKKEFS3385X7\n",
                self.path("age-plugin-se.log").display()
            ),
        );
        self.machine
            .command(&arguments)
            .env("SOPSY_AGE_PLUGIN_SE_BIN", plugin)
            .env("SOPSY_KEYS_FILE", keys_file)
            .env("SOPSY_ASSUME_YES", "1")
            .env("USER", member)
            .assert()
    }

    /// How often a plugin was asked for a new key.
    fn keys_made(&self) -> usize {
        let asked = |plugin: &str, action: &str| self.machine.log(plugin).matches(action).count();
        asked("age-plugin-se", "keygen") + asked("age-plugin-yubikey", "--generate")
    }

    fn refuses(&self, member: &str, keys_file: &Path, reason: &str) {
        self.make_key(member, keys_file)
            .failure()
            .stderr(contains(reason));
        assert_eq!(self.keys_made(), 0, "{:?}", (self.command)(member));
    }

    fn saves(&self, keys_file: &Path) {
        self.make_key("ada", keys_file).success();
        assert_eq!(self.keys_made(), 1);
        let keys = std::fs::read_to_string(keys_file).unwrap();
        assert!(keys.contains("AGE-PLUGIN-"), "{keys}");
    }
}

/// The folder's permissions.
fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_missing_keys_folder_is_created() {
    for_every_key(|run| run.saves(&run.path(KEYS_FILE)));
}

/// A dangling link, since root may create a folder anywhere.
#[test]
fn a_keys_folder_that_cannot_be_created_is_refused_before_a_key_is_made() {
    for_every_key(|run| {
        symlink(run.path("gone"), run.path("age")).unwrap();
        run.refuses("ada", &run.path(KEYS_FILE), "cannot create the folder");
    });
}

#[test]
fn a_locked_keys_folder_is_repaired() {
    for_every_key(|run| {
        let folder = run.path("age");
        std::fs::create_dir(&folder).unwrap();
        set_mode(&folder, 0o000);
        run.saves(&folder.join("keys.txt"));
        assert_eq!(mode(&folder), 0o700);
    });
}

/// `keys.txt` may be a link into a folder that a dotfiles tool manages.
#[test]
fn a_reused_key_that_is_already_listed_needs_no_write_access() {
    // What the fake YubiKey says is in its slot, and its handle.
    const LISTED: &str = "# public key: age1tagpq1qheld\nAGE-PLUGIN-YUBIKEY-1FAXYGMVPLQK\n";
    for command in COMMANDS {
        let run = Run {
            machine: Machine::new(),
            command,
            store: "yubikey",
        };
        run.machine.yubikey_holds("age1tagpq1qheld");
        let managed = run.path("dotfiles");
        std::fs::create_dir(&managed).unwrap();
        std::fs::write(managed.join("keys.txt"), LISTED).unwrap();
        set_mode(&managed.join("keys.txt"), 0o444);
        set_mode(&managed, 0o555);
        let link = run.path("keys-link.txt");
        symlink(managed.join("keys.txt"), &link).unwrap();
        run.make_key("ada", &link).success();
        assert_eq!(run.keys_made(), 0);
        assert_eq!(std::fs::read_to_string(&link).unwrap(), LISTED);
        assert_eq!(mode(&managed), 0o555);
        set_mode(&managed, 0o755);
    }
}

/// `SOPSY_KEYS_FILE` may be in a folder that others use.
#[test]
fn a_run_that_saves_nothing_leaves_the_mode_of_the_keys_folder() {
    for_every_key(|run| {
        let folder = run.path("shared");
        let keys_file = folder.join("keys.txt");
        std::fs::create_dir(&folder).unwrap();
        set_mode(&folder, 0o775);
        std::fs::write(&keys_file, "-----BEGIN AGE ENCRYPTED FILE-----\n").unwrap();
        run.refuses("ada", &keys_file, "encrypted with a passphrase");
        assert_eq!(mode(&folder), 0o775);

        std::fs::remove_file(&keys_file).unwrap();
        std::fs::write(run.path("plugin-fails"), "").unwrap();
        run.make_key("ada", &keys_file).failure();
        assert_eq!(run.keys_made(), 1, "the plugin was asked, and failed");
        assert_eq!(mode(&folder), 0o775);
    });
}

/// The folder of the link is fine; the file it leads to has none.
#[test]
fn a_link_to_a_file_that_cannot_be_written_is_refused_before_a_key_is_made() {
    for_every_key(|run| {
        let link = run.path("keys-link.txt");
        symlink(run.path("gone/keys.txt"), &link).unwrap();
        run.refuses("ada", &link, "cannot write");
    });
}

#[test]
fn a_name_that_cannot_be_saved_is_refused_before_a_key_is_made() {
    for_every_key(|run| {
        let keys_file = run.path(KEYS_FILE);
        run.refuses("eve\nmallory", &keys_file, "line break");
        run.refuses("AGE-SECRET-KEY-1FAKE", &keys_file, "private key");
        assert!(!keys_file.exists());
    });
}

/// A software key follows the same rule, and is refused as early.
#[test]
fn a_keychain_key_is_not_made_for_a_name_with_a_line_break() {
    let machine = Machine::new();
    machine
        .command(&["recipient", "keygen", "-s", "keychain"])
        .env("USER", "eve\nmallory")
        .assert()
        .failure()
        .stderr(contains("line break").and(contains("eve\\nmallory")));
    assert!(!machine.log("age-keygen").contains("-pq"));
    assert!(!machine.path("sopsy-keychain.txt").exists());
}
