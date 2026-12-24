//! An identity that cannot be loaded, listed ahead of the right key.
//!
//! The real `sops` with a stand-in plugin: `sops` offers identities in order,
//! and the first one whose plugin reports an error ends the decryption.

#![cfg(unix)]

mod support;

use std::path::PathBuf;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;
use predicates::str::contains;

/// Recipients and the identity of each, of one made-up plugin.
const KEYS: [(&str, &str); 7] = [
    (
        "age1se1v9skzctpv9skzl3kcl8",
        "AGE-PLUGIN-SE-1V9SKZCTPV9SKZ4SYFXE",
    ),
    (
        "age1se1vf3xycnzvf3xyapwdwt",
        "AGE-PLUGIN-SE-1VF3XYCNZVF3XYHQUUH4",
    ),
    (
        "age1se1vd3kxcmrvd3kxgahk2z",
        "AGE-PLUGIN-SE-1VD3KXCMRVD3KXZU98NU",
    ),
    (
        "age1se1v3jxgeryv3jxg4mqchx",
        "AGE-PLUGIN-SE-1V3JXGERYV3JXGL6JFWC",
    ),
    (
        "age1se1v4jk2et9v4jk2q8ern0",
        "AGE-PLUGIN-SE-1V4JK2ET9V4JK22XTJ23",
    ),
    (
        "age1se1venxvenxvenxvzhpkzr",
        "AGE-PLUGIN-SE-1VENXVENXVENXVGKN8MA",
    ),
    (
        "age1se1vankwem8vankwhtcdx2",
        "AGE-PLUGIN-SE-1VANKWEM8VANKWA22UL5",
    ),
];

/// The user's key. It is the last of the five recipients of the file.
const MINE: usize = 4;
/// A key that is no recipient, made on a Mac that is gone.
const GONE: usize = 5;
/// A key that is no recipient and loads.
const SPARE: usize = 6;

/// An entry of the keys file, as sopsy writes it.
fn entry(key: usize) -> String {
    let (recipient, identity) = KEYS[key];
    format!("# sopsy: k{key}\n# public key: {recipient}\n{identity}\n")
}

/// An entry without a comment that says whose it is.
fn unnamed(key: usize) -> String {
    format!("{}\n", KEYS[key].1)
}

/// The recipients of the file: five members.
fn members() -> String {
    let members: Vec<&str> = KEYS[..=MINE].iter().map(|key| key.0).collect();
    members.join(",")
}

/// A home with an empty `HOME`, the stand-in plugin, and a file encrypted for
/// five members.
struct Home {
    dir: TempDir,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            dir: TempDir::new().unwrap(),
        };
        for directory in ["bin/opens", "bin/broken", "home"] {
            std::fs::create_dir_all(home.path(directory)).unwrap();
        }
        support::write_executable(
            home.path("bin/age-plugin-se"),
            include_str!("support/fake-age-plugin.sh"),
        );
        for (recipient, identity) in KEYS {
            std::fs::write(home.path("bin/opens").join(identity), recipient).unwrap();
        }
        std::fs::write(home.path("bin/broken").join(KEYS[GONE].1), "").unwrap();
        std::fs::write(home.path(".env"), "TOKEN=not-a-real-secret\n").unwrap();
        home.encrypt(&members());
        home
    }

    fn encrypt(&self, recipients: &str) {
        let output = StdCommand::new("sops")
            .current_dir(self.dir.path())
            .env("HOME", self.path("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env("PATH", self.search_path())
            .args(["--encrypt", "--age", recipients])
            .args(["--input-type", "dotenv", "--output-type", "dotenv", ".env"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        std::fs::write(self.path(".env.encrypted"), output.stdout).unwrap();
    }

    fn make_repository(&self) {
        let git = StdCommand::new("git")
            .current_dir(self.dir.path())
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(git.success());
        let rules = format!(
            "creation_rules:\n  - path_regex: \\.encrypted$\n    age: {}\n",
            members()
        );
        std::fs::write(self.path(".sops.yaml"), rules).unwrap();
        let recipients: String = KEYS[..=MINE]
            .iter()
            .enumerate()
            .map(|(at, key)| format!("  - name: m{at}\n    public_key: {}\n", key.0))
            .collect();
        let config = format!("encrypted_globs:\n  - \"*.encrypted\"\nrecipients:\n{recipients}");
        std::fs::write(self.path(".sopsy.yml"), config).unwrap();
    }

    /// `sopsy` with `arguments` and an editor that adds a line.
    fn editing(&self, arguments: &[&str]) -> Command {
        support::write_executable(
            self.path("bin/editor"),
            "#!/bin/sh\necho ADDED=1 >>\"$1\"\n",
        );
        let mut command = self.sopsy();
        command
            .env("EDITOR", self.path("bin/editor"))
            .env("SOPSY_ASSUME_YES", "1")
            .args(arguments);
        command
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn search_path(&self) -> String {
        let fakes = self.path("bin").display().to_string();
        format!("{fakes}:{}", support::private_home::search_path())
    }

    /// Where sopsy and `sops` look when nothing names a keys file.
    fn default_keys_file(&self) -> PathBuf {
        let base = if cfg!(target_os = "macos") {
            "home/Library/Application Support"
        } else {
            "home/.config"
        };
        self.path(base).join("sops/age/keys.txt")
    }

    fn write(&self, path: PathBuf, entries: &[String]) -> PathBuf {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, entries.concat()).unwrap();
        path
    }

    /// The keys file of a member who keeps it where `sops` looks.
    fn keys(&self, entries: &[String]) {
        self.write(self.default_keys_file(), entries);
    }

    fn sopsy(&self) -> Command {
        let mut command = support::sopsy();
        command
            .current_dir(self.dir.path())
            .env("HOME", self.path("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env("SOPSY_CONFIG_DIR", self.path("config"))
            .env("PATH", self.search_path());
        command
    }

    /// `sopsy decrypt` with `SOPSY_KEYS_FILE` naming a file of `entries`.
    fn decrypt_named(&self, entries: &[String]) -> Command {
        let named = self.write(self.path("named.txt"), entries);
        let mut command = self.sopsy();
        command
            .env("SOPSY_KEYS_FILE", named)
            .args(["decrypt", ".env.encrypted"]);
        command
    }

    fn decrypt(&self) -> Command {
        let mut command = self.sopsy();
        command.args(["decrypt", ".env.encrypted"]);
        command
    }

    /// How often the plugin was started to decrypt since the last call.
    fn starts(&self) -> usize {
        let log = self.path("bin/starts");
        let count = std::fs::read_to_string(&log).map_or(0, |text| text.lines().count());
        let _ = std::fs::remove_file(log);
        count
    }
}

const PLAINTEXT: &str = "TOKEN=not-a-real-secret";

#[test]
fn a_named_keys_file_works_with_the_gone_key_first_or_last() {
    let home = Home::new();
    for entries in [[entry(GONE), entry(MINE)], [entry(MINE), entry(GONE)]] {
        home.decrypt_named(&entries)
            .assert()
            .success()
            .stdout(contains(PLAINTEXT));
    }
}

#[test]
fn a_gone_key_alone_opens_nothing() {
    let home = Home::new();
    home.decrypt_named(&[entry(GONE)])
        .assert()
        .failure()
        .stderr(contains("cannot load this identity"));
    home.keys(&[entry(GONE)]);
    home.decrypt()
        .assert()
        .failure()
        .stderr(contains("cannot load this identity"));
}

/// Nothing says whose an entry is without its comment, so it is still passed,
/// ahead of the ones that are known to be for another key.
#[test]
fn a_key_sopsy_cannot_match_is_still_used() {
    let home = Home::new();
    // Noted as the first member's, whose key it is not.
    let stale = format!("# public key: {}\n{}\n", KEYS[0].0, KEYS[SPARE].1);
    for entries in [
        vec![unnamed(MINE)],
        vec![entry(GONE), unnamed(MINE)],
        vec![unnamed(MINE), stale],
    ] {
        home.decrypt_named(&entries)
            .assert()
            .success()
            .stdout(contains(PLAINTEXT));
    }
}

/// `sops` reads its default keys file whatever it is told, so naming that file
/// too made it offer every identity twice.
#[test]
fn every_identity_is_started_once_for_each_recipient() {
    let home = Home::new();
    home.keys(&[entry(MINE), entry(SPARE)]);
    home.decrypt().assert().success();
    // Both are tried for each of the four other members, then `MINE` opens.
    // With the file named too, it was 4 * 4 + 1.
    assert_eq!(home.starts(), 4 * 2 + 1);
}

#[test]
fn a_named_keys_file_in_order_reaches_sops_once() {
    let home = Home::new();
    home.decrypt_named(&[entry(SPARE), entry(MINE)])
        .assert()
        .success();
    // The keys for the file are tried first, so `SPARE` is tried four times.
    assert_eq!(home.starts(), 4 * 2 + 1);
}

/// Two hardware keys of one member, and only one of them here.
#[test]
fn a_damaged_keys_file_is_put_in_order_too() {
    let home = Home::new();
    home.keys(&["not an identity\n".into(), entry(GONE), entry(MINE)]);
    home.decrypt()
        .assert()
        .success()
        .stdout(contains(PLAINTEXT));
}

/// `sops` reads its default keys file whatever it is told, so sopsy cannot
/// change the order there. It says which lines to swap.
#[test]
fn in_the_default_keys_file_it_says_what_to_move() {
    let home = Home::new();
    home.keys(&[entry(GONE), entry(MINE)]);
    home.decrypt()
        .assert()
        .failure()
        .stderr(contains("cannot load this identity"))
        .stderr(contains("(lines 4-6) to the top"))
        .stderr(contains("AGE-PLUGIN").not());
}

/// Every command that opens a file with the user's key, each given the keys
/// with the gone one first.
#[test]
fn every_command_that_decrypts_tries_the_right_key_first() {
    let commands: [&[&str]; 5] = [
        &["edit", ".env.encrypted"],
        &["set", "OTHER", "value"],
        &["unset", "TOKEN"],
        &["rotate-data-key", ".env.encrypted"],
        // Re-wraps the data key with `sops updatekeys`.
        &[
            "recipient",
            "add",
            "spare",
            "--age-public-key",
            KEYS[SPARE].0,
        ],
    ];
    for arguments in commands {
        let home = Home::new();
        home.make_repository();
        let named = home.write(home.path("named.txt"), &[entry(GONE), entry(MINE)]);
        home.editing(arguments)
            .env("SOPSY_KEYS_FILE", named)
            .assert()
            .success();

        let home = Home::new();
        home.make_repository();
        home.keys(&[entry(GONE), entry(MINE)]);
        let failed = home.editing(arguments).assert().failure();
        // It shows only the first line of what went wrong with each file.
        if arguments[0] != "rotate-data-key" {
            failed.stderr(contains("(lines 4-6) to the top"));
        }
    }
}

/// `sopsy vault-key` finds the keychain list beside the keys file, also when
/// sopsy keeps that file from `sops`.
#[test]
fn a_keychain_key_still_works_when_the_keys_file_is_reordered() {
    let home = Home::new();
    let generated = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(home.path("keychain.key"))
        .output()
        .unwrap();
    assert!(generated.status.success(), "{generated:?}");
    let secrets = std::fs::read_to_string(home.path("keychain.key")).unwrap();
    let public_key = secrets
        .lines()
        .find_map(|line| line.strip_prefix("# public key: "))
        .unwrap();
    home.encrypt(public_key);
    support::write_executable(
        home.path("bin/keyring"),
        "#!/bin/sh\ncase \"$1\" in find-generic-password|lookup) \
         grep AGE-SECRET \"$(dirname \"$0\")/../keychain.key\";; esac\n",
    );
    let own = home.write(home.path("own/keys.txt"), &[entry(GONE), unnamed(SPARE)]);
    home.write(
        home.path("own/sopsy-keychain.txt"),
        &[format!("# sopsy: me\n{public_key}\n")],
    );
    home.decrypt()
        .env("SOPS_AGE_KEY_FILE", own)
        .env("SOPSY_KEYCHAIN_BIN", home.path("bin/keyring"))
        .assert()
        .success()
        .stdout(contains(PLAINTEXT));
}

/// A key `sops` reads from its default file may end the run whatever sopsy
/// does, so it says so.
#[test]
fn a_gone_key_in_the_default_file_is_mentioned() {
    let home = Home::new();
    home.keys(&[entry(GONE)]);
    home.decrypt_named(&[entry(SPARE)])
        .assert()
        .failure()
        .stderr(contains("sops also reads"));
}
