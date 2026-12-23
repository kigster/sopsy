//! YubiKey keys of every type `age-plugin-yubikey` makes, from `join` through
//! `approve` and `recipient add`, through the real `sopsy` binary (issue #120).
//!
//! The plugin, the USB listing and `sops` are fakes, so no YubiKey is touched
//! and nothing is decrypted. The fake plugin prints the format of the release
//! it stands for, taken from the plugin's own source:
//!
//! - 0.6.0: `yubikey-metadata`, `yubikey-legacy-recipient` and
//!   `yubikey-identity` in
//!   <https://github.com/str4d/age-plugin-yubikey/blob/v0.6.0/i18n/en-US/age_plugin_yubikey.ftl>,
//!   printed by `print_identity` in
//!   <https://github.com/str4d/age-plugin-yubikey/blob/v0.6.0/src/util.rs>
//! - 0.5.1: the same messages without a legacy line, in
//!   <https://github.com/str4d/age-plugin-yubikey/blob/v0.5.1/i18n/en-US/age_plugin_yubikey.ftl>

#![cfg(unix)]

mod support;

use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;

const HYBRID: &str = "age1tagpq1qhybridfake";
const TAG: &str = "age1tag1qtagfake";
const LEGACY: &str = "age1yubikey1qlegacyfake";

/// A repository with one admin, an optional `key_policy`, and fake tools.
struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    fn new(allowed: &[&str]) -> Self {
        let dir = TempDir::new().unwrap();
        let path = dir.path();
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "test@example.com"],
            &["config", "user.name", "Sopsy Test"],
        ] {
            let status = StdCommand::new("git")
                .arg("-C")
                .arg(path)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success());
        }
        let policy = if allowed.is_empty() {
            String::new()
        } else {
            format!("key_policy:\n  allowed: [{}]\n", allowed.join(", "))
        };
        std::fs::write(
            path.join(".sopsy.yml"),
            format!("recipients:\n  - name: admin\n    public_key: age1se1qadmin\n{policy}"),
        )
        .unwrap();
        std::fs::write(
            path.join(".sops.yaml"),
            "creation_rules:\n  - path_regex: '\\.encrypted$'\n    age: 'age1se1qadmin'\n",
        )
        .unwrap();
        script(path, "usb", "echo '+-o YubiKey OTP+FIDO+CCID@1'");
        script(
            path,
            "sops",
            "case \"$1\" in --version) echo 'sops 3.13.3';; esac",
        );
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// An `age-plugin-yubikey` of `version` that logs its arguments. Like the
    /// real one, 0.5.1 rejects `--type`, and 0.6.0 makes a hybrid key unless
    /// asked for `tag`. No slot holds a key yet.
    fn install_plugin(&self, version: &str) {
        let generate = if version == "0.5.1" {
            format!(
                "case \"$*\" in *--type*) echo 'unrecognized option `--type`' >&2; exit 2;; esac\n\
                 recipient={LEGACY}"
            )
        } else {
            format!(
                "case \"$*\" in *--type=tag|*'--type tag') recipient={TAG};; *) recipient={HYBRID};; esac"
            )
        };
        script(
            self.path(),
            "age-plugin-yubikey",
            &format!(
                "echo \"$*\" >> '{log}'\n\
                 case \"$*\" in\n\
                 --version) echo 'age-plugin-yubikey {version}'; exit 0;;\n\
                 --list*) exit 0;;\n\
                 esac\n\
                 {generate}\n\
                 cat <<EOF\n\
                 #       Serial: 12345678, Slot: 1\n\
                 #         Name: sopsy-carol\n\
                 #      Created: Wed, 23 Dec 2026 09:00:00 +0000\n\
                 #   PIN policy: Once   (A PIN is required once per session, if set)\n\
                 # Touch policy: Cached (A physical touch is required for decryption, and is cached for 15 seconds)\n\
                 #    Recipient: $recipient\n\
                 AGE-PLUGIN-YUBIKEY-1QFAKESTUB\n\
                 EOF",
                log = self.path().join("plugin.log").display(),
            ),
        );
    }

    fn sopsy(&self, args: &[&str]) -> assert_cmd::assert::Assert {
        let mut command = Command::cargo_bin("sopsy").unwrap();
        command
            .current_dir(self.path())
            .args(args)
            .env("SOPSY_ASSUME_YES", "1")
            .env("SOPSY_KEYS_FILE", self.path().join("keys.txt"))
            .env("SOPSY_USB_LIST_BIN", self.path().join("usb"))
            .env("SOPSY_SOPS_BIN", self.path().join("sops"))
            .env("SOPSY_YKMAN_BIN", self.path().join("no-ykman"))
            .env(
                "SOPSY_AGE_PLUGIN_YUBIKEY_BIN",
                self.path().join("age-plugin-yubikey"),
            )
            .env_remove("SOPSY_PRIVATE_KEY_STORE_PRIORITY")
            .env_remove("SOPS_AGE_KEY");
        command.assert()
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path().join(name)).unwrap_or_default()
    }

    /// The arguments of the `--generate` run.
    fn generate_call(&self) -> String {
        let log = self.read("plugin.log");
        let mut calls = log.lines().filter(|line| line.contains("--generate"));
        let call = calls.next().expect("no --generate call").to_string();
        assert_eq!(calls.next(), None, "one key only: {log}");
        call
    }
}

fn script(dir: &Path, name: &str, body: &str) {
    support::write_executable(dir.join(name), format!("#!/bin/sh\n{body}\n"));
}

/// `join` then `approve` with a plugin of `version`, returning the sandbox.
fn join_and_approve(version: &str, key_flags: &[&str], expected_key: &str) -> Sandbox {
    let sandbox = Sandbox::new(&["onchip", "exthardware"]);
    sandbox.install_plugin(version);
    let mut args = vec!["join", "carol", "--store", "yubikey"];
    args.extend(key_flags);
    sandbox.sopsy(&args).success();
    sandbox.sopsy(&["approve", "carol"]).success();

    let config = sandbox.read(".sopsy.yml");
    assert!(config.contains(expected_key), "{config}");
    assert!(config.contains("store: yubikey"), "{config}");
    assert!(!config.contains("state: pending"), "{config}");
    let rules = sandbox.read(".sops.yaml");
    assert!(rules.contains(expected_key), "{rules}");
    sandbox
}

#[test]
fn a_post_quantum_key_is_the_default_on_plugin_0_6() {
    let sandbox = join_and_approve("0.6.0", &[], HYBRID);
    assert!(sandbox.generate_call().ends_with("--type=tagpq"));
    let explicit = join_and_approve("0.6.0", &["--pq"], HYBRID);
    assert!(explicit.generate_call().ends_with("--type=tagpq"));
}

#[test]
fn no_pq_makes_a_classic_tag_key_on_plugin_0_6() {
    let sandbox = join_and_approve("0.6.0", &["--no-pq"], TAG);
    assert!(sandbox.generate_call().ends_with("--type=tag"));
}

#[test]
fn a_type_given_after_the_dashes_wins_and_is_passed_once() {
    for forwarded in [&["--", "--type=tag"][..], &["--", "--type", "tag"]] {
        let call = join_and_approve("0.6.0", forwarded, TAG).generate_call();
        assert_eq!(call.matches("--type").count(), 1, "{call}");
    }
}

#[test]
fn plugin_0_5_is_never_passed_a_type() {
    for flags in [&[][..], &["--no-pq"]] {
        let sandbox = join_and_approve("0.5.1", flags, LEGACY);
        assert!(!sandbox.generate_call().contains("--type"));
    }
}

#[test]
fn pq_with_plugin_0_5_fails_before_a_slot_is_used() {
    let sandbox = Sandbox::new(&[]);
    sandbox.install_plugin("0.5.1");
    sandbox
        .sopsy(&["join", "carol", "--store", "yubikey", "--pq"])
        .failure()
        .stderr(predicate::str::contains("age-plugin-yubikey 0.6.0"));
    assert!(!sandbox.read("plugin.log").contains("--generate"));
}

/// Without `--store`, `--pq` on an old plugin is a note: in `init` the flag
/// still governs the break-glass key, so the run goes on.
#[test]
fn pq_with_plugin_0_5_is_a_note_when_sopsy_picked_the_yubikey() {
    let sandbox = Sandbox::new(&["yubikey"]);
    sandbox.install_plugin("0.5.1");
    sandbox
        .sopsy(&["join", "carol", "--pq"])
        .success()
        .stdout(predicate::str::contains("this key will be classic"));
    assert!(sandbox.read(".sopsy.yml").contains(LEGACY));
}

#[test]
fn only_a_post_quantum_yubikey_key_says_half_of_it_can_be_read() {
    for (flags, expected) in [(&[][..], true), (&["--no-pq"], false)] {
        let sandbox = Sandbox::new(&[]);
        sandbox.install_plugin("0.6.0");
        let mut args = vec!["join", "carol", "--store", "yubikey"];
        args.extend(flags);
        sandbox
            .sopsy(&args)
            .success()
            .stdout(predicate::function(|out: &str| {
                out.contains("can be read off it") == expected
            }));
    }
}

#[test]
fn recipient_add_takes_a_tag_key_from_either_hardware_store() {
    for key in [HYBRID, TAG] {
        for store in ["yubikey", "enclave"] {
            let sandbox = Sandbox::new(&["onchip", "exthardware"]);
            sandbox
                .sopsy(&["recipient", "add", "carol", "-p", key, "--store", store])
                .success();
            let config = sandbox.read(".sopsy.yml");
            assert!(config.contains(&format!("store: {store}")), "{config}");
        }
    }
}

#[test]
fn a_tag_key_is_refused_for_a_store_that_cannot_make_one() {
    for key in [HYBRID, TAG] {
        for store in ["keychain", "file"] {
            let sandbox = Sandbox::new(&[]);
            sandbox
                .sopsy(&["recipient", "add", "carol", "-p", key, "--store", store])
                .failure()
                .stderr(predicate::str::contains(format!(
                    "a hardware key, not a {store} key"
                )));
            assert!(!sandbox.read(".sops.yaml").contains(key));
        }
    }
}

#[test]
fn a_tag_key_without_a_store_is_accepted_only_where_both_makers_are() {
    let both = Sandbox::new(&["onchip", "exthardware"]);
    both.sopsy(&["recipient", "add", "carol", "-p", TAG])
        .success();
    assert!(!both.read(".sopsy.yml").contains("store:"));

    let one = Sandbox::new(&["yubikey"]);
    one.sopsy(&["recipient", "add", "carol", "-p", TAG])
        .failure()
        .stderr(predicate::str::contains("pass --store to declare it"));
    one.sopsy(&["recipient", "add", "carol", "-p", TAG, "--store", "enclave"])
        .failure()
        .stderr(predicate::str::contains("allows only: yubikey"));
}

/// An entry written without a `store:` still loads and can be approved.
#[test]
fn a_pending_tag_key_without_a_store_still_loads() {
    let sandbox = Sandbox::new(&[]);
    let mut config = sandbox.read(".sopsy.yml");
    config.push_str(&format!(
        "  - name: carol\n    public_key: {TAG}\n    state: pending\n    \
         requested_at: 2020-01-01T00:00:00Z\n"
    ));
    std::fs::write(sandbox.path().join(".sopsy.yml"), config).unwrap();
    sandbox.sopsy(&["recipient", "list"]).success();
    sandbox
        .sopsy(&["approve", "carol", "--allow-expired"])
        .success();
    assert!(sandbox.read(".sops.yaml").contains(TAG));
}
