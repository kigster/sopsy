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
                 AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX\n\
                 EOF",
                log = self.path().join("plugin.log").display(),
            ),
        );
    }

    /// `PATH` with stand-ins for age's tag helpers first: a new key is made only
    /// when sops can encrypt to it, whatever the host has installed.
    fn path_with_tag_helpers(&self) -> String {
        let helpers = self.path().join("tag-helpers");
        std::fs::create_dir_all(&helpers).unwrap();
        for helper in ["age-plugin-tag", "age-plugin-tagpq"] {
            script(&helpers, helper, "exit 0");
        }
        format!(
            "{}:{}",
            helpers.display(),
            support::private_home::search_path()
        )
    }

    fn sopsy(&self, args: &[&str]) -> assert_cmd::assert::Assert {
        self.command(args).assert()
    }

    fn command(&self, args: &[&str]) -> assert_cmd::Command {
        let mut command = support::sopsy();
        command
            .current_dir(self.path())
            .args(args)
            .env("PATH", self.path_with_tag_helpers())
            .env("SOPSY_ASSUME_YES", "1")
            .env("SOPSY_BREW_BIN", self.path().join("no-brew"))
            .env("SOPSY_CARGO_BIN", self.path().join("no-cargo"))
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
        command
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
                out.contains("can be read off it: with the PIN") == expected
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
        let sandbox = Sandbox::new(&[]);
        sandbox
            .sopsy(&[
                "recipient",
                "add",
                "carol",
                "-p",
                key,
                "--store",
                "keychain",
            ])
            .failure()
            .stderr(predicate::str::contains(
                "a hardware key, not a keychain key",
            ));
        assert!(!sandbox.read(".sops.yaml").contains(key));
    }
}

/// A `.sopsy.yml` with a pending entry for `key` and no `store:`.
fn with_undeclared_request(allowed: &[&str], key: &str) -> Sandbox {
    let sandbox = Sandbox::new(allowed);
    let config = sandbox.read(".sopsy.yml").replacen(
        "recipients:\n",
        &format!(
            "recipients:\n  - name: carol\n    public_key: {key}\n    state: pending\n    \
             requested_at: 2020-01-01T00:00:00Z\n"
        ),
        1,
    );
    std::fs::write(sandbox.path().join(".sopsy.yml"), config).unwrap();
    sandbox
}

/// Every way to bring in a key made elsewhere, with `store` declared or not:
/// `approve` reads it from the request, which has no `--store`.
fn bring_in(
    command: &str,
    allowed: &[&str],
    key: &str,
    store: Option<&str>,
) -> (Sandbox, assert_cmd::assert::Assert) {
    if command == "approve" {
        let sandbox = with_undeclared_request(allowed, key);
        if let Some(store) = store {
            let config = sandbox.read(".sopsy.yml").replacen(
                "    state: pending\n",
                &format!("    state: pending\n    store: {store}\n"),
                1,
            );
            std::fs::write(sandbox.path().join(".sopsy.yml"), config).unwrap();
        }
        let run = sandbox.sopsy(&["approve", "carol", "--allow-expired"]);
        return (sandbox, run);
    }
    let sandbox = Sandbox::new(allowed);
    let mut arguments: Vec<&str> = command.split(' ').collect();
    arguments.extend(["carol", "-p", key]);
    arguments.extend(store.iter().flat_map(|store| ["--store", *store]));
    let run = sandbox.sopsy(&arguments);
    (sandbox, run)
}

const BRING_IN: [&str; 3] = ["join", "recipient add", "approve"];

/// Both plugins make tag keys, so sopsy never fills in the store itself. Where
/// the policy tells the two apart, it asks.
#[test]
fn an_undeclared_tag_key_is_refused_where_the_store_decides() {
    for allowed in [
        &["enclave"][..],
        &["yubikey"],
        &["keychain"],
        &["yubikey", "keychain"],
    ] {
        for key in [TAG, HYBRID] {
            for command in BRING_IN {
                let (sandbox, run) = bring_in(command, allowed, key, None);
                let how = predicate::str::contains("--store enclave or --store yubikey");
                let entry = predicate::str::contains("set `store:` on their .sopsy.yml entry");
                if command == "approve" {
                    // `join` refuses a name that is still on file.
                    let first = predicate::str::contains("`sopsy recipient remove \"carol\"`");
                    run.failure().stderr(first.and(how).and(entry));
                } else {
                    run.failure().stderr(how.and(entry.not()));
                    assert!(!sandbox.read(".sopsy.yml").contains(key));
                }
                assert!(!sandbox.read(".sops.yaml").contains(key), "{command}");
            }
        }
    }
}

#[test]
fn an_undeclared_tag_key_is_recorded_without_a_store_where_either_will_do() {
    for (allowed, hints) in [
        (&[][..], 0),
        (&["enclave", "yubikey"], 1),
        (&["yubikey", "enclave", "keychain"], 1),
    ] {
        for key in [TAG, HYBRID] {
            for command in BRING_IN {
                let (sandbox, run) = bring_in(command, allowed, key, None);
                run.success().stderr(
                    predicate::str::contains("--store enclave or --store yubikey").count(hints),
                );
                let config = sandbox.read(".sopsy.yml");
                assert!(config.contains(key), "{config}");
                assert!(!config.contains("store:"), "{config}");
            }
        }
    }
}

#[test]
fn a_declared_tag_key_is_held_to_the_policy() {
    for key in [TAG, HYBRID] {
        for command in BRING_IN {
            for allowed in ["enclave", "yubikey"] {
                for declared in ["enclave", "yubikey"] {
                    let (sandbox, run) = bring_in(command, &[allowed], key, Some(declared));
                    if declared == allowed {
                        run.success();
                        let config = sandbox.read(".sopsy.yml");
                        assert!(config.contains(&format!("store: {declared}")), "{config}");
                    } else {
                        run.failure().stderr(predicate::str::contains(format!(
                            "key store `{declared}` is not allowed"
                        )));
                    }
                }
            }
        }
    }
}

#[test]
fn an_unreadable_plugin_version_stops_before_a_slot_is_used() {
    for flags in [&[][..], &["--pq"]] {
        let sandbox = Sandbox::new(&[]);
        sandbox.install_plugin("(development build)");
        let mut args = vec!["join", "carol", "--store", "yubikey"];
        args.extend(flags);
        sandbox
            .sopsy(&args)
            .failure()
            .stderr(predicate::str::contains(
                "could not read the age-plugin-yubikey version",
            ));
        let log = sandbox.read("plugin.log");
        assert!(
            log.contains("--version") && !log.contains("--generate"),
            "{log}"
        );
    }
}

#[test]
fn a_type_that_contradicts_the_flag_is_refused_before_a_slot_is_used() {
    for (flag, forwarded) in [("--pq", "--type=tag"), ("--no-pq", "--type=tagpq")] {
        let sandbox = Sandbox::new(&[]);
        sandbox.install_plugin("0.6.0");
        sandbox
            .sopsy(&["join", "carol", "-s", "yubikey", flag, "--", forwarded])
            .failure()
            .stderr(predicate::str::contains(format!("{flag} contradicts")));
        assert!(!sandbox.read("plugin.log").contains("--generate"));
    }
}

/// The plugin needs a touch to make a classic key, not a post-quantum one.
#[test]
fn a_touch_is_announced_only_when_the_plugin_asks_for_one() {
    for (args, touch) in [(&[][..], false), (&["--no-pq"], true)] {
        let sandbox = Sandbox::new(&[]);
        sandbox.install_plugin("0.6.0");
        let mut command = vec!["join", "carol", "-s", "yubikey"];
        command.extend(args);
        let assert = sandbox.sopsy(&command).success();
        let out = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
        assert_eq!(out.contains("you must touch the YubiKey"), touch, "{out}");
    }
}

/// An entry written without a `store:` still loads and can be approved.
#[test]
fn a_pending_tag_key_without_a_store_still_loads() {
    let sandbox = with_undeclared_request(&[], TAG);
    sandbox.sopsy(&["recipient", "list"]).success();
    sandbox
        .sopsy(&["approve", "carol", "--allow-expired"])
        .success();
    assert!(sandbox.read(".sops.yaml").contains(TAG));
}

/// A debug build will not save a key in the developer's own keys file, so it
/// must not make one either: a YubiKey slot would hold a key nobody can use.
/// The "developer's" file here is in Cargo's target directory.
#[test]
fn a_debug_build_refuses_before_a_slot_is_used() {
    let config = support::private_home::path().join("moved-config");
    let sandbox = Sandbox::new(&[]);
    sandbox.install_plugin("0.6.0");
    sandbox
        .command(&["recipient", "keygen", "--store", "yubikey"])
        // Without `HOME`, an `XDG_CONFIG_HOME` counts as the developer's.
        .env_remove("HOME")
        .env("XDG_CONFIG_HOME", &config)
        .env("SOPSY_KEYS_FILE", config.join("sops/age/keys.txt"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("refuses to write"));
    assert!(!config.exists());
    let log = sandbox.read("plugin.log");
    assert!(!log.contains("--generate"), "{log}");
}
