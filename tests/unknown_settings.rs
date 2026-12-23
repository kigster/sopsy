//! A `.sopsy.yml` from a newer sopsy keeps the settings this version does not
//! know, whichever command rewrites it. The rules for each level are unit tests
//! in `src/config/unknown_settings_tests.rs`.
//!
//! Runs the real `sops` and `age`, with a fake keyring for the members' keys.

#![cfg(unix)]

mod support;

use predicates::prelude::*;
use serde_yaml_ng::Value;
use sopsy::config::Config;
use support::sandbox::Sandbox;

/// The section sopsy 3.0 is planned to add, and a tagged value.
const NEWER_SECTIONS: &str = "\
agent:
  allow_caching: false
  cache_ttl: 2h
  members:
    Grace Hopper: {cache_ttl: 45m}
future: !v2 [1, ~, 2.5]
";

fn init(sandbox: &Sandbox, options: &[&str]) -> String {
    let output = sandbox
        .sopsy()
        .args(["init", "--store", "keychain", "--allow-stores", "keychain"])
        .args(["--no-emergency-keys", "--skip-deps"])
        .args(["--recipient-name", "ada", "--username", "ada"])
        .args(options)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn settings(sandbox: &Sandbox) -> Value {
    serde_yaml_ng::from_str(&sandbox.read(".sopsy.yml")).unwrap()
}

/// `ada`'s repository, with something new at every level of `.sopsy.yml`.
fn newer_repository() -> Sandbox {
    let sandbox = Sandbox::new();
    init(&sandbox, &[]);
    let mut document = settings(&sandbox);
    document["key_policy"]["max_age"] = "90d".into();
    document["dotenv"]["format"] = 2.into();
    document["dotenv"]["environment"]["strict"] = true.into();
    document["recipients"][0]["laptop"] = "blue".into();
    let edited = serde_yaml_ng::to_string(&document).unwrap() + NEWER_SECTIONS;
    std::fs::write(sandbox.path().join(".sopsy.yml"), edited).unwrap();
    // Its one write is the checksum, which accepts the edit.
    let before = sandbox.read(".sopsy.yml");
    sandbox.sopsy().arg("doctor").assert().success();
    assert_eq!(sandbox.read(".sopsy.yml"), before);
    assert_keeps_everything(&sandbox, "doctor");
    sandbox
}

/// Assert that every newer setting is there, and the checksum matches.
#[track_caller]
fn assert_keeps_everything(sandbox: &Sandbox, after: &str) {
    let found = settings(sandbox);
    let newer: Value = serde_yaml_ng::from_str(NEWER_SECTIONS).unwrap();
    for section in ["agent", "future"] {
        assert_eq!(found[section], newer[section], "after {after}: {found:?}");
    }
    assert_eq!(found["key_policy"]["max_age"], "90d", "after {after}");
    assert_eq!(found["dotenv"]["format"], 2, "after {after}");
    let environment = &found["dotenv"]["environment"];
    assert_eq!(environment["strict"], true, "after {after}");
    assert_eq!(found["recipients"][0]["name"], "ada", "after {after}");
    assert_eq!(found["recipients"][0]["laptop"], "blue", "after {after}");
    let checksum = sandbox.path().join(".sopsy.sha");
    assert!(checksum.exists(), "after {after}");
    if let Err(error) = Config::load_from_dir(sandbox.path()) {
        panic!("after {after}: {error}");
    }
}

#[test]
fn every_command_that_rewrites_the_file_keeps_them() {
    let sandbox = newer_repository();
    let public_key = |name: &str| {
        let pair = sopsy::age::generate_keypair_for(sopsy::age::KeyType::Classic, true);
        (name.to_string(), pair.unwrap().public_key)
    };
    let (joan, joans_key) = public_key("joan");
    let steps: [&[&str]; 7] = [
        &["join", "grace", "--store", "keychain"],
        &["approve", "grace"],
        &[
            "recipient",
            "add",
            &joan,
            "-p",
            &joans_key,
            "--store",
            "keychain",
        ],
        &["recipient", "remove", &joan],
        &[
            "recipient",
            "rotate",
            "ada",
            "--skip-owner-check",
            "--store",
            "keychain",
        ],
        &["recipient", "break-glass", "-o", "emergency"],
        &["recipient", "ci", "-o", "pipeline"],
    ];
    for step in steps {
        let before = sandbox.read(".sopsy.yml");
        sandbox
            .sopsy()
            .env("SOPSY_ASSUME_YES", "1")
            .args(step)
            .assert()
            .success();
        assert_ne!(sandbox.read(".sopsy.yml"), before, "{step:?} wrote nothing");
        assert_keeps_everything(&sandbox, &step.join(" "));
    }
    sandbox.assert_decrypts();
}

#[test]
fn init_run_again_keeps_them_and_says_so() {
    for options in [&[][..], &["--overwrite"]] {
        let sandbox = newer_repository();
        let printed = init(&sandbox, options);
        assert_keeps_everything(&sandbox, &format!("init {options:?}"));
        assert!(
            printed.contains("Kept settings this version of sopsy does not know: agent, future,"),
            "{printed}"
        );
    }
}

/// Nobody ran `doctor` after the edit, so the file fails its checksum.
#[test]
fn init_run_again_keeps_settings_edited_by_hand() {
    let sandbox = newer_repository();
    std::fs::write(sandbox.path().join(".sopsy.sha"), "stale\n").unwrap();
    init(&sandbox, &[]);
    assert_keeps_everything(&sandbox, "init");
}

#[test]
fn a_fresh_init_mentions_no_unknown_settings() {
    assert!(!init(&Sandbox::new(), &[]).contains("does not know"));
}

#[test]
fn doctor_names_them_without_their_values() {
    let sandbox = newer_repository();
    sandbox
        .sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "does not know: agent, future, key_policy.max_age, dotenv.format, \
             dotenv.environment.strict, recipients.ada.laptop.",
        ))
        .stdout(predicate::str::contains("Check the spelling"))
        .stdout(predicate::str::contains("allow_caching").not())
        .stdout(predicate::str::contains("90d").not())
        .stdout(predicate::str::contains("blue").not());

    let known_only = Sandbox::new();
    init(&known_only, &[]);
    known_only
        .sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("does not know").not());
}
