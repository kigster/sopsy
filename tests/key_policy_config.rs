//! A command that makes a key obeys `key_policy.allowed`. When `.sopsy.yml` is
//! there but cannot be loaded, nobody knows the policy, so no key is made.

#![cfg(unix)]

mod support;

use std::os::unix::fs::PermissionsExt;

use predicates::str::contains;
use support::sandbox::Sandbox;

/// Every command that makes a member's key, in a store the policy forbids.
const KEY_MAKERS: [&[&str]; 4] = [
    &["recipient", "keygen", "--store", "keychain"],
    &["join", "grace", "--store", "keychain"],
    &["recipient", "rotate", "ada", "--store", "keychain"],
    &["init", "--skip-deps", "--store", "keychain"],
];

/// A repository that allows Enclave keys only.
fn enclave_only() -> Sandbox {
    let sandbox = Sandbox::new();
    let ada = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"; // pragma: allowlist secret
    // The test machine has no Enclave, so the policy is tightened afterwards.
    for allowed in ["any", "enclave"] {
        sandbox
            .sopsy()
            .args(["init", "--skip-deps", "--allow-stores", allowed])
            .args(["-n", "ada", "-p", ada])
            .assert()
            .success();
    }
    sandbox
}

/// Assert that each of `commands` fails, says `problem` and makes no key.
#[track_caller]
fn assert_no_key_is_made(sandbox: &Sandbox, commands: &[&[&str]], problem: &str) {
    for command in commands {
        sandbox
            .sopsy()
            .args(*command)
            .assert()
            .failure()
            .stderr(contains(problem));
        for trace in ["keyring", "keyring.secret", "age-keys.txt"] {
            let made = sandbox.path().join(trace).exists();
            assert!(!made, "{command:?} left {trace}");
        }
    }
}

#[test]
fn the_policy_is_obeyed_when_the_file_loads() {
    let refused = "allows only: enclave";
    assert_no_key_is_made(&enclave_only(), &KEY_MAKERS[..2], refused);
}

#[test]
fn a_file_that_does_not_parse_stops_them() {
    let sandbox = enclave_only();
    let edited = sandbox.read(".sopsy.yml") + "future: 1\nfuture: 2\n";
    std::fs::write(sandbox.path().join(".sopsy.yml"), edited).unwrap();
    assert_no_key_is_made(&sandbox, &KEY_MAKERS, "failed to parse");
}

#[test]
fn a_file_that_fails_its_checksum_stops_them() {
    let sandbox = enclave_only();
    let edited = sandbox.read(".sopsy.yml").replace("enclave", "keychain");
    std::fs::write(sandbox.path().join(".sopsy.yml"), edited).unwrap();
    assert_no_key_is_made(&sandbox, &KEY_MAKERS, "failed its integrity check");
}

/// Of either file: without the checksum, an edit would go unnoticed.
#[test]
fn a_file_without_read_permission_stops_them() {
    for name in [".sopsy.yml", ".sopsy.sha"] {
        let sandbox = enclave_only();
        let path = sandbox.path().join(name);
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o000)).unwrap();
        if std::fs::read(&path).is_ok() {
            return; // root reads everything
        }
        assert_no_key_is_made(&sandbox, &KEY_MAKERS, &format!("{name}: Permission denied"));
        // Not even `--overwrite` replaces what may only need a `chmod`.
        let overwrite: &[&str] = &["init", "--skip-deps", "--store", "keychain", "--overwrite"];
        if name == ".sopsy.yml" {
            assert_no_key_is_made(&sandbox, &[overwrite], "Permission denied");
        }
    }
}

/// git may refuse a repository, for example one another user owns.
#[test]
fn a_repository_git_cannot_read_stops_keygen() {
    let sandbox = enclave_only();
    let git = support::fake_git(
        sandbox.path(),
        "fatal: detected dubious ownership in repository",
    );
    sandbox
        .sopsy()
        .env("SOPSY_GIT_BIN", git)
        .args(KEY_MAKERS[0])
        .assert()
        .failure()
        .stderr(contains("dubious ownership"));
    assert!(!sandbox.path().join("keyring.secret").exists());
}

#[test]
fn no_file_and_no_repository_mean_no_policy() {
    let repository = Sandbox::new();
    let elsewhere = tempfile::tempdir().unwrap();
    for directory in [repository.path(), elsewhere.path()] {
        repository
            .sopsy()
            .current_dir(directory)
            .args(KEY_MAKERS[0])
            .assert()
            .success();
    }
}

/// These change nothing the policy governs, so they keep working.
#[test]
fn decrypt_and_doctor_do_not_need_the_file() {
    let sandbox = Sandbox::new();
    sandbox
        .sopsy()
        .args(["init", "--skip-deps", "--no-emergency-keys"])
        .args(["--store", "keychain", "--allow-stores", "keychain"])
        .assert()
        .success();
    let edited = sandbox.read(".sopsy.yml") + "future: 1\nfuture: 2\n";
    std::fs::write(sandbox.path().join(".sopsy.yml"), edited).unwrap();
    sandbox.assert_decrypts();
    sandbox
        .sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(contains(".sopsy.yml present but failed to parse"));
}
