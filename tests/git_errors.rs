//! Issue #84: when git fails for a reason other than "not a git repository",
//! sopsy shows git's own error instead of claiming there is no repository.
//!
//! Each test injects a fake git through `SOPSY_GIT_BIN` and passes the child
//! its env explicitly, so the tests run in parallel.

use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;

mod support;
use support::fake_git;

/// What git prints for a repository owned by another user.
const DUBIOUS_OWNERSHIP: &str = "fatal: detected dubious ownership in repository at '/elsewhere'";

/// A `sopsy` command in `dir` that never runs a real `brew`.
fn sopsy(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.current_dir(dir)
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env_remove("SOPSY_GIT_BIN")
        .env_remove("SOPSY_KEYS_FILE")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPSY_SOPS_BIN")
        .env_remove("SOPSY_ASSUME_YES");
    cmd
}

/// Stdout and stderr of a finished command, joined.
fn combined(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A temp dir with a real age key, a `.sops.yaml` for `*.encrypted` and a
/// plaintext `.env`.
fn sops_dir() -> TempDir {
    let dir = TempDir::new().unwrap();
    let out = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(dir.path().join("age.key"))
        .output()
        .expect("age-keygen should be installed");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let public_key = String::from_utf8_lossy(&out.stderr)
        .lines()
        .find_map(|l| l.split("Public key:").nth(1))
        .map(|s| s.trim().to_string())
        .expect("age-keygen should print the public key");
    std::fs::write(
        dir.path().join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {public_key}\n"),
    )
    .unwrap();
    std::fs::write(dir.path().join(".env"), "A=1\n").unwrap();
    dir
}

#[test]
fn encrypt_reports_why_it_cannot_tell_a_destination_is_managed() {
    let dir = sops_dir();
    let git = fake_git(dir.path(), DUBIOUS_OWNERSHIP);
    let out = sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", dir.path().join("age.key"))
        .env("SOPSY_GIT_BIN", &git)
        .args(["encrypt", ".env", "-o", "out.encrypted"])
        .assert()
        .success()
        .get_output()
        .clone();
    let output = combined(&out);
    assert!(output.contains("dubious ownership"), "{output}");
    assert!(output.contains("cannot tell"), "{output}");
}

#[test]
fn doctor_shows_gits_error_for_an_unreadable_repository() {
    let dir = TempDir::new().unwrap();
    let git = fake_git(dir.path(), DUBIOUS_OWNERSHIP);
    let out = sopsy(dir.path())
        .env("SOPSY_GIT_BIN", &git)
        .args(["--non-interactive", "doctor"])
        .assert()
        .success()
        .get_output()
        .clone();
    let output = combined(&out);
    assert!(output.contains(DUBIOUS_OWNERSHIP), "{output}");
    assert!(!output.contains("not inside a git repository"), "{output}");
}

#[test]
fn doctor_still_says_not_a_repository_outside_one() {
    let dir = TempDir::new().unwrap();
    let git = fake_git(
        dir.path(),
        "fatal: not a git repository (or any of the parent directories): .git",
    );
    let out = sopsy(dir.path())
        .env("SOPSY_GIT_BIN", &git)
        .args(["--non-interactive", "doctor"])
        .assert()
        .success()
        .get_output()
        .clone();
    let output = combined(&out);
    assert!(output.contains("not inside a git repository"), "{output}");
}

/// The `init` arguments that reach the repository check without prompting.
const INIT_ARGS: [&str; 8] = [
    "--non-interactive",
    "init",
    "--allow-stores",
    "any",
    "--no-generate",
    "--public-key",
    "age1abc",
    "--skip-deps",
];

#[test]
fn init_shows_gits_error_instead_of_advising_git_init() {
    let dir = TempDir::new().unwrap();
    let git = fake_git(dir.path(), DUBIOUS_OWNERSHIP);
    let out = sopsy(dir.path())
        .env("SOPSY_GIT_BIN", &git)
        .args(INIT_ARGS)
        .assert()
        .failure()
        .get_output()
        .clone();
    let output = combined(&out);
    assert!(output.contains(DUBIOUS_OWNERSHIP), "{output}");
    assert!(!output.contains("git init"), "{output}");
}

#[test]
fn init_still_advises_git_init_outside_a_repository() {
    let dir = TempDir::new().unwrap();
    let git = fake_git(
        dir.path(),
        "fatal: not a git repository (or any of the parent directories): .git",
    );
    let out = sopsy(dir.path())
        .env("SOPSY_GIT_BIN", &git)
        .args(INIT_ARGS)
        .assert()
        .failure()
        .get_output()
        .clone();
    let output = combined(&out);
    assert!(output.contains("git init"), "{output}");
}
