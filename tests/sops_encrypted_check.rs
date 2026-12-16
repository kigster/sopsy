//! `sopsy decrypt` and `sopsy run` check that the input is SOPS-encrypted
//! (`sops filestatus`) before decrypting, whatever the output mode, and before
//! any output file is touched.
//!
//! Runs **real** `sops`: `filestatus` needs no key, so no age key is set up.
//! Every command gets its own cwd, so the tests run in parallel.

use std::path::Path;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;

fn sopsy(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.current_dir(dir)
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env("SOPSY_KEYS_FILE", dir.join("no-keys.txt"))
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_KEY_FILE")
        .env_remove("SOPSY_SOPS_BIN")
        .arg("--non-interactive");
    cmd
}

/// A temp dir holding `name` with `contents`.
fn repo_with(name: &str, contents: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join(name), contents).unwrap();
    dir
}

const NOT_SOPS: &str = ".env.encrypted is not a SOPS-encrypted file";

#[test]
fn a_plaintext_file_is_refused_on_stdout() {
    let dir = repo_with(".env.encrypted", "PASSWORD=plain\n");
    sopsy(dir.path())
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(NOT_SOPS))
        .stderr(predicate::str::contains("sopsy encrypt"));
}

#[test]
fn a_plaintext_file_is_refused_before_an_output_file_is_written() {
    let dir = repo_with(".env.encrypted", "PASSWORD=plain\n");
    sopsy(dir.path())
        .args(["decrypt", ".env.encrypted", "-o", "out.env"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(NOT_SOPS));
    assert!(!dir.path().join("out.env").exists());
}

#[test]
fn a_plaintext_file_leaves_the_write_target_untouched() {
    let dir = repo_with(".env.encrypted", "PASSWORD=plain\n");
    std::fs::write(dir.path().join(".env"), "KEEP=me\n").unwrap();
    sopsy(dir.path())
        .args(["decrypt", ".env.encrypted", "-w", "--overwrite"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(NOT_SOPS));
    assert_eq!(
        std::fs::read_to_string(dir.path().join(".env")).unwrap(),
        "KEEP=me\n"
    );
}

#[test]
fn a_raw_age_file_is_named_as_such() {
    for header in [
        "age-encryption.org/v1\n-> X25519 abc\n",
        "-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----\n",
    ] {
        let dir = repo_with("secret.age.encrypted", header);
        sopsy(dir.path())
            .args(["decrypt", "secret.age.encrypted"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("is an age file, not a SOPS file"));
    }
}

#[test]
fn a_file_sops_cannot_read_as_its_type_hints_at_type() {
    let dir = repo_with("config.json.encrypted", "this is not json\n");
    sopsy(dir.path())
        .args(["decrypt", "config.json.encrypted"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("as `json`"))
        .stderr(predicate::str::contains("--type"));
}

#[test]
fn run_refuses_a_plaintext_file() {
    let dir = repo_with(".env.encrypted", "PASSWORD=plain\n");
    sopsy(dir.path())
        .args(["run", "--", "true"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(NOT_SOPS));
}
