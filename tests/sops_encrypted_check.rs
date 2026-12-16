//! `sopsy decrypt` and `sopsy run` check that the input is SOPS-encrypted
//! (`sops filestatus`) before decrypting, whatever the output mode, and before
//! any output file is touched.
//!
//! Runs **real** `sops` (`filestatus` needs no key), except where a fake
//! stands in for an old sops. Each test builds its own temp dir and passes the
//! child its env explicitly, never mutating the test process's own, so the
//! tests run in parallel.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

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

/// `binary` is the type for any name without a known extension; plaintext of
/// that type still gets the plain "not SOPS-encrypted" answer.
#[test]
fn a_plaintext_binary_file_is_refused_clearly() {
    let dir = repo_with("blob.encrypted", "just some bytes\n");
    sopsy(dir.path())
        .args(["decrypt", "blob.encrypted"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "blob.encrypted is not a SOPS-encrypted file",
        ))
        .stderr(predicate::str::contains("--type"));
}

/// A real age key, a `.sops.yaml` for `*.encrypted`, and a SOPS dotenv file
/// `.env.encrypted` holding `A=1`; returns the key file.
fn encrypted_repo(dir: &Path) -> PathBuf {
    let key_file = dir.join("age.key");
    let out = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(&key_file)
        .output()
        .expect("age-keygen should be installed");
    let public_key = String::from_utf8_lossy(&out.stderr)
        .lines()
        .find_map(|l| l.split("Public key:").nth(1))
        .map(|s| s.trim().to_string())
        .expect("age-keygen should print the public key");
    std::fs::write(
        dir.join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {public_key}\n"),
    )
    .unwrap();
    std::fs::write(dir.join(".env"), "A=1\n").unwrap();
    sopsy(dir)
        .args(["encrypt", ".env", "-o", ".env.encrypted"])
        .assert()
        .success();
    key_file
}

/// A pipe (here a named FIFO, as `<(…)` gives) can be read only once; the
/// check must leave it to sops.
#[cfg(unix)]
#[test]
fn a_pipe_is_decrypted_without_being_checked() {
    let dir = TempDir::new().unwrap();
    let key_file = encrypted_repo(dir.path());
    let ciphertext = std::fs::read(dir.path().join(".env.encrypted")).unwrap();
    let fifo = dir.path().join("secrets.pipe");
    assert!(
        StdCommand::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    {
        let fifo = fifo.clone();
        // Opening for write blocks until sopsy opens the FIFO to read. The
        // thread is never joined: if sopsy fails, it may block forever.
        std::thread::spawn(move || {
            let _ = std::fs::write(fifo, ciphertext);
        });
    }
    sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", &key_file)
        .env_remove("SOPSY_KEYS_FILE")
        .args(["decrypt", "secrets.pipe", "--type", "dotenv"])
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .success()
        .stdout("A=1\n");
}

/// sops before 3.10 has no `filestatus --input-type`; asking an old sops
/// would run its default (edit) action, so sopsy skips the check there.
#[test]
fn an_old_sops_is_never_asked_for_filestatus() {
    let dir = repo_with(".env.encrypted", "ciphertext\n");
    let fake = dir.path().join("fake-sops");
    let marker = dir.path().join("filestatus-was-called");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\n\
             [ \"$1\" = --version ] && {{ echo 'sops 3.9.4'; exit 0; }}\n\
             [ \"$1\" = filestatus ] && {{ touch '{}'; exit 1; }}\n\
             echo A=1\n",
            marker.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    sopsy(dir.path())
        .env("SOPSY_SOPS_BIN", &fake)
        .args(["decrypt", ".env.encrypted"])
        .write_stdin("")
        .assert()
        .success()
        .stdout("A=1\n");
    assert!(!marker.exists(), "sops filestatus must not run on sops 3.9");
}

/// `sopsy decrypt` checks before its YubiKey prompt and decrypts without
/// asking again: one `sops filestatus` per file.
#[test]
fn decrypt_asks_filestatus_once() {
    let dir = repo_with(".env.encrypted", "ciphertext\n");
    let fake = dir.path().join("fake-sops");
    let log = dir.path().join("calls.log");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\n\
             [ \"$1\" = --version ] && {{ echo 'sops 3.13.2'; exit 0; }}\n\
             [ \"$1\" = filestatus ] && {{ echo filestatus >> '{}'; echo '{{\"encrypted\":true}}'; exit 0; }}\n\
             echo A=1\n",
            log.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    sopsy(dir.path())
        .env("SOPSY_SOPS_BIN", &fake)
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout("A=1\n");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "filestatus\n");
}
