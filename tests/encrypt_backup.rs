//! `sopsy encrypt` backs up an existing target that is not SOPS ciphertext
//! before replacing it, as `decrypt` does; an existing ciphertext target is
//! replaced without a backup.
//!
//! Runs **real** `sops` and `age-keygen`. Each test builds its own temp dir and
//! passes the child its env explicitly, so the tests run in parallel.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;

/// A temp dir with a real age key and a `.sops.yaml` for `*.encrypted`.
fn repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    let out = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(dir.path().join("age.key"))
        .output()
        .expect("age-keygen should be installed");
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

fn sopsy(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.current_dir(dir)
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env("SOPS_AGE_KEY_FILE", dir.join("age.key"))
        .env_remove("SOPSY_KEYS_FILE")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPSY_SOPS_BIN")
        .env_remove("SOPSY_ASSUME_YES");
    cmd
}

/// Every `.bak` file in `dir`.
fn backups(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().ends_with(".bak"))
        .collect()
}

#[test]
fn a_plaintext_target_is_backed_up_before_encrypt_replaces_it() {
    let dir = repo();
    let target = dir.path().join(".env.encrypted");
    std::fs::write(&target, "SECRET=only-copy\n").unwrap();

    sopsy(dir.path())
        .args(["encrypt", ".env", "-w", "--overwrite"])
        .assert()
        .success();

    let backups = backups(dir.path());
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(
        std::fs::read_to_string(&backups[0]).unwrap(),
        "SECRET=only-copy\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backups[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the backup holds plaintext");
    }
    let name = backups[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(name.starts_with(".env.encrypted."), "{name}");
    assert!(
        std::fs::read_to_string(&target).unwrap().contains("ENC["),
        "the target is now ciphertext"
    );
}

#[test]
fn a_ciphertext_target_is_replaced_without_a_backup() {
    let dir = repo();
    for _ in 0..2 {
        sopsy(dir.path())
            .args(["encrypt", ".env", "-o", ".env.encrypted", "--overwrite"])
            .assert()
            .success();
    }
    assert!(backups(dir.path()).is_empty(), "{:?}", backups(dir.path()));
}
