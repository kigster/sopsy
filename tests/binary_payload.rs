//! `sopsy encrypt` / `decrypt` pass the payload through byte-for-byte, so a
//! `binary` secret with bytes that are not UTF-8 survives a round trip.
//!
//! One test runs **real** `sops` + `age-keygen`; the other uses a fake `sops`
//! (via `SOPSY_SOPS_BIN`) that emits raw bytes, to pin both directions. Every
//! command gets its own cwd and env, so the tests run in parallel.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;

/// NUL and SOH (valid UTF-8), then 0xFF and 0x80 (never valid UTF-8), then `A\n`.
const BYTES: &[u8] = &[0x00, 0x01, 0xff, 0x80, 0x41, 0x0a];

fn sopsy(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.current_dir(dir)
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPSY_KEYS_FILE")
        .arg("--non-interactive");
    cmd
}

/// Generate a real age key in `dir` and a `.sops.yaml` that encrypts any
/// `*.encrypted` to it; returns the key file.
fn real_age_repo(dir: &Path) -> PathBuf {
    let key_file = dir.join("age.key");
    let out = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(&key_file)
        .output()
        .expect("age-keygen should be installed");
    assert!(out.status.success(), "age-keygen failed");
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
    key_file
}

#[test]
fn binary_round_trip_with_real_sops_keeps_every_byte() {
    let dir = TempDir::new().unwrap();
    let key_file = real_age_repo(dir.path());
    std::fs::write(dir.path().join("blob.bin"), BYTES).unwrap();

    sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", &key_file)
        .args(["encrypt", "blob.bin", "--type", "binary"])
        .args(["-o", "blob.bin.encrypted"])
        .assert()
        .success();

    let out = sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", &key_file)
        .args(["decrypt", "blob.bin.encrypted", "--type", "binary"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, BYTES, "stdout must be the original bytes");

    sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", &key_file)
        .args(["decrypt", "blob.bin.encrypted", "--type", "binary"])
        .args(["-o", "copy.bin"])
        .assert()
        .success();
    assert_eq!(std::fs::read(dir.path().join("copy.bin")).unwrap(), BYTES);
}

/// A fake `sops` that calls every file encrypted (`filestatus`) and answers
/// everything else with [`BYTES`].
fn raw_bytes_sops(dir: &Path) -> PathBuf {
    let fake = dir.join("fake-sops");
    std::fs::write(
        &fake,
        "#!/bin/sh\n\
         if [ \"$1\" = filestatus ]; then echo '{\"encrypted\":true}'; exit 0; fi\n\
         printf '\\000\\001\\377\\200A\\n'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fake
}

#[test]
fn raw_sops_output_reaches_stdout_and_files_unchanged() {
    let dir = TempDir::new().unwrap();
    let fake = raw_bytes_sops(dir.path());
    std::fs::write(dir.path().join("blob.bin"), "in\n").unwrap();
    std::fs::write(dir.path().join("blob.bin.encrypted"), "in\n").unwrap();

    let out = sopsy(dir.path())
        .env("SOPSY_SOPS_BIN", &fake)
        .args(["decrypt", "blob.bin.encrypted", "--type", "binary"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, BYTES, "decrypt to stdout");

    let out = sopsy(dir.path())
        .env("SOPSY_SOPS_BIN", &fake)
        .args(["encrypt", "blob.bin", "--type", "binary"])
        .args(["-o", "out.encrypted"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(dir.path().join("out.encrypted")).unwrap(),
        BYTES,
        "encrypt to a file"
    );
}

/// `sopsy run` reads JSON from sops; output that is not UTF-8 is an error
/// naming the file, never silently replaced.
#[test]
fn run_refuses_sops_output_that_is_not_utf8() {
    let dir = TempDir::new().unwrap();
    let fake = raw_bytes_sops(dir.path());
    std::fs::write(dir.path().join(".env.encrypted"), "in\n").unwrap();

    let out = sopsy(dir.path())
        .env("SOPSY_SOPS_BIN", &fake)
        .args(["run", "--", "true"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(".env.encrypted is not valid UTF-8"),
        "{stderr}"
    );
}
