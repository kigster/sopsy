//! `SOPSY_KEYS_FILE` decides which identity file the `sops` child reads, even
//! when the parent shell already exports a different `SOPS_AGE_KEY_FILE`.
//!
//! A fake `sops` (via `SOPSY_SOPS_BIN`) prints the `SOPS_AGE_KEY_FILE` it was
//! started with, so each test sees exactly what sopsy handed the child. The
//! test process's own environment is never mutated.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use assert_fs::TempDir;

/// A fake `sops` that calls every file encrypted (`filestatus`, which sopsy
/// asks before decrypting) and otherwise reports the identity file it was given.
fn fake_sops(dir: &Path) -> PathBuf {
    let fake = dir.join("fake-sops");
    std::fs::write(
        &fake,
        "#!/bin/sh\n\
         if [ \"$1\" = filestatus ]; then echo '{\"encrypted\":true}'; exit 0; fi\n\
         printf 'KEYFILE=%s\\n' \"${SOPS_AGE_KEY_FILE-<unset>}\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fake
}

/// `sopsy decrypt` of a dummy file, with the fake sops and a private HOME.
fn decrypt(dir: &Path) -> Command {
    std::fs::write(dir.join(".env.encrypted"), "dummy\n").unwrap();
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.current_dir(dir)
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("SOPSY_SOPS_BIN", fake_sops(dir))
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_KEY_FILE")
        .env_remove("SOPSY_KEYS_FILE")
        .args(["--non-interactive", "decrypt", ".env.encrypted"]);
    cmd
}

/// Write an identity file named `name` in `dir` and return its path.
fn key_file(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, "# placeholder identity\n").unwrap();
    path
}

fn child_key_file(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn sopsy_keys_file_wins_over_an_inherited_sops_age_key_file() {
    let dir = TempDir::new().unwrap();
    let ours = key_file(dir.path(), "a.txt");
    let inherited = key_file(dir.path(), "b.txt");
    let mut cmd = decrypt(dir.path());
    cmd.env("SOPSY_KEYS_FILE", &ours)
        .env("SOPS_AGE_KEY_FILE", &inherited);
    assert_eq!(
        child_key_file(&mut cmd),
        format!("KEYFILE={}", ours.display())
    );
}

#[test]
fn an_inherited_sops_age_key_file_is_honored_without_sopsy_keys_file() {
    let dir = TempDir::new().unwrap();
    let inherited = key_file(dir.path(), "b.txt");
    let mut cmd = decrypt(dir.path());
    cmd.env("SOPS_AGE_KEY_FILE", &inherited);
    assert_eq!(
        child_key_file(&mut cmd),
        format!("KEYFILE={}", inherited.display())
    );
}

/// A `SOPSY_KEYS_FILE` that does not exist (a typo, a vanished temp dir) is
/// still what sops gets, so it fails loudly rather than reading another file.
#[test]
fn a_missing_sopsy_keys_file_still_overrides_the_inherited_one() {
    let dir = TempDir::new().unwrap();
    let inherited = key_file(dir.path(), "b.txt");
    let missing = dir.path().join("missing.txt");
    let mut cmd = decrypt(dir.path());
    cmd.env("SOPSY_KEYS_FILE", &missing)
        .env("SOPS_AGE_KEY_FILE", &inherited);
    assert_eq!(
        child_key_file(&mut cmd),
        format!("KEYFILE={}", missing.display())
    );
}

/// A user's literal `SOPS_AGE_KEY` (break-glass, CI) turns sopsy's key setup
/// off entirely, so the inherited `SOPS_AGE_KEY_FILE` reaches sops untouched.
#[test]
fn a_user_sops_age_key_leaves_the_inherited_key_file_alone() {
    let dir = TempDir::new().unwrap();
    let ours = key_file(dir.path(), "a.txt");
    let inherited = key_file(dir.path(), "b.txt");
    let mut cmd = decrypt(dir.path());
    cmd.env("SOPSY_KEYS_FILE", &ours)
        .env("SOPS_AGE_KEY_FILE", &inherited)
        .env("SOPS_AGE_KEY", "dummy");
    assert_eq!(
        child_key_file(&mut cmd),
        format!("KEYFILE={}", inherited.display())
    );
}
