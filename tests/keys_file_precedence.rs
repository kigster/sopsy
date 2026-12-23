//! `SOPSY_KEYS_FILE` decides which identity file the `sops` child reads, even
//! when the parent shell already exports a different `SOPS_AGE_KEY_FILE`.
//!
//! A fake `sops` (via `SOPSY_SOPS_BIN`) prints the `SOPS_AGE_KEY_FILE` it was
//! started with, so each test sees exactly what sopsy handed the child. The
//! test process's own environment is never mutated.

mod support;

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use assert_fs::TempDir;

/// A fake `sops` that calls every file encrypted (`filestatus`, which sopsy
/// asks before decrypting) and otherwise reports the identity file and the
/// literal key it was given, one per line.
fn fake_sops(dir: &Path) -> PathBuf {
    let fake = dir.join("fake-sops");
    support::write_executable(
        &fake,
        "#!/bin/sh\n\
         if [ \"$1\" = filestatus ]; then echo '{\"encrypted\":true}'; exit 0; fi\n\
         printf 'KEYFILE=%s\\n' \"${SOPS_AGE_KEY_FILE-<unset>}\"\n\
         printf 'AGEKEY=%s\\n' \"${SOPS_AGE_KEY-<unset>}\"\n",
    );
    fake
}

/// `sopsy decrypt` of a dummy file, with the fake sops and a private HOME.
fn decrypt(dir: &Path) -> Command {
    std::fs::write(dir.join(".env.encrypted"), "dummy\n").unwrap();
    let mut cmd = support::sopsy();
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
    std::fs::write(&path, "AGE-PLUGIN-SE-1VESKKEGWFK8LM\n").unwrap();
    path
}

/// Both lines the fake sops prints: `KEYFILE=…` and `AGEKEY=…`.
fn child_env(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The `KEYFILE=…` line only.
fn child_key_file(cmd: &mut Command) -> String {
    child_env(cmd)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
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

/// A `SOPSY_KEYS_FILE` that does not exist (a typo, a vanished temp dir) fails
/// loudly rather than reading another file.
#[test]
fn a_missing_sopsy_keys_file_does_not_fall_back_to_the_inherited_one() {
    let dir = TempDir::new().unwrap();
    let inherited = key_file(dir.path(), "b.txt");
    let missing = dir.path().join("missing.txt");
    let mut cmd = decrypt(dir.path());
    cmd.env("SOPSY_KEYS_FILE", &missing)
        .env("SOPS_AGE_KEY_FILE", &inherited);
    cmd.assert()
        .failure()
        .stdout("")
        .stderr(predicates::str::contains(missing.display().to_string()));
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

/// A keyring-only setup: `SOPSY_KEYS_FILE` does not exist, but its keychain
/// index names a key the (fake) OS keyring holds. sops gets a command for that
/// key or, when it cannot run ours, the key itself in `SOPS_AGE_KEY`. Either way
/// the inherited `SOPS_AGE_KEY_FILE` is removed.
#[cfg(unix)]
#[test]
fn a_keyring_only_setup_drops_the_inherited_key_file() {
    let dir = TempDir::new().unwrap();
    let inherited = key_file(dir.path(), "b.txt");
    std::fs::write(
        dir.path().join("sopsy-keychain.txt"),
        "# sopsy: test\nage1keyringonlypublickey\n",
    )
    .unwrap();
    let keyring = dir.path().join("fake-keyring");
    support::write_executable(
        &keyring,
        "#!/bin/sh\ncase \"$1\" in find-generic-password|lookup) echo dummy;; esac\n",
    );

    for (users_command, key) in [(None, "<unset>"), (Some("true"), "dummy")] {
        let mut cmd = decrypt(dir.path());
        cmd.env("SOPSY_KEYS_FILE", dir.path().join("missing.txt"))
            .env("SOPS_AGE_KEY_FILE", &inherited)
            .env("SOPSY_KEYCHAIN_BIN", &keyring)
            .env_remove("SOPS_AGE_KEY_CMD");
        if let Some(command) = users_command {
            cmd.env("SOPS_AGE_KEY_CMD", command);
        }
        assert_eq!(
            child_env(&mut cmd),
            format!("KEYFILE=<unset>\nAGEKEY={key}")
        );
    }
}
