//! A throwaway git repository and machine for tests that run the real binary.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;

const PLAINTEXT: &str = "PASSWORD=hunter2\n"; // pragma: allowlist secret

/// Write a `/bin/sh` script to `path`.
pub fn write_script(path: &Path, body: &str) {
    super::write_executable(path, format!("#!/bin/sh\n{body}"));
}

fn git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"],
        &["config", "user.name", "Sopsy Test"],
    ] {
        assert!(
            StdCommand::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
}

/// A test sandbox: a git repo with a seed `.env`, its own keys file, no USB
/// YubiKey, and a stateful fake keyring that logs its arguments.
pub struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    pub fn new() -> Self {
        let dir = TempDir::new().unwrap();
        git_repo(dir.path());
        std::fs::write(dir.path().join(".env"), PLAINTEXT).unwrap();
        super::fake_keyring::install(dir.path());
        write_script(&dir.path().join("no-usb"), "echo 'Apple Keyboard'\n");
        Self { dir }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn keys_file(&self) -> PathBuf {
        self.path().join("age-keys.txt")
    }

    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path().join(name)).unwrap_or_default()
    }

    pub fn sopsy(&self) -> Command {
        let mut cmd = super::sopsy();
        cmd.env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew"); // never run a real `brew` from tests
        cmd.current_dir(self.path())
            .env("SOPSY_KEYS_FILE", self.keys_file())
            .env("SOPSY_CONFIG_DIR", self.path())
            .env("SOPSY_KEYCHAIN_BIN", self.path().join("fake-keyring"))
            .env("SOPSY_USB_LIST_BIN", self.path().join("no-usb"))
            .env(
                "SOPSY_AGE_PLUGIN_SE_BIN",
                self.path().join("no-such-plugin"),
            )
            .env_remove("SOPSY_PRIVATE_KEY_STORE_PRIORITY")
            .env_remove("SOPS_AGE_KEY")
            .env_remove("SOPS_AGE_KEY_FILE")
            .arg("--non-interactive");
        cmd
    }

    /// `secrets decrypt .env.encrypted` must print the seed back.
    pub fn assert_decrypts(&self) {
        self.sopsy()
            .args(["secrets", "decrypt", ".env.encrypted"])
            .assert()
            .success()
            .stdout(predicate::str::contains("PASSWORD=hunter2"));
    }
}
