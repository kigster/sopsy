//! A fake 1Password: the `op` tool and the desktop app's process, injected
//! through `SOPSY_OP_BIN` and `SOPSY_PROCESS_LIST_BIN`.

use std::path::{Path, PathBuf};

use assert_cmd::Command;

/// The member's own vault, named as in a business account.
pub const PERSONAL_VAULT: &str = r#"{"id":"myvault","name":"Employee","type":"PERSONAL"}"#;
/// A vault other people can open.
pub const TEAM_VAULT: &str = r#"{"id":"teamvault","name":"Team","type":"USER_CREATED"}"#;

/// The fake and its state, which `tests/support/fake-op.sh` describes.
pub struct FakeOp {
    dir: PathBuf,
}

impl FakeOp {
    /// Install a 1Password that is current, running and unlocked in `dir`.
    pub fn install(dir: &Path) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let fake = Self {
            dir: dir.to_path_buf(),
        };
        super::write_executable(
            dir.join("op"),
            format!("#!/bin/sh\n{}", include_str!("fake-op.sh")),
        );
        super::write_executable(
            dir.join("processes"),
            format!("#!/bin/sh\ncat '{}/running'\n", dir.display()),
        );
        fake.set("help", "1Password CLI brings 1Password to your terminal.\n");
        fake.set("version", "2.44.0\n");
        fake.set("vaults.json", &format!("{TEAM_VAULT}\n{PERSONAL_VAULT}\n"));
        fake.start_app();
        fake
    }

    /// Point `command` at this fake.
    pub fn attach(&self, command: &mut Command) {
        command
            .env("SOPSY_OP_BIN", self.dir.join("op"))
            .env("SOPSY_PROCESS_LIST_BIN", self.dir.join("processes"))
            .env_remove("OP_SERVICE_ACCOUNT_TOKEN")
            .env_remove("OP_ACCOUNT")
            .env_remove("SOPS_AGE_KEY_CMD");
    }

    pub fn set(&self, name: &str, contents: &str) {
        std::fs::write(self.dir.join(name), contents).unwrap();
    }

    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }

    pub fn start_app(&self) {
        self.set(
            "running",
            "/Applications/1Password.app/Contents/MacOS/1Password\n",
        );
    }

    pub fn stop_app(&self) {
        self.set("running", "/bin/zsh\n");
    }

    pub fn lock(&self) {
        self.set("locked", "");
    }

    /// The calls since the last time this was asked, one per line.
    pub fn take_calls(&self) -> Vec<String> {
        let calls = self.read("op.log").lines().map(String::from).collect();
        self.set("op.log", "");
        calls
    }
}
