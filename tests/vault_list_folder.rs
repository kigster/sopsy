//! The folder that holds sopsy's lists of vault keys may be one that others
//! use: `SOPSY_KEYS_FILE` puts the lists beside the keys file. Checking that a
//! key could be listed there must not take the others' access away.

#![cfg(unix)]

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::assert::Assert;
use predicates::str::contains;
use support::fake_op::FakeOp;
use support::sandbox::Sandbox;

/// Each vault and the list of its keys.
const VAULTS: [(&str, &str); 2] = [
    ("keychain", "sopsy-keychain.txt"),
    ("1password", "vaults.txt"),
];

/// A machine with a folder for the keys file, which does not exist yet.
struct Member {
    sandbox: Sandbox,
    op: FakeOp,
}

impl Member {
    fn new() -> Self {
        let sandbox = Sandbox::new();
        let op = FakeOp::install(&sandbox.path().join("op"));
        support::write_executable(
            sandbox.path().join("broken-keygen"),
            "#!/bin/sh\n[ \"$1\" = --version ] && echo v1.4.0 && exit 0\n\
             echo 'no entropy' >&2; exit 1\n",
        );
        Self { sandbox, op }
    }

    fn folder(&self) -> PathBuf {
        self.sandbox.path().join("shared")
    }

    fn with_folder(mode: u32) -> Self {
        let member = Self::new();
        std::fs::create_dir(member.folder()).unwrap();
        set_mode(&member.folder(), mode);
        member
    }

    /// `sopsy recipient keygen`, with `age-keygen` or one that fails.
    fn keygen(&self, vault: &str, works: bool) -> Assert {
        let mut command = self.sandbox.sopsy();
        self.op.attach(&mut command);
        if !works {
            command.env(
                "SOPSY_AGE_KEYGEN_BIN",
                self.sandbox.path().join("broken-keygen"),
            );
        }
        command
            .env("SOPSY_KEYS_FILE", self.folder().join("keys.txt"))
            .args(["recipient", "keygen", "--store", vault])
            .assert()
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_run_that_lists_no_key_leaves_the_mode_of_a_shared_folder() {
    for (vault, list) in VAULTS {
        let member = Member::with_folder(0o775);
        member
            .keygen(vault, false)
            .failure()
            .stderr(contains("no entropy"));
        assert_eq!(mode(&member.folder()), 0o775, "{vault}: no key was made");

        let list = member.folder().join(list);
        std::fs::write(&list, [0xff, 0xfe]).unwrap();
        member
            .keygen(vault, true)
            .failure()
            .stderr(contains("could not read"));
        assert_eq!(mode(&member.folder()), 0o775, "{vault}: unreadable list");
    }
}

#[test]
fn a_locked_folder_is_repaired_and_a_missing_one_created() {
    for (vault, list) in VAULTS {
        for member in [Member::with_folder(0o000), Member::new()] {
            member.keygen(vault, false).failure();
            assert_eq!(mode(&member.folder()), 0o700, "{vault}");
            member.keygen(vault, true).success();
            assert!(member.folder().join(list).exists(), "{vault}");
        }
    }
}
