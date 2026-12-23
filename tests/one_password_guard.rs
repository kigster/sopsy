//! No test may reach the developer's own 1Password account: a real `op` could
//! ask for Touch ID, or write to their vault.

#![cfg(unix)]

mod support;

use std::path::Path;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;

/// Under `cargo test`, whatever the profile, the override names a stand-in
/// that refuses loudly.
#[test]
fn cargo_test_points_op_at_the_refusal() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let refusal = root.join("tests/support/refuse-op.sh");
    Command::new(&refusal)
        .args(["item", "list"])
        .assert()
        .code(97)
        .stderr(predicate::str::contains("refused to run the real"));
    let config = std::fs::read_to_string(root.join(".cargo/config.toml")).unwrap();
    assert!(
        config
            .contains("SOPSY_OP_BIN = { value = \"tests/support/refuse-op.sh\", relative = true }"),
        "SOPSY_OP_BIN is not guarded in .cargo/config.toml"
    );
    // Whether the app runs on this machine must not change a result.
    let listing = std::env::var_os("SOPSY_PROCESS_LIST_BIN").unwrap();
    assert!(Path::new(&listing).ends_with("tests/support/no-programs.sh"));
}

/// The debug build under test ignores an `op` on `PATH`, whoever starts it.
#[cfg(debug_assertions)]
#[test]
fn a_debug_build_never_reaches_an_op_on_path() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    support::write_executable(
        root.join("op"),
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\necho '1Password CLI 2.44.0'\n",
            root.join("calls.log").display()
        ),
    );
    std::fs::write(
        root.join("vaults.txt"),
        "1password age1qada op://vault/item/password\n",
    )
    .unwrap();
    for arguments in [
        &["doctor"][..],
        &["vault-key"],
        &["recipient", "keygen", "--store", "1password"],
    ] {
        let _ = support::sopsy()
            .current_dir(root)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    root.display(),
                    support::private_home::search_path()
                ),
            )
            .env("SOPSY_KEYS_FILE", root.join("keys.txt"))
            .env("SOPSY_CONFIG_DIR", root)
            .env("SOPSY_USB_LIST_BIN", "true")
            .env("SOPSY_PROCESS_LIST_BIN", "true")
            .env("SOPS_AGE_RECIPIENT", "age1qada")
            .env_remove("SOPSY_OP_BIN")
            .args(["--yes"])
            .args(arguments)
            .output()
            .unwrap();
        let calls = std::fs::read_to_string(root.join("calls.log")).unwrap_or_default();
        assert_eq!(calls, "", "sopsy {arguments:?} ran op");
    }
}
