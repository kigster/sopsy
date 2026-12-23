//! Integration tests for `sopsy deps`.
//!
//! Each test runs the real binary with `PATH` pointed at a temp directory
//! holding exactly the fake tool/`brew` executables we want, so the dependency
//! probe is deterministic regardless of what is installed on the host.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;

/// Write an executable script into `dir`.
fn write_exe(dir: &Path, name: &str, body: &str) {
    support::write_executable(dir.join(name), body);
}

/// A no-op tool that simply exists on `PATH`.
fn present(dir: &Path, name: &str) {
    write_exe(dir, name, "#!/bin/sh\nexit 0\n");
}

/// `sopsy` seeing only the tools in `bin`, its `brew` included when the test
/// wrote one, and never a real installer.
fn sopsy(bin: &Path) -> Command {
    let mut cmd = support::sopsy();
    cmd.env("PATH", bin)
        .env("SOPSY_BREW_BIN", bin.join("brew"))
        .env("SOPSY_CARGO_BIN", bin.join("cargo"))
        .env("CARGO_HOME", bin.join("cargo-home"))
        .env_remove("CARGO_INSTALL_ROOT");
    cmd
}

#[test]
fn reports_nothing_to_do_when_all_present() {
    let bin = TempDir::new().unwrap();
    for tool in sopsy::commands::deps::dependencies() {
        present(bin.path(), tool);
    }
    sopsy(bin.path())
        .args(["deps", "-y"])
        .assert()
        .success()
        .stdout(predicate::str::contains("already installed"));
}

#[test]
fn installs_only_missing_tools_via_brew() {
    let bin = TempDir::new().unwrap();
    present(bin.path(), "sops");
    present(bin.path(), "age");
    // The key-store plugins are intentionally absent.
    let log = bin.path().join("brew.log");
    write_exe(
        bin.path(),
        "brew",
        &format!("#!/bin/sh\necho \"$@\" >> {log:?}\nexit 0\n"),
    );

    sopsy(bin.path()).args(["deps", "-y"]).assert().success();

    let recorded = fs::read_to_string(&log).unwrap();
    assert!(
        recorded.contains("install") && recorded.contains("age-plugin-yubikey"),
        "brew should install the missing tool; got: {recorded}"
    );
    assert!(
        !recorded.contains("sops"),
        "tools already present must not be reinstalled; got: {recorded}"
    );
}

#[test]
fn installs_all_dependencies_when_none_present() {
    let bin = TempDir::new().unwrap();
    // None of the tools are present; only a recording `brew`.
    let log = bin.path().join("brew.log");
    write_exe(
        bin.path(),
        "brew",
        &format!("#!/bin/sh\necho \"$@\" >> {log:?}\nexit 0\n"),
    );

    sopsy(bin.path()).args(["deps", "-y"]).assert().success();

    let recorded = fs::read_to_string(&log).unwrap();
    assert!(
        recorded.contains(&format!(
            "install {}",
            sopsy::commands::deps::dependencies().join(" ")
        )),
        "all missing tools should install in one brew call; got: {recorded}"
    );
}

#[test]
fn honors_brew_bin_override() {
    let bin = TempDir::new().unwrap();
    present(bin.path(), "sops");
    present(bin.path(), "age");
    // key-store plugins missing; `brew` is NOT on PATH — only via SOPSY_BREW_BIN.
    let brew_dir = TempDir::new().unwrap();
    let log = brew_dir.path().join("brew.log");
    write_exe(
        brew_dir.path(),
        "fake-brew",
        &format!("#!/bin/sh\necho \"$@\" >> {log:?}\nexit 0\n"),
    );

    sopsy(bin.path())
        .args(["deps", "-y"])
        .env("SOPSY_BREW_BIN", brew_dir.path().join("fake-brew"))
        .assert()
        .success();

    let recorded = fs::read_to_string(&log).unwrap();
    assert!(
        recorded.contains("install") && recorded.contains("age-plugin-yubikey"),
        "the SOPSY_BREW_BIN override should be invoked; got: {recorded}"
    );
}

#[test]
fn dry_run_prints_command_without_running_brew() {
    let bin = TempDir::new().unwrap();
    present(bin.path(), "sops");
    present(bin.path(), "age");
    let log = bin.path().join("brew.log");
    write_exe(
        bin.path(),
        "brew",
        &format!("#!/bin/sh\necho ran >> {log:?}\nexit 0\n"),
    );

    sopsy(bin.path())
        .args(["deps", "--dry-run", "-y"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("brew install")
                .and(predicate::str::contains("age-plugin-yubikey")),
        );

    assert!(!log.exists(), "brew must not run in --dry-run mode");
}

#[test]
fn surfaces_brew_failure() {
    let bin = TempDir::new().unwrap();
    present(bin.path(), "sops");
    present(bin.path(), "age");
    // key-store plugins missing; brew exists but fails.
    write_exe(bin.path(), "brew", "#!/bin/sh\necho 'boom' >&2\nexit 1\n");
    sopsy(bin.path())
        .args(["deps", "-y"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("brew").and(predicate::str::contains("failed")));
}

#[test]
fn check_exits_nonzero_when_a_tool_is_missing() {
    let bin = TempDir::new().unwrap();
    present(bin.path(), "sops");
    // age and the key-store plugins missing.
    sopsy(bin.path())
        .args(["deps", "--check"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("age is not installed"));
}

#[test]
fn check_exits_zero_when_all_present() {
    let bin = TempDir::new().unwrap();
    for tool in sopsy::commands::deps::dependencies() {
        present(bin.path(), tool);
    }
    sopsy(bin.path())
        .args(["deps", "--check"])
        .assert()
        .success()
        .stdout(predicate::str::contains("all dependencies are installed"));
}

#[test]
fn errors_with_guidance_when_brew_missing() {
    let bin = TempDir::new().unwrap();
    present(bin.path(), "sops");
    present(bin.path(), "age");
    // age-plugin-se missing AND no `brew` on PATH.
    sopsy(bin.path())
        .args(["deps", "-y"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("brew.sh"));
}
