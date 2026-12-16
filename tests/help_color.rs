//! Help printed by bare `sopsy` goes to stderr, so its color follows stderr.
//!
//! `assert_cmd` pipes both streams, so these guard the plain-text contract;
//! the per-stream decision is unit-tested in `src/help.rs`.

use assert_cmd::Command;

fn bare_sopsy() -> Command {
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env_remove("NO_COLOR");
    cmd
}

fn assert_plain_help_on_stderr(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("USAGE:"), "help goes to stderr: {stderr:?}");
    assert!(!stderr.contains("\x1b["), "no ANSI escapes: {stderr:?}");
}

#[test]
fn bare_sopsy_help_on_a_piped_stderr_is_plain() {
    assert_plain_help_on_stderr(&mut bare_sopsy());
}

#[test]
fn bare_sopsy_help_under_no_color_is_plain() {
    assert_plain_help_on_stderr(bare_sopsy().env("NO_COLOR", "1"));
}
