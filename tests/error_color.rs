//! The fatal-error line the binary prints when a command fails follows the
//! same color rules as the rest of the output: no ANSI escapes under
//! `--no-color`, under `NO_COLOR`, or when stderr is not a terminal.
//!
//! `assert_cmd` captures stderr through a pipe, so every case here is also a
//! non-TTY case; the TTY decision and the `--no-color` flag on a terminal are
//! unit-tested in `src/ui/fatal.rs`.

use assert_cmd::Command;

/// `sopsy decrypt` of a file that does not exist: fails after argument
/// parsing, so the error reaches `main`.
fn failing_decrypt() -> Command {
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("FORCE_COLOR");
    cmd
}

fn assert_plain_failure(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("✗"), "the failure glyph stays: {stderr:?}");
    assert!(
        stderr.contains("/no/such/file"),
        "it failed for the expected reason: {stderr:?}"
    );
    assert!(
        !stderr.contains("\x1b["),
        "stderr must carry no ANSI escapes: {stderr:?}"
    );
}

#[test]
fn no_color_flag_keeps_the_fatal_error_plain() {
    assert_plain_failure(failing_decrypt().args(["--no-color", "decrypt", "/no/such/file"]));
}

#[test]
fn no_color_env_keeps_the_fatal_error_plain() {
    assert_plain_failure(
        failing_decrypt()
            .env("NO_COLOR", "1")
            .args(["decrypt", "/no/such/file"]),
    );
}

#[test]
fn a_piped_stderr_keeps_the_fatal_error_plain() {
    assert_plain_failure(failing_decrypt().args(["decrypt", "/no/such/file"]));
}
