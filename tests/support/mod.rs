//! Helpers shared by integration tests. Include with `mod support;`.

// Each integration test is its own crate and uses only some of these helpers.
#![allow(dead_code)]

pub mod cwd_env;
pub mod fake_keyring;
pub mod fake_op;
pub mod machine;
pub mod private_home;
pub mod sandbox;
#[cfg(unix)]
pub mod terminal;

pub use private_home::sopsy;

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;

/// The line that ends the fake git's quoted here-document.
const HEREDOC_END: &str = "SOPSY_FAKE_GIT_MESSAGE_END";

/// A fake git, injected through `SOPSY_GIT_BIN`, that fails every command
/// with `message` on stderr and exit 128, as git does both outside a
/// repository and when it cannot read one.
///
/// The message is printed from a quoted here-document, so the shell expands
/// nothing in it: quotes, `$`, backslashes and backticks come out verbatim.
pub fn fake_git(dir: &Path, message: &str) -> PathBuf {
    assert!(
        !message.lines().any(|line| line == HEREDOC_END),
        "a fake git message must not contain the line {HEREDOC_END}"
    );
    let fake = dir.join("fake-git");
    write_executable(
        &fake,
        format!("#!/bin/sh\ncat >&2 <<'{HEREDOC_END}'\n{message}\n{HEREDOC_END}\nexit 128\n"),
    );
    fake
}

/// Write `contents` verbatim to `path` and make it executable. Unlike the
/// crate's `write_sh_script`, this adds no shebang: `contents` starts with
/// its own `#!` line.
///
/// A child `sh` writes the file, so the test process never holds it open for
/// writing. Written in-process, a child that another test thread forks in
/// that window inherits the descriptor until it execs, and Linux refuses to
/// run the script meanwhile (`ETXTBSY`, issue #86).
pub fn write_executable(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let path = path.as_ref();
    let mut writer = Command::new("/bin/sh")
        .args(["-c", r#"cat > "$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(contents.as_ref())
        .unwrap();
    let status = writer.wait().unwrap();
    assert!(
        status.success(),
        "writing {} failed: {status}",
        path.display()
    );
}

/// Copy the program `from` to `to`, for a test that runs the copy. A child `cp`
/// does it, for the same reason as in [`write_executable`].
pub fn copy_executable(from: impl AsRef<Path>, to: impl AsRef<Path>) {
    let (from, to) = (from.as_ref(), to.as_ref());
    let status = std::process::Command::new("/bin/cp")
        .arg(from)
        .arg(to)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "copying {} to {} failed: {status}",
        from.display(),
        to.display()
    );
}

/// A temp dir with an age key (`key.txt`), a `.sops.yaml` and
/// `.env.encrypted` holding `dotenv`, made with the real `sops` and `age`.
pub fn encrypted_dotenv(dotenv: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("key.txt");
    let out = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(&key)
        .output()
        .expect("age-keygen should be installed");
    let public = String::from_utf8_lossy(&out.stderr)
        .lines()
        .find_map(|l| l.split("Public key:").nth(1).map(|s| s.trim().to_string()))
        .unwrap();
    std::fs::write(
        dir.path().join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {public}\n"),
    )
    .unwrap();
    std::fs::write(dir.path().join(".env"), dotenv).unwrap();
    let enc = StdCommand::new("sops")
        .current_dir(dir.path())
        .args([
            "--encrypt",
            "--input-type",
            "dotenv",
            "--output-type",
            "dotenv",
        ])
        .args(["--filename-override", ".env.encrypted", ".env"])
        .output()
        .expect("sops should be installed");
    assert!(
        enc.status.success(),
        "{}",
        String::from_utf8_lossy(&enc.stderr)
    );
    std::fs::write(dir.path().join(".env.encrypted"), enc.stdout).unwrap();
    std::fs::remove_file(dir.path().join(".env")).unwrap();
    dir
}

/// The compiled `sopsy`, run in `dir` with its `key.txt` and no prompts.
pub fn sopsy_in(dir: &Path) -> Command {
    let mut cmd = sopsy();
    cmd.current_dir(dir)
        .env("SOPSY_KEYS_FILE", dir.join("key.txt"))
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env("SOPSY_CARGO_BIN", "/nonexistent/sopsy-test-cargo")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_KEY_FILE")
        .arg("--non-interactive");
    cmd
}
