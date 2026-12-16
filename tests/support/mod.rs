//! Helpers shared by integration tests. Include with `mod support;`.

// Each integration test is its own crate and uses only some of these helpers.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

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
