//! Helpers shared by integration tests. Include with `mod support;`.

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
    std::fs::write(
        &fake,
        format!("#!/bin/sh\ncat >&2 <<'{HEREDOC_END}'\n{message}\n{HEREDOC_END}\nexit 128\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fake
}
