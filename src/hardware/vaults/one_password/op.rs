//! Running `op`, the 1Password command-line tool. sopsy never bundles it.

use std::ffi::OsString;
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::installer_guard::installer_binary;

/// Environment variable that overrides the `op` binary.
pub const BIN_ENV: &str = "SOPSY_OP_BIN";

/// The tool's executable, and its name in messages.
pub const OP: &str = "op";

/// The binary to run: what [`BIN_ENV`] names, else `op` from `PATH`.
///
/// Debug and test builds run only a named binary: a real `op` could ask for
/// Touch ID, or write to the developer's own vault.
fn binary() -> OsString {
    installer_binary(BIN_ENV, OP)
}

/// The binary [`command`] runs, resolved on `PATH`; `None` when not installed.
pub(super) fn resolved_path() -> Option<PathBuf> {
    which::which(binary()).ok()
}

/// An `op` command for `account` (`op`'s own choice when `None`).
pub(super) fn command(account: Option<&str>) -> Command {
    let mut command = Command::new(binary());
    // sopsy parses what it asks for, whatever format the user's shell prefers.
    command.env_remove("OP_FORMAT");
    if let Some(account) = account {
        command.args(["--account", account]);
    }
    command
}

/// Run `command` with `input` on its stdin and return its stdout. A failure
/// carries `op`'s stderr, with `secret` blanked out of it.
pub(super) fn run(
    command: &mut Command,
    input: Option<&str>,
    secret: Option<&str>,
) -> Result<String> {
    let mut child = command
        .stdin(match input {
            Some(_) => Stdio::piped(),
            None => Stdio::null(),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // A tool that exits without reading its stdin closes the pipe; its
        // exit status, checked below, is the error worth reporting.
        if let Err(err) = stdin.write_all(input.as_bytes())
            && err.kind() != ErrorKind::BrokenPipe
        {
            return Err(err.into());
        }
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let mut message = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if let Some(secret) = secret {
        message = message.replace(secret, "<redacted>");
    }
    Err(Error::ProcessFailed {
        tool: OP.to_string(),
        code: output.status.code().unwrap_or(-1),
        message,
    })
}
