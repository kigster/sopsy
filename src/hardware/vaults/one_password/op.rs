//! Running `op`, the 1Password command-line tool. sopsy never bundles it.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

use super::NAME;
use crate::error::{Error, Result};
use crate::hardware::vaults::patience::{self, Patience};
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

/// For calls that only the program answers.
pub(super) const ASKS_NOBODY: Patience = Patience::Program;

/// For calls that need the user's account, so 1Password may ask for Touch ID.
pub(super) const MAY_ASK: Patience = Patience::Person(NAME);

/// Run `command` with `input` on its stdin and return its stdout. A failure
/// carries `op`'s stderr, with `secret` blanked out of it. One that does not
/// answer in time is a [`patience::is_timeout`] error.
pub(super) fn run(
    command: &mut Command,
    input: Option<&str>,
    secret: Option<&str>,
    patience: Patience,
) -> Result<String> {
    let output = match patience.output(command, input) {
        Err(err) if patience::is_timeout(&err) => {
            let subcommand: Vec<String> = command
                .get_args()
                .map(|word| word.to_string_lossy().into_owned())
                .take_while(|word| !word.starts_with("op://"))
                .collect();
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "`op {}` did not answer within {} seconds",
                    subcommand.join(" "),
                    patience.limit().as_secs()
                ),
            )));
        }
        output => output?,
    };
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
