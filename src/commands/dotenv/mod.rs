//! `sopsy dotenv`: an encrypted dotenv file as shell `export` lines.
//!
//! - `sopsy dotenv decrypt [FILE]` prints them, for `eval` in `.envrc`
//!   ([`decrypt`]).
//! - `sopsy dotenv run [FILE] -- COMMAND` sources them in `/bin/sh` and runs
//!   the command as one shell command line, so it can expand them ([`run`]).
//!
//! `FILE` defaults to `.env.encrypted` and is always read as dotenv. The values
//! pass the same checks as `sopsy run` (`env::BLOCKED_VARIABLES`), plus the
//! shell's own ([`SHELL_VARIABLES`]).

use crate::cli::DotenvCommand;
use crate::error::Result;
use crate::ui::Ui;

mod decrypt;
mod exports;
mod run;
mod shell;

pub use exports::SHELL_VARIABLES;

/// Dispatch a `sopsy dotenv` subcommand.
pub fn run(ui: &Ui, command: &DotenvCommand) -> Result<()> {
    match command {
        DotenvCommand::Decrypt(args) => decrypt::decrypt(ui, args),
        DotenvCommand::Run(args) => run::run(ui, args),
    }
}

/// The checked values of the encrypted dotenv `file`.
fn shell_variables(ui: &Ui, file: &std::path::Path) -> Result<Vec<(String, String)>> {
    let vars =
        crate::commands::env::decrypt_variables(ui, &[file], Some(crate::sops::FileType::Dotenv))?;
    exports::check_shell_names(&vars)?;
    Ok(vars)
}
