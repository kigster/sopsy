//! `sopsy dotenv run [FILE] -- COMMAND`: run a command line through `/bin/sh`
//! with the decrypted values sourced.

use super::{exports, shell, shell_variables};
use crate::cli::DotenvRunArgs;
use crate::commands::env;
use crate::error::Result;
use crate::ui::Ui;

/// Write the values of `args.file` as `export` lines to a private temporary
/// file and replace sopsy with `/bin/sh`, which deletes that file, sources it
/// and runs the command. On Unix the exit status and signals are the shell's.
pub fn run(ui: &Ui, args: &DotenvRunArgs) -> Result<()> {
    let vars = shell_variables(ui, &args.file)?;
    if args.pristine {
        // stdout belongs to the command, so this goes to stderr.
        eprintln!("sopsy: {}", env::pristine_message(shell::SHELL, vars.len()));
    }
    let temp = shell::write_temp_file(&exports::export_lines(&vars))?;
    let command = shell::shell_command(&temp, &args.command, args.pristine);
    ui.flush();
    let result = env::exec(command, shell::SHELL, args.pristine);
    // Reached only when the shell did not start (or, off Unix, after it ran).
    shell::discard(&temp);
    result
}
