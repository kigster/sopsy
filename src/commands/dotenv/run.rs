//! `sopsy dotenv run [FILE] -- COMMAND`: run a command line through `/bin/sh`
//! with the decrypted values sourced.

use super::environment::{self, Inheritance};
use super::{exports, shell, shell_variables};
use crate::cli::DotenvRunArgs;
use crate::commands::env;
use crate::error::Result;
use crate::ui::Ui;

/// Write the values of `args.file` as `export` lines to a private temporary
/// file and replace sopsy with `/bin/sh`, which deletes that file, sources it
/// and runs the command. The shell inherits only the allowlisted variables,
/// or, with `--with-current-env`, all but the disallowlisted ones. On Unix the
/// exit status and signals are the shell's.
pub fn run(ui: &Ui, args: &DotenvRunArgs) -> Result<()> {
    let mode = Inheritance::from_flags(args.with_current_env, args.ignore_disallow_list);
    let lists = environment::lists_for(mode)?;
    let vars = shell_variables(ui, &args.file, &lists)?;
    // Before any plaintext is on disk, and before the shell replaces sopsy.
    crate::projects::remember_current();
    let inherited = environment::inherited(mode, &lists, std::env::vars_os());
    let temp = shell::write_temp_file(&exports::export_lines(&vars))?;
    let command = shell::shell_command(&temp, &args.command, inherited);
    ui.flush();
    let result = env::exec(command, shell::SHELL, false);
    // Reached only when the shell did not start (or, off Unix, after it ran).
    shell::discard(&temp);
    result
}
