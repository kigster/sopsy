//! `sopsy dotenv decrypt [-o OUTPUT] [FILE]`: `export NAME='value'` lines.

use super::environment::{self, Inheritance};
use super::{exports, shell_variables};
use crate::cli::DotenvDecryptArgs;
use crate::commands::secrets;
use crate::error::Result;
use crate::ui::Ui;

/// Print the values of `args.file` as `export` lines on stdout, for
/// `eval` in `.envrc` (captured first, so a failure is not lost), or write them to `-o OUTPUT` with the
/// rules `sopsy decrypt -o` follows.
pub fn decrypt(ui: &Ui, args: &DotenvDecryptArgs) -> Result<()> {
    let lists = environment::lists_for(Inheritance::Allowlisted)?;
    let vars = shell_variables(ui, &args.file, &lists)?;
    ui.flush();
    let lines = exports::export_lines(&vars);
    secrets::deliver_plaintext(ui, args.output.as_deref(), lines.as_bytes(), "exports")
}
