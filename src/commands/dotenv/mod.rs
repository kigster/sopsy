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
mod environment;
mod exports;
mod run;
mod shell;

pub use exports::{COMMAND_VARIABLES, SHELL_VARIABLES};

/// Dispatch a `sopsy dotenv` subcommand.
pub fn run(ui: &Ui, command: &DotenvCommand) -> Result<()> {
    match command {
        DotenvCommand::Decrypt(args) => decrypt::decrypt(ui, args),
        DotenvCommand::Run(args) => run::run(ui, args),
    }
}

/// The checked values of the encrypted dotenv `file`, read as dotenv syntax
/// (quotes removed, `${NAME}` expanded; see [`crate::dotenv_syntax`]). A
/// `${NAME}` reads only inherited variables the allowlist of `lists` names.
/// Notices go to stderr, since stdout may be `eval`ed, and name keys only.
fn shell_variables(
    ui: &Ui,
    file: &std::path::Path,
    lists: &crate::env_policy::EnvironmentLists,
) -> Result<Vec<(String, String)>> {
    let stored =
        crate::commands::env::decrypt_variables(ui, &[file], Some(crate::sops::FileType::Dotenv))?;
    let environment = |name: &str| {
        lists
            .allows(name)
            .then(|| std::env::var(name).ok())
            .flatten()
    };
    let interpreted = crate::dotenv_syntax::interpret(&stored, &environment);
    for notice in &interpreted.notices {
        crate::ui::stderr::warn(notice_message(notice));
    }
    exports::check_shell_names(&interpreted.vars)?;
    Ok(interpreted.vars)
}

fn notice_message(notice: &crate::dotenv_syntax::Notice) -> String {
    use crate::dotenv_syntax::Notice;
    match notice {
        Notice::AsStored { key } => format!(
            "`{key}` is not valid dotenv syntax, so its value is used exactly as stored; \
             quote it to silence this"
        ),
        // The name inside `${…}` is text of the value, which may be a secret
        // that only looks like a reference, so the warning names the key alone.
        Notice::Unset { key, .. } => format!(
            "`{key}` refers with `${{…}}` to a variable that is not set earlier in the file, \
             nor on the `dotenv.environment.allowlist` in .sopsy.yml; it expands to empty. \
             To keep a literal `$`, single-quote the value"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::notice_message;
    use crate::dotenv_syntax::Notice;

    #[test]
    fn an_unset_warning_names_the_key_but_no_text_of_the_value() {
        let message = notice_message(&Notice::Unset {
            key: "PASSWORD".into(),
            name: "Qx9z".into(),
        });
        assert!(message.contains("`PASSWORD`"), "{message}");
        assert!(!message.contains("Qx9z"), "{message}");
    }
}
