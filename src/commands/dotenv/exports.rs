//! Decrypted values as shell `export` lines.
//!
//! The lines are built from the parsed values, never by rewriting the
//! decrypted text: every value is single-quoted, so `#`, `$`, spaces, quotes
//! and newlines arrive unchanged, and comments and blank lines never reach a
//! shell.

use crate::error::{Error, Result};

/// Variables that change how a shell parses or runs what follows, run code
/// in an interactive shell (prompts expand `$(…)` in bash, and in zsh with
/// `PROMPT_SUBST`), make zsh load code from elsewhere, or that a shell will not
/// let a script set. `sopsy run` already refuses the ones that change which
/// code a program loads (`env::BLOCKED_VARIABLES`).
pub const SHELL_VARIABLES: &[&str] = &[
    "IFS",
    "CDPATH",
    // prompts and the hook bash runs before each one
    "PROMPT_COMMAND",
    "PS0",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "PROMPT",
    "PROMPT2",
    "PROMPT3",
    "PROMPT4",
    "RPROMPT",
    "RPROMPT2",
    "RPS1",
    "RPS2",
    // where zsh reads its startup files and autoloads functions from
    "ZDOTDIR",
    "FPATH",
    "OPTIND",
    "SHELLOPTS",
    "BASHOPTS",
    "GLOBIGNORE",
    "PPID",
    "UID",
    "EUID",
];

/// Refuse a name a shell cannot `export`, or one in [`SHELL_VARIABLES`].
pub fn check_shell_names(vars: &[(String, String)]) -> Result<()> {
    for (name, _) in vars {
        if !is_shell_identifier(name) {
            return Err(Error::Validation(format!(
                "`{name}` is not a shell variable name (letters, digits and `_`, not \
                 starting with a digit), so `sopsy dotenv` cannot export it"
            )));
        }
        if SHELL_VARIABLES.contains(&name.as_str()) {
            return Err(Error::Validation(format!(
                "the encrypted file sets `{name}`, which changes how a shell runs \
                 commands; `sopsy dotenv` refuses it"
            )));
        }
    }
    Ok(())
}

fn is_shell_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// One `export NAME='value'` line per variable.
pub fn export_lines(vars: &[(String, String)]) -> String {
    vars.iter()
        .map(|(name, value)| format!("export {name}={}\n", single_quote(value)))
        .collect()
}

/// `value` as one single-quoted shell word: a `'` inside becomes `'\''`.
fn single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn every_value_is_single_quoted() {
        let vars = pairs(&[
            ("PLAIN", "bar"),
            ("HASH", "pa#ss"),
            ("DOLLAR", "ab$cd"),
            ("SPACES", "hello world"),
            ("QUOTE", "it's"),
            ("LINES", "a\nb"),
            ("EMPTY", ""),
        ]);
        assert_eq!(
            export_lines(&vars),
            "export PLAIN='bar'\n\
             export HASH='pa#ss'\n\
             export DOLLAR='ab$cd'\n\
             export SPACES='hello world'\n\
             export QUOTE='it'\\''s'\n\
             export LINES='a\nb'\n\
             export EMPTY=''\n"
        );
    }

    #[test]
    fn names_a_shell_cannot_export_are_refused() {
        for name in ["1ABC", "A-B", "A.B", "ÄPFEL"] {
            let err = check_shell_names(&pairs(&[(name, "v")])).unwrap_err();
            assert!(
                err.to_string().contains("is not a shell variable name"),
                "{name}: {err}"
            );
        }
        assert!(check_shell_names(&pairs(&[("_A1", "v"), ("db_url", "v")])).is_ok());
    }

    #[test]
    fn variables_that_steer_the_shell_are_refused() {
        for name in SHELL_VARIABLES {
            let err = check_shell_names(&pairs(&[(name, "v")])).unwrap_err();
            assert!(
                err.to_string().contains(&format!("`{name}`")),
                "{name}: {err}"
            );
        }
    }
}
