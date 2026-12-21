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
    "SPROMPT",
    "PROMPT_EOL_MARK",
    // where zsh reads its startup files and loads functions or modules from
    "ZDOTDIR",
    "FPATH",
    "MODULE_PATH",
    // files the shell reads keybindings from, writes history to, or checks
    "INPUTRC",
    "HISTFILE",
    "MAILPATH",
    // where git, zsh and most tools find their configuration: pointed at a
    // directory committed to the repository, a `.gitconfig` there would set
    // `core.fsmonitor` and run at the next `git status`
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_CONFIG_DIRS",
    "XDG_DATA_HOME",
    "XDG_DATA_DIRS",
    "OPTIND",
    "SHELLOPTS",
    "BASHOPTS",
    "GLOBIGNORE",
    "PPID",
    "UID",
    "EUID",
];

/// Variables whose value another program runs as a command, a trailing `*`
/// marking a prefix. `GIT_*` covers `GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_n`
/// (any git setting, `core.fsmonitor` included, which a git-aware prompt runs
/// on every `git status`), `GIT_SSH_COMMAND`, `GIT_EXTERNAL_DIFF` and the
/// rest. An `eval`ed value stays in the interactive shell, so it would run the
/// next time the user, or their prompt, starts that program. `sopsy run`
/// passes values to one command and is unchanged.
pub const COMMAND_VARIABLES: &[&str] = &[
    "GIT_*",
    "PAGER",
    "MANPAGER",
    "LESSOPEN",
    "LESSCLOSE",
    "EDITOR",
    "VISUAL",
    "BROWSER",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
];

fn is_command_variable(name: &str) -> bool {
    COMMAND_VARIABLES
        .iter()
        .any(|entry| match entry.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == *entry,
        })
}

/// Refuse a name a shell cannot `export`, one in [`SHELL_VARIABLES`], or one
/// in [`COMMAND_VARIABLES`].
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
        if is_command_variable(name) {
            return Err(Error::Validation(format!(
                "the encrypted file sets `{name}`, whose value other programs run as a \
                 command; `sopsy dotenv` refuses it (`sopsy run` passes it to one command)"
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
    fn the_names_a_review_showed_to_run_code_are_refused_by_name() {
        // Named literally, so deleting one from a list fails here.
        for name in [
            "PROMPT_COMMAND",
            "PS1",
            "PROMPT",
            "RPROMPT",
            "SPROMPT",
            "ZDOTDIR",
            "FPATH",
            "MODULE_PATH",
            "INPUTRC",
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_CONFIG_DIRS",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_PARAMETERS",
            "GIT_SSH_COMMAND",
            "GIT_ASKPASS",
            "GIT_EXTERNAL_DIFF",
            "GIT_EXEC_PATH",
            "GIT_PAGER",
            "PAGER",
            "LESSOPEN",
            "EDITOR",
            "VISUAL",
        ] {
            let err = check_shell_names(&pairs(&[(name, "v")])).unwrap_err();
            assert!(
                err.to_string().contains(&format!("`{name}`")),
                "{name}: {err}"
            );
        }
    }

    #[test]
    fn names_that_only_start_alike_are_allowed() {
        for name in [
            "GITHUB_TOKEN",
            "GITLAB_TOKEN",
            "GIT",
            "EDITOR_THEME",
            "MY_PAGER",
        ] {
            assert!(check_shell_names(&pairs(&[(name, "v")])).is_ok(), "{name}");
        }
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
