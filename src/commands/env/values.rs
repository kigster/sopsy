//! `sopsy set` / `sopsy unset`: change one value in an encrypted file through
//! `sops set --value-stdin` / `sops unset`.

use std::io::IsTerminal;
use std::path::Path;

use super::encrypted_file_type;
use crate::cli::{SetArgs, UnsetArgs};
use crate::commands::keys::prompt_for_yubikey_if_needed;
use crate::error::{Error, Result};
use crate::shell_words;
use crate::sops::{self, FileType};
use crate::ui::{Ui, printable};

/// Set one value. Asks for it (hidden) when omitted at a terminal, and reads
/// stdin without one, so secrets need not appear on the command line.
pub fn set(ui: &Ui, args: &SetArgs) -> Result<()> {
    let path = tree_path(&args.key)?;
    sops::ensure_available()?;
    let file_type = editable_file_type(&args.file, args.file_type)?;
    let value = match &args.value {
        Some(value) => value.clone(),
        None => match missing_value_source(ui.is_interactive(), std::io::stdin().is_terminal()) {
            ValueSource::Prompt => ui.secret(&format!("Value for {}:", args.key), "VALUE")?,
            ValueSource::Stdin => non_empty_stdin_value(&args.key, read_stdin_value()?)?,
            ValueSource::Refuse => {
                return Err(Error::NonInteractive {
                    prompt: format!("the value of {}", args.key),
                    flag: "VALUE, or pipe it on stdin".into(),
                });
            }
        },
    };
    prompt_for_yubikey_if_needed(ui)?;
    sops::set_value(&args.file, file_type, &path, &json_string(&value))?;
    ui.success(format!("set `{}` in {}", args.key, args.file.display()));
    Ok(())
}

/// Remove one value.
pub fn unset(ui: &Ui, args: &UnsetArgs) -> Result<()> {
    let path = tree_path(&args.key)?;
    sops::ensure_available()?;
    let file_type = editable_file_type(&args.file, args.file_type)?;
    prompt_for_yubikey_if_needed(ui)?;
    sops::unset_value(&args.file, file_type, &path)?;
    ui.success(format!(
        "removed `{}` from {}",
        args.key,
        args.file.display()
    ));
    Ok(())
}

/// `set` and `unset` address keys, which a binary file does not have.
fn editable_file_type(file: &Path, explicit: Option<FileType>) -> Result<FileType> {
    let file_type = encrypted_file_type(file, explicit)?;
    if file_type == FileType::Binary {
        return Err(Error::Validation(format!(
            "{} is a binary file and has no keys; edit it with `sopsy edit`",
            file.display()
        )));
    }
    Ok(file_type)
}

/// Where `set` gets a value missing from the command line.
#[derive(Debug, PartialEq, Eq)]
enum ValueSource {
    /// Ask for it, hidden.
    Prompt,
    /// Read it from a pipe or a file.
    Stdin,
    /// Prompts are off and stdin is a terminal: reading it would wait for
    /// input nobody types (and echo a secret), so fail instead.
    Refuse,
}

fn missing_value_source(interactive: bool, stdin_is_terminal: bool) -> ValueSource {
    match (interactive, stdin_is_terminal) {
        (true, _) => ValueSource::Prompt,
        (false, false) => ValueSource::Stdin,
        (false, true) => ValueSource::Refuse,
    }
}

/// An empty pipe (or a lone line ending) is a mistake, such as an unset
/// variable or a closed stdin, not a request for an empty value: refuse it.
/// An empty value is stored only when given on the command line.
fn non_empty_stdin_value(key: &str, value: String) -> Result<String> {
    if value.is_empty() {
        let command = match shell_words::argument(key) {
            Some(key) => format!("sopsy set {key} \"\""),
            None => "sopsy set KEY \"\"".into(),
        };
        return Err(Error::Validation(format!(
            "no value for {} on stdin; to store an empty value, pass it explicitly: {command}",
            printable(key)
        )));
    }
    Ok(value)
}

fn read_stdin_value() -> Result<String> {
    use std::io::Read;
    let mut value = String::new();
    std::io::stdin().read_to_string(&mut value)?;
    Ok(without_line_ending(&value).to_string())
}

/// Drop the one line ending a pipe or a heredoc adds (`\n` or `\r\n`); any
/// other trailing whitespace is part of the value.
fn without_line_ending(value: &str) -> &str {
    value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value)
}

/// A top-level key as a sops tree path (`API_KEY` → `["API_KEY"]`). A key that
/// starts with `[` is taken as a full sops path and passed through as given.
/// An empty or blank key is an error: it would write a nameless entry.
fn tree_path(key: &str) -> Result<String> {
    let key = key.trim();
    if key.is_empty() {
        return Err(Error::Validation(
            "the key is empty; give a name such as API_KEY".into(),
        ));
    }
    if key.starts_with('[') {
        Ok(key.to_string())
    } else {
        Ok(format!("[{}]", json_string(key)))
    }
}

/// `value` as a JSON string literal, which is what `sops set` expects.
fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_become_sops_tree_paths() {
        assert_eq!(tree_path("API_KEY").unwrap(), r#"["API_KEY"]"#);
        assert_eq!(
            tree_path(r#"["db"]["password"]"#).unwrap(),
            r#"["db"]["password"]"#
        );
    }

    #[test]
    fn empty_and_blank_keys_are_errors() {
        for key in ["", "   ", "\t\n"] {
            let err = tree_path(key).unwrap_err().to_string();
            assert!(err.contains("the key is empty"), "{key:?}: {err}");
        }
    }

    #[test]
    fn values_are_json_strings() {
        assert_eq!(json_string("plain"), r#""plain""#);
        assert_eq!(json_string("a\"b\\c\nd\r\te"), r#""a\"b\\c\nd\r\te""#);
        assert_eq!(json_string("\u{1}"), r#""\u0001""#);
    }

    #[test]
    fn a_missing_value_is_asked_for_piped_or_refused() {
        assert_eq!(missing_value_source(true, true), ValueSource::Prompt);
        assert_eq!(missing_value_source(false, false), ValueSource::Stdin);
        assert_eq!(missing_value_source(false, true), ValueSource::Refuse);
    }

    #[test]
    fn an_empty_stdin_value_is_refused() {
        let err = non_empty_stdin_value("K", String::new()).unwrap_err();
        assert!(err.to_string().contains("no value for K on stdin"), "{err}");
        assert_eq!(non_empty_stdin_value("K", " ".into()).unwrap(), " ");
    }

    #[test]
    fn only_one_line_ending_is_dropped() {
        assert_eq!(without_line_ending("v\n"), "v");
        assert_eq!(without_line_ending("v\r\n"), "v");
        assert_eq!(without_line_ending("v\n\n"), "v\n");
        assert_eq!(without_line_ending("v "), "v ");
        assert_eq!(without_line_ending("v"), "v");
    }
}
