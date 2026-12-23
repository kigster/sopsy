//! Values as words of a shell command.
//!
//! Most of these commands are printed for someone to paste, and a value in one
//! can come from another person's pull request: a member's name, a file, a
//! branch. In single quotes a shell expands nothing. `{:?}` is Rust's quoting,
//! where a shell still runs `$(…)` and backticks, so never use it here.

use std::path::Path;

use crate::ui::printable;

/// Why no command is printed, for the user, after "it" or "a name".
pub(crate) const NOT_SHOWN: &str = "holds characters that cannot be shown safely";

/// `text` as one word, always in single quotes: a `'` inside becomes `'\''`.
/// For commands that a program reads. In one to paste, use [`argument`] or
/// [`option_value`].
pub(crate) fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// `text` as the value of an option in a command to paste: bare when a shell
/// leaves it alone, otherwise quoted. `None` when a terminal would not show it
/// as it is: what the user sees and copies would then be another value, so the
/// caller says in words what to do.
pub(crate) fn option_value(text: &str) -> Option<String> {
    if printable(text) != text {
        return None;
    }
    let is_plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/+:@%,".contains(c));
    Some(if is_plain {
        text.to_string()
    } else {
        quoted(text)
    })
}

/// `text` as the last arguments of a command to paste: [`option_value`], after
/// a `--` when it would be read as a flag.
pub(crate) fn argument(text: &str) -> Option<String> {
    let word = option_value(text)?;
    Some(if text.starts_with('-') {
        format!("-- {word}")
    } else {
        word
    })
}

/// [`argument`] for a path. `None` also when it is not UTF-8.
pub(crate) fn path_argument(path: &Path) -> Option<String> {
    argument(path.to_str()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_words_stay_bare_and_the_rest_is_quoted() {
        for (text, word) in [
            ("config/app.yaml.2026-11-03.235007-1.bak", None),
            ("ada@example.com", None),
            ("my app.bak", Some("'my app.bak'")),
            ("it's.bak", Some(r"'it'\''s.bak'")),
            ("$(touch ran)", Some("'$(touch ran)'")),
            ("`touch ran`", Some("'`touch ran`'")),
            ("$HOME", Some("'$HOME'")),
            ("a \"b\" \\c", Some("'a \"b\" \\c'")),
            // zsh replaces `=ls` with the path of `ls`.
            ("=ls", Some("'=ls'")),
            ("~", Some("'~'")),
            ("", Some("''")),
            ("Jos\u{e9}", Some("'Jos\u{e9}'")),
        ] {
            assert_eq!(option_value(text).unwrap(), word.unwrap_or(text));
        }
        assert_eq!(quoted("/opt/bin/sopsy"), "'/opt/bin/sopsy'");
        assert_eq!(quoted("/o'brien/sopsy"), r"'/o'\''brien/sopsy'");
    }

    #[test]
    fn a_leading_dash_is_not_a_flag() {
        assert_eq!(argument("-rf").unwrap(), "-- -rf");
        assert_eq!(argument("--all of it").unwrap(), "-- '--all of it'");
        assert_eq!(argument("a-b").unwrap(), "a-b");
        assert_eq!(option_value("-rf").unwrap(), "-rf");
    }

    #[test]
    fn what_cannot_be_shown_is_no_word() {
        for text in [
            "a\nb",
            "a\u{1b}[2J",
            "a\r",
            "a\tb",
            "a\u{202e}b",
            "a\u{200b}",
        ] {
            assert_eq!(option_value(text), None, "{text:?}");
            assert_eq!(argument(text), None, "{text:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_is_not_utf8_is_no_word() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"a\xffb"));
        assert_eq!(path_argument(path), None);
        assert_eq!(path_argument(Path::new("a b")).unwrap(), "'a b'");
    }
}
