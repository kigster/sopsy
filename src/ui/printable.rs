//! Text from elsewhere, made safe to print.

use std::fmt::{Display, Write};

/// `text` with every character that could change how a terminal shows the rest
/// written as an escape: control characters, which can clear the screen or
/// start a new line, and those that turn the direction of the text.
///
/// Use it for every path, name and message that comes from a project, since
/// anyone can have written them.
pub(crate) fn printable(text: impl Display) -> String {
    let mut safe = String::new();
    for character in text.to_string().chars() {
        if character.is_control() || reorders_or_hides(character) {
            let _ = write!(safe, "{}", character.escape_debug());
        } else {
            safe.push(character);
        }
    }
    safe
}

/// Line separators and the invisible marks of <https://trojansource.codes/>.
fn reorders_or_hides(character: char) -> bool {
    matches!(
        character,
        '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_harmful_characters_are_escaped() {
        for (text, expected) in [
            (
                "/home/ada/it's a \"caf\u{e9}\"",
                "/home/ada/it's a \"caf\u{e9}\"",
            ),
            ("\u{1b}[2J\rnew\nline", "\\u{1b}[2J\\rnew\\nline"),
            ("\u{9b}2J\u{7f}", "\\u{9b}2J\\u{7f}"),
            ("a\u{202e}b\u{200b}", "a\\u{202e}b\\u{200b}"),
        ] {
            assert_eq!(printable(text), expected);
        }
    }
}
