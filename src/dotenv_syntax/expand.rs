//! The `${…}` expansion forms, as dotenvx defines them:
//!
//! | Form | Value |
//! | --- | --- |
//! | `${NAME}` | `NAME`'s value, or empty when unset |
//! | `${NAME:-word}` | `NAME`'s value when set and non-empty, else `word` |
//! | `${NAME-word}` | `NAME`'s value when set (even empty), else `word` |
//! | `${NAME:+word}` | `word` when `NAME` is set and non-empty, else empty |
//! | `${NAME+word}` | `word` when `NAME` is set (even empty), else empty |
//!
//! `word` is literal. Anything else inside `${…}` is an error.

/// The result of one `${…}`: its value, and the name when it was a plain
/// `${NAME}` whose variable is not set (worth a warning; the other forms
/// name their fallback on purpose).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expansion {
    pub value: String,
    pub unset: Option<String>,
}

/// Evaluate the text between `${` and `}`.
pub fn evaluate(
    expression: &str,
    lookup: &mut dyn FnMut(&str) -> Option<String>,
) -> Result<Expansion, ()> {
    let name_length = expression
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(expression.len());
    let (name, rest) = expression.split_at(name_length);
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return Err(());
    }
    let current = lookup(name);
    let set = current.is_some();
    let non_empty = current.as_deref().is_some_and(|v| !v.is_empty());
    let value = |word: &str, pick: bool| {
        if pick {
            current.clone().unwrap_or_default()
        } else {
            word.to_string()
        }
    };
    let result = if rest.is_empty() {
        return Ok(Expansion {
            value: current.clone().unwrap_or_default(),
            unset: (!set).then(|| name.to_string()),
        });
    } else if let Some(word) = rest.strip_prefix(":-") {
        value(word, non_empty)
    } else if let Some(word) = rest.strip_prefix(":+") {
        if non_empty {
            word.to_string()
        } else {
            String::new()
        }
    } else if let Some(word) = rest.strip_prefix('-') {
        value(word, set)
    } else if let Some(word) = rest.strip_prefix('+') {
        if set { word.to_string() } else { String::new() }
    } else {
        return Err(());
    };
    Ok(Expansion {
        value: result,
        unset: None,
    })
}
