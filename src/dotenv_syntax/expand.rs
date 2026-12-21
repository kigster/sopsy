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
//! `word` is literal text in which a nested `${…}` expands in turn, and only
//! when the word is used: `${UNSET:-${HOST}}` gives `HOST`'s value. Anything
//! else inside `${…}` is an error, and so is nesting deeper than
//! [`MAX_NESTING`], which keeps the work linear and the recursion shallow.

/// The deepest a `${…}` may nest inside another one.
pub const MAX_NESTING: usize = 8;

/// The index in `chars` of the `}` that closes a `${` whose text starts at
/// `start`, counting the `${` nested inside it; `None` when it never closes
/// or nests deeper than [`MAX_NESTING`].
pub fn closing_brace(chars: &[char], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut index = start;
    while index < chars.len() {
        match chars[index] {
            '$' if chars.get(index + 1) == Some(&'{') => {
                depth += 1;
                if depth >= MAX_NESTING {
                    return None;
                }
                index += 1;
            }
            '}' if depth == 0 => return Some(index),
            '}' => depth -= 1,
            _ => {}
        }
        index += 1;
    }
    None
}

/// The result of one `${…}`: its value, and the names of plain `${NAME}`
/// references in it whose variables are not set (worth a warning; the other
/// forms name their fallback on purpose).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expansion {
    pub value: String,
    pub unset: Vec<String>,
}

/// Evaluate the text between `${` and its closing `}`.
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
    let (use_current, word) = if rest.is_empty() {
        return Ok(Expansion {
            value: current.unwrap_or_default(),
            unset: if set {
                Vec::new()
            } else {
                vec![name.to_string()]
            },
        });
    } else if let Some(word) = rest.strip_prefix(":-") {
        (non_empty, Some(word))
    } else if let Some(word) = rest.strip_prefix(":+") {
        (false, non_empty.then_some(word))
    } else if let Some(word) = rest.strip_prefix('-') {
        (set, Some(word))
    } else if let Some(word) = rest.strip_prefix('+') {
        (false, set.then_some(word))
    } else {
        return Err(());
    };
    if use_current {
        return Ok(Expansion {
            value: current.unwrap_or_default(),
            unset: Vec::new(),
        });
    }
    match word {
        Some(word) => expand_word(word, lookup),
        None => Ok(Expansion {
            value: String::new(),
            unset: Vec::new(),
        }),
    }
}

/// A `word`: literal text, with each nested `${…}` expanded.
fn expand_word(
    word: &str,
    lookup: &mut dyn FnMut(&str) -> Option<String>,
) -> Result<Expansion, ()> {
    let chars: Vec<char> = word.chars().collect();
    let mut value = String::new();
    let mut unset = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '$' && chars.get(index + 1) == Some(&'{') {
            let start = index + 2;
            let end = closing_brace(&chars, start).ok_or(())?;
            let inner: String = chars[start..end].iter().collect();
            let nested = evaluate(&inner, lookup)?;
            value.push_str(&nested.value);
            unset.extend(nested.unset);
            index = end + 1;
        } else {
            value.push(chars[index]);
            index += 1;
        }
    }
    Ok(Expansion { value, unset })
}
