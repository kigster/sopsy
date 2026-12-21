//! The value parser of [dotenvy](https://github.com/allan2/dotenvy), vendored.
//!
//! Copied from `dotenvy/src/parse.rs` at commit
//! `e2da110668572cf2d67178f192eb1fc285224040` (MIT; see `LICENSE-dotenvy`).
//! Changes from upstream, and nothing else:
//!
//! - Only `parse_value` is kept. sopsy gets each key and its stored text from
//!   sops, which splits a dotenv line at its first `=`, so upstream's line and
//!   key parser is not needed.
//! - Substitution is rewritten: only the `${…}` forms expand
//!   ([`super::expand`], which also matches nested braces and expands a
//!   nested `${…}` in a default word), through a lookup the caller restricts; a bare `$` is
//!   literal, so `ab$cd` stays `ab$cd`. Command substitution `$(…)` does not
//!   exist. Upstream expands bare `$NAME` and reads the whole environment.
//! - The error is [`ValueError`], which carries the position only, never the
//!   text: a dotenv value is a secret.

use super::expand;

/// A value that is not valid dotenv syntax, and where parsing stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueError {
    /// The character position at which parsing stopped.
    pub position: usize,
}

/// A parsed value, and the names of `${NAME}` references that were not set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub value: String,
    pub unset: Vec<String>,
}

/// Parse one dotenv value (the text after `=`), expanding `${…}` outside
/// single quotes through `lookup`.
pub fn parse_value(
    input: &str,
    lookup: &mut dyn FnMut(&str) -> Option<String>,
) -> Result<Parsed, ValueError> {
    let chars: Vec<char> = input.chars().collect();
    let mut strong_quote = false; // '
    let mut weak_quote = false; // "
    let mut escaped = false;
    let mut expecting_end = false;

    let mut output = String::new();
    let mut unset = Vec::new();

    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        //expecting_end is meant to permit: k=v #comment
        //without affecting: k=v#comment
        //and throwing on: k=v w
        if expecting_end {
            if c == ' ' || c == '\t' {
                index += 1;
                continue;
            } else if c == '#' {
                break;
            }
            return Err(ValueError { position: index });
        } else if escaped {
            match c {
                '\\' | '\'' | '"' | '$' | ' ' => output.push(c),
                'n' => output.push('\n'), // handle \n case
                _ => {
                    return Err(ValueError { position: index });
                }
            }

            escaped = false;
        } else if strong_quote {
            if c == '\'' {
                strong_quote = false;
            } else {
                output.push(c);
            }
        } else if c == '$' && chars.get(index + 1) == Some(&'{') {
            let start = index + 2;
            let Some(end) = expand::closing_brace(&chars, start) else {
                return Err(ValueError { position: index });
            };
            let expression: String = chars[start..end].iter().collect();
            let expansion = expand::evaluate(&expression, lookup)
                .map_err(|()| ValueError { position: index })?;
            output.push_str(&expansion.value);
            unset.extend(expansion.unset);
            index = end + 1;
            continue;
        } else if weak_quote {
            if c == '"' {
                weak_quote = false;
            } else if c == '\\' {
                escaped = true;
            } else {
                output.push(c);
            }
        } else if c == '\'' {
            strong_quote = true;
        } else if c == '"' {
            weak_quote = true;
        } else if c == '\\' {
            escaped = true;
        } else if c == ' ' || c == '\t' {
            expecting_end = true;
        } else {
            output.push(c);
        }
        index += 1;
    }

    if strong_quote || weak_quote {
        Err(ValueError {
            position: chars.len().saturating_sub(1),
        })
    } else {
        Ok(Parsed {
            value: output,
            unset,
        })
    }
}
