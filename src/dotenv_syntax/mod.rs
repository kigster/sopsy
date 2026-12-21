//! Dotenv value syntax: what a stored dotenv value means.
//!
//! sops stores the text after a dotenv line's first `=` verbatim, quotes and
//! all. This module reads that text the way dotenv libraries do
//! ([dotenvy](https://github.com/allan2/dotenvy)'s value parser, vendored in
//! [`dotenvy_parse`]):
//!
//! - `'single'` quotes are literal; `"double"` quotes take `\n`, `\"`, `\\`,
//!   `\'` and `\$`; the quotes themselves are removed.
//! - An unquoted value ends at whitespace followed by `# comment`.
//! - `${NAME}` and the dotenvx default and alternate forms ([`expand`]) expand
//!   outside single quotes, from earlier values in the file and the
//!   environment variables the caller allows. A bare `$` is literal; command
//!   substitution `$(…)` does not exist.
//!
//! A value that is not valid dotenv syntax is used exactly as stored, as
//! sopsy always passed it, with a [`Notice::AsStored`]: existing files keep
//! working.

mod dotenvy_parse;
mod expand;

use std::collections::HashMap;

/// Something a caller should tell the user about. Names keys, never values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// `key`'s value is not valid dotenv syntax, so it is used as stored.
    AsStored { key: String },
    /// `${name}` in `key`'s value is not set, so it expanded to empty.
    Unset { key: String, name: String },
}

/// Interpreted values, in order, and the notices raised on the way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interpreted {
    pub vars: Vec<(String, String)>,
    pub notices: Vec<Notice>,
}

/// Interpret each stored value in `stored` (in file order) as dotenv syntax.
/// `${NAME}` looks first at the values interpreted so far, then at
/// `environment`, which decides what of the process environment is visible.
pub fn interpret(
    stored: &[(String, String)],
    environment: &dyn Fn(&str) -> Option<String>,
) -> Interpreted {
    let mut known: HashMap<String, String> = HashMap::new();
    let mut result = Interpreted::default();
    for (key, raw) in stored {
        let mut lookup = |name: &str| known.get(name).cloned().or_else(|| environment(name));
        let value = match value(raw, &mut lookup) {
            Ok(parsed) => {
                result
                    .notices
                    .extend(parsed.unset.into_iter().map(|name| Notice::Unset {
                        key: key.clone(),
                        name,
                    }));
                parsed.value
            }
            Err(_) => {
                result.notices.push(Notice::AsStored { key: key.clone() });
                raw.clone()
            }
        };
        known.insert(key.clone(), value.clone());
        result.vars.retain(|(k, _)| k != key);
        result.vars.push((key.clone(), value));
    }
    result
}

/// One stored value, read as dotenvy reads the text after `=`: surrounding
/// whitespace is dropped, and nothing but a comment means empty.
fn value(
    raw: &str,
    lookup: &mut dyn FnMut(&str) -> Option<String>,
) -> Result<dotenvy_parse::Parsed, dotenvy_parse::ValueError> {
    let text = raw.trim();
    if text.is_empty() || text.starts_with('#') {
        return Ok(dotenvy_parse::Parsed {
            value: String::new(),
            unset: Vec::new(),
        });
    }
    dotenvy_parse::parse_value(text, lookup)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(raw: &str) -> (String, Vec<Notice>) {
        one_with(raw, &|_| None)
    }

    fn one_with(raw: &str, environment: &dyn Fn(&str) -> Option<String>) -> (String, Vec<Notice>) {
        let result = interpret(&[("K".into(), raw.into())], environment);
        (result.vars[0].1.clone(), result.notices)
    }

    fn parsed(raw: &str) -> String {
        let (value, notices) = one(raw);
        assert!(notices.is_empty(), "{raw}: {notices:?}");
        value
    }

    fn as_stored(raw: &str) {
        let (value, notices) = one(raw);
        assert_eq!(value, raw, "{raw}");
        assert_eq!(notices, [Notice::AsStored { key: "K".into() }], "{raw}");
    }

    #[test]
    fn quotes_are_removed_and_honoured() {
        assert_eq!(parsed("bar"), "bar");
        assert_eq!(parsed(r#""hello world""#), "hello world");
        assert_eq!(parsed("'single quoted'"), "single quoted");
        assert_eq!(parsed(r#""it's""#), "it's");
        assert_eq!(parsed(r#"'say "hi"'"#), r#"say "hi""#);
        assert_eq!(parsed(r#""she said \"hi\"""#), r#"she said "hi""#);
        assert_eq!(parsed(r#""back\\slash""#), r"back\slash");
        assert_eq!(parsed(r#""two\nlines""#), "two\nlines");
        assert_eq!(parsed(r"'raw \n stays'"), r"raw \n stays");
        assert_eq!(parsed(r#""tab	in""#), "tab\tin");
        assert_eq!(parsed(r#""emoji 🔐 héllo""#), "emoji 🔐 héllo");
        assert_eq!(parsed(r#""backtick ` here""#), "backtick ` here");
        assert_eq!(parsed(r#""json {\"a\": 1}""#), r#"json {"a": 1}"#);
    }

    #[test]
    fn comments_and_whitespace_follow_dotenv() {
        assert_eq!(parsed("value # comment"), "value");
        assert_eq!(parsed("pa#ss"), "pa#ss");
        assert_eq!(parsed(r#""pa # ss""#), "pa # ss");
        assert_eq!(parsed("  spaced  "), "spaced");
        assert_eq!(parsed(""), "");
        assert_eq!(parsed("   # only a comment"), "");
        assert_eq!(parsed(r#""""#), "");
    }

    #[test]
    fn a_bare_dollar_is_literal_everywhere() {
        assert_eq!(parsed("ab$cd"), "ab$cd");
        assert_eq!(parsed(r#""ab$cd""#), "ab$cd");
        assert_eq!(parsed("'ab$cd'"), "ab$cd");
        assert_eq!(parsed(r#""\${HOME}""#), "${HOME}");
        assert_eq!(parsed("'${HOME}'"), "${HOME}");
        assert_eq!(parsed("$(whoami)"), "$(whoami)");
    }

    #[test]
    fn values_that_are_not_dotenv_syntax_are_used_as_stored() {
        as_stored("hello world");
        as_stored(r"C:\new\dir");
        as_stored(r#""unterminated"#);
        as_stored("'unterminated");
        as_stored("${HOME");
        as_stored("${1BAD}");
        as_stored("${A?err}");
    }

    #[test]
    fn braces_expand_from_earlier_values_then_the_allowed_environment() {
        let environment = |name: &str| (name == "HOME").then(|| "/home/ada".to_string());
        let result = interpret(
            &[
                ("HOST".into(), "db.example".into()),
                ("URL".into(), r#""postgres://${HOST}/app""#.into()),
                ("CACHE".into(), "${HOME}/cache".into()),
                ("SECRET".into(), "${AWS_SECRET_ACCESS_KEY}".into()),
                ("LITERAL".into(), "'${HOST}'".into()),
            ],
            &environment,
        );
        assert_eq!(
            result.vars,
            [
                ("HOST".to_string(), "db.example".to_string()),
                ("URL".into(), "postgres://db.example/app".into()),
                ("CACHE".into(), "/home/ada/cache".into()),
                ("SECRET".into(), String::new()),
                ("LITERAL".into(), "${HOST}".into()),
            ]
        );
        assert_eq!(
            result.notices,
            [Notice::Unset {
                key: "SECRET".into(),
                name: "AWS_SECRET_ACCESS_KEY".into()
            }]
        );
    }

    #[test]
    fn default_and_alternate_forms_follow_dotenvx() {
        let stored = |raw: &str| {
            let result = interpret(
                &[
                    ("SET".into(), "hello".into()),
                    ("EMPTY".into(), String::new()),
                    ("K".into(), raw.into()),
                ],
                &|_| None,
            );
            assert!(result.notices.is_empty(), "{raw}: {:?}", result.notices);
            result.vars[2].1.clone()
        };
        for (raw, expected) in [
            ("${SET:-fallback}", "hello"),
            ("${EMPTY:-fallback}", "fallback"),
            ("${UNSET:-fallback}", "fallback"),
            ("${SET-fallback}", "hello"),
            ("${EMPTY-fallback}", ""),
            ("${UNSET-fallback}", "fallback"),
            ("${SET:+alternate}", "alternate"),
            ("${EMPTY:+alternate}", ""),
            ("${UNSET:+alternate}", ""),
            ("${SET+alternate}", "alternate"),
            ("${EMPTY+alternate}", "alternate"),
            ("${UNSET+alternate}", ""),
        ] {
            assert_eq!(stored(raw), expected, "{raw}");
        }
    }

    #[test]
    fn a_later_assignment_wins_and_later_references_see_it() {
        let result = interpret(
            &[
                ("A".into(), "first".into()),
                ("A".into(), "second".into()),
                ("B".into(), "${A}".into()),
            ],
            &|_| None,
        );
        assert_eq!(
            result.vars,
            [
                ("A".to_string(), "second".to_string()),
                ("B".into(), "second".into())
            ]
        );
    }

    /// `HOST=db` and `OTHER=o` defined first, then `K=raw`.
    fn after_host_and_other(raw: &str) -> (String, Vec<Notice>) {
        let result = interpret(
            &[
                ("HOST".into(), "db".into()),
                ("OTHER".into(), "o".into()),
                ("K".into(), raw.into()),
            ],
            &|_| None,
        );
        (result.vars[2].1.clone(), result.notices)
    }

    #[test]
    fn a_nested_expansion_in_a_word_expands_like_dotenvx() {
        for (raw, expected) in [
            ("${HOST:-${OTHER}}", "db"),
            ("${UNSET:-${HOST}}", "db"),
            ("${HOST:+${OTHER}}", "o"),
            ("${UNSET+${OTHER}}", ""),
            ("${UNSET-${HOST}}", "db"),
            ("${UNSET:-pre-${HOST}-post}", "pre-db-post"),
            ("${UNSET:-${ALSO_UNSET:-${OTHER}}}", "o"),
            (r#""postgres://${UNSET:-${HOST}}/app""#, "postgres://db/app"),
            ("${HOST}}", "db}"),
        ] {
            let (value, notices) = after_host_and_other(raw);
            assert_eq!(value, expected, "{raw}");
            assert!(notices.is_empty(), "{raw}: {notices:?}");
        }
    }

    #[test]
    fn a_word_that_is_not_used_is_not_expanded() {
        let (value, notices) = after_host_and_other("${HOST:-${MISSING}}");
        assert_eq!(value, "db");
        assert!(notices.is_empty(), "{notices:?}");
        let (value, notices) = after_host_and_other("${UNSET:-${MISSING}}");
        assert_eq!(value, "");
        assert_eq!(
            notices,
            [Notice::Unset {
                key: "K".into(),
                name: "MISSING".into()
            }]
        );
    }

    #[test]
    fn an_unclosed_nested_expansion_is_used_as_stored() {
        as_stored("${HOST:-${OTHER}");
        as_stored("${UNSET:-${1BAD}}");
    }

    #[test]
    fn nesting_deeper_than_the_limit_is_used_as_stored() {
        let nested =
            |depth: usize| format!("{}OTHER{}", "${UNSET:-".repeat(depth), "}".repeat(depth));
        let within = nested(expand::MAX_NESTING);
        let (value, _) = after_host_and_other(&within);
        assert_eq!(value, "OTHER", "{within}");
        as_stored(&nested(expand::MAX_NESTING + 2));
        // A deeply nested value is rejected quickly, without recursing.
        as_stored(&nested(100_000));
    }
}
