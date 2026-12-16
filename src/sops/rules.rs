//! The creation rules in `.sops.yaml`: which paths `sops` will encrypt.
//!
//! `sopsy check` verifies that every encrypted file is covered by a rule, and
//! membership and rotation discovery select the files a rule covers. Both read
//! the rules through this module, so they agree on what a rule matches.
//!
//! sops matches a rule's `path_regex` against the file's path relative to the
//! directory holding `.sops.yaml`; callers pass repository-relative paths.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};

/// The name of the sops configuration file at the repository root.
pub(crate) const SOPS_CONFIG_FILE: &str = ".sops.yaml";

/// Minimal serde view of `.sops.yaml`: only each rule's `path_regex` matters.
#[derive(Debug, Deserialize)]
struct SopsConfig {
    #[serde(default)]
    creation_rules: Vec<CreationRule>,
}

/// A single creation rule (only its `path_regex` is relevant here).
#[derive(Debug, Deserialize)]
struct CreationRule {
    #[serde(default)]
    path_regex: Option<String>,
}

/// The `path_regex` of every creation rule in a `.sops.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CreationRules {
    /// One entry per rule; `None` for a rule without a `path_regex`.
    rules: Vec<Option<String>>,
}

impl CreationRules {
    /// Parse the text of a `.sops.yaml`.
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let config: SopsConfig = serde_yaml_ng::from_str(raw)
            .map_err(|err| Error::Validation(format!("{SOPS_CONFIG_FILE} is not valid: {err}")))?;
        Ok(Self {
            rules: config
                .creation_rules
                .into_iter()
                .map(|rule| rule.path_regex)
                .collect(),
        })
    }

    /// Read `<repo>/.sops.yaml`; `Ok(None)` when there is none.
    pub(crate) fn load(repo: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(repo.join(SOPS_CONFIG_FILE)) {
            Ok(raw) => Self::parse(&raw).map(Some),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Whether there are no rules at all.
    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Why sopsy cannot follow these rules, or `None` when it can: there are
    /// none, or a `path_regex` uses syntax beyond `^ $ . *` and `\` escapes,
    /// which [`Self::covers`] would read as literals and so match nothing.
    pub(crate) fn unfollowable(&self) -> Option<String> {
        if self.rules.is_empty() {
            return Some(format!("{SOPS_CONFIG_FILE} has no creation rule"));
        }
        self.rules
            .iter()
            .flatten()
            .find(|regex| uses_unsupported_syntax(regex))
            .map(|regex| {
                format!(
                    "creation rule `{regex}` uses regex syntax sopsy cannot follow \
                     (only `^ $ . *` and `\\` escapes)"
                )
            })
    }

    /// The `paths` (repository-relative) a rule covers and that are named
    /// `*.encrypted`, the suffix every encrypted artifact carries. The name
    /// filter keeps a broad rule (`.*`, `^secrets/`) from selecting a README
    /// or fixture that merely contains `ENC[`.
    pub(crate) fn covered_artifacts(&self, paths: Vec<PathBuf>) -> Vec<PathBuf> {
        paths
            .into_iter()
            .filter(|rel| super::suffix::ends_with_encrypted(rel))
            .filter(|rel| self.covers(&rel.to_string_lossy()))
            .collect()
    }

    /// Whether a rule matches the repository-relative `path`. A rule without
    /// a `path_regex` matches every path, as in sops.
    pub(crate) fn covers(&self, path: &str) -> bool {
        self.rules.iter().any(|rule| match rule {
            Some(regex) => regex_is_match(regex, path),
            None => true,
        })
    }
}

/// Whether `pattern` uses a metacharacter [`regex_is_match`] does not support.
fn uses_unsupported_syntax(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '(' | ')' | '|' | '[' | ']' | '{' | '}' | '+' | '?' => return true,
            _ => {}
        }
    }
    false
}

/// Report whether `pattern` matches anywhere in `text`.
///
/// A compact, dependency-free regex matcher (the classic Kernighan/Pike
/// algorithm extended with `\` escapes) supporting `^`, `$`, `.`, `*`, and
/// escaped literals (e.g. `\.`). This covers the path regexes sops creation
/// rules use in practice (`.*`, `\.encrypted$`, `\.env\.encrypted$`) without a
/// regex dependency.
fn regex_is_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    if pat.first() == Some(&'^') {
        return match_here(&pat[1..], &txt);
    }
    let mut start: &[char] = &txt;
    loop {
        if match_here(&pat, start) {
            return true;
        }
        if start.is_empty() {
            return false;
        }
        start = &start[1..];
    }
}

/// Does `pat` match at the beginning of `txt`?
fn match_here(pat: &[char], txt: &[char]) -> bool {
    match pat.first() {
        None => true,
        Some('\\') if pat.len() >= 2 => {
            let lit = pat[1];
            if pat.get(2) == Some(&'*') {
                return match_star(lit, false, &pat[3..], txt);
            }
            match txt.first() {
                Some(&c) if c == lit => match_here(&pat[2..], &txt[1..]),
                _ => false,
            }
        }
        Some(&c) if pat.get(1) == Some(&'*') => match_star(c, c == '.', &pat[2..], txt),
        Some('$') if pat.len() == 1 => txt.is_empty(),
        Some(&c) => match txt.first() {
            Some(&t) if c == '.' || c == t => match_here(&pat[1..], &txt[1..]),
            _ => false,
        },
    }
}

/// Match zero or more of `c` (or any char when `any` is set), then `pat`.
fn match_star(c: char, any: bool, pat: &[char], txt: &[char]) -> bool {
    let mut rest: &[char] = txt;
    loop {
        if match_here(pat, rest) {
            return true;
        }
        match rest.first() {
            Some(&t) if any || t == c => rest = &rest[1..],
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_matches_sops_path_regexes() {
        assert!(regex_is_match(".*", ".env.encrypted"));
        assert!(regex_is_match(r"\.encrypted$", ".env.encrypted"));
        assert!(regex_is_match(r"\.env\.encrypted$", ".env.encrypted"));
        assert!(!regex_is_match(r"\.env\.encrypted$", "secrets.encrypted"));
        assert!(!regex_is_match(
            r"doesnotmatch\.encrypted$",
            ".env.encrypted"
        ));
        assert!(regex_is_match("^secret", "secret.encrypted"));
        assert!(!regex_is_match("^secret", "a-secret"));
    }

    #[test]
    fn regex_literal_star_repeats_and_backtracks() {
        // `b*` with a literal `b` must repeat and then match the rest.
        assert!(regex_is_match("ab*c", "abbbc"));
        assert!(regex_is_match("ab*c", "ac")); // zero repetitions
        assert!(!regex_is_match("ab*c", "axc")); // cannot reach the trailing `c`
    }

    #[test]
    fn regex_escaped_literal_star_repeats() {
        // `\.*` is a repeated literal dot (the escaped form exercised by the
        // `match_star` branch reached through a `\`-escape).
        assert!(regex_is_match(r"x\.*y", "x..y"));
        assert!(regex_is_match(r"x\.*y", "xy")); // zero dots
        assert!(!regex_is_match(r"x\.*y", "xay"));
    }

    #[test]
    fn rules_cover_the_paths_their_regexes_match() {
        let rules = CreationRules::parse(
            "creation_rules:\n  - path_regex: \\.env\\.encrypted$\n  - path_regex: ^config/\n",
        )
        .unwrap();
        assert!(!rules.is_empty());
        assert!(rules.covers("secrets/prod.env.encrypted"));
        assert!(rules.covers("config/app.yaml"));
        assert!(!rules.covers("notes.txt"));
    }

    #[test]
    fn covered_artifacts_keep_only_encrypted_names_a_rule_covers() {
        let rules = CreationRules::parse("creation_rules:\n  - path_regex: '.*'\n").unwrap();
        assert_eq!(rules.unfollowable(), None);
        let paths = ["docs/notes.md", "a/b.env.encrypted", ".sops.yaml"]
            .map(PathBuf::from)
            .to_vec();
        assert_eq!(
            rules.covered_artifacts(paths),
            vec![PathBuf::from("a/b.env.encrypted")]
        );
    }

    /// Review of #40: sops applies a rule without a `path_regex` to every
    /// file, so sopsy does too.
    #[test]
    fn a_rule_without_a_path_regex_covers_every_path() {
        let rules =
            CreationRules::parse("creation_rules:\n  - path_regex: ^prod/\n  - age: age1x\n")
                .unwrap();
        assert!(rules.covers("staging/db.env.encrypted"));
        assert_eq!(rules.unfollowable(), None);
    }

    /// Review of #40: a regex the small matcher cannot read, or no rule at
    /// all, makes the rules unfollowable instead of silently matching nothing.
    #[test]
    fn unsupported_regex_syntax_makes_the_rules_unfollowable() {
        let rules = CreationRules::parse(
            "creation_rules:\n  - path_regex: ^secrets/(prod|staging)\\.env\\.encrypted$\n",
        )
        .unwrap();
        let problem = rules.unfollowable().expect("alternation is unsupported");
        assert!(problem.contains("(prod|staging)"), "{problem}");
        for supported in [r"\.encrypted$", "^config/.*", r"\(literal\)"] {
            let rules =
                CreationRules::parse(&format!("creation_rules:\n  - path_regex: '{supported}'\n"))
                    .unwrap();
            assert_eq!(rules.unfollowable(), None, "{supported}");
        }
        let empty = CreationRules::parse("creation_rules: []\n").unwrap();
        assert!(empty.unfollowable().is_some());
    }

    /// Issue #77: `\d`, `\w` and `\s` are the classes they name (Go RE2's
    /// ASCII definitions), not the letters d, w and s.
    #[test]
    fn escape_classes_match_what_they_name() {
        assert!(regex_is_match(r"^env\d/", "env1/app.env.encrypted"));
        assert!(!regex_is_match(r"^env\d/", "envd/app.env.encrypted"));
        assert!(regex_is_match(r"^\w\w*\.encrypted$", "app_2.encrypted"));
        assert!(!regex_is_match(r"^\w\w*\.encrypted$", "a-b.encrypted"));
        assert!(regex_is_match(r"a\sb", "a b"));
        assert!(regex_is_match(r"a\sb", "a\tb"));
        assert!(!regex_is_match(r"a\sb", "asb"));
        assert!(regex_is_match(r"^\D\W\S$", "x-y"));
        assert!(!regex_is_match(r"^\D$", "7"));
        assert!(!regex_is_match(r"^\W$", "_"));
        assert!(!regex_is_match(r"^\S$", " "));
        // A class repeats under `*` like any other atom.
        assert!(regex_is_match(r"^v\d*\.encrypted$", "v2026.encrypted"));
        assert!(!regex_is_match(r"^v\d*\.encrypted$", "vX.encrypted"));
    }

    /// Issue #77: a rule with `\d` selects the files sops would re-key.
    #[test]
    fn a_digit_class_rule_selects_its_files() {
        let rules =
            CreationRules::parse("creation_rules:\n  - path_regex: '^env\\d/.*\\.encrypted$'\n")
                .unwrap();
        assert_eq!(rules.unfollowable(), None);
        let paths = ["env1/app.env.encrypted", "envd/app.env.encrypted"]
            .map(PathBuf::from)
            .to_vec();
        assert_eq!(
            rules.covered_artifacts(paths),
            vec![PathBuf::from("env1/app.env.encrypted")]
        );
    }

    /// Issue #77: any other escaped letter or digit (`\b`, `\A`, `\pL`,
    /// `\1`) is syntax the matcher would read as a literal, so it makes the
    /// rules unfollowable.
    #[test]
    fn other_letter_escapes_make_the_rules_unfollowable() {
        for unsupported in [r"\bprod\.encrypted$", r"\Asecrets/", r"\pL", r"a\1"] {
            let rules = CreationRules::parse(&format!(
                "creation_rules:\n  - path_regex: '{unsupported}'\n"
            ))
            .unwrap();
            assert!(rules.unfollowable().is_some(), "{unsupported}");
        }
    }

    #[test]
    fn load_reports_a_missing_and_an_invalid_file() {
        let dir = assert_fs::TempDir::new().unwrap();
        assert_eq!(CreationRules::load(dir.path()).unwrap(), None);
        std::fs::write(dir.path().join(SOPS_CONFIG_FILE), "creation_rules: 3\n").unwrap();
        assert!(CreationRules::load(dir.path()).is_err());
    }
}
