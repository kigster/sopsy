//! The creation rules in `.sops.yaml`: which paths `sops` will encrypt.
//!
//! `sopsy check` verifies that every encrypted file is covered by a rule, and
//! membership and rotation discovery select the files a rule covers. Both read
//! the rules through this module, so they agree on what a rule matches.
//!
//! sops matches a rule's `path_regex` against the file's path relative to the
//! directory holding `.sops.yaml`; callers pass repository-relative paths.

mod other_keys;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_yaml_ng::Value;

use crate::error::{Error, Result};

/// The name of the sops configuration file at the repository root.
pub(crate) const SOPS_CONFIG_FILE: &str = ".sops.yaml";

/// Minimal serde view of `.sops.yaml`.
#[derive(Debug, Deserialize)]
struct SopsConfig {
    #[serde(default)]
    creation_rules: Vec<CreationRule>,
}

/// A single creation rule: the paths it matches, and their age recipients.
#[derive(Debug, Clone, PartialEq, Deserialize)]
struct CreationRule {
    #[serde(default)]
    path_regex: Option<String>,
    #[serde(default)]
    age: Value,
    /// Recipients in groups, which `sops` then uses instead of `age`.
    #[serde(default)]
    key_groups: Value,
    /// Every other setting, the keys of other kinds among them.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

impl CreationRule {
    /// A rule without a `path_regex` matches every path, as in sops.
    fn matches(&self, path: &str) -> bool {
        self.path_regex
            .as_ref()
            .is_none_or(|regex| regex_is_match(regex, path))
    }
}

/// The creation rules of a `.sops.yaml`.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct CreationRules {
    rules: Vec<CreationRule>,
}

impl CreationRules {
    /// Parse the text of a `.sops.yaml`.
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let config: SopsConfig = serde_yaml_ng::from_str(raw)
            .map_err(|err| Error::Validation(format!("{SOPS_CONFIG_FILE} is not valid: {err}")))?;
        Ok(Self {
            rules: config.creation_rules,
        })
    }

    /// Read `<repo>/.sops.yaml`; `Ok(None)` when there is none, and
    /// [`Error::Symlink`] when it is a symlink.
    pub(crate) fn load(repo: &Path) -> Result<Option<Self>> {
        let path = repo.join(SOPS_CONFIG_FILE);
        crate::fs_guard::require_real_repo_file(&path)?;
        match crate::regular_file::read_text(&path) {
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
    /// none, or a `path_regex` uses syntax beyond a leading `^`, a trailing
    /// `$`, `.`, `*` after something to repeat, the classes
    /// `\d \w \s \D \W \S` and escaped ASCII punctuation, which
    /// [`Self::covers`] would read differently from sops.
    pub(crate) fn unfollowable(&self) -> Option<String> {
        if self.rules.is_empty() {
            return Some(format!("{SOPS_CONFIG_FILE} has no creation rule"));
        }
        self.rules
            .iter()
            .filter_map(|rule| rule.path_regex.as_ref())
            .find(|regex| uses_unsupported_syntax(regex))
            .map(|regex| {
                format!(
                    "creation rule `{regex}` uses regex syntax sopsy cannot follow \
                     (only a leading `^`, a trailing `$`, `. *`, `\\d \\w \\s \\D \\W \\S` \
                     and `\\` before ASCII punctuation)"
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

    /// Whether a rule matches the repository-relative `path`.
    pub(crate) fn covers(&self, path: &str) -> bool {
        self.rules.iter().any(|rule| rule.matches(path))
    }

    /// The age recipients `sops` would encrypt the repository-relative `path`
    /// for: those of the first rule that matches. `None` when no rule does, or
    /// when sopsy cannot tell (see [`Self::unfollowable`]; key groups).
    pub(crate) fn age_recipients_for(&self, path: &str) -> Option<BTreeSet<String>> {
        if self.unfollowable().is_some() {
            return None;
        }
        let rule = self.rules.iter().find(|rule| rule.matches(path))?;
        rule.key_groups
            .is_null()
            .then(|| parse_age_keys(&rule.age).into_iter().collect())
    }
}

/// Extract the individual age keys from an `age:` value, which may be a YAML
/// sequence or a string of comma/whitespace/newline-separated keys.
pub(crate) fn parse_age_keys(value: &Value) -> Vec<String> {
    match value {
        Value::Sequence(seq) => seq
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Value::String(s) => s
            .split([',', '\n', ' ', '\t'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether `pattern` uses syntax [`regex_is_match`] would read differently
/// from Go's `regexp`, which sops compiles rules with
/// (<https://pkg.go.dev/regexp/syntax>):
///
/// - grouping, alternation, sets, counted or `+`/`?` repetition;
/// - an escaped letter or digit other than a supported class (`\b`, `\A`,
///   `\pL`, `\1`, `\t`, …), which the matcher would read as a literal;
/// - a `^` anywhere but first or a `$` anywhere but last, which Go reads as
///   an anchor that cannot match mid-path;
/// - a `*` with nothing to repeat (first, after the leading `^`, or after
///   another `*`), a trailing `\`, or a `\` before a non-ASCII character,
///   which Go rejects or reads as a repeated anchor.
fn uses_unsupported_syntax(pattern: &str) -> bool {
    let chars: Vec<char> = pattern.chars().collect();
    let last = chars.len().saturating_sub(1);
    // Whether the element before the current one can take a `*`.
    let mut repeatable = false;
    let mut index = 0;
    while let Some(&c) = chars.get(index) {
        match c {
            '\\' if escape_is_unsupported(chars.get(index + 1).copied()) => return true,
            '\\' => {
                index += 2;
                repeatable = true;
                continue;
            }
            '^' if index != 0 => return true,
            '$' if index != last => return true,
            '*' if !repeatable => return true,
            '(' | ')' | '|' | '[' | ']' | '{' | '}' | '+' | '?' => return true,
            _ => {}
        }
        repeatable = !matches!(c, '^' | '*');
        index += 1;
    }
    false
}

/// Whether the character after a `\` makes an escape the matcher cannot
/// read as Go does: none (a trailing `\`), a non-ASCII character, or a
/// letter or digit that names no supported class.
fn escape_is_unsupported(escaped: Option<char>) -> bool {
    match escaped {
        None => true,
        Some(c) if !c.is_ascii() => true,
        Some(c) => c.is_ascii_alphanumeric() && Class::of(c).is_none(),
    }
}

/// A character class written as a `\` escape, with Go RE2's ASCII meaning
/// (sops is written in Go): <https://pkg.go.dev/regexp/syntax>.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// `\d`: `[0-9]`.
    Digit,
    /// `\w`: `[0-9A-Za-z_]`.
    Word,
    /// `\s`: `[\t\n\f\r ]`.
    Space,
}

impl Class {
    /// The class `\<letter>` names and whether it is negated (`\D`, `\W`,
    /// `\S`), or `None` when `letter` names no supported class.
    fn of(letter: char) -> Option<(Self, bool)> {
        let class = match letter.to_ascii_lowercase() {
            'd' => Self::Digit,
            'w' => Self::Word,
            's' => Self::Space,
            _ => return None,
        };
        Some((class, letter.is_ascii_uppercase()))
    }

    fn contains(self, c: char) -> bool {
        match self {
            Self::Digit => c.is_ascii_digit(),
            Self::Word => c.is_ascii_alphanumeric() || c == '_',
            Self::Space => matches!(c, '\t' | '\n' | '\x0C' | '\r' | ' '),
        }
    }
}

/// One single-character element of a pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Atom {
    /// `.`: any character but a newline, as in Go without the `s` flag.
    Any,
    /// A plain or `\`-escaped character, matched as itself.
    Literal(char),
    /// `\d \w \s`, or their negations when the flag is set.
    Class(Class, bool),
}

impl Atom {
    /// The atom at the start of a non-empty `pat`, and how many pattern
    /// characters it spans. A trailing lone `\` is a literal backslash.
    fn parse(pat: &[char]) -> (Self, usize) {
        match pat {
            ['\\', escaped, ..] => match Class::of(*escaped) {
                Some((class, negated)) => (Self::Class(class, negated), 2),
                None => (Self::Literal(*escaped), 2),
            },
            ['.', ..] => (Self::Any, 1),
            [c, ..] => (Self::Literal(*c), 1),
            [] => unreachable!("Atom::parse needs a non-empty pattern"),
        }
    }

    fn matches(self, c: char) -> bool {
        match self {
            Self::Any => c != '\n',
            Self::Literal(literal) => c == literal,
            Self::Class(class, negated) => class.contains(c) != negated,
        }
    }
}

/// Report whether `pattern` matches anywhere in `text`.
///
/// A compact, dependency-free regex matcher (the classic Kernighan/Pike
/// algorithm extended with `\` escapes) supporting `^`, `$`, `.`, `*`, the
/// classes `\d \w \s \D \W \S`, and escaped literals (e.g. `\.`). This
/// covers the path regexes sops creation rules use in practice (`.*`,
/// `\.encrypted$`, `^env\d/`) without a regex dependency. It reads a pattern
/// as Go does only when [`uses_unsupported_syntax`] passes it; re-key
/// discovery checks that first through [`CreationRules::unfollowable`].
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
    if pat.is_empty() {
        return true;
    }
    if pat == ['$'] {
        return txt.is_empty();
    }
    let (atom, width) = Atom::parse(pat);
    if pat.get(width) == Some(&'*') {
        return match_star(atom, &pat[width + 1..], txt);
    }
    match txt.first() {
        Some(&c) if atom.matches(c) => match_here(&pat[width..], &txt[1..]),
        _ => false,
    }
}

/// Match zero or more characters `atom` matches, then `pat`.
fn match_star(atom: Atom, pat: &[char], txt: &[char]) -> bool {
    let mut rest: &[char] = txt;
    loop {
        if match_here(pat, rest) {
            return true;
        }
        match rest.first() {
            Some(&t) if atom.matches(t) => rest = &rest[1..],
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

    fn is_unfollowable(path_regex: &str) -> bool {
        // A YAML literal block keeps every character of the regex as written.
        let raw = format!("creation_rules:\n  - path_regex: |-\n      {path_regex}\n");
        CreationRules::parse(&raw).unwrap().unfollowable().is_some()
    }

    /// Issue #85: Go reads a `^` or `$` away from the pattern's start or end
    /// as an anchor (which cannot match mid-path), and `^*` as a repeated
    /// anchor; the matcher would read them as literals.
    #[test]
    fn misplaced_anchors_make_the_rules_unfollowable() {
        for unsupported in [
            "a^b",
            "^^secrets/",
            "secrets/^",
            "a$b",
            r"\.encrypted$$",
            "^*x",
            "a$*",
        ] {
            assert!(is_unfollowable(unsupported), "{unsupported}");
        }
    }

    /// Issue #85: patterns Go's `regexp` refuses to compile, so sops would
    /// fail on them, make the rules unfollowable.
    #[test]
    fn patterns_go_cannot_compile_make_the_rules_unfollowable() {
        for unsupported in [
            r"*\.encrypted$",
            "a**",
            r"x\.**y",
            r"secrets\",
            r"\é\.encrypted$",
        ] {
            assert!(is_unfollowable(unsupported), "{unsupported}");
        }
    }

    /// Issue #85: anchors and escapes where Go reads them as sopsy does stay
    /// followable.
    #[test]
    fn well_placed_anchors_and_escapes_stay_followable() {
        for supported in [
            "^$",
            r"^secrets/.*\.encrypted$",
            r"\$HOME",
            r"a\^b",
            r"a\$",
            r"\\$",
            r"a*b*",
            "é",
            "",
        ] {
            assert!(!is_unfollowable(supported), "{supported}");
        }
        assert!(regex_is_match(r"\\$", r"dir\"));
        assert!(regex_is_match(r"a\$", "a$"));
        assert!(regex_is_match(r"a\^b", "xa^b"));
    }

    /// Issue #85: Go's `.` does not match a newline (no `s` flag).
    #[test]
    fn dot_does_not_match_a_newline() {
        assert!(!regex_is_match("^a.b$", "a\nb"));
        assert!(!regex_is_match("^a.*b$", "a\nb"));
        assert!(regex_is_match("^a.b$", "a b"));
    }

    #[test]
    fn load_reports_a_missing_and_an_invalid_file() {
        let dir = assert_fs::TempDir::new().unwrap();
        assert_eq!(CreationRules::load(dir.path()).unwrap(), None);
        std::fs::write(dir.path().join(SOPS_CONFIG_FILE), "creation_rules: 3\n").unwrap();
        assert!(CreationRules::load(dir.path()).is_err());
    }

    /// Issue #95: a symlinked `.sops.yaml` is refused, not followed.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn load_refuses_a_symlinked_sops_yaml() {
        let dir = assert_fs::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("shared.yaml"),
            "creation_rules:\n  - path_regex: x\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("shared.yaml", dir.path().join(SOPS_CONFIG_FILE)).unwrap();
        let err = CreationRules::load(dir.path()).unwrap_err();
        assert!(err.to_string().contains("is a symlink to"), "{err}");
    }

    /// sops encrypts with the first rule that matches.
    #[test]
    fn a_path_has_the_recipients_of_its_first_rule() {
        let rules = CreationRules::parse(
            "creation_rules:\n  - path_regex: ^ci/\n    age: age1ci\n  \
             - path_regex: ^grouped/\n    key_groups:\n      - age: [age1group]\n  \
             - age: 'age1two, age1one'\n",
        )
        .unwrap();
        let expected = |keys: &[&str]| Some(keys.iter().map(|key| key.to_string()).collect());
        assert_eq!(rules.age_recipients_for("ci/x"), expected(&["age1ci"]));
        assert_eq!(
            rules.age_recipients_for("x"),
            expected(&["age1one", "age1two"])
        );
        assert_eq!(rules.age_recipients_for("grouped/x"), None);
        assert_eq!(CreationRules::default().age_recipients_for("x"), None);
        let unfollowable =
            CreationRules::parse("creation_rules:\n  - path_regex: (a|b)\n    age: age1\n");
        assert_eq!(unfollowable.unwrap().age_recipients_for("a"), None);
    }
}
