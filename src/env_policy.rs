//! Which inherited environment variables `sopsy dotenv` lets through.
//!
//! `.sopsy.yml` names them under `dotenv.environment`:
//!
//! ```yaml
//! dotenv:
//!   environment:
//!     allowlist: [HOME, USER, PATH, LANG, LC_*]
//!     disallowlist: [AWS_*, GITHUB_TOKEN]
//! ```
//!
//! An entry is a variable name, or a prefix ending in `*` (`LC_*`). No name
//! may match both lists: [`EnvironmentLists::validate`] refuses such a file,
//! so the two lists never have to be ranked against each other.

use serde::{Deserialize, Serialize};

/// The `dotenv.environment` lists of `.sopsy.yml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentLists {
    /// Inherited variables that reach `sopsy dotenv run`'s command by
    /// default, and the only ones a `${NAME}` in a value may read.
    #[serde(default = "default_allowlist")]
    pub allowlist: Vec<String>,

    /// Inherited variables that never reach the command, even under
    /// `--with-current-env` (only `--ignore-disallow-list` lets them through).
    #[serde(default)]
    pub disallowlist: Vec<String>,
}

impl Default for EnvironmentLists {
    fn default() -> Self {
        Self {
            allowlist: default_allowlist(),
            disallowlist: Vec::new(),
        }
    }
}

/// The allowlist when `.sopsy.yml` names none: where you are, who you are and
/// how to find programs, which commands commonly need and which hold no secret.
pub fn default_allowlist() -> Vec<String> {
    [
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "PATH",
        "PWD",
        "TMPDIR",
        "LANG",
        "LC_*",
        "TERM",
        "LD_LIBRARY_PATH",
    ]
    .iter()
    .map(|name| name.to_string())
    .collect()
}

impl EnvironmentLists {
    /// Whether the allowlist lets `name` through.
    pub fn allows(&self, name: &str) -> bool {
        self.allowlist.iter().any(|entry| matches(entry, name))
    }

    /// Whether the disallowlist holds `name` back.
    pub fn disallows(&self, name: &str) -> bool {
        self.disallowlist.iter().any(|entry| matches(entry, name))
    }

    /// Refuse an entry that is not a name or a `PREFIX*`, and any pair of
    /// entries, one from each list, that some variable name would match.
    pub fn validate(&self) -> Result<(), String> {
        for (list, entries) in [
            ("allowlist", &self.allowlist),
            ("disallowlist", &self.disallowlist),
        ] {
            for entry in entries {
                if !is_valid_entry(entry) {
                    return Err(format!(
                        "dotenv.environment.{list}: `{entry}` is not a variable name or a \
                         prefix ending in `*` (letters, digits and `_` only)"
                    ));
                }
            }
        }
        for allowed in &self.allowlist {
            for disallowed in &self.disallowlist {
                if overlap(allowed, disallowed) {
                    return Err(format!(
                        "dotenv.environment: `{allowed}` in the allowlist and `{disallowed}` in \
                         the disallowlist match the same variables; a name may be in only one list"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// `entry` is a variable name, or a (possibly empty) prefix followed by `*`.
fn is_valid_entry(entry: &str) -> bool {
    let name = entry.strip_suffix('*').unwrap_or(entry);
    let name_chars = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    name_chars && (entry.ends_with('*') || !name.is_empty())
}

/// Whether `entry` (a name, or a prefix ending in `*`) matches `name`.
fn matches(entry: &str, name: &str) -> bool {
    match entry.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => entry == name,
    }
}

/// Whether some variable name matches both `a` and `b`.
fn overlap(a: &str, b: &str) -> bool {
    match (a.strip_suffix('*'), b.strip_suffix('*')) {
        (Some(pa), Some(pb)) => pa.starts_with(pb) || pb.starts_with(pa),
        (Some(prefix), None) => b.starts_with(prefix),
        (None, Some(prefix)) => a.starts_with(prefix),
        (None, None) => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(allow: &[&str], disallow: &[&str]) -> EnvironmentLists {
        EnvironmentLists {
            allowlist: allow.iter().map(|s| s.to_string()).collect(),
            disallowlist: disallow.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn names_match_exactly_and_prefixes_by_prefix() {
        let policy = lists(&["HOME", "LC_*"], &["AWS_*"]);
        assert!(policy.allows("HOME"));
        assert!(!policy.allows("HOMEDIR"));
        assert!(policy.allows("LC_ALL"));
        assert!(policy.allows("LC_"));
        assert!(!policy.allows("LANG"));
        assert!(policy.disallows("AWS_SECRET_ACCESS_KEY"));
        assert!(!policy.disallows("HOME"));
    }

    #[test]
    fn the_defaults_include_path_and_locale_and_disallow_nothing() {
        let policy = EnvironmentLists::default();
        assert!(policy.allows("PATH"));
        assert!(policy.allows("LC_CTYPE"));
        assert!(!policy.allows("AWS_SECRET_ACCESS_KEY"));
        assert!(policy.disallowlist.is_empty());
        assert_eq!(policy.validate(), Ok(()));
    }

    #[test]
    fn an_entry_in_both_lists_is_refused() {
        let err = lists(&["HOME", "GITHUB_TOKEN"], &["GITHUB_TOKEN"])
            .validate()
            .unwrap_err();
        assert!(err.contains("`GITHUB_TOKEN`"), "{err}");
    }

    #[test]
    fn overlapping_patterns_are_refused() {
        for (allow, disallow) in [
            ("AWS_REGION", "AWS_*"),
            ("AWS_*", "AWS_SECRET_ACCESS_KEY"),
            ("AWS_*", "AWS_S*"),
            ("A*", "AWS_*"),
            ("*", "GITHUB_TOKEN"),
        ] {
            assert!(
                lists(&[allow], &[disallow]).validate().is_err(),
                "{allow} vs {disallow}"
            );
        }
    }

    #[test]
    fn disjoint_patterns_are_accepted() {
        assert_eq!(
            lists(&["HOME", "LC_*", "AWS_REGION"], &["AWS_SECRET*", "GH_*"]).validate(),
            Ok(())
        );
    }

    #[test]
    fn malformed_entries_are_refused() {
        for bad in ["", "A-B", "*_TOKEN", "A*B", "A**", "HOME "] {
            let err = lists(&[bad], &[]).validate().unwrap_err();
            assert!(err.contains("allowlist"), "{bad}: {err}");
        }
        let err = lists(&[], &["$X"]).validate().unwrap_err();
        assert!(err.contains("disallowlist"), "{err}");
    }
}
