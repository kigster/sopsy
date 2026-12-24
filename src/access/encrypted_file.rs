//! What an encrypted file says about itself without being decrypted: the keys
//! that open it, and the names of the variables in it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use serde_yaml_ng::Value;

use crate::keystore::canonical_public_key;

/// As large as the largest secrets file that is still read. A binary file is
/// encrypted as a whole, so this leaves room for one.
pub(super) const SIZE_LIMIT: u64 = 64 << 20;

/// The key kinds of `sops` besides age, as its metadata names them:
/// <https://github.com/getsops/sops/blob/v3.13.0/stores/stores.go>.
const OTHER_KINDS: [&str; 6] = ["kms", "gcp_kms", "hckms", "azure_kv", "hc_vault", PGP];

/// The one kind whose private keys may be on this machine alone.
const PGP: &str = "pgp";

/// A key that is not an age key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OtherKey {
    kind: &'static str,
    /// Tells it from the others of its kind in the file.
    id: String,
}

impl OtherKey {
    /// Whether a service keeps it, such as a cloud KMS, and no machine of the
    /// user's.
    pub(crate) fn is_kept_by_a_service(&self) -> bool {
        self.kind != PGP
    }
}

/// An encrypted file, read but not decrypted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EncryptedFile {
    /// The age public keys it is encrypted for.
    pub(crate) recipients: BTreeSet<String>,
    /// The same keys in the order of the file, in a list for each key group.
    pub(crate) age_groups: Vec<Vec<String>>,
    /// The keys of another kind that open it too, such as a cloud KMS key.
    pub(crate) other_keys: BTreeSet<OtherKey>,
    /// Whether it has several groups of keys and needs keys from more than one
    /// (Shamir secret sharing). Its recipients then do not say who can open it.
    pub(crate) has_key_groups: bool,
    /// The names of its variables, when it is a dotenv file.
    pub(crate) variables: Option<Vec<String>>,
}

impl EncryptedFile {
    /// Read `path`, or `None` when it has no `sops` metadata sopsy can read.
    /// A pipe is not even opened: that alone lets its writer go on, and what it
    /// writes would be lost to `sops`.
    pub(crate) fn read(path: &Path) -> Option<Self> {
        if !std::fs::metadata(path).ok()?.is_file() {
            return None;
        }
        let contents = crate::regular_file::read(path, SIZE_LIMIT).ok()?;
        Self::parse(std::str::from_utf8(&contents).ok()?)
    }

    /// The format is told from the contents, since `--type` lets a file of any
    /// name be of any type.
    fn parse(text: &str) -> Option<Self> {
        let file = if text.lines().any(|line| line.starts_with("sops_mac=")) {
            Self::from_dotenv(text)
        } else if let Some((_, section)) = text.split_once("\n[sops]") {
            Self::from_flat_metadata(section.lines().filter_map(|line| line.split_once('=')))
        } else {
            Self::from_yaml(text)?
        };
        (file.key_count() > 0).then_some(file)
    }

    /// Whether it lists a key that no keys file can hold: one of another kind, or
    /// an SSH key, which `sops` finds in `~/.ssh`.
    pub(crate) fn opens_without_a_keys_file(&self) -> bool {
        !self.other_keys.is_empty() || self.recipients.iter().any(|key| key.starts_with("ssh-"))
    }

    /// How many keys open it. A hardware key with two names is one key.
    pub(crate) fn key_count(&self) -> usize {
        let age_keys: BTreeSet<String> = self
            .recipients
            .iter()
            .map(|key| canonical_public_key(key))
            .collect();
        age_keys.len() + self.other_keys.len()
    }

    fn from_dotenv(text: &str) -> Self {
        let assignments = || {
            text.lines()
                .filter(|line| !line.starts_with('#'))
                .filter_map(|line| line.split_once('='))
        };
        let metadata =
            assignments().filter_map(|(name, value)| Some((name.strip_prefix("sops_")?, value)));
        Self {
            variables: Some(
                assignments()
                    .map(|(name, _)| name)
                    .filter(|name| !name.starts_with("sops_"))
                    .map(String::from)
                    .collect(),
            ),
            ..Self::from_flat_metadata(metadata)
        }
    }

    /// Metadata of a format without nesting, where `sops` writes a path as one
    /// name: `age__list_0__map_recipient`, or with key groups
    /// `key_groups__list_0__map_age__list_0__map_recipient`.
    fn from_flat_metadata<'a>(pairs: impl Iterator<Item = (&'a str, &'a str)>) -> Self {
        let mut file = Self::default();
        // By group and position: the lines are sorted by name, so 10 is before 2.
        let mut groups = BTreeMap::<usize, BTreeMap<usize, String>>::new();
        for (name, value) in pairs {
            // `sops` writes key groups only when there are several.
            file.has_key_groups |= name.trim().starts_with("key_groups__list_1__");
            let Some((list, field)) = name.trim().rsplit_once("__map_") else {
                continue;
            };
            let id = list;
            let Some((list, position)) = list.rsplit_once("__list_") else {
                continue;
            };
            let kind = list.rsplit_once("__map_").map_or(list, |(_, kind)| kind);
            if kind == "age" && field == "recipient" {
                file.recipients.insert(value.trim().to_string());
                let group = list
                    .strip_prefix("key_groups__list_")
                    .and_then(|rest| rest.split_once("__"))
                    .map_or("0", |(group, _)| group);
                if let (Ok(group), Ok(position)) = (group.parse(), position.parse()) {
                    let group: &mut BTreeMap<_, _> = groups.entry(group).or_default();
                    group.insert(position, value.trim().to_string());
                }
            }
            if let Some(kind) = OTHER_KINDS.into_iter().find(|&other| other == kind) {
                let id = id.to_string();
                file.other_keys.insert(OtherKey { kind, id });
            }
        }
        file.age_groups = groups
            .into_values()
            .map(|group| group.into_values().collect())
            .collect();
        file
    }

    /// YAML, or JSON, which is YAML too. `sops` repeats the metadata in every
    /// document of a YAML file.
    fn from_yaml(text: &str) -> Option<Self> {
        let mut file = Self::default();
        for document in serde_yaml_ng::Deserializer::from_str(text) {
            let document = Value::deserialize(document).ok()?;
            if let Some(metadata) = document.get("sops") {
                file.add_keys(metadata);
            }
        }
        Some(file)
    }

    fn add_keys(&mut self, group: &Value) {
        let list = |name| group.get(name).and_then(Value::as_sequence);
        let age_keys: Vec<String> = list("age")
            .into_iter()
            .flatten()
            .filter_map(|key| key.get("recipient")?.as_str())
            .map(String::from)
            .collect();
        self.recipients.extend(age_keys.iter().cloned());
        // Every document of a YAML file repeats them.
        if !age_keys.is_empty() && !self.age_groups.contains(&age_keys) {
            self.age_groups.push(age_keys);
        }
        for kind in OTHER_KINDS {
            for key in list(kind).into_iter().flatten() {
                let id = serde_yaml_ng::to_string(key).unwrap_or_default();
                self.other_keys.insert(OtherKey { kind, id });
            }
        }
        let groups = list("key_groups").map_or(&[][..], Vec::as_slice);
        self.has_key_groups |= groups.len() > 1;
        for group in groups {
            self.add_keys(group);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipients(file: &EncryptedFile) -> Vec<&str> {
        file.recipients.iter().map(String::as_str).collect()
    }

    #[test]
    fn dotenv_has_recipients_and_names_but_no_values() {
        let file = EncryptedFile::parse(
            "# a comment=1\nAPP_TOKEN=ENC[AES256_GCM,data:x=]\nNAME=ENC[y]\n\
             sops_age__list_0__map_enc=-----BEGIN\\nabc=\n\
             sops_age__list_0__map_recipient=age1one\n\
             sops_age__list_1__map_recipient=age1two\nsops_mac=ENC[z]\n",
        )
        .unwrap();
        assert_eq!(recipients(&file), ["age1one", "age1two"]);
        assert_eq!(file.variables.as_deref().unwrap(), ["APP_TOKEN", "NAME"]);
        assert_eq!(file.key_count(), 2);
        assert!(!format!("{file:?}").contains("ENC["));
    }

    #[test]
    fn ini_yaml_and_json_have_recipients_only() {
        let ini = "[app]\nname = ENC[x]\n\n[sops]\n\
                   age__list_0__map_recipient = age1one\nmac = ENC[y]\n";
        let yaml =
            "name: ENC[x]\nsops:\n  age:\n    - recipient: age1one\n      enc: |\n        x\n";
        let two = format!("{yaml}---\n{yaml}");
        let json =
            r#"{"data":"ENC[x]","sops":{"kms":null,"pgp":[],"age":[{"recipient":"age1one"}]}}"#;
        for text in [ini, yaml, &two, json] {
            let file = EncryptedFile::parse(text).unwrap();
            assert_eq!(recipients(&file), ["age1one"], "{text}");
            assert!(
                file.variables.is_none() && file.other_keys.is_empty(),
                "{text}"
            );
        }
    }

    #[test]
    fn other_kinds_and_key_groups_are_seen() {
        for text in [
            "A=ENC[x]\nsops_kms__list_0__map_arn=arn\nsops_mac=x\n\
             sops_key_groups__list_0__map_age__list_0__map_recipient=age1one\n",
            "a: ENC[x]\nsops:\n  key_groups:\n    - pgp:\n        - fp: F\n      age:\n        - recipient: age1one\n",
        ] {
            let file = EncryptedFile::parse(text).unwrap();
            assert_eq!(recipients(&file), ["age1one"], "{text}");
            assert_eq!(file.key_count(), 2);
        }
    }

    #[test]
    fn each_key_of_another_kind_counts() {
        let dotenv = "A=ENC[x]\nsops_kms__list_0__map_arn=one\nsops_kms__list_0__map_enc=x\n\
                      sops_kms__list_1__map_arn=two\nsops_pgp__list_0__map_fp=F\nsops_mac=x\n";
        let yaml =
            "a: ENC[x]\nsops:\n  kms:\n    - arn: one\n    - arn: two\n  pgp:\n    - fp: F\n";
        for text in [dotenv, yaml, &format!("{yaml}---\n{yaml}")] {
            let file = EncryptedFile::parse(text).unwrap();
            assert_eq!(file.key_count(), 3, "{text}");
            let kept = file
                .other_keys
                .iter()
                .filter(|key| key.is_kept_by_a_service());
            assert_eq!(kept.count(), 2, "{text}");
        }
    }

    #[test]
    fn only_a_native_age_key_needs_a_keys_file() {
        let age = "sops_age__list_0__map_recipient=";
        for (keys, expected) in [
            (format!("{age}age1one\n"), false),
            (format!("{age}ssh-ed25519 AAAA ada\n"), true),
            (format!("{age}age1one\nsops_pgp__list_0__map_fp=F\n"), true),
            ("sops_hc_vault__list_0__map_enc=x\n".to_string(), true),
        ] {
            let file = EncryptedFile::parse(&format!("A=x\n{keys}sops_mac=x\n")).unwrap();
            assert_eq!(file.opens_without_a_keys_file(), expected, "{keys}");
        }
        // As `sops` writes JSON, with tabs.
        let json = "{\n\t\"a\": \"x\",\n\t\"sops\": {\n\t\t\"gcp_kms\": [\n\t\t\t{\n\t\t\t\t\"enc\": \"x\"\n\t\t\t}\n\t\t]\n\t}\n}\n";
        assert!(
            EncryptedFile::parse(json)
                .unwrap()
                .opens_without_a_keys_file()
        );
    }

    #[test]
    fn several_key_groups_are_told_from_one() {
        let dotenv = |groups: usize| {
            let keys: String = (0..groups)
                .map(|at| {
                    format!("sops_key_groups__list_{at}__map_age__list_0__map_recipient=age1{at}\n")
                })
                .collect();
            format!("A=ENC[x]\n{keys}sops_mac=x\n")
        };
        let yaml = |groups: usize| {
            let keys: String = (0..groups)
                .map(|at| format!("    - age:\n        - recipient: age1{at}\n"))
                .collect();
            format!("a: ENC[x]\nsops:\n  key_groups:\n{keys}")
        };
        for (groups, expected) in [(1, false), (2, true)] {
            for text in [dotenv(groups), yaml(groups)] {
                let file = EncryptedFile::parse(&text).unwrap();
                assert_eq!(file.has_key_groups, expected, "{text}");
                assert_eq!(file.recipients.len(), groups, "{text}");
                let expected: Vec<_> = (0..groups).map(|at| vec![format!("age1{at}")]).collect();
                assert_eq!(file.age_groups, expected, "{text}");
            }
        }
    }

    #[test]
    fn age_keys_keep_the_order_of_the_file() {
        let keys: Vec<String> = (0..12).map(|at| format!("age1{}", 99 - at)).collect();
        // As `sops` writes them: sorted by name.
        let mut lines: Vec<String> = keys
            .iter()
            .enumerate()
            .map(|(at, key)| format!("sops_age__list_{at}__map_recipient={key}\n"))
            .collect();
        lines.sort();
        let dotenv = format!("A=ENC[x]\n{}sops_mac=x\n", lines.concat());
        let list: String = keys
            .iter()
            .map(|key| format!("    - recipient: {key}\n"))
            .collect();
        let yaml = format!("a: ENC[x]\nsops:\n  age:\n{list}");
        for text in [&dotenv, &yaml, &format!("{yaml}---\n{yaml}")] {
            let file = EncryptedFile::parse(text).unwrap();
            assert_eq!(file.age_groups, vec![keys.clone()], "{text}");
        }
    }

    #[test]
    fn a_file_without_readable_metadata_is_none() {
        for text in [
            "",
            "NAME=value\n",
            "a: b\n",
            "a: [\n",
            "sops: 1\n",
            "sops_mac=x\n",
        ] {
            assert_eq!(EncryptedFile::parse(text), None, "{text}");
        }
        assert_eq!(EncryptedFile::read(Path::new("/nonexistent/file")), None);
    }
}
