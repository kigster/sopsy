//! Keys in a creation rule that no keys file holds, such as PGP or a cloud
//! service.

use serde_yaml_ng::Value;

use super::{CreationRule, CreationRules, parse_age_keys};

/// What a creation rule, or one of its key groups, calls the other kinds:
/// <https://github.com/getsops/sops/blob/v3.13.3/config/config.go>.
const OTHER_KINDS: [&str; 7] = [
    "kms",
    "pgp",
    "gcp_kms",
    "hckms",
    "azure_keyvault",
    "hc_vault_transit_uri",
    "hc_vault",
];

impl CreationRules {
    /// Whether `sops` would encrypt the repository-relative `path` to a key that
    /// opens it without a keys file. When sopsy cannot follow the rules to the
    /// one for `path`, any rule with such a key counts: `sops` is then the one
    /// to judge.
    pub(crate) fn opens_without_a_keys_file(&self, path: &str) -> bool {
        if self.unfollowable().is_some() {
            return self.rules.iter().any(lists_another_kind);
        }
        self.rules
            .iter()
            .find(|rule| rule.matches(path))
            .is_some_and(lists_another_kind)
    }
}

fn lists_another_kind(rule: &CreationRule) -> bool {
    is_another_kind(&rule.other)
        || has_ssh_key(&rule.age)
        || rule
            .key_groups
            .as_sequence()
            .is_some_and(|groups| any_group(groups))
}

fn any_group(groups: &[Value]) -> bool {
    groups.iter().any(|group| {
        OTHER_KINDS
            .iter()
            .any(|kind| group.get(kind).is_some_and(is_filled))
            || group.get("age").is_some_and(has_ssh_key)
            || group
                .get("merge")
                .and_then(Value::as_sequence)
                .is_some_and(|groups| any_group(groups))
    })
}

fn is_another_kind(settings: &std::collections::BTreeMap<String, Value>) -> bool {
    OTHER_KINDS
        .iter()
        .any(|kind| settings.get(*kind).is_some_and(is_filled))
}

/// An SSH key, which `sops` finds in `~/.ssh`. Splitting at spaces leaves the
/// type of the key a word of its own.
fn has_ssh_key(age: &Value) -> bool {
    let is_ssh = |key: &String| key.starts_with("ssh-");
    parse_age_keys(age).iter().any(is_ssh)
}

fn is_filled(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.trim().is_empty(),
        Value::Sequence(items) => !items.is_empty(),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opens(rules: &str) -> bool {
        CreationRules::parse(&format!("creation_rules:\n{rules}"))
            .unwrap()
            .opens_without_a_keys_file(".env.encrypted")
    }

    #[test]
    fn keys_of_another_kind_are_found() {
        for rules in [
            "  - pgp: ABCD\n",
            "  - age: age1x\n    kms: arn:x\n",
            "  - azure_keyvault: https://x\n",
            "  - hc_vault_transit_uri: https://x\n",
            "  - age: ssh-ed25519 AAAA ada\n",
            "  - age:\n      - age1x\n      - ssh-rsa AAAA\n",
            "  - key_groups:\n      - age: [age1x]\n      - pgp: [ABCD]\n",
            "  - key_groups:\n      - merge:\n          - gcp_kms:\n              - resource_id: x\n",
        ] {
            assert!(opens(rules), "{rules}");
        }
    }

    #[test]
    fn age_keys_alone_need_a_keys_file() {
        for rules in [
            "  - age: age1x,age1y\n",
            "  - age: age1x\n    pgp: ''\n    kms: []\n",
            "  - key_groups:\n      - age: [age1x]\n        pgp: []\n",
            // Another rule is the one for the path.
            "  - path_regex: ^prod/\n    pgp: ABCD\n  - age: age1x\n",
            "  - path_regex: ^prod/\n    pgp: ABCD\n",
        ] {
            assert!(!opens(rules), "{rules}");
        }
    }

    /// Alternation is beyond sopsy, so it cannot tell which rule is used.
    #[test]
    fn rules_sopsy_cannot_follow_are_left_to_sops_when_one_has_another_key() {
        let regex = "  - path_regex: (env|yaml)$\n";
        assert!(opens(&format!("{regex}    pgp: ABCD\n")));
        assert!(!opens(&format!("{regex}    age: age1x\n")));
    }
}
