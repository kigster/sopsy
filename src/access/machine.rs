//! The keys that would be lost with this machine.

use std::collections::BTreeSet;

use super::EncryptedFile;
use crate::keystore;

/// The keys only this machine holds.
#[derive(Debug, Clone, Default)]
pub(crate) struct ThisMachine {
    /// Their public keys.
    keys: BTreeSet<String>,
    /// Why some of its keys may be missing here, if they may.
    pub(crate) doubt: Option<String>,
}

impl ThisMachine {
    /// Read the keys file and the keychain index. A YubiKey is not part of this
    /// machine, even though its handle is in the keys file.
    pub(crate) fn current() -> Self {
        match keystore::keys_bound_to_this_machine() {
            Ok(bound) => Self {
                keys: bound.public_keys.into_iter().collect(),
                doubt: (!bound.unnamed_lines.is_empty()).then(|| {
                    format!(
                        "no public key is noted above the key in {} ({}), so sopsy cannot tell \
                         which projects only it opens",
                        keystore::keys_file().display(),
                        keystore::line_numbers(&bound.unnamed_lines)
                    )
                }),
            },
            Err(err) => Self {
                keys: BTreeSet::new(),
                doubt: Some(format!(
                    "cannot tell which keys are on this machine alone: {err}"
                )),
            },
        }
    }

    /// Whether `file` could not be opened any more without this machine. Never
    /// so for one with key groups, which sopsy cannot judge.
    /// `kept_elsewhere` are public keys whose private half is stored offline.
    pub(crate) fn is_only_way_into(
        &self,
        file: &EncryptedFile,
        kept_elsewhere: &BTreeSet<String>,
    ) -> bool {
        !file.has_other_key
            && !file.has_key_groups
            && file
                .recipients
                .iter()
                .all(|key| self.keys.contains(key) && !kept_elsewhere.contains(key))
    }

    #[cfg(test)]
    pub(super) fn with_keys(keys: &[&str]) -> Self {
        Self {
            keys: keys.iter().map(|key| key.to_string()).collect(),
            doubt: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_keys_of_this_machine_make_it_the_only_way_in() {
        let machine = ThisMachine::with_keys(&["age1se1mac", "age1se1second"]);
        let offline = BTreeSet::from(["age1second".to_string()]);
        let file = |keys: &[&str], has_other_key| EncryptedFile {
            recipients: keys.iter().map(|key| key.to_string()).collect(),
            has_other_key,
            ..EncryptedFile::default()
        };
        for (keys, has_other_key, expected) in [
            (&["age1se1mac"][..], false, true),
            (&["age1se1mac", "age1se1second"], false, true),
            (&["age1se1mac", "age1se1other"], false, false),
            (&["age1yubikey1"], false, false),
            (&["age1se1mac"], true, false),
        ] {
            let file = file(keys, has_other_key);
            assert_eq!(
                machine.is_only_way_into(&file, &offline),
                expected,
                "{keys:?}"
            );
        }
        let break_glass = BTreeSet::from(["age1se1mac".to_string()]);
        assert!(!machine.is_only_way_into(&file(&["age1se1mac"], false), &break_glass));
    }
}
