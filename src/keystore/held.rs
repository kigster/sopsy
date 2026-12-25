//! Whether this machine holds the private key of a public key, as far as sopsy
//! can tell without using one. Nothing here asks for a PIN or a touch.

use std::collections::BTreeSet;

use super::bound::{Derive, LocalKeys};
use super::sources::Sources;
use super::{canonical_public_key, contents, files, identity, public_key};
use crate::hardware::yubikey::IDENTITY_PREFIX as YUBIKEY_HANDLE;

/// Finds the public key of each Secure Enclave handle, or `None` when it cannot
/// for all of them.
pub(crate) type Prove<'a> = &'a dyn Fn(&[String]) -> Option<Vec<String>>;

/// What sopsy knows about the private key of a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holding {
    /// It is here.
    Here,
    /// It is not here.
    NotHere,
    /// A handle here may be for it, and sopsy cannot prove which key it is for.
    Unproven,
    /// There may be keys here that sopsy does not see.
    Unknown,
}

/// The keys of this machine, to compare with the recipients of a file.
pub(crate) struct KeysHere {
    /// Public keys of the private keys here, canonical. A comment above a
    /// handle is no proof, so what only one says is left out.
    proven: BTreeSet<String>,
    yubikey_handles: Vec<String>,
    /// Handles that do not tell which key they are for.
    unproven_handles: Vec<String>,
    /// Public keys a keys file names without an identity that has them.
    unplaced: BTreeSet<String>,
    /// Whether sopsy looked at every key that may be here.
    is_complete: bool,
}

impl KeysHere {
    /// Look in every place where `sops` or sopsy finds keys. `prove` is asked
    /// about the Enclave handles.
    pub(crate) fn current(prove: Prove) -> Self {
        Self::from(&Sources::of_user(), &crate::age::public_keys_of, prove)
    }

    fn from(sources: &Sources, derive: Derive, prove: Prove) -> Self {
        let known = LocalKeys::from(sources, derive);
        let mut is_complete = known.doubts.is_empty();
        let (mut yubikey_handles, mut enclave, mut unproven_handles) = <_>::default();
        let mut only_noted = BTreeSet::new();
        let canonical = |keys: &[String]| -> Vec<String> {
            keys.iter().map(|key| canonical_public_key(key)).collect()
        };
        for path in &sources.keys_files {
            let contents = files::read(path).ok().flatten().unwrap_or_default();
            for one in contents::listing(&contents).identities {
                is_complete &= one.entry.flaw.is_none();
                let handle = one.text().to_string();
                if handle.starts_with(YUBIKEY_HANDLE) {
                    let proves_one = one
                        .public_keys
                        .iter()
                        .any(|key| public_key::yubikey_handle_is_for(&handle, key));
                    if !proves_one {
                        Vec::push(&mut unproven_handles, handle.clone());
                    }
                    Vec::push(&mut yubikey_handles, handle);
                } else if identity::is_handle(&handle) {
                    only_noted.extend(canonical(&one.public_keys));
                    if identity::is_enclave_handle(&handle) {
                        Vec::push(&mut enclave, handle);
                    } else {
                        Vec::push(&mut unproven_handles, handle);
                    }
                }
            }
        }
        let mut proven: BTreeSet<String> = [&known.bound, &known.on_yubikey, &known.in_account]
            .into_iter()
            .flat_map(|keys| canonical(keys))
            .filter(|key| !only_noted.contains(key))
            .collect();
        if !enclave.is_empty() {
            match prove(&enclave) {
                Some(keys) => proven.extend(canonical(&keys)),
                None => unproven_handles.append(&mut enclave),
            }
        }
        Self {
            proven,
            yubikey_handles,
            unproven_handles,
            unplaced: canonical(&known.unplaced).into_iter().collect(),
            is_complete,
        }
    }

    pub(crate) fn holds(&self, recipient: &str) -> Holding {
        let wanted = canonical_public_key(recipient);
        let is_on_a_yubikey = self
            .yubikey_handles
            .iter()
            .any(|handle| public_key::yubikey_handle_is_for(handle, recipient));
        if self.proven.contains(&wanted) || is_on_a_yubikey {
            return Holding::Here;
        }
        // sopsy does not look at SSH keys.
        if !self.is_complete || recipient.starts_with("ssh-") {
            return Holding::Unknown;
        }
        let may_be_behind_a_handle = self
            .unproven_handles
            .iter()
            .any(|handle| public_key::may_belong_to(recipient, handle));
        if may_be_behind_a_handle {
            Holding::Unproven
        } else if self.unplaced.contains(&wanted) {
            Holding::Unknown
        } else {
            Holding::NotHere
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::samples::{hybrid_key, named, point, sample_handle, yubikey_handles};
    use super::Holding::{Here, NotHere, Unknown, Unproven};
    use super::*;

    fn holding_with(contents: &str, prove: Prove) -> KeysHere {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        std::fs::write(&path, contents).unwrap();
        let sources = Sources {
            keys_files: vec![path],
            ..Sources::default()
        };
        KeysHere::from(&sources, &|_| None, prove)
    }

    fn holding(contents: &str) -> KeysHere {
        holding_with(contents, &|_| None)
    }

    const OTHER: &str = "age1qother";

    #[test]
    fn a_comment_above_an_enclave_handle_proves_nothing() {
        let [mine, stale] = [1, 2].map(|seed| named("age1se", &point(seed)));
        let contents = format!("# public key: {stale}\n{}\n", sample_handle("SE", 1));
        let keys = holding(&contents);
        assert_eq!(keys.holds(&mine), Unproven);
        assert_eq!(keys.holds(&stale), Unproven);
        // No Enclave handle is for a plain age key.
        assert_eq!(keys.holds(OTHER), NotHere);
        assert_eq!(keys.holds("ssh-ed25519 AAAA"), Unknown);

        let keys = holding_with(&contents, &|_| Some(vec![mine.clone()]));
        assert_eq!(keys.holds(&mine), Here);
        assert_eq!(keys.holds(&stale), NotHere);
        // One key under each of its names.
        assert_eq!(keys.holds(&named("age1tag", &point(1))), Here);
        assert_eq!(keys.holds(&named("age1tagpq", &hybrid_key(1))), Here);
        assert_eq!(holding("").holds(&mine), NotHere);
    }

    #[test]
    fn a_yubikey_handle_proves_its_own_key() {
        let mine = named("age1yubikey", &point(7));
        let others = named("age1yubikey", &point(8));
        let [handle, ..] = yubikey_handles(7);
        let keys = holding(&format!("{handle}\n"));
        assert_eq!(keys.holds(&mine), Here);
        // Nothing noted: it may also be for a key sopsy cannot check it against.
        assert_eq!(keys.holds(&others), Unproven);
        assert_eq!(keys.holds(OTHER), NotHere);
        let keys = holding(&format!("# public key: {mine}\n{handle}\n"));
        assert_eq!(keys.holds(&others), NotHere);
    }

    #[test]
    fn what_cannot_be_matched_leaves_it_open() {
        for (contents, expected) in [
            ("not an identity\n".to_string(), Unknown),
            (format!("{}\n", sample_handle("SE", 1)), Unknown),
            (
                format!("# public key: age1x\n{}\n", sample_handle("OTHER", 1)),
                Unproven,
            ),
            ("age-encryption.org/v1\n".to_string(), Unknown),
            ("# public key: age1qother\n".to_string(), Unknown),
        ] {
            assert_eq!(holding(&contents).holds(OTHER), expected, "{contents}");
        }
    }
}
