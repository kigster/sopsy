//! Whether this machine holds the private key of a public key, as far as sopsy
//! can tell without using one. Nothing here asks for a PIN or a touch.

use super::bound::{Derive, LocalKeys};
use super::sources::Sources;
use super::{canonical_public_key, contents, files, identity, public_key};
use crate::hardware::yubikey::IDENTITY_PREFIX as YUBIKEY_HANDLE;

/// The keys of this machine, to compare with the recipients of a file.
pub(crate) struct KeysHere {
    known: LocalKeys,
    yubikey_handles: Vec<String>,
    /// Whether every key that may be here is among `known`.
    is_complete: bool,
    /// Whether only a comment says which key some Secure Enclave handle is for.
    relies_on_a_comment: bool,
}

impl KeysHere {
    /// Look in every place where `sops` or sopsy finds keys.
    pub(crate) fn current() -> Self {
        Self::from(&Sources::of_user(), &crate::age::public_keys_of)
    }

    fn from(sources: &Sources, derive: Derive) -> Self {
        let known = LocalKeys::from(sources, derive);
        let mut is_complete = known.doubts.is_empty();
        let mut yubikey_handles = Vec::new();
        let mut relies_on_a_comment = false;
        for path in &sources.keys_files {
            let contents = files::read(path).ok().flatten().unwrap_or_default();
            for one in contents::listing(&contents).identities {
                is_complete &= one.entry.flaw.is_none();
                let handle = one.text();
                if handle.starts_with(YUBIKEY_HANDLE) {
                    // Without a public key the handle proves, it may be for any.
                    is_complete &= one
                        .public_keys
                        .iter()
                        .any(|key| public_key::yubikey_handle_is_for(handle, key));
                    yubikey_handles.push(handle.to_string());
                } else {
                    relies_on_a_comment |= identity::is_enclave_handle(handle);
                    // Of another plugin, a comment is all sopsy has.
                    is_complete &=
                        !identity::is_handle(handle) || identity::is_enclave_handle(handle);
                }
            }
        }
        Self {
            known,
            yubikey_handles,
            is_complete,
            relies_on_a_comment,
        }
    }

    /// Whether an answer of `Some(false)` may be wrong: an Enclave handle does
    /// not show its public key, and the comment that names it may be stale.
    pub(crate) fn relies_on_a_comment(&self) -> bool {
        self.relies_on_a_comment
    }

    /// `Some(true)` when the private key of `recipient` is here, `Some(false)`
    /// when it is not, and `None` when sopsy cannot tell.
    pub(crate) fn holds(&self, recipient: &str) -> Option<bool> {
        let wanted = canonical_public_key(recipient);
        let has = |keys: &[String]| keys.iter().any(|key| canonical_public_key(key) == wanted);
        let is_listed = has(&self.known.bound)
            || has(&self.known.on_yubikey)
            || has(&self.known.in_account)
            || self
                .yubikey_handles
                .iter()
                .any(|handle| public_key::yubikey_handle_is_for(handle, recipient));
        if is_listed {
            return Some(true);
        }
        // sopsy does not look at SSH keys.
        let cannot_tell =
            !self.is_complete || has(&self.known.unplaced) || recipient.starts_with("ssh-");
        (!cannot_tell).then_some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::super::samples::{named, point, sample_handle, yubikey_handles};
    use super::*;

    fn holding(contents: &str) -> KeysHere {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        std::fs::write(&path, contents).unwrap();
        let sources = Sources {
            keys_files: vec![path],
            ..Sources::default()
        };
        KeysHere::from(&sources, &|_| None)
    }

    const OTHER: &str = "age1qother";

    #[test]
    fn a_key_that_is_listed_is_held_and_another_is_not() {
        let handle = sample_handle("SE", 1);
        let keys = holding(&format!("# public key: age1se1qmine\n{handle}\n"));
        assert_eq!(keys.holds("age1se1qmine"), Some(true));
        assert_eq!(keys.holds(OTHER), Some(false));
        assert!(keys.relies_on_a_comment());
        assert!(!holding("").relies_on_a_comment());
        assert_eq!(keys.holds("ssh-ed25519 AAAA"), None);
        assert_eq!(holding("").holds(OTHER), Some(false));
    }

    #[test]
    fn a_yubikey_handle_proves_its_own_key() {
        let mine = named("age1yubikey", &point(7));
        let [handle, ..] = yubikey_handles(7);
        let keys = holding(&format!("{handle}\n"));
        assert_eq!(keys.holds(&mine), Some(true));
        // Nothing noted: it may also be for a key sopsy cannot check it against.
        assert_eq!(keys.holds(OTHER), None);
        let keys = holding(&format!("# public key: {mine}\n{handle}\n"));
        assert_eq!(keys.holds(OTHER), Some(false));
    }

    #[test]
    fn what_cannot_be_matched_leaves_it_open() {
        for contents in [
            "not an identity\n".to_string(),
            format!("{}\n", sample_handle("SE", 1)),
            format!("# public key: age1x\n{}\n", sample_handle("OTHER", 1)),
            "age-encryption.org/v1\n".to_string(),
            "# public key: age1qother\n".to_string(),
        ] {
            assert_eq!(holding(&contents).holds(OTHER), None, "{contents}");
        }
    }
}
