//! Which keys exist on this machine only.

use std::path::Path;

use super::identity::Flaw;
use super::{contents, files};
use crate::hardware::yubikey::IDENTITY_PREFIX as YUBIKEY_HANDLE;

/// What is known about the keys sopsy or `sops` can use on this machine.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalKeys {
    /// Public keys of those that would be lost with this machine: in its Secure
    /// Enclave, its keychain or a plaintext file. One key may have several.
    pub(crate) bound: Vec<String>,
    /// Public keys of those on a YubiKey, which moves to another machine.
    pub(crate) on_yubikey: Vec<String>,
    /// Why there may be more keys than these, if there may.
    pub(crate) doubts: Vec<String>,
}

/// The keys of this machine: those in the keys file sopsy uses, and in the ones
/// `sops` uses without `SOPSY_KEYS_FILE` or `SOPS_AGE_KEY_FILE`, each with the
/// keychain index beside it. A key sopsy does not know the kind of is bound.
pub(crate) fn local_keys() -> LocalKeys {
    let mut found = LocalKeys::default();
    for keys_file in super::every_keys_file() {
        found.add_file(&keys_file);
        found.add_index(&super::keychain_index_beside(&keys_file));
    }
    found
}

impl LocalKeys {
    fn add_file(&mut self, keys_file: &Path) {
        let Some(contents) = self.read(keys_file) else {
            return;
        };
        let shown = keys_file.display();
        if contents::is_encrypted(&contents) {
            self.doubts.push(format!(
                "{shown} is encrypted with a passphrase, so sopsy cannot tell whose keys are in it"
            ));
            return;
        }
        let mut unnamed = Vec::new();
        for identity in contents::identities(&contents) {
            if identity.text().starts_with(YUBIKEY_HANDLE) {
                self.on_yubikey.extend(identity.public_keys);
                continue;
            }
            if identity.public_keys.is_empty() && identity.entry.flaw != Some(Flaw::NotAnIdentity) {
                unnamed.push(identity.entry.line);
            }
            self.bound.extend(identity.public_keys);
        }
        if !unnamed.is_empty() {
            self.doubts.push(format!(
                "no public key is noted above the key in {shown} ({}), so sopsy cannot tell which \
                 projects only it opens",
                super::line_numbers(&unnamed)
            ));
        }
    }

    fn add_index(&mut self, index: &Path) {
        if let Some(contents) = self.read(index) {
            self.bound
                .extend(super::keychain_keys_in(&String::from_utf8_lossy(&contents)));
        }
    }

    /// The contents of `path`, or `None` when it is missing, or cannot be read,
    /// which leaves a doubt.
    fn read(&mut self, path: &Path) -> Option<Vec<u8>> {
        files::read(path).unwrap_or_else(|err| {
            self.doubts.push(format!(
                "cannot read {}, so sopsy cannot tell which keys are in it: {err}",
                path.display()
            ));
            None
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::identity::{sample_handle, sample_secret_key};
    use super::*;

    fn keys_in(path: &Path) -> LocalKeys {
        let mut found = LocalKeys::default();
        found.add_file(path);
        found
    }

    #[test]
    fn a_yubikey_is_not_bound_to_this_machine() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        assert_eq!(keys_in(&path), LocalKeys::default());
        std::fs::write(
            &path,
            format!(
                "# public key: age1se1mac\n# as a tag: age1tag1mac\n{}\n\
                 # public key: age1yubikey1mine\n{}\n# public key: age1plain\n{}\n{}\n",
                sample_handle("SE", 1),
                sample_handle("YUBIKEY", 2),
                sample_secret_key(3),
                sample_handle("SE", 4),
            ),
        )
        .unwrap();
        let found = keys_in(&path);
        assert_eq!(found.bound, ["age1se1mac", "age1tag1mac", "age1plain"]);
        assert_eq!(found.on_yubikey, ["age1yubikey1mine"]);
        assert_eq!(found.doubts.len(), 1);
        assert!(found.doubts[0].contains("(line 8)"), "{found:?}");
    }

    #[test]
    fn a_file_that_cannot_be_read_leaves_a_doubt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        std::fs::write(&path, "age-encryption.org/v1\n").unwrap();
        assert!(keys_in(&path).doubts[0].contains("passphrase"));
        let mut found = LocalKeys::default();
        found.add_index(dir.path());
        assert!(found.doubts[0].contains("cannot read"), "{found:?}");
        std::fs::write(&path, "# sopsy: ada\nage1kept\n").unwrap();
        found.add_index(&path);
        assert_eq!(found.bound, ["age1kept"]);
    }
}
