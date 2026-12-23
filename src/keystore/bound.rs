//! Which keys exist on this machine only.

use std::path::Path;

use super::sources::Sources;
use super::{contents, files, identity, public_key};
use crate::hardware::yubikey::IDENTITY_PREFIX as YUBIKEY_HANDLE;

/// What is known about the keys sopsy or `sops` can use on this machine.
///
/// The comments of a keys file say which public key an identity has. Only the
/// handle of a YubiKey proves it. So a comment can say that a key is here, or
/// that sopsy does not know where it is, but never that it is safe elsewhere.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalKeys {
    /// Public keys of those that would be lost with this machine: in its Secure
    /// Enclave, its keychain or a plaintext file. One key may have several.
    pub(crate) bound: Vec<String>,
    /// Public keys proven to be on a YubiKey, which moves to another machine.
    pub(crate) on_yubikey: Vec<String>,
    /// Public keys a keys file names without an identity that is known to have
    /// them. The key may be lost.
    pub(crate) unplaced: Vec<String>,
    /// Why there may be more keys than these, if there may.
    pub(crate) doubts: Vec<String>,
}

/// The keys in every place where sopsy or `sops` looks for one.
pub(crate) fn local_keys() -> LocalKeys {
    LocalKeys::from(&Sources::of_user())
}

impl LocalKeys {
    pub(crate) fn from(sources: &Sources) -> Self {
        let mut found = Self {
            doubts: sources.doubts.clone(),
            ..Self::default()
        };
        for keys_file in &sources.keys_files {
            found.add_file(keys_file);
            found.add_index(&super::keychain_index_beside(keys_file));
        }
        found
    }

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
        let listing = contents::listing(&contents);
        self.unplaced.extend(listing.strays);
        let (mut plaintext, mut unnamed) = (Vec::new(), Vec::new());
        for one in listing.identities {
            let (line, handle) = (one.entry.line, one.text().to_string());
            if identity::holds_secret_key(&handle) {
                plaintext.push(line);
                self.bound.extend(one.public_keys);
            } else if handle.starts_with(YUBIKEY_HANDLE) {
                let (proven, claimed): (Vec<_>, Vec<_>) = one
                    .public_keys
                    .into_iter()
                    .partition(|key| public_key::yubikey_handle_is_for(&handle, key));
                self.on_yubikey.extend(proven);
                self.unplaced.extend(claimed);
            } else if !identity::starts_like_an_identity(&handle) {
                self.unplaced.extend(one.public_keys);
            } else if one.public_keys.is_empty() {
                unnamed.push(line);
            } else {
                self.bound.extend(one.public_keys);
            }
        }
        for one in listing.disabled {
            if identity::holds_secret_key(&one.text) {
                plaintext.push(one.line);
            }
            self.unplaced.extend(one.public_keys);
        }
        if !unnamed.is_empty() {
            self.doubts.push(format!(
                "no public key is noted above the key in {shown} ({}), so sopsy cannot tell which \
                 projects only it opens",
                super::line_numbers(&unnamed)
            ));
        }
        if !plaintext.is_empty() {
            plaintext.sort_unstable();
            self.doubts.push(format!(
                "{shown} holds a plaintext private key ({}), and sopsy cannot check which public \
                 key it has",
                super::line_numbers(&plaintext)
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
    use super::super::samples::{named, point, sample_handle, sample_secret_key, yubikey_handles};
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
        let mut found = keys_in(&path);
        assert!(
            found
                .doubts
                .pop()
                .unwrap()
                .contains("plaintext private key (line 7)")
        );
        assert_eq!(found.bound, ["age1se1mac", "age1tag1mac", "age1plain"]);
        // The comment alone is no proof.
        assert_eq!(found.unplaced, ["age1yubikey1mine"]);
        assert_eq!(found.doubts.len(), 1);
        assert!(found.doubts[0].contains("(line 8)"), "{found:?}");
    }

    /// A line that is lost leaves its comment above the next entry.
    #[test]
    fn a_comment_is_not_taken_over_by_the_entry_below() {
        let yubikey = named("age1yubikey", &point(7));
        let mine = |handle: &str| format!("# public key: {yubikey}\n{handle}\n");
        for handle in yubikey_handles(7) {
            for lost in [
                "# sopsy: ada\n# public key: age1se1qlost\n# sopsy: yk\n",
                "# public key: age1se1qlost\n",
                "# public key: age1se1qlost\n\n# sopsy: yk\n",
                "# public key: age1se1qlost\n# AGE-PLUGIN-SE-1QOFF\n",
                "# public key: age1se1qlost\n# malformed: AGE-PLUGIN-SE-1QBAD\n",
                "# public key: age1se1qlost\nnonsense\n",
            ] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("keys.txt");
                std::fs::write(&path, format!("{lost}{}", mine(&handle))).unwrap();
                let found = keys_in(&path);
                assert!(found.unplaced.contains(&"age1se1qlost".into()), "{lost}");
                assert!(!found.on_yubikey.contains(&"age1se1qlost".into()), "{lost}");
                assert!(found.bound.is_empty() && found.doubts.is_empty(), "{lost}");
            }
        }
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
