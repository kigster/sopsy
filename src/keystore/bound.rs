//! Which keys exist on this machine only.

use std::path::Path;

use super::sources::Sources;
use super::{contents, files, identity, public_key};
use crate::hardware::vaults;
use crate::hardware::yubikey::IDENTITY_PREFIX as YUBIKEY_HANDLE;

/// What is known about the keys sopsy or `sops` can use on this machine.
///
/// The comments of a keys file say which public key an identity has. Only the
/// handle of a YubiKey and a plaintext private key prove it. So a comment can
/// say that a key is here, or that sopsy does not know where it is, but never
/// that it is safe elsewhere.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalKeys {
    /// Public keys of those that would be lost with this machine: in its Secure
    /// Enclave, its keychain or a plaintext file. One key may have several.
    pub(crate) bound: Vec<String>,
    /// Public keys proven to be on a YubiKey, which moves to another machine.
    pub(crate) on_yubikey: Vec<String>,
    /// Public keys of those in a password manager, whose account keeps them.
    pub(crate) in_account: Vec<String>,
    /// Public keys a keys file names without an identity that is known to have
    /// them. The key may be lost.
    pub(crate) unplaced: Vec<String>,
    /// Why there may be more keys than these, if there may.
    pub(crate) doubts: Vec<String>,
}

/// Finds the public key of each secret key, or `None` when it cannot.
pub(crate) type Derive<'a> = &'a dyn Fn(&[String]) -> Option<Vec<String>>;

/// The keys in every place where sopsy or `sops` looks for one.
pub(crate) fn local_keys() -> LocalKeys {
    LocalKeys::from(&Sources::of_user(), &crate::age::public_keys_of)
}

/// The line of a private key, the key, and the public keys noted for it.
type Plaintext = (usize, String, Vec<String>);

impl LocalKeys {
    pub(crate) fn from(sources: &Sources, derive: Derive) -> Self {
        let mut found = Self {
            doubts: sources.doubts.clone(),
            ..Self::default()
        };
        for keys_file in &sources.keys_files {
            found.add_file(keys_file, derive);
        }
        for list in &sources.vault_lists {
            found.add_vault_list(list);
        }
        found
    }

    fn add_file(&mut self, keys_file: &Path, derive: Derive) {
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
        let (mut plaintext, mut unnamed) = (Vec::<Plaintext>::new(), Vec::new());
        for one in listing.identities {
            let (line, handle) = (one.entry.line, one.text().to_string());
            if let Some(key) = identity::secret_key_on(&handle) {
                plaintext.push((line, key.to_string(), one.public_keys));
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
            // One that is commented out still is on this machine.
            match identity::secret_key_on(&one.text) {
                Some(key) => plaintext.push((one.line, key.to_string(), one.public_keys)),
                None => self.unplaced.extend(one.public_keys),
            }
        }
        if !unnamed.is_empty() {
            self.doubts.push(format!(
                "no public key is noted above the key in {shown} ({}), so sopsy cannot tell which \
                 projects only it opens",
                super::line_numbers(&unnamed)
            ));
        }
        if !plaintext.is_empty() {
            self.add_plaintext(&shown.to_string(), plaintext, derive);
        }
    }

    /// Add the private keys of the keys file `shown`, all of them with one call
    /// of `derive`.
    fn add_plaintext(&mut self, shown: &str, found: Vec<Plaintext>, derive: Derive) {
        let (valid, mut unknown): (Vec<_>, Vec<_>) = found
            .into_iter()
            .partition(|(_, key, _)| identity::check(key).is_ok());
        let secret_keys: Vec<String> = valid.iter().map(|(_, key, _)| key.clone()).collect();
        let derived = if secret_keys.is_empty() {
            None
        } else {
            derive(&secret_keys)
        };
        if let Some(public_keys) = derived {
            self.bound.extend(public_keys);
            // The comments were not needed, and may be wrong.
            self.unplaced
                .extend(valid.into_iter().flat_map(|(_, _, noted)| noted));
        } else {
            unknown.extend(valid);
        }
        if unknown.is_empty() {
            return;
        }
        let mut lines: Vec<usize> = unknown.iter().map(|(line, _, _)| *line).collect();
        lines.sort_unstable();
        self.bound
            .extend(unknown.into_iter().flat_map(|(_, _, noted)| noted));
        self.doubts.push(format!(
            "{shown} holds a plaintext private key ({}), and `age-keygen -y` does not tell sopsy \
             its public key: install or upgrade age, or remove the line if it is damaged",
            super::line_numbers(&lines)
        ));
    }

    fn add_vault_list(&mut self, list: &Path) {
        match vaults::keys_listed_in(list) {
            Ok(listed) => {
                for (vault, public_key) in listed {
                    if vault.is_lost_with_this_machine() {
                        self.bound.push(public_key);
                    } else {
                        self.in_account.push(public_key);
                    }
                }
            }
            Err(err) => self.doubts.push(format!(
                "sopsy cannot tell which keys are in a vault: {err}"
            )),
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
        found.add_file(path, &|_| None);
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

    /// The comment may be missing or wrong, and the key commented out.
    #[test]
    fn a_plaintext_key_is_known_by_itself() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.txt");
        let [one, two, three] = [1, 2, 3].map(sample_secret_key);
        std::fs::write(
            &path,
            format!("# public key: age1wrong\n{one}\n# {two}\n# sopsy: {three}\n"),
        )
        .unwrap();
        let calls = std::cell::Cell::new(0);
        let derive = |keys: &[String]| {
            calls.set(calls.get() + 1);
            assert_eq!(keys.len(), 3);
            let all = [(&one, "age1one"), (&two, "age1two"), (&three, "age1three")];
            let public = |key| all.iter().find(|(secret, _)| *secret == key);
            keys.iter()
                .map(|key| public(key).map(|(_, public)| public.to_string()))
                .collect()
        };
        let mut found = LocalKeys::default();
        found.add_file(&path, &derive);
        found.bound.sort();
        assert_eq!(found.bound, ["age1one", "age1three", "age1two"]);
        assert_eq!(found.unplaced, ["age1wrong"]);
        assert!(found.doubts.is_empty(), "{found:?}");
        assert_eq!(calls.get(), 1);

        // A damaged key stays a doubt, and does not spoil the good ones.
        let damaged = format!("{one}\n{two}\n{three}\nAGE-SECRET-KEY-1BROKEN\n");
        std::fs::write(&path, damaged).unwrap();
        let mut found = LocalKeys::default();
        found.add_file(&path, &derive);
        assert_eq!(found.bound.len(), 3);
        assert!(found.doubts[0].contains("(line 4)"), "{found:?}");
        assert!(!format!("{found:?}").contains("SECRET-KEY"), "{found:?}");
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
        found.add_vault_list(dir.path());
        assert!(found.doubts[0].contains("could not read"), "{found:?}");
    }

    /// The keychain is on this machine, and 1Password is not.
    #[test]
    fn a_vault_decides_whether_its_keys_are_lost() {
        let dir = tempfile::tempdir().unwrap();
        let mut found = LocalKeys::default();
        for (name, contents) in [
            ("sopsy-keychain.txt", "# sopsy: ada\nage1kept\n"),
            (
                "vaults.txt",
                "# sopsy: ada\n1password age1cloud op://Private/key/secret\n\
                 keychain age1also\nfuture-vault age1new\n",
            ),
        ] {
            std::fs::write(dir.path().join(name), contents).unwrap();
            found.add_vault_list(&dir.path().join(name));
        }
        assert_eq!(found.bound, ["age1kept", "age1also"]);
        assert_eq!(found.in_account, ["age1cloud"]);
        assert!(found.doubts.is_empty(), "{found:?}");
    }
}
