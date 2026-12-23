//! Where the keys of a file are: on this machine alone, or also elsewhere.

use std::collections::BTreeSet;

use super::{EncryptedFile, WaysIn};
use crate::commands::recipient::system_username;
use crate::config::Recipient;
use crate::hardware::retired::RecordedStore;
use crate::hardware::{Store, enclave, tag, yubikey};
use crate::keystore::{self, LocalKeys, canonical_public_key};

/// The keys of this machine, and whose machine it is.
#[derive(Debug, Clone, Default)]
pub(crate) struct ThisMachine {
    /// Keys that would be lost with it.
    bound: BTreeSet<String>,
    /// Keys on a YubiKey that was used here.
    on_yubikey: BTreeSet<String>,
    /// Keys in a password manager, whose account keeps them.
    in_account: BTreeSet<String>,
    /// Keys that were here, and may be lost.
    unplaced: BTreeSet<String>,
    /// The name of its user, as `.sopsy.yml` records it.
    username: Option<String>,
    /// Why it may have more keys than these, if it may.
    pub(crate) doubts: Vec<String>,
}

impl ThisMachine {
    /// Look in every place where `sops` or sopsy finds keys.
    pub(crate) fn current() -> Self {
        Self::with(keystore::local_keys(), system_username())
    }

    pub(super) fn with(keys: LocalKeys, username: Option<String>) -> Self {
        let canonical = |keys: Vec<String>| {
            keys.iter()
                .map(|key| canonical_public_key(key))
                .collect::<BTreeSet<_>>()
        };
        Self {
            bound: canonical(keys.bound),
            on_yubikey: canonical(keys.on_yubikey),
            in_account: canonical(keys.in_account),
            unplaced: canonical(keys.unplaced),
            username,
            doubts: keys.doubts,
        }
    }

    /// Whether `file` could be opened without this machine. `members` are the
    /// recipients `.sopsy.yml` declares.
    pub(crate) fn ways_into(&self, file: &EncryptedFile, members: &[Recipient]) -> WaysIn {
        // Any one key of such a file is not enough.
        if file.has_key_groups {
            return WaysIn::CannotTell;
        }
        let age_keys = file
            .recipients
            .iter()
            .map(|key| self.place_of(key, members));
        let other_keys = file.other_keys.iter().map(|key| {
            if key.is_kept_by_a_service() {
                WaysIn::Elsewhere
            } else {
                WaysIn::CannotTell
            }
        });
        // One good key is enough, so a file is as good as its best key.
        age_keys
            .chain(other_keys)
            .min()
            .unwrap_or(WaysIn::CannotTell)
    }

    /// Whether the only known way into `file` is a key sopsy listed as kept in a
    /// password manager. sopsy does not check that the item is still there.
    pub(crate) fn relies_on_an_account(&self, file: &EncryptedFile, members: &[Recipient]) -> bool {
        let mut without_accounts = file.clone();
        without_accounts
            .recipients
            .retain(|key| !self.in_account.contains(&canonical_public_key(key)));
        self.ways_into(file, members) == WaysIn::Elsewhere
            && self.ways_into(&without_accounts, members) != WaysIn::Elsewhere
    }

    /// Whether this machine has, or had, a key for `file`.
    pub(crate) fn has_key_for(&self, file: &EncryptedFile) -> bool {
        file.recipients.iter().any(|key| {
            let key = canonical_public_key(key);
            self.bound.contains(&key)
                || self.on_yubikey.contains(&key)
                || self.in_account.contains(&key)
                || self.unplaced.contains(&key)
        })
    }

    /// Where `public_key` is. What sopsy sees on this machine comes before what
    /// `.sopsy.yml` declares, which anyone can write, and which counts for
    /// nothing while this machine may have keys sopsy does not see.
    fn place_of(&self, public_key: &str, members: &[Recipient]) -> WaysIn {
        let key = canonical_public_key(public_key);
        let declared: Vec<&Recipient> = members
            .iter()
            .filter(|member| canonical_public_key(&member.public_key) == key)
            .collect();
        // A copy here, such as an old plaintext one, does not change that.
        if self.in_account.contains(&key) && !is_hardware_key(public_key) {
            return WaysIn::Elsewhere;
        }
        if self.bound.contains(&key) {
            // A break-glass key has a copy offline, if the mark is right. That
            // cannot be so for a key in the Secure Enclave.
            let may_have_a_copy =
                !is_hardware_key(public_key) && declared.iter().any(|member| member.break_glass);
            return if may_have_a_copy {
                WaysIn::CannotTell
            } else {
                WaysIn::OnlyThisMachine
            };
        }
        if self.on_yubikey.contains(&key)
            || public_key.starts_with(yubikey::LEGACY_RECIPIENT_PREFIX)
        {
            return WaysIn::Elsewhere;
        }
        // An SSH key may be in a place sopsy does not look at.
        let is_ssh = public_key.starts_with("ssh-");
        let is_elsewhere = self.doubts.is_empty()
            && !self.unplaced.contains(&key)
            && !is_ssh
            && !declared.is_empty()
            && declared
                .iter()
                .all(|member| self.is_declared_elsewhere(member));
        if is_elsewhere {
            WaysIn::Elsewhere
        } else {
            WaysIn::CannotTell
        }
    }

    /// Whether `member` is declared as a break-glass key, a key on a YubiKey or in a
    /// password manager, or the key
    /// of another person. A portable key that is not break-glass may be a CI
    /// key, which CI does not give back, whoever made it.
    fn is_declared_elsewhere(&self, member: &Recipient) -> bool {
        let is_hardware = is_hardware_key(&member.public_key);
        if member.break_glass && !is_hardware {
            return true;
        }
        match member.store {
            Some(RecordedStore::Usable(Store::YubiKey)) => return true,
            Some(RecordedStore::Usable(Store::Vault(vault)))
                if !vault.is_lost_with_this_machine() && !is_hardware =>
            {
                return true;
            }
            _ => {}
        }
        let is_someone_elses = match (&member.username, &self.username) {
            (Some(theirs), Some(mine)) => theirs != mine,
            _ => false,
        };
        is_someone_elses && (is_hardware || member.store.is_some())
    }
}

/// Whether the private half of `public_key` cannot leave the hardware it is in.
fn is_hardware_key(public_key: &str) -> bool {
    public_key.starts_with(enclave::RECIPIENT_PREFIX)
        || public_key.starts_with(yubikey::LEGACY_RECIPIENT_PREFIX)
        || tag::is_recipient(public_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::vaults::VaultKind;
    use WaysIn::{CannotTell, Elsewhere, OnlyThisMachine};

    const ENCLAVE: &str = "age1se1qhere";
    const KEYCHAIN: &str = "age1qkeychain";
    const YUBIKEY_TAG: &str = "age1tag1qmine";
    /// One key as `age1se1…` and as `age1tag1…`.
    const TWO_NAMES: [&str; 2] = [
        "age1se1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2g8m3hv",
        "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e",
    ];

    fn machine(doubts: &[&str]) -> ThisMachine {
        let owned = |keys: &[&str]| keys.iter().map(|key| key.to_string()).collect();
        ThisMachine::with(
            LocalKeys {
                bound: owned(&[ENCLAVE, KEYCHAIN, TWO_NAMES[1], "age1qcopied"]),
                on_yubikey: owned(&[YUBIKEY_TAG]),
                in_account: owned(&["age1qaccount", "age1qcopied", ENCLAVE]),
                unplaced: owned(&["age1se1qstray", "age1qstray"]),
                doubts: owned(doubts),
            },
            Some("ada".into()),
        )
    }

    fn file(keys: &[&str]) -> EncryptedFile {
        EncryptedFile {
            recipients: keys.iter().map(|key| key.to_string()).collect(),
            ..EncryptedFile::default()
        }
    }

    /// `(user name, store, break-glass)` as `.sopsy.yml` declares them.
    type Declared = (Option<&'static str>, Option<Store>, bool);

    fn member(public_key: &str, (username, store, break_glass): Declared) -> Recipient {
        Recipient {
            username: username.map(String::from),
            break_glass,
            store: store.map(RecordedStore::from),
            ..Recipient::new("someone", public_key)
        }
    }

    /// Every kind of second key, next to an Enclave key of this machine: what
    /// the file is worth when sopsy sees all keys here, and when it may not.
    #[test]
    fn a_way_in_needs_evidence() {
        let enclave = Some(Store::Enclave);
        let keychain = Some(Store::Vault(VaultKind::Keychain));
        let yubikey = Some(Store::YubiKey);
        let (me, bob) = (Some("ada"), Some("bob"));
        let undeclared: Option<Declared> = None;
        for (what, key, declared, seen, in_doubt) in [
            // Keys of this machine.
            (
                "own keychain key",
                KEYCHAIN,
                Some((me, keychain, false)),
                OnlyThisMachine,
                OnlyThisMachine,
            ),
            (
                "own key under another's name",
                KEYCHAIN,
                Some((bob, keychain, false)),
                OnlyThisMachine,
                OnlyThisMachine,
            ),
            (
                "own Enclave key marked break-glass",
                ENCLAVE,
                Some((None, None, true)),
                OnlyThisMachine,
                OnlyThisMachine,
            ),
            (
                "own keychain key marked break-glass",
                KEYCHAIN,
                Some((None, None, true)),
                CannotTell,
                CannotTell,
            ),
            (
                "own key by its other name",
                TWO_NAMES[0],
                undeclared,
                OnlyThisMachine,
                OnlyThisMachine,
            ),
            // A YubiKey shows what it is.
            ("YubiKey", "age1yubikey1q", undeclared, Elsewhere, Elsewhere),
            (
                "YubiKey used here",
                YUBIKEY_TAG,
                undeclared,
                Elsewhere,
                Elsewhere,
            ),
            (
                "YubiKey by its store",
                "age1tag1qother",
                Some((me, yubikey, false)),
                Elsewhere,
                CannotTell,
            ),
            // So does a list of sopsy's own, but not for an Enclave key.
            (
                "1Password key",
                "age1qaccount",
                undeclared,
                Elsewhere,
                Elsewhere,
            ),
            (
                "1Password key with a plaintext copy here",
                "age1qcopied",
                undeclared,
                Elsewhere,
                Elsewhere,
            ),
            (
                "1Password key by its store",
                "age1qother",
                Some((me, Some(Store::Vault(VaultKind::OnePassword)), false)),
                Elsewhere,
                CannotTell,
            ),
            // Declared, and nothing here says otherwise.
            (
                "break-glass key",
                "age1qvault",
                Some((None, None, true)),
                Elsewhere,
                CannotTell,
            ),
            (
                "another's Enclave key",
                "age1se1qbob",
                Some((bob, enclave, false)),
                Elsewhere,
                CannotTell,
            ),
            (
                "another's keychain key",
                "age1qbob",
                Some((bob, keychain, false)),
                Elsewhere,
                CannotTell,
            ),
            // Not enough to go by.
            (
                "unknown key",
                "age1qwho",
                undeclared,
                CannotTell,
                CannotTell,
            ),
            (
                "own keychain key that is not in the index",
                "age1qlost",
                Some((me, keychain, false)),
                CannotTell,
                CannotTell,
            ),
            (
                "own Enclave key that is not here",
                "age1se1qlost",
                Some((me, enclave, false)),
                CannotTell,
                CannotTell,
            ),
            (
                "Enclave key marked break-glass",
                "age1se1qlost",
                Some((None, None, true)),
                CannotTell,
                CannotTell,
            ),
            (
                "member without a user name",
                "age1se1qwho",
                Some((None, enclave, false)),
                CannotTell,
                CannotTell,
            ),
            (
                "another's key whose line is gone here",
                "age1se1qstray",
                Some((bob, enclave, false)),
                CannotTell,
                CannotTell,
            ),
            (
                "break-glass key that was in a file here",
                "age1qstray",
                Some((None, None, true)),
                CannotTell,
                CannotTell,
            ),
            (
                "SSH key",
                "ssh-ed25519 AAAA",
                Some((None, None, true)),
                CannotTell,
                CannotTell,
            ),
            (
                "CI key",
                "age1qci",
                Some((None, None, false)),
                CannotTell,
                CannotTell,
            ),
            (
                "CI key another made",
                "age1qci",
                Some((bob, None, false)),
                CannotTell,
                CannotTell,
            ),
        ] {
            let members: Vec<Recipient> = declared
                .into_iter()
                .map(|declared| member(key, declared))
                .collect();
            let file = file(&[ENCLAVE, key]);
            for (doubts, expected) in [(&[][..], seen), (&["a doubt"], in_doubt)] {
                let machine = machine(doubts);
                assert_eq!(
                    machine.ways_into(&file, &members),
                    expected,
                    "{what} {doubts:?}"
                );
            }
        }
    }

    #[test]
    fn only_a_listed_key_without_another_way_in_relies_on_an_account() {
        let vault = member("age1qvault", (None, None, true));
        for (keys, expected) in [
            (&[ENCLAVE, "age1qaccount"][..], true),
            (&["age1qcopied"], true),
            (&[ENCLAVE, "age1qaccount", "age1yubikey1q"], false),
            (&["age1qaccount", "age1qvault"], false),
            (&[ENCLAVE, "age1yubikey1q"], false),
            (&[ENCLAVE], false),
            (&["age1qwho"], false),
        ] {
            let relies =
                machine(&[]).relies_on_an_account(&file(keys), std::slice::from_ref(&vault));
            assert_eq!(relies, expected, "{keys:?}");
        }
    }

    #[test]
    fn declarations_must_agree() {
        let file = file(&["age1se1qbob"]);
        let bob = member("age1se1qbob", (Some("bob"), None, false));
        let ada = member("age1se1qbob", (Some("ada"), None, false));
        let ways_in = |members: &[Recipient]| machine(&[]).ways_into(&file, members);
        assert_eq!(ways_in(std::slice::from_ref(&bob)), Elsewhere);
        assert_eq!(ways_in(&[bob, ada]), CannotTell);
        assert!(!machine(&[]).has_key_for(&file));
    }

    #[test]
    fn keys_of_other_kinds_and_key_groups() {
        let read = |keys: &str| {
            let text = format!("a: ENC[x]\nsops:\n  age:\n    - recipient: {ENCLAVE}\n{keys}");
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("a.yaml.encrypted");
            std::fs::write(&path, text).unwrap();
            EncryptedFile::read(&path).unwrap()
        };
        for (keys, expected) in [
            ("", OnlyThisMachine),
            ("  kms:\n    - arn: one\n", Elsewhere),
            ("  pgp:\n    - fp: F\n", CannotTell),
            (
                "  key_groups:\n    - age:\n        - recipient: age1yubikey1q\n    - age: []\n",
                CannotTell,
            ),
        ] {
            let file = read(keys);
            assert_eq!(machine(&[]).ways_into(&file, &[]), expected, "{keys}");
            assert!(machine(&[]).has_key_for(&file));
        }
        assert_eq!(machine(&[]).ways_into(&file(&[]), &[]), CannotTell);
    }
}
