//! The rule behind every ✓, over many made-up machines: it appears only when a
//! key that is really outside this machine opens the file.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use super::{EncryptedFile, ThisMachine, WaysIn};
use crate::config::Recipient;
use crate::hardware::Store;
use crate::hardware::retired::RecordedStore;
use crate::hardware::vaults::VaultKind;
use crate::keystore::samples::{
    hybrid_key, named, point, sample_handle, sample_secret_key, yubikey_handles,
};
use crate::keystore::{LocalKeys, Sources};
use crate::test_support::Numbers;

/// Where a key really is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Truth {
    EnclaveHere,
    /// Its handle is gone from the keys file, so nobody has it.
    EnclaveLost,
    EnclaveOfMyOtherMac,
    KeychainHere,
    /// In my own account, sometimes with an old plaintext copy here.
    OnePasswordOfMine,
    PlaintextHere,
    /// Marked break-glass, but never stored offline.
    PlaintextHereMarkedOffline,
    /// A YubiKey that was used here.
    YubikeyOfMine,
    YubikeyOfAnother,
    EnclaveOfAnother,
    KeychainOfAnother,
    Offline,
    /// CI does not give it back.
    InCi,
}

use Truth::*;

const ALL: [Truth; 13] = [
    EnclaveHere,
    EnclaveLost,
    EnclaveOfMyOtherMac,
    KeychainHere,
    OnePasswordOfMine,
    PlaintextHere,
    PlaintextHereMarkedOffline,
    YubikeyOfMine,
    YubikeyOfAnother,
    EnclaveOfAnother,
    KeychainOfAnother,
    Offline,
    InCi,
];

impl Truth {
    fn is_outside_this_machine(self) -> bool {
        matches!(
            self,
            EnclaveOfMyOtherMac
                | OnePasswordOfMine
                | YubikeyOfMine
                | YubikeyOfAnother
                | EnclaveOfAnother
                | KeychainOfAnother
                | Offline
        )
    }
}

#[derive(Debug, Clone)]
struct Key {
    truth: Truth,
    seed: u8,
    /// Every public key it goes by.
    names: Vec<String>,
}

impl Key {
    fn new(truth: Truth, seed: u8, is_hybrid: bool) -> Self {
        let mut tags = vec![named("age1tag", &point(seed))];
        if is_hybrid {
            tags.push(named("age1tagpq", &hybrid_key(seed)));
        }
        let names = match truth {
            EnclaveHere | EnclaveLost | EnclaveOfMyOtherMac | EnclaveOfAnother => {
                [vec![named("age1se", &point(seed))], tags].concat()
            }
            YubikeyOfMine | YubikeyOfAnother => {
                [vec![named("age1yubikey", &point(seed))], tags].concat()
            }
            _ => vec![named("age", &[seed; 32])],
        };
        Self { truth, seed, names }
    }

    /// What `.sopsy.yml` says of it: true as far as it goes, but for a wrong
    /// break-glass mark. Some or all of it may be missing.
    fn declared(&self, numbers: &mut Numbers) -> Option<Recipient> {
        if numbers.once_in(5) {
            return None;
        }
        let (username, store) = match self.truth {
            EnclaveHere | EnclaveLost | EnclaveOfMyOtherMac => ("ada", Some(Store::Enclave)),
            KeychainHere => ("ada", Some(Store::Vault(VaultKind::Keychain))),
            OnePasswordOfMine => ("ada", Some(Store::Vault(VaultKind::OnePassword))),
            YubikeyOfMine => ("ada", Some(Store::YubiKey)),
            YubikeyOfAnother => ("bob", Some(Store::YubiKey)),
            EnclaveOfAnother => ("bob", Some(Store::Enclave)),
            KeychainOfAnother => ("bob", Some(Store::Vault(VaultKind::Keychain))),
            PlaintextHere => ("ada", None),
            InCi => (*numbers.pick(&["ada", "bob"]), None),
            PlaintextHereMarkedOffline | Offline => ("", None),
        };
        let is_enclave_here = matches!(self.truth, EnclaveHere | EnclaveLost);
        Some(Recipient {
            username: (!username.is_empty() && !numbers.once_in(5)).then(|| username.into()),
            store: store
                .filter(|_| !numbers.once_in(5))
                .map(RecordedStore::from),
            break_glass: matches!(self.truth, PlaintextHereMarkedOffline | Offline)
                || is_enclave_here && numbers.once_in(3),
            ..Recipient::new("someone", numbers.pick(&self.names))
        })
    }

    /// Its identity on a line of a keys file, or `None` when it has none here.
    fn line(&self, numbers: &mut Numbers) -> Option<String> {
        match self.truth {
            EnclaveHere => Some(sample_handle("SE", self.seed)),
            PlaintextHere | PlaintextHereMarkedOffline | OnePasswordOfMine => {
                Some(sample_secret_key(self.seed))
            }
            YubikeyOfMine => Some(numbers.pick(&yubikey_handles(self.seed)).clone()),
            _ => None,
        }
    }

    /// Its entry in a keys file, damaged in every way we know of.
    fn entry(&self, numbers: &mut Numbers) -> String {
        let mut entry = String::new();
        if !numbers.once_in(3) {
            entry.push_str("# sopsy: someone\n");
        }
        let line = self.line(numbers);
        for name in &self.names {
            // The comment of a lost line is all that is left of it.
            if line.is_none() || !numbers.once_in(3) {
                entry.push_str(&format!("# public key: {name}\n"));
            }
        }
        if numbers.once_in(6) {
            entry.push('\n');
        }
        if let Some(line) = line {
            entry.push_str(match numbers.below(12) {
                0 => "# ",
                1 => "# malformed: ",
                2 => "  ",
                _ => "",
            });
            entry.push_str(&line);
            entry.push('\n');
        }
        entry
    }
}

/// Put the keys of this machine in `home`, and return its environment.
fn furnish(home: &Path, keys: &[Key], numbers: &mut Numbers) -> BTreeMap<&'static str, OsString> {
    let mut variables = BTreeMap::from([("HOME", home.as_os_str().to_owned())]);
    let mut directories = vec![
        home.join(".config/sops/age"),
        home.join("Library/Application Support/sops/age"),
    ];
    for (name, folder, file) in [
        ("SOPSY_KEYS_FILE", "sopsy", "keys.txt"),
        ("SOPS_AGE_KEY_FILE", "sops", "keys.txt"),
        ("XDG_CONFIG_HOME", "xdg/sops/age", ""),
    ] {
        if numbers.once_in(3) {
            directories.push(home.join(folder));
            let value = if file.is_empty() {
                home.join("xdg")
            } else {
                home.join(folder).join(file)
            };
            variables.insert(name, value.into());
        }
    }
    let mut files = vec![Vec::new(); directories.len()];
    let mut indexes = vec![String::new(); directories.len()];
    let mut vaults = String::new();
    for key in keys {
        let place = numbers.below(directories.len());
        match key.truth {
            // Not even the comment is left.
            EnclaveLost if numbers.once_in(3) => {}
            EnclaveHere | EnclaveLost | YubikeyOfMine => files[place].push(key.entry(numbers)),
            PlaintextHere | PlaintextHereMarkedOffline => match numbers.below(8) {
                0 => {
                    let secret = sample_secret_key(key.seed);
                    variables.insert("SOPS_AGE_KEY", secret.into());
                }
                1 => {
                    variables.insert("SOPS_AGE_KEY_CMD", "/nonexistent/print-key".into());
                }
                _ => files[place].push(key.entry(numbers)),
            },
            OnePasswordOfMine => {
                if !numbers.once_in(4) {
                    vaults.push_str(&format!("1password {} op://a/b/c\n", key.names[0]));
                }
                if numbers.once_in(3) {
                    files[place].push(key.entry(numbers));
                }
            }
            // The index may be lost while the key is still in the keychain.
            KeychainHere if !numbers.once_in(4) => {
                indexes[place].push_str(&format!("# sopsy: me\n{}\n", key.names[0]));
            }
            _ => {}
        }
    }
    for ((directory, mut entries), index) in directories.iter().zip(files).zip(indexes) {
        numbers.shuffle(&mut entries);
        let mut contents = entries.concat();
        if numbers.once_in(6) {
            contents.insert_str(0, "nonsense\n");
        }
        if !entries.is_empty() && numbers.once_in(12) {
            contents = "age-encryption.org/v1\nhidden\n".into();
        }
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join("keys.txt"), contents).unwrap();
        std::fs::write(directory.join("sopsy-keychain.txt"), index).unwrap();
    }
    let own = home.join(".config/sopsy");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("vaults.txt"), &vaults).unwrap();
    if variables.contains_key("SOPSY_KEYS_FILE") {
        std::fs::write(home.join("sopsy/vaults.txt"), vaults).unwrap();
    }
    variables
}

#[test]
fn good_news_needs_a_key_that_is_really_elsewhere() {
    let mut numbers = Numbers::new(1);
    let mut good_news = BTreeMap::new();
    for round in 0..800 {
        let keys: Vec<Key> = (0..2 + numbers.below(6))
            .map(|at| Key::new(*numbers.pick(&ALL), 10 + at as u8, numbers.once_in(4)))
            .collect();
        let home = tempfile::tempdir().unwrap();
        let variables = furnish(home.path(), &keys, &mut numbers);
        let sources = Sources::in_environment(&|name| variables.get(name).cloned());
        let has_age = !numbers.once_in(3);
        let derive = |secrets: &[String]| {
            secrets
                .iter()
                .map(|secret| {
                    let holder = keys
                        .iter()
                        .find(|key| sample_secret_key(key.seed) == *secret);
                    holder.filter(|_| has_age).map(|key| key.names[0].clone())
                })
                .collect()
        };
        let machine = ThisMachine::with(LocalKeys::from(&sources, &derive), Some("ada".into()));
        let members: Vec<Recipient> = keys
            .iter()
            .filter_map(|key| key.declared(&mut numbers))
            .collect();
        for _ in 0..4 {
            let openers: Vec<&Key> = (0..1 + numbers.below(3))
                .map(|_| numbers.pick(&keys))
                .collect();
            let file = EncryptedFile {
                recipients: openers
                    .iter()
                    .map(|key| numbers.pick(&key.names).clone())
                    .collect(),
                ..EncryptedFile::default()
            };
            if machine.ways_into(&file, &members) != WaysIn::Elsewhere {
                continue;
            }
            let outside: Vec<Truth> = openers
                .iter()
                .map(|key| key.truth)
                .filter(|truth| truth.is_outside_this_machine())
                .collect();
            assert!(
                !outside.is_empty(),
                "round {round}: {openers:?}\n{members:?}\n{machine:?}\n{variables:?}"
            );
            if let [only] = outside[..] {
                *good_news.entry(format!("{only:?}")).or_insert(0) += 1;
            }
        }
    }
    // Good news is not rare, or the test would show nothing.
    for truth in [
        OnePasswordOfMine,
        YubikeyOfMine,
        YubikeyOfAnother,
        EnclaveOfAnother,
        KeychainOfAnother,
        Offline,
    ] {
        let count = good_news.get(&format!("{truth:?}")).copied().unwrap_or(0);
        assert!(count > 10, "{truth:?}: {good_news:?}");
    }
}
