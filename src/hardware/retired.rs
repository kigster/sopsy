//! The `file` key store, which sopsy no longer offers.
//!
//! sopsy 2.3.0 and older could keep a member's `AGE-SECRET-KEY-…` in the
//! plaintext keys file. No store does that now, so there is no `Store` for it.
//! What it left behind still has to be read: a `store: file` on a member, a
//! `file` in `key_policy.allowed`, and the keys themselves, which `sops` keeps
//! decrypting with.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{Store, names};
use crate::error::{Error, Result};

/// The name the store had on the command line and in `.sopsy.yml`.
pub const FILE: &str = "file";

/// Whether `name` asks for the `file` store.
pub fn is_file(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(FILE)
}

/// Why the `file` store cannot be used, and what can.
pub fn removed_message() -> String {
    format!(
        "the `{FILE}` key store was removed: sopsy no longer writes a member's private key \
         to disk in plaintext. Use one of: {}",
        names(&Store::ALL)
    )
}

/// The `store:` of a member in `.sopsy.yml`: one sopsy can use, or `file`.
///
/// `file` is kept as it is when the config is saved, so the member it belongs
/// to is still known to hold a plaintext key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum RecordedStore {
    /// A store sopsy can make keys in.
    Usable(Store),
    /// The removed `file` store.
    File,
}

impl RecordedStore {
    /// The store, unless it is the removed one.
    pub fn usable(self) -> Option<Store> {
        match self {
            RecordedStore::Usable(store) => Some(store),
            RecordedStore::File => None,
        }
    }
}

impl From<Store> for RecordedStore {
    fn from(store: Store) -> Self {
        RecordedStore::Usable(store)
    }
}

impl fmt::Display for RecordedStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordedStore::Usable(store) => store.fmt(f),
            RecordedStore::File => f.write_str(FILE),
        }
    }
}

impl From<RecordedStore> for String {
    fn from(store: RecordedStore) -> Self {
        store.to_string()
    }
}

impl TryFrom<String> for RecordedStore {
    type Error = Error;

    fn try_from(name: String) -> Result<Self> {
        name.parse()
    }
}

impl FromStr for RecordedStore {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        if is_file(name) {
            return Ok(RecordedStore::File);
        }
        name.parse().map(RecordedStore::Usable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recorded_store_round_trips_through_yaml() {
        for name in ["enclave", "yubikey", "keychain", "1password", "file"] {
            let recorded: RecordedStore = serde_yaml_ng::from_str(name).unwrap();
            assert_eq!(serde_yaml_ng::to_string(&recorded).unwrap().trim(), name);
            assert_eq!(recorded.usable().is_none(), name == FILE);
        }
        let err = serde_yaml_ng::from_str::<RecordedStore>("tpm").unwrap_err();
        assert!(err.to_string().contains("unknown key store `tpm`"), "{err}");
    }

    #[test]
    fn the_message_names_every_store_that_is_left() {
        for store in Store::ALL {
            assert!(removed_message().contains(store.as_str()), "{store}");
        }
    }
}
