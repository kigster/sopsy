//! The order of the identities for one file.
//!
//! `sops` offers identities one after another, and the first one whose plugin
//! cannot load it, such as a Secure Enclave identity of another Mac, ends the
//! attempt: the right key below it is never tried. See `decryptHdr` in
//! <https://github.com/FiloSottile/age/blob/v1.3.1/age.go>. So the identities
//! for the file's recipients should come first.
//!
//! The order only holds when `sops` gets every identity from one place. It reads
//! its sources in no fixed order (`loadIdentities` in
//! <https://github.com/getsops/sops/blob/v3.13.3/age/keysource.go>), and it
//! always reads its own default keys file. For that file sopsy can only say what
//! to move.

use std::collections::BTreeSet;
use std::path::Path;

use super::contents::{self, Identity};
use super::identity::holds_secret_key;
use super::{canonical_public_key, public_key};
use crate::access::EncryptedFile;

/// How likely an identity is to open a file, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// It is the key of one of the file's recipients.
    ForThisFile,
    /// Nothing says whose it is.
    Unknown,
    /// Its comments name other keys.
    ForAnotherKey,
}

fn rank(identity: &Identity, recipients: &BTreeSet<String>) -> Rank {
    let noted: Vec<String> = identity
        .public_keys
        .iter()
        .map(|key| canonical_public_key(key))
        .collect();
    let is_for = |recipient: &String| {
        public_key::yubikey_handle_is_for(identity.text(), recipient)
            || noted.contains(&canonical_public_key(recipient))
    };
    if recipients.iter().any(is_for) {
        Rank::ForThisFile
    } else if noted.is_empty() {
        Rank::Unknown
    } else {
        Rank::ForAnotherKey
    }
}

/// The age recipients of `file`; none when sopsy cannot read it.
pub(super) fn recipients_of_file(file: Option<&Path>) -> BTreeSet<String> {
    file.and_then(EncryptedFile::read)
        .map(|file| file.recipients)
        .unwrap_or_default()
}

/// Put the identities for `recipients` first and those for other keys last.
/// Each group keeps its order, and none is dropped. Says whether that changed
/// anything.
pub(super) fn sort(identities: &mut [Identity], recipients: &BTreeSet<String>) -> bool {
    if recipients.is_empty() || identities.is_sorted_by_key(|one| rank(one, recipients)) {
        return false;
    }
    identities.sort_by_key(|one| rank(one, recipients));
    true
}

/// The identities of the keys file `contents` in the order to give them to
/// `sops` instead of the file. `None` when the file's own order will do, or
/// when it holds a private key, which must not go into the environment.
pub(super) fn reordered(contents: &[u8], recipients: &BTreeSet<String>) -> Option<Vec<Identity>> {
    let mut identities = contents::identities(contents);
    identities.retain(Identity::is_usable);
    let has_secret = identities.iter().any(|one| holds_secret_key(one.text()));
    (!has_secret && sort(&mut identities, recipients)).then_some(identities)
}

/// What to move in the keys file at `path`, when an identity for `recipients`
/// is listed below one that is not for them. Names lines, never identities.
pub(super) fn advice(
    path: &Path,
    contents: &[u8],
    recipients: &BTreeSet<String>,
) -> Option<String> {
    let identities = contents::identities(contents);
    let is_mine = |one: &Identity| rank(one, recipients) == Rank::ForThisFile;
    // A private key loads wherever it is, and `sops` tries it before a plugin.
    let in_the_way = identities
        .iter()
        .position(|one| !is_mine(one) && !holds_secret_key(one.text()))?;
    let below: Vec<usize> = identities[in_the_way..]
        .iter()
        .filter(|one| is_mine(one))
        .map(|one| one.entry.line)
        .collect();
    if below.is_empty() {
        return None;
    }
    Some(format!(
        "sops stops at the first identity its plugin cannot load, and sopsy cannot change the \
         order in {}, which sops always reads. If that is what failed: move the key for this file \
         ({}), with the comments above it, above line {}, or remove the keys that no longer work.",
        path.display(),
        super::line_numbers(&below),
        identities[in_the_way].entry.line
    ))
}

#[cfg(test)]
mod tests {
    use super::super::samples::{named, point, sample_handle, yubikey_handles};
    use super::*;

    fn recipients(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|key| key.to_string()).collect()
    }

    fn entry(public_key: &str, handle: &str) -> String {
        format!("# public key: {public_key}\n{handle}\n")
    }

    fn lines(identities: &[Identity]) -> Vec<usize> {
        identities.iter().map(|one| one.entry.line).collect()
    }

    #[test]
    fn keys_for_the_file_go_first_and_those_for_others_last() {
        let keys = [
            entry("age1se1qother", &sample_handle("SE", 1)),
            format!("{}\n", sample_handle("SE", 2)),
            entry("age1se1qmine", &sample_handle("SE", 3)),
        ]
        .concat();
        let sorted = reordered(keys.as_bytes(), &recipients(&["age1se1qmine"])).unwrap();
        assert_eq!(lines(&sorted), [5, 3, 2]);
    }

    /// Both forms of a YubiKey handle hold enough to prove their public key,
    /// and one hardware key has several names.
    #[test]
    fn a_key_is_matched_by_its_handle_or_by_any_of_its_names() {
        let [short, _, full, _] = yubikey_handles(7);
        for handle in [short, full] {
            let keys = format!("{}\n{handle}\n", sample_handle("SE", 1));
            let sorted = reordered(
                keys.as_bytes(),
                &recipients(&[&named("age1tag", &point(7))]),
            )
            .unwrap();
            assert_eq!(lines(&sorted), [2, 1]);
        }
        let keys = [
            format!("{}\n", sample_handle("SE", 1)),
            entry(&named("age1se", &point(9)), &sample_handle("SE", 2)),
        ]
        .concat();
        let as_tag = recipients(&[&named("age1tag", &point(9))]);
        assert_eq!(lines(&reordered(keys.as_bytes(), &as_tag).unwrap()), [3, 1]);
    }

    #[test]
    fn a_file_in_a_good_order_is_left_to_sops() {
        let keys = [
            entry("age1se1qmine", &sample_handle("SE", 1)),
            format!("{}\n", sample_handle("SE", 2)),
        ]
        .concat();
        for file in [recipients(&["age1se1qmine"]), recipients(&[])] {
            assert!(reordered(keys.as_bytes(), &file).is_none());
        }
    }

    #[test]
    fn a_private_key_never_goes_into_the_environment() {
        let keys = format!(
            "AGE-SECRET-KEY-1QQQ\n{}",
            entry("age1se1qmine", &sample_handle("SE", 1))
        );
        assert!(reordered(keys.as_bytes(), &recipients(&["age1se1qmine"])).is_none());
    }

    #[test]
    fn advice_names_lines_only() {
        let keys = [
            entry("age1se1qother", &sample_handle("SE", 1)),
            entry("age1se1qmine", &sample_handle("SE", 2)),
        ]
        .concat();
        let path = Path::new("keys.txt");
        let mine = recipients(&["age1se1qmine"]);
        let said = advice(path, keys.as_bytes(), &mine).unwrap();
        assert!(
            said.contains("line 4") && said.contains("above line 2"),
            "{said}"
        );
        assert!(!said.contains("AGE-PLUGIN"), "{said}");
        let good = entry("age1se1qmine", &sample_handle("SE", 2));
        assert_eq!(advice(path, good.as_bytes(), &mine), None);
        assert_eq!(
            advice(path, keys.as_bytes(), &recipients(&["age1qnone"])),
            None
        );
    }
}
