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
use crate::hardware::{enclave, yubikey};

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

/// Whether every identity is a handle of a key that hardware holds. Any other
/// may be the key itself: an `AGE-PLUGIN-PQ-1…` identity is one, so only known
/// handles count.
pub(super) fn are_hardware_handles(identities: &[Identity]) -> bool {
    identities.iter().all(|one| {
        // The last `1` ends the name: the data of an identity has none.
        one.text().rsplit_once('1').is_some_and(|(name, _)| {
            [enclave::IDENTITY_PREFIX, yubikey::IDENTITY_PREFIX].contains(&name)
        })
    })
}

fn usable_identities(contents: &[u8]) -> Vec<Identity> {
    let mut identities = contents::identities(contents);
    identities.retain(Identity::is_usable);
    identities
}

/// Whether the identities of `contents` may go into the environment.
pub(super) fn holds_hardware_keys_only(contents: &[u8]) -> bool {
    are_hardware_handles(&usable_identities(contents))
}

/// The identities of the keys file `contents` in the order to give them to
/// `sops` instead of the file. `None` when the file's own order will do, or
/// when it holds anything that must not go into the environment.
pub(super) fn reordered(contents: &[u8], recipients: &BTreeSet<String>) -> Option<Vec<Identity>> {
    let mut identities = usable_identities(contents);
    (are_hardware_handles(&identities) && sort(&mut identities, recipients)).then_some(identities)
}

/// The first line of the comments above an identity, and its own.
fn block(one: &Identity) -> (usize, usize) {
    (one.entry.line - one.comments.len(), one.entry.line)
}

/// `lines 4-6`, or `line 3`, or `lines 4-6, 9`.
fn ranges(blocks: &[(usize, usize)]) -> String {
    let each: Vec<String> = blocks
        .iter()
        .map(|&(first, last)| match first == last {
            true => first.to_string(),
            false => format!("{first}-{last}"),
        })
        .collect();
    let is_one_line = matches!(blocks, [(first, last)] if first == last);
    let noun = if is_one_line { "line" } else { "lines" };
    format!("{noun} {}", each.join(", "))
}

/// What to move in the keys file at `path`, when an identity for `recipients`
/// is listed below one that is not for them, and `why` sopsy leaves it there.
/// Names lines, never identities. `None` for a damaged file.
pub(super) fn advice(
    path: &Path,
    contents: &[u8],
    recipients: &BTreeSet<String>,
    why: &str,
) -> Option<String> {
    let identities = contents::identities(contents);
    if identities.iter().any(|one| one.entry.flaw.is_some()) {
        return None;
    }
    // A private key loads wherever it is, and `sops` tries it before a plugin.
    let is_plugin = |one: &&Identity| !holds_secret_key(one.text());
    let is_mine = |one: &Identity| rank(one, recipients) == Rank::ForThisFile;
    let mut plugins = identities.iter().filter(is_plugin);
    plugins.find(|one| !is_mine(one))?;
    let below: Vec<(usize, usize)> = plugins.filter(|one| is_mine(one)).map(block).collect();
    if below.is_empty() {
        return None;
    }
    Some(format!(
        "sops stops at the first identity its plugin cannot load, and sopsy does not change the \
         order in {}, {why}. If that is what failed, move the key for this file ({}) to the top \
         of that file.",
        path.display(),
        ranges(&below)
    ))
}

/// Say that `sops` also reads the default keys file at `path`, when that holds
/// a plugin identity for another key.
pub(super) fn warning_of_other_keys(
    path: &Path,
    contents: &[u8],
    recipients: &BTreeSet<String>,
) -> Option<String> {
    let is_in_the_way = |one: &Identity| {
        !holds_secret_key(one.text()) && rank(one, recipients) != Rank::ForThisFile
    };
    usable_identities(contents)
        .iter()
        .any(is_in_the_way)
        .then(|| {
            format!(
                "sops also reads {}, in no fixed order: a key there that its plugin cannot load \
                 makes decrypting fail at times.",
                path.display()
            )
        })
}

#[cfg(test)]
mod tests {
    use super::super::identity::sample_secret_key;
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

    /// A private key, and a plugin identity that holds one, such as
    /// `AGE-PLUGIN-PQ-1…`, stay in the file.
    #[test]
    fn only_hardware_handles_go_into_the_environment() {
        let wrong_order = [
            entry("age1se1qother", &sample_handle("SE", 1)),
            entry("age1se1qmine", &sample_handle("YUBIKEY", 2)),
        ]
        .concat();
        let mine = recipients(&["age1se1qmine"]);
        assert!(holds_hardware_keys_only(wrong_order.as_bytes()));
        // A plugin whose name only begins as a hardware one does is another.
        for secret in [
            sample_secret_key(1),
            sample_handle("PQ", 3),
            sample_handle("SE-FOO", 3),
            sample_handle("YUBIKEY-X", 3),
        ] {
            let keys = format!("{wrong_order}{secret}\n");
            assert_eq!(usable_identities(keys.as_bytes()).len(), 3);
            assert!(!holds_hardware_keys_only(keys.as_bytes()));
            assert!(reordered(keys.as_bytes(), &mine).is_none());
        }
    }

    #[test]
    fn advice_names_whole_entries_by_their_lines() {
        let other = entry("age1se1qother", &sample_handle("SE", 1));
        let mine = entry("age1se1qmine", &sample_handle("SE", 2));
        let keys = format!("{other}# a note\n{mine}\n{}\n", sample_handle("SE", 3));
        let path = Path::new("keys.txt");
        let for_mine = recipients(&["age1se1qmine"]);
        let advised = |contents: &str, for_file: &BTreeSet<String>| {
            advice(path, contents.as_bytes(), for_file, "why")
        };
        let said = advised(&keys, &for_mine).unwrap();
        assert!(said.contains("(lines 3-5) to the top"), "{said}");
        assert!(!said.contains("AGE-PLUGIN"), "{said}");
        let bare = format!("{}\n{}\n", sample_handle("SE", 1), mine);
        let said = advised(&bare, &for_mine).unwrap();
        assert!(said.contains("(lines 2-3)"), "{said}");
        for silent in [
            mine.clone(),
            format!("{}\n{mine}", sample_secret_key(1)),
            format!("not an identity\n{other}{mine}"),
            "nothing\nvalid\n".into(),
        ] {
            assert_eq!(advised(&silent, &for_mine), None, "{silent}");
        }
        assert_eq!(advised(&keys, &recipients(&["age1qnone"])), None);
    }

    #[test]
    fn the_default_file_is_mentioned_only_for_another_plugin_key() {
        let other = entry("age1se1qother", &sample_handle("SE", 1));
        let mine = entry("age1se1qmine", &sample_handle("SE", 2));
        let for_mine = recipients(&["age1se1qmine"]);
        let warned = |keys: &str| {
            warning_of_other_keys(Path::new("keys.txt"), keys.as_bytes(), &for_mine).is_some()
        };
        assert!(warned(&other));
        assert!(!warned(&mine) && !warned(&sample_secret_key(1)));
    }
}
