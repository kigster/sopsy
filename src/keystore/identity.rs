//! What `sops` accepts as an identity on a line of a keys file.
//!
//! These are the checks of sops's `parseIdentity`
//! (<https://github.com/getsops/sops/blob/v3.13.0/age/keysource.go>) and of the
//! age functions it calls. One line that fails them makes `sops` ignore the
//! whole file.

use std::fmt;

use super::bech32;

/// How every age secret key starts, classic or post-quantum.
const SECRET_KEY_PREFIX: &str = "AGE-SECRET-KEY-";

/// How an identity handle starts: it names a key that a plugin holds.
const HANDLE_PREFIX: &str = "AGE-PLUGIN-";

/// The seed of an X25519 or a hybrid key.
const SECRET_KEY_LENGTH: usize = 32;

/// Why `sops` rejects a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flaw {
    /// It is neither a comment nor any kind of identity.
    NotAnIdentity,
    /// It starts like an identity, but its text or checksum is wrong.
    Damaged,
    /// A valid identity with spaces before or after it.
    SurroundedBySpaces,
}

impl fmt::Display for Flaw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Flaw::NotAnIdentity => "not an age identity",
            Flaw::Damaged => "damaged: its checksum does not match",
            Flaw::SurroundedBySpaces => "has spaces around the identity",
        })
    }
}

/// Check `line`, without its line ending, as `sops` does.
pub(super) fn check(line: &str) -> Result<(), Flaw> {
    if is_valid(line) {
        return Ok(());
    }
    let trimmed = line.trim();
    Err(if is_valid(trimmed) {
        Flaw::SurroundedBySpaces
    } else if starts_like_an_identity(trimmed) {
        Flaw::Damaged
    } else {
        Flaw::NotAnIdentity
    })
}

fn is_valid(line: &str) -> bool {
    let Some((prefix, length)) = bech32::decode(line) else {
        return false;
    };
    match prefix {
        "AGE-SECRET-KEY-" | "AGE-SECRET-KEY-PQ-" => length == SECRET_KEY_LENGTH,
        _ => prefix
            .strip_prefix(HANDLE_PREFIX)
            .and_then(|name| name.strip_suffix('-'))
            .is_some_and(is_plugin_name),
    }
}

fn is_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+-._".contains(&byte))
}

/// Whether `identity` names a key a plugin holds, valid or not.
pub(super) fn is_handle(identity: &str) -> bool {
    identity.starts_with(HANDLE_PREFIX)
}

/// Whether `identity` names a key in a Mac's Secure Enclave.
pub(super) fn is_enclave_handle(identity: &str) -> bool {
    identity.starts_with("AGE-PLUGIN-SE-")
}

/// Whether `text` starts as an identity does, valid or not.
pub(super) fn starts_like_an_identity(text: &str) -> bool {
    is_handle(text) || text.starts_with(SECRET_KEY_PREFIX)
}

/// Whether `line` holds an age secret key, commented out or not.
pub(super) fn holds_secret_key(line: &str) -> bool {
    secret_key_on(line).is_some()
}

/// The age secret key on `line`, whatever is around it, valid or not.
pub(super) fn secret_key_on(line: &str) -> Option<&str> {
    let upper = line.to_ascii_uppercase();
    let (start, _) = upper
        .match_indices(SECRET_KEY_PREFIX)
        .find(|(at, prefix)| {
            upper[at + prefix.len()..].starts_with(|c: char| c.is_ascii_alphanumeric())
        })?;
    line[start..].split_whitespace().next()
}

/// A valid handle for the plugin `name`, different for each `seed`.
#[cfg(test)]
pub(crate) fn sample_handle(name: &str, seed: u8) -> String {
    bech32::encode(&format!("{HANDLE_PREFIX}{name}-"), &[seed; 8])
}

/// A valid classic secret key, different for each `seed`.
#[cfg(test)]
pub(crate) fn sample_secret_key(seed: u8) -> String {
    bech32::encode(SECRET_KEY_PREFIX, &[seed; SECRET_KEY_LENGTH])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_and_secret_keys_are_valid() {
        for identity in [
            sample_handle("SE", 1),
            sample_handle("YUBIKEY", 1),
            sample_handle("A+B-C._2", 1),
            sample_secret_key(1),
            bech32::encode("AGE-SECRET-KEY-PQ-", &[1; 32]),
        ] {
            assert_eq!(check(&identity), Ok(()), "{identity}");
        }
    }

    #[test]
    fn each_flaw_is_told_apart() {
        let handle = sample_handle("SE", 1);
        let damaged = handle.replacen("AGE-PLUGIN-SE-1", "AGE-PLUGIN-SE-1Q", 1);
        for (line, flaw) in [
            (format!(" {handle}"), Flaw::SurroundedBySpaces),
            (format!("{handle}\t"), Flaw::SurroundedBySpaces),
            (damaged, Flaw::Damaged),
            ("AGE-PLUGIN-SE-1QFAKE".into(), Flaw::Damaged),
            ("AGE-SECRET-KEY-1FAKE".into(), Flaw::Damaged),
            (bech32::encode("AGE-SECRET-KEY-", &[1; 31]), Flaw::Damaged),
            (bech32::encode("AGE-PLUGIN--", &[1]), Flaw::Damaged),
            (bech32::encode("AGE-PLUGIN-S/E-", &[1]), Flaw::Damaged),
            (handle.to_ascii_lowercase(), Flaw::NotAnIdentity),
            ("ssh-ed25519 AAAA".into(), Flaw::NotAnIdentity),
            ("   ".into(), Flaw::NotAnIdentity),
        ] {
            assert_eq!(check(&line), Err(flaw), "{line}");
            assert!(!flaw.to_string().is_empty());
        }
    }
}
