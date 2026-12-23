//! Telling that two public keys are one key.

use sha2::{Digest, Sha256};

use super::{bech32, identity};
use crate::hardware::{enclave, tag, yubikey};

/// Bytes of a P-256 point: its form (even or odd `y`) and `x`.
const COMPRESSED_POINT: usize = 33;
/// Bytes of the same point with `y` in full, after a leading 4.
const UNCOMPRESSED_POINT: usize = 65;
/// Bytes of an ML-KEM-768 public key.
const ML_KEM_KEY: usize = 1184;

/// `public_key` in a form that is the same for every name of one hardware key.
///
/// A Secure Enclave key has up to three names, `age1se1…`, `age1tag1…` and
/// `age1tagpq1…`, and a YubiKey key the last two and `age1yubikey1…`. Each holds
/// the same P-256 point: the last one uncompressed after an ML-KEM key, the
/// others compressed. See `Recipient` in
/// <https://github.com/remko/age-plugin-se/blob/main/Sources/Plugin.swift> and
/// <https://github.com/C2SP/C2SP/blob/main/age.md>.
///
/// Any other key, and one that does not decode, is returned as it is.
pub(crate) fn canonical_public_key(public_key: &str) -> String {
    match p256_point(public_key) {
        Some(point) => {
            let digits: String = point.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("p256:{digits}")
        }
        None => public_key.to_string(),
    }
}

/// Whether an identity of the kind of `identity` can have `public_key`. A key
/// or an identity of a kind sopsy does not know may.
pub(super) fn may_belong_to(public_key: &str, identity: &str) -> bool {
    let is_tag = tag::is_recipient(public_key);
    let is_enclave = public_key.starts_with(enclave::RECIPIENT_PREFIX);
    let is_yubikey = public_key.starts_with(yubikey::LEGACY_RECIPIENT_PREFIX);
    if identity.starts_with(yubikey::IDENTITY_PREFIX) {
        is_tag || is_yubikey
    } else if identity::is_enclave_handle(identity) {
        is_tag || is_enclave
    } else if identity::holds_secret_key(identity) {
        !(is_tag || is_enclave || is_yubikey)
    } else {
        true
    }
}

/// Whether `public_key` is a valid public key of the same kind as the private
/// `secret_key`. Whether it is the right one takes age to tell.
pub(crate) fn may_be_a_pair(public_key: &str, secret_key: &str) -> bool {
    /// Bytes of an X25519 public key.
    const X25519_KEY: usize = 32;
    let kind = bech32::decode(secret_key).map(|(prefix, _)| prefix);
    let expected = match kind {
        Some("AGE-SECRET-KEY-") => ("age", X25519_KEY),
        Some("AGE-SECRET-KEY-PQ-") => ("age1pq", ML_KEM_KEY + X25519_KEY),
        _ => return false,
    };
    bech32::decode(public_key) == Some(expected)
}

/// Whether the YubiKey `handle` is for `public_key`, by the digest in the
/// handle. False when it cannot be told.
///
/// The handle holds a serial number (4 bytes), a slot, and one of these:
///
/// - the first 4 bytes of the digest of the P-256 point;
/// - 1 and the digest of the point;
/// - 2, the digest of the hybrid key, and the first 4 bytes of the digest of its
///   uncompressed point.
///
/// See `Stub` in
/// <https://github.com/str4d/age-plugin-yubikey/blob/v0.6.0/src/key.rs>.
pub(super) fn yubikey_handle_is_for(handle: &str, public_key: &str) -> bool {
    const SERIAL_AND_SLOT: usize = 5;
    const SHORT: usize = 4;
    let Some(("AGE-PLUGIN-YUBIKEY-", bytes)) = bech32::decode_public(handle) else {
        return false;
    };
    let Some((prefix, key)) = bech32::decode_public(public_key) else {
        return false;
    };
    let is_hybrid = match prefix {
        "age1tag" | "age1yubikey" if key.len() == COMPRESSED_POINT => false,
        "age1tagpq" if key.len() == ML_KEM_KEY + UNCOMPRESSED_POINT => true,
        _ => return false,
    };
    let point = if is_hybrid { &key[ML_KEM_KEY..] } else { &key };
    match bytes.get(SERIAL_AND_SLOT..) {
        Some(short) if short.len() == SHORT => Sha256::digest(point).starts_with(short),
        Some([1, digest @ ..]) => !is_hybrid && Sha256::digest(&key)[..] == *digest,
        Some([2, digests @ ..]) if digests.len() == 32 + SHORT => {
            is_hybrid && Sha256::digest(&key)[..] == digests[..32]
        }
        _ => false,
    }
}

fn p256_point(public_key: &str) -> Option<Vec<u8>> {
    let (prefix, bytes) = bech32::decode_public(public_key)?;
    match prefix {
        "age1se" | "age1tag" | "age1yubikey" if bytes.len() == COMPRESSED_POINT => Some(bytes),
        "age1tagpq" if bytes.len() == ML_KEM_KEY + UNCOMPRESSED_POINT => {
            let point = &bytes[ML_KEM_KEY..];
            let form = 2 + (point[UNCOMPRESSED_POINT - 1] & 1);
            let mut compressed = vec![form];
            compressed.extend_from_slice(&point[1..COMPRESSED_POINT]);
            Some(compressed)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::samples::{hybrid_key, named, point, yubikey_handles};

    #[test]
    fn a_pair_is_of_one_kind_and_valid() {
        let classic = bech32::encode("AGE-SECRET-KEY-", &[1; 32]);
        let hybrid = bech32::encode("AGE-SECRET-KEY-PQ-", &[1; 32]);
        let public = named("age", &[2; 32]);
        let public_hybrid = named("age1pq", &[2; 1216]);
        assert!(may_be_a_pair(&public, &classic));
        assert!(may_be_a_pair(&public_hybrid, &hybrid));
        for (public_key, secret_key) in [
            (public.as_str(), &hybrid),
            (&public_hybrid, &classic),
            ("age1notakey", &classic),
            ("age1\u{1b}[2J", &classic),
            (&public.to_uppercase(), &classic),
            (&named("age", &[2; 31]), &classic),
            (&named("age1se", &point(3)), &classic),
            ("", &classic),
            (&public, &"AGE-SECRET-KEY-1BROKEN".to_string()),
        ] {
            assert!(!may_be_a_pair(public_key, secret_key), "{public_key:?}");
        }
    }

    #[test]
    fn a_yubikey_handle_proves_its_public_key() {
        let names = |seed| {
            [
                named("age1yubikey", &point(seed)),
                named("age1tag", &point(seed)),
                named("age1tagpq", &hybrid_key(seed)),
            ]
        };
        let [short, short_hybrid, full, full_hybrid] = yubikey_handles(7);
        for (handle, proves) in [
            (&short, [true, true, false]),
            (&short_hybrid, [false, false, true]),
            (&full, [true, true, false]),
            (&full_hybrid, [false, false, true]),
            (&"AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX".into(), [false; 3]),
            (&bech32::encode("AGE-PLUGIN-SE-", &point(7)), [false; 3]),
        ] {
            for (name, expected) in names(7).iter().zip(proves) {
                assert_eq!(
                    yubikey_handle_is_for(handle, name),
                    expected,
                    "{handle} {name}"
                );
            }
            for name in names(8) {
                assert!(!yubikey_handle_is_for(handle, &name), "{handle} {name}");
            }
        }
        assert!(!yubikey_handle_is_for(&short, "age1tag1qbroken"));
        assert!(!yubikey_handle_is_for(&short, &named("age1se", &point(7))));
    }

    #[test]
    fn every_name_of_a_hardware_key_is_one_key() {
        for (last, form) in [(8, 2), (9, 3)] {
            let mut compressed = vec![form];
            compressed.extend([7; 32]);
            let mut hybrid = vec![1; ML_KEM_KEY];
            hybrid.push(4);
            hybrid.extend([7; 32]);
            hybrid.extend([5; 31]);
            hybrid.push(last);
            let names = [
                named("age1se", &compressed),
                named("age1tag", &compressed),
                named("age1tagpq", &hybrid),
            ];
            let canonical = canonical_public_key(&names[0]);
            assert!(canonical.starts_with("p256:0"), "{canonical}");
            for name in &names {
                assert_eq!(canonical_public_key(name), canonical, "{name}");
            }
            compressed[0] ^= 1;
            assert_ne!(
                canonical_public_key(&named("age1se", &compressed)),
                canonical
            );
        }
    }

    /// The example keys of the age specification.
    #[test]
    fn a_published_tag_key_decodes() {
        let key = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";
        assert!(canonical_public_key(key).starts_with("p256:02"));
    }

    #[test]
    fn other_keys_stay_as_they_are() {
        for key in [
            "age1plain",
            "age1se1qbroken",
            "",
            &named("age1tag", &[2; 12]),
        ] {
            assert_eq!(canonical_public_key(key), key);
        }
    }
}
