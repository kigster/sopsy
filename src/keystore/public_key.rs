//! Telling that two public keys are one key.

use super::bech32;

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

    fn named(prefix: &str, bytes: &[u8]) -> String {
        bech32::encode(prefix, bytes).to_lowercase()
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
