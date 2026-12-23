//! Keys for tests, with public halves in the shape the plugins give them.

use sha2::{Digest, Sha256};

use super::bech32;
pub(crate) use super::identity::{sample_handle, sample_secret_key};

pub(crate) fn named(prefix: &str, bytes: &[u8]) -> String {
    bech32::encode(prefix, bytes).to_lowercase()
}

/// A compressed P-256 point, or bytes that look like one.
pub(crate) fn point(seed: u8) -> Vec<u8> {
    [vec![2 + (seed & 1)], vec![seed; 32]].concat()
}

fn uncompressed_point(seed: u8) -> Vec<u8> {
    [vec![4], vec![seed; 64]].concat()
}

/// The hybrid public key that ends with [`point`].
pub(crate) fn hybrid_key(seed: u8) -> Vec<u8> {
    [vec![seed; 1184], uncompressed_point(seed)].concat()
}

/// Every form of the handle of a YubiKey key: with a short digest for the
/// classic and for the hybrid public key, then with a full one for each.
pub(crate) fn yubikey_handles(seed: u8) -> [String; 4] {
    let short = |bytes: &[u8]| Sha256::digest(bytes)[..4].to_vec();
    [
        short(&point(seed)),
        short(&uncompressed_point(seed)),
        [vec![1], Sha256::digest(point(seed)).to_vec()].concat(),
        [
            vec![2],
            Sha256::digest(hybrid_key(seed)).to_vec(),
            short(&uncompressed_point(seed)),
        ]
        .concat(),
    ]
    .map(|binding| {
        bech32::encode(
            "AGE-PLUGIN-YUBIKEY-",
            &[vec![1, 0, 0, 0, 0x82], binding].concat(),
        )
    })
}
