//! Bech32 as age writes it, to check an identity before `sops` has to.
//!
//! It accepts exactly what age's own decoder accepts, which has no length
//! limit: <https://github.com/FiloSottile/age/blob/v1.3.1/internal/bech32/bech32.go>.
//! The format is BIP 173: <https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki>.

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const CHECKSUM_LENGTH: usize = 6;

/// The human-readable part of `text`, in the case it was written in, and the
/// number of bytes it encodes. `None` when it is not valid Bech32.
///
/// The bytes themselves are not returned, since they may be a private key.
pub(super) fn decode(text: &str) -> Option<(&str, usize)> {
    let (prefix, payload) = decode_values(text)?;
    Some((prefix, byte_length(&payload)?))
}

/// The human-readable part of the public key `text`, and its bytes.
pub(super) fn decode_public(text: &str) -> Option<(&str, Vec<u8>)> {
    let (prefix, payload) = decode_values(text)?;
    let length = byte_length(&payload)?;
    let bit = |at: usize| payload[at / 5] >> (4 - at % 5) & 1;
    let bytes = (0..length)
        .map(|byte| (0..8).fold(0, |sum, at| sum << 1 | bit(byte * 8 + at)))
        .collect();
    Some((prefix, bytes))
}

/// The human-readable part of `text`, and its data in groups of five bits.
fn decode_values(text: &str) -> Option<(&str, Vec<u8>)> {
    let is_mixed_case = text.bytes().any(|byte| byte.is_ascii_lowercase())
        && text.bytes().any(|byte| byte.is_ascii_uppercase());
    let (prefix, data) = text.rsplit_once('1')?;
    if is_mixed_case || prefix.is_empty() || data.len() < CHECKSUM_LENGTH {
        return None;
    }
    if !prefix.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let values: Vec<u8> = data
        .bytes()
        .map(|byte| {
            let lower = byte.to_ascii_lowercase();
            CHARSET.iter().position(|&known| known == lower)
        })
        .map(|position| position.map(|value| value as u8))
        .collect::<Option<_>>()?;
    if checksum_of(&prefix.to_ascii_lowercase(), &values) != 1 {
        return None;
    }
    let payload = values[..values.len() - CHECKSUM_LENGTH].to_vec();
    Some((prefix, payload))
}

/// How many bytes the five-bit `values` hold. The bits left over must be fewer
/// than five and all zero.
fn byte_length(values: &[u8]) -> Option<usize> {
    let left_over = values.len() * 5 % 8;
    let padding = values
        .last()
        .map_or(0, |last| last & ((1 << left_over.min(5)) - 1));
    (left_over < 5 && padding == 0).then_some(values.len() * 5 / 8)
}

fn checksum_of(prefix: &str, values: &[u8]) -> u32 {
    let high = prefix.bytes().map(|byte| byte >> 5);
    let low = prefix.bytes().map(|byte| byte & 31);
    high.chain([0])
        .chain(low)
        .chain(values.iter().copied())
        .fold(1, |checksum, value| {
            let top = checksum >> 25;
            let shifted = (checksum & 0x1ff_ffff) << 5 ^ u32::from(value);
            GENERATOR
                .iter()
                .enumerate()
                .filter(|(bit, _)| top >> bit & 1 == 1)
                .fold(shifted, |sum, (_, generator)| sum ^ generator)
        })
}

/// `data` as uppercase Bech32 under `prefix`, for making test identities.
#[cfg(test)]
pub(super) fn encode(prefix: &str, data: &[u8]) -> String {
    let bits: Vec<u8> = data
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |bit| byte >> bit & 1))
        .collect();
    let mut values: Vec<u8> = bits
        .chunks(5)
        .map(|chunk| (0..5).fold(0, |sum, at| sum << 1 | chunk.get(at).unwrap_or(&0)))
        .collect();
    let mut padded = values.clone();
    padded.extend([0; CHECKSUM_LENGTH]);
    let checksum = checksum_of(&prefix.to_ascii_lowercase(), &padded) ^ 1;
    values.extend((0..CHECKSUM_LENGTH).map(|at| (checksum >> (5 * (5 - at)) & 31) as u8));
    let encoded = values
        .iter()
        .map(|&value| char::from(CHARSET[usize::from(value)]));
    format!(
        "{prefix}1{}",
        encoded.collect::<String>().to_ascii_uppercase()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From BIP 173's list of valid strings.
    #[test]
    fn valid_strings_decode() {
        for (text, prefix, length) in [
            ("A12UEL5L", "A", 0),
            ("a12uel5l", "a", 0),
            (
                "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
                "abcdef",
                20,
            ),
            (
                "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
                "split",
                30,
            ),
        ] {
            assert_eq!(decode(text), Some((prefix, length)), "{text}");
        }
    }

    /// Mostly from BIP 173's list of invalid strings.
    #[test]
    fn invalid_strings_do_not() {
        for text in [
            "",
            "1",
            "pzry9x0s0muk",
            "1pzry9x0s0muk",
            "x1b4n0q5v",
            "li1dgmt3",
            "A1G7SGD8",
            "10a06t8",
            "A12uEL5L",
            "a12uel5m",
            "a b12uel5l",
            "é12uel5l",
            "a12uél5l",
        ] {
            assert_eq!(decode(text), None, "{text}");
        }
    }

    /// age refuses bits that encoding would have left at zero, and a whole
    /// unused character.
    #[test]
    fn padding_must_be_zero_and_short() {
        let with_values = |values: &[u8]| {
            let mut padded = values.to_vec();
            padded.extend([0; CHECKSUM_LENGTH]);
            let checksum = checksum_of("a", &padded) ^ 1;
            let mut all = values.to_vec();
            all.extend((0..CHECKSUM_LENGTH).map(|at| (checksum >> (5 * (5 - at)) & 31) as u8));
            let data: String = all
                .iter()
                .map(|&value| char::from(CHARSET[usize::from(value)]))
                .collect();
            format!("a1{data}")
        };
        assert_eq!(decode(&with_values(&[1, 4])), Some(("a", 1)));
        assert_eq!(decode(&with_values(&[1, 5])), None);
        assert_eq!(decode(&with_values(&[0])), None);
        assert_eq!(decode(&with_values(&[1, 4, 0])), None);
    }

    #[test]
    fn what_encode_writes_decodes() {
        for length in 0..40 {
            let text = encode("AGE-PLUGIN-SE-", &vec![0xa5; length]);
            assert_eq!(decode(&text), Some(("AGE-PLUGIN-SE-", length)));
            let bytes = vec![0xa5; length];
            assert_eq!(decode_public(&text), Some(("AGE-PLUGIN-SE-", bytes)));
        }
    }
}
