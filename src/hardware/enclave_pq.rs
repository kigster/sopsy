//! Post-quantum Secure Enclave keys: `age-plugin-se keygen --pq`.
//!
//! Such a key has an ML-KEM-768 half and a P-256 half. The Enclave makes both,
//! and neither leaves it. It is registered as an `age1tagpq1…` recipient (see
//! [`super::tag`]).
//!
//! What it takes: macOS 26, the first release with ML-KEM in the Enclave, and
//! `age-plugin-se` [`TAG_KEYS_SINCE`]. Encrypting to it needs
//! `age-plugin-tagpq` instead of `age-plugin-se`.

use super::enclave::{PLUGIN_BIN, PLUGIN_BIN_ENV};
use crate::age::KeyType;
use crate::error::{Error, Result};
use crate::platform::Platform;

/// The plugin flag that makes a post-quantum key.
pub const PLUGIN_FLAG: &str = "--pq";

/// The plugin flag that picks the name of a classic key: `age1se1…` or
/// `age1tag1…`. A post-quantum key ignores it.
const RECIPIENT_TYPE_FLAG: &str = "--recipient-type";

/// The first plugin release whose tag keys work with every age. 0.2.0 made
/// them too, but it cannot decrypt the `p256tagv2` and `mlkem768p256tagv2`
/// stanzas that age 1.4.0's helpers write.
/// <https://github.com/FiloSottile/age/releases/tag/v1.4.0>
pub const TAG_KEYS_SINCE: (u32, u32, u32) = (0, 3, 0);

/// The first macOS with ML-KEM keys in the Secure Enclave.
/// <https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem768>
const MACOS_MINIMUM: u32 = 26;

/// Why this machine's Enclave cannot make a post-quantum key; `None` when it
/// can. An unreadable macOS version counts as recent enough, and a plugin set
/// with [`PLUGIN_BIN_ENV`] is trusted, as in [`super::enclave::probe`].
pub(crate) fn unsupported_here() -> Option<String> {
    unsupported_on(
        &Platform::current(),
        std::env::var_os(PLUGIN_BIN_ENV).is_some(),
    )
}

fn unsupported_on(platform: &Platform, overridden: bool) -> Option<String> {
    let supported = platform.os == "macos"
        && platform.arch == "aarch64"
        && platform
            .macos_major
            .is_none_or(|major| major >= MACOS_MINIMUM);
    (!supported && !overridden).then(|| {
        format!(
            "post-quantum Secure Enclave keys need macOS {MACOS_MINIMUM} or newer on Apple Silicon"
        )
    })
}

/// Whether `args`, forwarded to `age-plugin-se keygen`, ask for a post-quantum
/// key ([`KeyType::PostQuantum`]) or name a classic one ([`KeyType::Classic`]).
pub fn forwarded_key_type(args: &[String]) -> Option<KeyType> {
    if args.iter().any(|arg| arg == PLUGIN_FLAG) {
        return Some(KeyType::PostQuantum);
    }
    args.iter()
        .any(|arg| arg.starts_with(RECIPIENT_TYPE_FLAG))
        .then_some(KeyType::Classic)
}

/// Whether `args` ask for a classic key under its `age1tag1…` name.
pub fn forwards_classic_tag(args: &[String]) -> bool {
    args.iter()
        .enumerate()
        .any(|(at, arg)| match arg.strip_prefix(RECIPIENT_TYPE_FLAG) {
            Some("") => args.get(at + 1).is_some_and(|value| value == "tag"),
            Some(value) => value == "=tag",
            None => false,
        })
}

/// The type of key to make: `asked` with sopsy's flags, unless `args` decide.
/// Fails when they contradict `--no-pq`.
pub fn wanted_key_type(asked: KeyType, args: &[String]) -> Result<KeyType> {
    match (asked, forwarded_key_type(args)) {
        (KeyType::Classic, Some(KeyType::PostQuantum)) => Err(Error::Validation(format!(
            "--no-pq contradicts the `{PLUGIN_FLAG}` passed to {PLUGIN_BIN} after `--`; drop one"
        ))),
        (KeyType::PreferPostQuantum, Some(forwarded)) => Ok(forwarded),
        _ => Ok(asked),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_apple_silicon_with_macos_26_makes_post_quantum_keys() {
        let supported = |os, arch, macos_major, overridden| {
            unsupported_on(
                &Platform {
                    os,
                    arch,
                    macos_major,
                },
                overridden,
            )
            .is_none()
        };
        assert!(supported("macos", "aarch64", Some(26), false));
        assert!(supported("macos", "aarch64", None, false));
        assert!(!supported("macos", "aarch64", Some(15), false));
        assert!(!supported("macos", "x86_64", Some(26), false));
        assert!(!supported("linux", "aarch64", None, false));
        assert!(supported("linux", "x86_64", None, true));
        let reason = unsupported_on(
            &Platform {
                os: "macos",
                arch: "aarch64",
                macos_major: Some(15),
            },
            false,
        );
        assert!(reason.unwrap().contains("macOS 26"));
    }

    #[test]
    fn forwarded_arguments_decide_unless_a_flag_contradicts_them() {
        let owned = |args: &[&str]| args.iter().map(ToString::to_string).collect::<Vec<_>>();
        let wanted = |asked, args: &[&str]| wanted_key_type(asked, &owned(args));
        let default = KeyType::PreferPostQuantum;
        assert_eq!(
            wanted(default, &["--access-control=none"]).unwrap(),
            default
        );
        assert_eq!(wanted(default, &["--pq"]).unwrap(), KeyType::PostQuantum);
        for args in [&["--recipient-type=tag"][..], &["--recipient-type", "tag"]] {
            assert_eq!(wanted(default, args).unwrap(), KeyType::Classic);
            assert!(forwards_classic_tag(&owned(args)));
        }
        assert!(!forwards_classic_tag(&owned(&["--recipient-type=se"])));
        assert_eq!(
            wanted(KeyType::PostQuantum, &["--recipient-type=tag"]).unwrap(),
            KeyType::PostQuantum
        );
        assert!(wanted(KeyType::Classic, &["--pq"]).is_err());
    }
}
