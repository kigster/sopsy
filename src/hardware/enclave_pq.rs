//! Post-quantum Secure Enclave keys: `age-plugin-se keygen --pq`.
//!
//! age-plugin-se 0.3.0 makes post-quantum keys (ML-KEM-768 hybrid) with
//! `--pq`. They are always age "tag" recipients, `age1tagpq1…`, which no
//! released sops reads yet (see [`crate::sops::TAG_RECIPIENTS_SINCE`]). Until
//! one does, Secure Enclave keys stay classic (`age1se1…`): an Enclave key a
//! member's sops cannot read would lock them out of every secret.
//!
//! [`wants_post_quantum`] decides, from `--pq` / `--no-pq` and what the
//! installed tools can do, whether to pass `--pq` to the plugin.

use std::process::Command;

use super::enclave::{PLUGIN_BIN, plugin_bin};
use crate::age::KeyType;
use crate::error::{Error, Result};

/// Prefix of a post-quantum Secure Enclave recipient (an age tag recipient).
pub const RECIPIENT_PREFIX: &str = "age1tagpq1";

/// The plugin flag that makes a post-quantum key.
pub const PLUGIN_FLAG: &str = "--pq";

/// The first age-plugin-se release with `--pq`.
pub const PLUGIN_SINCE: (u32, u32, u32) = (0, 3, 0);

/// What the installed tools can do for a post-quantum Enclave key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Support {
    /// sops reads `age1tagpq1…` recipients.
    pub sops_reads_tag: bool,
    /// age-plugin-se is 0.3.0 or newer, so it has `--pq`.
    pub plugin_makes_post_quantum: bool,
}

impl Support {
    /// Ask the installed sops and age-plugin-se.
    pub fn installed() -> Self {
        Self {
            sops_reads_tag: crate::sops::installed_reads_tag_recipients(),
            plugin_makes_post_quantum: plugin_version().is_ok_and(|found| found >= PLUGIN_SINCE),
        }
    }
}

/// Whether to pass `--pq` to `age-plugin-se keygen`.
///
/// - Arguments forwarded after `--` that already choose (`--pq`,
///   `--recipient-type`) win: sopsy adds nothing.
/// - With [`KeyType::Classic`], never.
/// - With [`KeyType::PreferPostQuantum`], when sops reads the key and the
///   plugin makes it, otherwise a classic `age1se1…` key.
/// - With [`KeyType::PostQuantum`], always, or an error naming what is missing.
pub fn wants_post_quantum(
    key_type: KeyType,
    extra_args: &[String],
    support: Support,
) -> Result<bool> {
    if extra_args
        .iter()
        .any(|arg| arg == PLUGIN_FLAG || arg.starts_with("--recipient-type"))
    {
        return Ok(false);
    }
    match key_type {
        KeyType::Classic => Ok(false),
        KeyType::PreferPostQuantum => {
            Ok(support.sops_reads_tag && support.plugin_makes_post_quantum)
        }
        KeyType::PostQuantum if !support.sops_reads_tag => {
            Err(Error::Validation(sops_missing_tag_support()))
        }
        KeyType::PostQuantum if !support.plugin_makes_post_quantum => {
            Err(Error::Validation(format!(
                "--pq on the Secure Enclave needs age-plugin-se {} or newer; upgrade it \
                 (`brew upgrade age-plugin-se`), or pass --no-pq for a classic key",
                crate::sops::display_version(PLUGIN_SINCE)
            )))
        }
        KeyType::PostQuantum => Ok(true),
    }
}

/// Why `--pq` cannot make an Enclave key with this sops.
fn sops_missing_tag_support() -> String {
    match crate::sops::TAG_RECIPIENTS_SINCE {
        Some(since) => format!(
            "--pq on the Secure Enclave makes an `{RECIPIENT_PREFIX}…` key, which needs sops {} \
             or newer; upgrade it ({}), or pass --no-pq for a classic key",
            crate::sops::display_version(since),
            crate::sops::UPGRADE_HINT
        ),
        None => format!(
            "--pq on the Secure Enclave makes an `{RECIPIENT_PREFIX}…` key, which no released \
             sops reads yet (getsops/sops#2266); pass --no-pq for a classic Enclave key, or \
             --store keychain|file for a post-quantum key"
        ),
    }
}

/// `age-plugin-se --version`: `v0.3.0` → `(0, 3, 0)`.
pub fn plugin_version() -> Result<(u32, u32, u32)> {
    let output = Command::new(plugin_bin()).arg("--version").output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: PLUGIN_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    parse_plugin_version(&text).ok_or_else(|| {
        Error::Validation(format!(
            "could not read the age-plugin-se version from `{}`",
            text.trim()
        ))
    })
}

/// `v0.3.0`, `0.3.0` or `age-plugin-se v0.3.0` → `(0, 3, 0)`.
fn parse_plugin_version(text: &str) -> Option<(u32, u32, u32)> {
    let word = text.split_whitespace().find(|w| {
        w.trim_start_matches('v')
            .starts_with(|c: char| c.is_ascii_digit())
    })?;
    let mut parts = word.trim_start_matches('v').split('.').map(|p| {
        p.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
    });
    let major = parts.next()?.ok()?;
    let minor = parts.next().and_then(|p| p.ok()).unwrap_or(0);
    let patch = parts.next().and_then(|p| p.ok()).unwrap_or(0);
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOTH: Support = Support {
        sops_reads_tag: true,
        plugin_makes_post_quantum: true,
    };
    const NO_SOPS: Support = Support {
        sops_reads_tag: false,
        plugin_makes_post_quantum: true,
    };
    const OLD_PLUGIN: Support = Support {
        sops_reads_tag: true,
        plugin_makes_post_quantum: false,
    };

    #[test]
    fn the_default_is_post_quantum_only_when_both_tools_allow_it() {
        assert!(wants_post_quantum(KeyType::PreferPostQuantum, &[], BOTH).unwrap());
        assert!(!wants_post_quantum(KeyType::PreferPostQuantum, &[], NO_SOPS).unwrap());
        assert!(!wants_post_quantum(KeyType::PreferPostQuantum, &[], OLD_PLUGIN).unwrap());
    }

    #[test]
    fn no_pq_is_always_classic() {
        assert!(!wants_post_quantum(KeyType::Classic, &[], BOTH).unwrap());
    }

    #[test]
    fn pq_insists_and_names_what_is_missing() {
        assert!(wants_post_quantum(KeyType::PostQuantum, &[], BOTH).unwrap());
        let err = wants_post_quantum(KeyType::PostQuantum, &[], NO_SOPS).unwrap_err();
        assert!(err.to_string().contains("getsops/sops#2266"), "{err}");
        assert!(err.to_string().contains("--no-pq"), "{err}");
        let err = wants_post_quantum(KeyType::PostQuantum, &[], OLD_PLUGIN).unwrap_err();
        assert!(
            err.to_string().contains("brew upgrade age-plugin-se"),
            "{err}"
        );
    }

    #[test]
    fn forwarded_plugin_flags_win() {
        let pq = vec!["--pq".to_string()];
        let tag = vec!["--recipient-type=tag".to_string()];
        assert!(!wants_post_quantum(KeyType::PostQuantum, &pq, NO_SOPS).unwrap());
        assert!(!wants_post_quantum(KeyType::PreferPostQuantum, &tag, BOTH).unwrap());
    }

    #[test]
    fn parses_plugin_versions() {
        assert_eq!(parse_plugin_version("v0.3.0\n"), Some((0, 3, 0)));
        assert_eq!(
            parse_plugin_version("age-plugin-se v0.2.1"),
            Some((0, 2, 1))
        );
        assert_eq!(parse_plugin_version("1.0"), Some((1, 0, 0)));
        assert_eq!(parse_plugin_version("unknown"), None);
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn reads_the_installed_plugin_version() {
        let dir = tempfile::tempdir().unwrap();
        let plugin = crate::test_support::write_sh_script(
            dir.path(),
            "age-plugin-se",
            "[ \"$1\" = --version ] && echo v0.3.0\nexit 0\n",
        );
        let broken = crate::test_support::write_sh_script(
            dir.path(),
            "broken-plugin",
            "echo nope >&2; exit 3\n",
        );
        let garbled =
            crate::test_support::write_sh_script(dir.path(), "garbled-plugin", "echo unknown\n");
        let env = super::super::enclave::PLUGIN_BIN_ENV;
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::set_var(env, &plugin) };
        let found = plugin_version();
        let support = Support::installed();
        unsafe { std::env::set_var(env, &broken) };
        let failed = plugin_version();
        unsafe { std::env::set_var(env, &garbled) };
        let unreadable = plugin_version();
        unsafe { std::env::remove_var(env) };

        assert_eq!(found.unwrap(), (0, 3, 0));
        assert!(support.plugin_makes_post_quantum);
        assert!(!support.sops_reads_tag, "no released sops yet");
        assert!(matches!(failed, Err(Error::ProcessFailed { code: 3, .. })));
        assert!(
            unreadable
                .unwrap_err()
                .to_string()
                .contains("could not read")
        );
    }
}
