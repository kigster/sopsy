//! Post-quantum age keys and the sops version that reads them.
//!
//! Since age 1.4.0, `age-keygen` makes post-quantum hybrid (ML-KEM-768 +
//! X25519) keys by default: `age1pq1…` recipients. sops parses those only
//! from 3.12.0 (its `parseRecipient` gained an `age1pq1` case then); an older
//! sops fails to encrypt, edit or re-key for such a recipient.
//!
//! This module answers two questions: does the installed sops read
//! post-quantum keys, and does a repository's `.sops.yaml` already list one.

use std::path::Path;

use super::{SOPS_CONFIG_FILE, version};
use crate::age::KeyType;
use crate::error::{Error, Result};

/// The first sops release that reads post-quantum age recipients.
pub const POST_QUANTUM_SINCE: (u32, u32, u32) = (3, 12, 0);

/// How to upgrade sops, for messages.
pub const UPGRADE_HINT: &str =
    "`brew upgrade sops`, or a release from https://github.com/getsops/sops/releases";

/// Whether sops `found` reads post-quantum age recipients.
pub fn version_supports_post_quantum(found: (u32, u32, u32)) -> bool {
    found >= POST_QUANTUM_SINCE
}

/// What the installed sops makes of post-quantum age keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Support {
    /// sops at this version reads them.
    PostQuantum((u32, u32, u32)),
    /// sops at this version is older than [`POST_QUANTUM_SINCE`].
    Outdated((u32, u32, u32)),
    /// No sops on `PATH`. `sopsy deps` installs a current one, so new keys
    /// stay post-quantum; the command that needs sops reports it missing.
    Missing,
    /// sops is there, but `sops --version` failed, printed no version or did
    /// not answer in time.
    Unreadable(String),
}

impl Support {
    /// Whether new keys may be post-quantum: sops reads them, or none is
    /// installed yet. An unreadable version does not count.
    pub fn allows_post_quantum(&self) -> bool {
        matches!(self, Self::PostQuantum(_) | Self::Missing)
    }
}

/// Ask the installed sops (one `sops --version`, no network).
pub fn post_quantum_support() -> Support {
    if super::resolved_path().is_none() {
        return Support::Missing;
    }
    match version() {
        Ok(found) if version_supports_post_quantum(found) => Support::PostQuantum(found),
        Ok(found) => Support::Outdated(found),
        Err(err) => Support::Unreadable(err.to_string()),
    }
}

/// The installed sops version when it is too old for post-quantum keys.
pub fn outdated_for_post_quantum() -> Option<(u32, u32, u32)> {
    match post_quantum_support() {
        Support::Outdated(found) => Some(found),
        _ => None,
    }
}

/// Whether new keys may be post-quantum (see [`Support::allows_post_quantum`]).
pub fn installed_supports_post_quantum() -> bool {
    post_quantum_support().allows_post_quantum()
}

/// Before a portable key that may be post-quantum is made: ask a sops that did
/// not answer in time once more (see [`crate::tool_version::ask_again_for_key`]).
pub(crate) fn ask_again_for_key() -> Result<bool> {
    crate::tool_version::ask_again_for_key(
        super::SOPS_BIN,
        &super::sops_bin(),
        "try again, or pass --no-pq for a classic key",
    )
}

/// Whether sops reads a new portable key of the type `wanted`, asked when the key
/// is made: a sops that falls silent only now is an error too. A classic key does
/// not depend on it.
pub(crate) fn reads_new_key(wanted: KeyType) -> Result<bool> {
    if wanted == KeyType::Classic {
        return Ok(false);
    }
    ask_again_for_key()?;
    if super::resolved_path().is_none() {
        return Ok(Support::Missing.allows_post_quantum());
    }
    match version() {
        Ok(found) => Ok(version_supports_post_quantum(found)),
        Err(silence @ Error::NoAnswer { .. }) => Err(Error::Validation(format!(
            "{silence}. No key was made; try again"
        ))),
        Err(_) => Ok(false),
    }
}

/// Whether `<repo>/.sops.yaml` lists a post-quantum recipient (a plain text
/// search, so a commented-out `age1pq1…` counts too). A missing file is
/// `false`; a symlinked or unreadable one is an error.
pub fn lists_post_quantum_recipient(repo: &Path) -> Result<bool> {
    Ok(read_repo_file(repo, SOPS_CONFIG_FILE)?
        .is_some_and(|raw| raw.contains(crate::age::POST_QUANTUM_RECIPIENT_PREFIX)))
}

/// The text of the file `name` at the top of `repo`; `None` when there is
/// none. A symlinked or unreadable one is an error.
pub fn read_repo_file(repo: &Path, name: &str) -> Result<Option<String>> {
    let path = repo.join(name);
    if path.symlink_metadata().is_err() {
        return Ok(None);
    }
    crate::fs_guard::require_real_repo_file(&path)?;
    Ok(Some(crate::regular_file::read_text(&path)?))
}

/// `(3, 12, 0)` → `3.12.0`.
pub fn display_version((major, minor, patch): (u32, u32, u32)) -> String {
    format!("{major}.{minor}.{patch}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_quantum_needs_sops_3_12() {
        assert!(!version_supports_post_quantum((3, 11, 0)));
        assert!(!version_supports_post_quantum((3, 9, 4)));
        assert!(!version_supports_post_quantum((2, 99, 99)));
        assert!(version_supports_post_quantum((3, 12, 0)));
        assert!(version_supports_post_quantum((3, 13, 3)));
        assert!(version_supports_post_quantum((4, 0, 0)));
    }

    #[test]
    fn displays_a_version() {
        assert_eq!(display_version((3, 12, 0)), "3.12.0");
    }

    #[test]
    fn finds_a_post_quantum_recipient_in_sops_yaml() {
        let dir = assert_fs::TempDir::new().unwrap();
        assert!(
            !lists_post_quantum_recipient(dir.path()).unwrap(),
            "no file"
        );

        let config = dir.path().join(SOPS_CONFIG_FILE);
        std::fs::write(
            &config,
            "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1qclassic,age1se1qenclave\n",
        )
        .unwrap();
        assert!(
            !lists_post_quantum_recipient(dir.path()).unwrap(),
            "classic only"
        );

        std::fs::write(
            &config,
            "creation_rules:\n  - path_regex: \\.encrypted$\n    age: >-\n      age1qclassic,\n      age1pq1hybrid\n",
        )
        .unwrap();
        assert!(lists_post_quantum_recipient(dir.path()).unwrap());
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_symlinked_sops_yaml_is_refused() {
        let dir = assert_fs::TempDir::new().unwrap();
        let real = dir.path().join("real.yaml");
        std::fs::write(&real, "age: age1pq1hybrid\n").unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join(SOPS_CONFIG_FILE)).unwrap();
        let err = lists_post_quantum_recipient(dir.path()).unwrap_err();
        assert!(matches!(err, crate::error::Error::Symlink(_)), "{err}");
    }

    #[test]
    fn only_a_readable_or_missing_sops_allows_post_quantum_keys() {
        assert!(Support::PostQuantum((3, 12, 0)).allows_post_quantum());
        assert!(Support::Missing.allows_post_quantum());
        assert!(!Support::Outdated((3, 11, 0)).allows_post_quantum());
        assert!(!Support::Unreadable("garbled".into()).allows_post_quantum());
    }
}
