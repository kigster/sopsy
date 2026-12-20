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

/// The first sops release that reads post-quantum age recipients.
pub const POST_QUANTUM_SINCE: (u32, u32, u32) = (3, 12, 0);

/// How to upgrade sops, for messages.
pub const UPGRADE_HINT: &str =
    "`brew upgrade sops`, or a release from https://github.com/getsops/sops/releases";

/// Whether sops `found` reads post-quantum age recipients.
pub fn version_supports_post_quantum(found: (u32, u32, u32)) -> bool {
    found >= POST_QUANTUM_SINCE
}

/// The installed sops version when it is too old for post-quantum keys;
/// `None` when it is new enough, or when sops is missing or its version
/// unreadable (the command that needs sops reports that itself).
pub fn outdated_for_post_quantum() -> Option<(u32, u32, u32)> {
    version()
        .ok()
        .filter(|found| !version_supports_post_quantum(*found))
}

/// Whether the installed sops reads post-quantum keys. A missing sops counts
/// as supporting them: Homebrew installs a current one.
pub fn installed_supports_post_quantum() -> bool {
    outdated_for_post_quantum().is_none()
}

/// Whether `<repo>/.sops.yaml` lists a post-quantum recipient. A missing,
/// unreadable or symlinked file counts as `false`: the commands that read it
/// report those themselves.
pub fn lists_post_quantum_recipient(repo: &Path) -> bool {
    let path = repo.join(SOPS_CONFIG_FILE);
    if crate::fs_guard::require_real_repo_file(&path).is_err() {
        return false;
    }
    std::fs::read_to_string(path)
        .map(|raw| raw.contains(crate::age::POST_QUANTUM_RECIPIENT_PREFIX))
        .unwrap_or(false)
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
        assert!(!lists_post_quantum_recipient(dir.path()), "no file");

        let config = dir.path().join(SOPS_CONFIG_FILE);
        std::fs::write(
            &config,
            "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1qclassic,age1se1qenclave\n",
        )
        .unwrap();
        assert!(!lists_post_quantum_recipient(dir.path()), "classic only");

        std::fs::write(
            &config,
            "creation_rules:\n  - path_regex: \\.encrypted$\n    age: >-\n      age1qclassic,\n      age1pq1hybrid\n",
        )
        .unwrap();
        assert!(lists_post_quantum_recipient(dir.path()));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_sops_yaml_is_not_read() {
        let dir = assert_fs::TempDir::new().unwrap();
        let real = dir.path().join("real.yaml");
        std::fs::write(&real, "age: age1pq1hybrid\n").unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join(SOPS_CONFIG_FILE)).unwrap();
        assert!(!lists_post_quantum_recipient(dir.path()));
    }
}
