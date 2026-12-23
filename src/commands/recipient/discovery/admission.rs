//! Admission: whether a candidate path is a managed encrypted file, a real
//! file carrying sops ciphertext with no other hard links.

use std::path::{Path, PathBuf};

use super::links::has_other_hard_links;
use super::{SkipReason, Skipped};

/// Decide whether `path`, reached without crossing a symlink, is a managed
/// encrypted file, returning it when it is. Non-files (a symlink included)
/// and files without ciphertext are dropped silently; a hard-linked or
/// unreadable file is recorded in `skipped`.
pub(super) fn admit(
    path: PathBuf,
    size_limit: Option<u64>,
    skipped: &mut Vec<Skipped>,
) -> Option<PathBuf> {
    let mut skip = |reason| {
        skipped.push(Skipped {
            path: path.clone(),
            reason,
        });
        None
    };
    // `symlink_metadata`: a link is never followed.
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return None;
    };
    if !meta.is_file() {
        return None;
    }
    if size_limit.is_some_and(|limit| meta.len() > limit) {
        return skip(SkipReason::TooLarge);
    }
    match holds_ciphertext(&path) {
        Ok(true) => {}
        Ok(false) => return None,
        Err(_) => return skip(SkipReason::Unreadable),
    }
    if has_other_hard_links(&meta) {
        return skip(SkipReason::HardLink);
    }
    Some(path)
}

/// Whether `path` holds sops ciphertext (an `ENC[` marker); `.sops.yaml`
/// itself never counts. A read error is kept for the caller.
fn holds_ciphertext(path: &Path) -> std::io::Result<bool> {
    if path.file_name().is_some_and(|n| n == ".sops.yaml") {
        return Ok(false);
    }
    // Bytes, not a string: a non-UTF-8 file is not an error, just not ciphertext.
    crate::regular_file::contains(path, b"ENC[")
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::TempDir;

    #[test]
    fn is_encrypted_file_detects_marker_and_skips_sops_yaml() {
        let dir = TempDir::new().unwrap();
        let enc = dir.path().join("secret.encrypted");
        std::fs::write(&enc, "FOO=ENC[data]\n").unwrap();
        assert!(holds_ciphertext(&enc).unwrap());

        let plain = dir.path().join("plain.txt");
        std::fs::write(&plain, "FOO=bar\n").unwrap();
        assert!(!holds_ciphertext(&plain).unwrap());

        // `.sops.yaml` is never treated as an artifact, even with an ENC marker.
        let sops = dir.path().join(".sops.yaml");
        std::fs::write(&sops, "ENC[x]\n").unwrap();
        assert!(!holds_ciphertext(&sops).unwrap());

        // An unreadable path yields `false` rather than erroring.
        assert!(holds_ciphertext(&dir.path().join("does-not-exist")).is_err());
    }
}
