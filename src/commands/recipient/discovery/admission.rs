//! Admission: whether a candidate path is a managed encrypted file, carrying
//! sops ciphertext and passing the link policy, and the path to rewrite.

use std::path::{Path, PathBuf};

use super::links::{Candidate, has_other_hard_links};
use super::{LinkPolicy, SkipReason, Skipped};

/// Decide whether a candidate is a managed encrypted file, returning the path
/// to rewrite. Non-files and files without ciphertext are dropped silently;
/// anything the [`LinkPolicy`] refuses is recorded in `skipped`.
pub(super) fn admit(
    repo: &Path,
    canonical_repo: &Path,
    candidate: Candidate,
    policy: LinkPolicy,
    skipped: &mut Vec<Skipped>,
) -> Option<PathBuf> {
    let Candidate { path, via_link } = candidate;
    let mut skip = |reason| {
        skipped.push(Skipped {
            path: path.clone(),
            reason,
        });
        None
    };
    // `metadata` follows links; a link that was crossed has already been vetted.
    let Ok(meta) = std::fs::metadata(&path) else {
        return if via_link {
            skip(SkipReason::BrokenSymlink)
        } else {
            None
        };
    };
    if !meta.is_file() {
        return None;
    }
    match holds_ciphertext(&path) {
        Ok(true) => {}
        Ok(false) => return None,
        Err(_) => return skip(SkipReason::Unreadable),
    }
    let Ok(canonical) = std::fs::canonicalize(&path) else {
        return skip(SkipReason::BrokenSymlink);
    };
    let Some(inside) = canonical
        .strip_prefix(canonical_repo)
        .ok()
        .map(|rel| repo.join(rel))
    else {
        return match policy {
            LinkPolicy::AllowExternal => Some(canonical),
            LinkPolicy::RepoOnly => skip(SkipReason::ExternalSymlink),
        };
    };
    if policy == LinkPolicy::AllowExternal {
        return Some(inside);
    }
    if has_other_hard_links(&meta) {
        return skip(SkipReason::HardLink);
    }
    if via_link && !crate::git::is_tracked(repo, &inside).unwrap_or(false) {
        return skip(SkipReason::UntrackedSymlinkTarget(inside));
    }
    Some(inside)
}

/// Whether `path` holds sops ciphertext (an `ENC[` marker); `.sops.yaml`
/// itself never counts. A read error is kept for the caller.
fn holds_ciphertext(path: &Path) -> std::io::Result<bool> {
    if path.file_name().is_some_and(|n| n == ".sops.yaml") {
        return Ok(false);
    }
    // Bytes, not a string: a non-UTF-8 file is not an error, just not ciphertext.
    let contents = std::fs::read(path)?;
    Ok(contents.windows(4).any(|window| window == b"ENC["))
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
