//! Link safety. sopsy works on real files only (#95): discovery refuses every
//! symlink it meets, hard-linked files are skipped, and each selected file is
//! re-checked immediately before `sops` rewrites it.

use std::path::{Path, PathBuf};

use super::skipped::relative;
use crate::error::{Error, Result};
use crate::fs_guard;

/// Whether the file behind `meta` has more than one name on its filesystem.
#[cfg(unix)]
pub(super) fn has_other_hard_links(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() > 1
}

/// Hard-link counts are not checked off Unix.
#[cfg(not(unix))]
pub(super) fn has_other_hard_links(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Whether `path` is a regular file with other hard links, which discovery
/// skips. `encrypt -o` uses it to warn about a destination membership changes
/// will leave alone.
pub(crate) fn is_hard_linked(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && has_other_hard_links(&meta))
}

/// Refuse the symlinks discovery met under `repo`, naming each link and the
/// real file at its end, relative to `repo` where they lie inside it: one is
/// an [`Error::Symlink`], several an [`Error::Symlinks`]. `Ok` when there are
/// none.
pub(super) fn refuse_links(repo: &Path, links: &[PathBuf]) -> Result<()> {
    fs_guard::refuse(
        links
            .iter()
            .filter_map(|link| fs_guard::repo_link(repo, link))
            .collect(),
    )
}

/// Re-check `file` immediately before `sops` rewrites it, narrowing the window
/// in which a file vetted by [`discover_encrypted_files`] could be swapped for a
/// link. The file must still be a regular file with one hard link, inside
/// `repo`, with no symlink anywhere below `repo`.
///
/// `sops` opens the file by name itself, so the window cannot be closed from
/// here, only narrowed.
///
/// [`discover_encrypted_files`]: super::discover_encrypted_files
pub(crate) fn verify_before_rewrite(repo: &Path, file: &Path) -> Result<()> {
    let refused = || {
        Error::Validation(format!(
            "`{}` changed after sopsy selected it (it is now a link, or has left the \
             repository); refusing to rewrite it",
            relative(repo, file)
        ))
    };
    let meta = std::fs::symlink_metadata(file).map_err(|_| refused())?;
    if !meta.is_file() || has_other_hard_links(&meta) {
        return Err(refused());
    }
    let canonical_repo = std::fs::canonicalize(repo)?;
    let rel = file.strip_prefix(repo).map_err(|_| refused())?;
    match std::fs::canonicalize(file) {
        Ok(canonical) if canonical == canonical_repo.join(rel) => Ok(()),
        _ => Err(refused()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::recipient::discovery::SkipReason;
    use crate::commands::recipient::discovery::test_support::{
        found, links, repo_and_outside, skips, track,
    };

    /// Issues #39 and #95: a matching symlink that leaves the repository is
    /// refused, never followed.
    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_file_outside_the_repo_is_refused() {
        let (_dir, repo, outside) = repo_and_outside();
        std::fs::write(repo.join(".env.encrypted"), "A=ENC[x]\n").unwrap();
        std::fs::write(outside.join("victim.env.encrypted"), "B=ENC[y]\n").unwrap();
        let link = repo.join("planted.env.encrypted");
        std::os::unix::fs::symlink(outside.join("victim.env.encrypted"), &link).unwrap();

        assert_eq!(
            found(&repo, &["*.encrypted"]),
            vec![repo.join(".env.encrypted")]
        );
        assert_eq!(links(&repo, &["*.encrypted"]), vec![link]);
    }

    /// Issue #95: a symlink to a tracked file inside the repository is refused
    /// too. Its target is selected only when a glob or rule selects it as a
    /// real file in its own right.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_symlink_to_a_tracked_file_inside_the_repo_is_refused() {
        let (_dir, repo, _outside) = repo_and_outside();
        std::fs::create_dir(repo.join("secrets")).unwrap();
        std::fs::write(repo.join("secrets/app.yaml"), "k: ENC[x]\n").unwrap();
        track(&repo, &["secrets/app.yaml"]);
        let link = repo.join("app.encrypted");
        std::os::unix::fs::symlink("secrets/app.yaml", &link).unwrap();

        assert!(found(&repo, &["*.encrypted"]).is_empty());
        assert_eq!(links(&repo, &["*.encrypted"]), vec![link.clone()]);
        let both = ["*.encrypted", "secrets/*.yaml"];
        assert_eq!(found(&repo, &both), vec![repo.join("secrets/app.yaml")]);
        assert_eq!(links(&repo, &both), vec![link]);
    }

    /// Issues #39 and #95: a symlinked directory is never entered, inside the
    /// repository or out, whether the pattern names it literally or through a
    /// wildcard.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_is_refused_not_entered() {
        let (_dir, repo, outside) = repo_and_outside();
        std::fs::write(outside.join("db.yaml.encrypted"), "k: ENC[z]\n").unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("config")).unwrap();
        std::fs::create_dir(repo.join("shared")).unwrap();
        std::fs::write(repo.join("shared/db.yaml.encrypted"), "k: ENC[x]\n").unwrap();
        std::os::unix::fs::symlink("shared", repo.join("alias")).unwrap();

        for (dir, pattern) in [
            ("config", "config/*.yaml.encrypted"),
            ("alias", "alias/*.yaml.encrypted"),
        ] {
            assert!(
                found(&repo, &[pattern]).is_empty(),
                "pattern `{pattern}` reached through the symlinked directory"
            );
            assert_eq!(links(&repo, &[pattern]), vec![repo.join(dir)]);
        }
        assert_eq!(
            links(&repo, &["*/db.yaml.encrypted"]),
            vec![repo.join("alias"), repo.join("config")]
        );
        assert_eq!(
            found(&repo, &["*/db.yaml.encrypted"]),
            vec![repo.join("shared/db.yaml.encrypted")]
        );
    }

    /// Review of #98: a wildcard ignores a symlinked directory that holds
    /// nothing the rest of the glob selects, and never returns what it holds.
    #[cfg(unix)]
    #[test]
    fn a_wildcard_ignores_a_symlinked_directory_it_selects_nothing_in() {
        let (_dir, repo, outside) = repo_and_outside();
        std::fs::write(outside.join("index.js"), "x\n").unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("node_modules")).unwrap();
        std::fs::create_dir(repo.join("app")).unwrap();
        std::fs::write(repo.join("app/db.yaml.encrypted"), "k: ENC[x]\n").unwrap();
        assert!(links(&repo, &["*/db.yaml.encrypted"]).is_empty());
        assert_eq!(
            found(&repo, &["*/db.yaml.encrypted"]),
            vec![repo.join("app/db.yaml.encrypted")]
        );
        // A literal segment naming the link is still refused.
        assert_eq!(
            links(&repo, &["node_modules/*.encrypted"]),
            vec![repo.join("node_modules")]
        );
    }

    /// A dangling symlink is a symlink too.
    #[cfg(unix)]
    #[test]
    fn a_broken_symlink_is_refused() {
        let (_dir, repo, _outside) = repo_and_outside();
        let link = repo.join("gone.encrypted");
        std::os::unix::fs::symlink("nowhere.encrypted", &link).unwrap();

        assert!(found(&repo, &["*.encrypted"]).is_empty());
        assert_eq!(links(&repo, &["*.encrypted"]), vec![link]);
    }

    /// The refusal names each link and the real file at its end, relative to
    /// the repository.
    #[cfg(unix)]
    #[test]
    fn refuse_links_names_each_link_and_its_target() {
        let (_dir, repo, _outside) = repo_and_outside();
        assert!(refuse_links(&repo, &[]).is_ok());
        std::fs::write(repo.join("real.encrypted"), "A=ENC[x]\n").unwrap();
        std::os::unix::fs::symlink("real.encrypted", repo.join("one.encrypted")).unwrap();
        std::os::unix::fs::symlink("one.encrypted", repo.join("two.encrypted")).unwrap();

        let one = refuse_links(&repo, &[repo.join("one.encrypted")]).unwrap_err();
        assert!(matches!(one, Error::Symlink(_)), "{one:?}");
        assert!(
            one.to_string()
                .contains("`one.encrypted` is a symlink to `real.encrypted`"),
            "{one}"
        );
        let both = refuse_links(
            &repo,
            &[repo.join("one.encrypted"), repo.join("two.encrypted")],
        )
        .unwrap_err();
        assert!(matches!(both, Error::Symlinks(_)), "{both:?}");
        assert!(
            both.to_string()
                .contains("`two.encrypted` is a symlink to `real.encrypted`"),
            "{both}"
        );
    }

    /// A hard link may share its inode with a file outside the repository,
    /// which `sops` would rewrite too, so it is skipped.
    #[cfg(unix)]
    #[test]
    fn a_hard_linked_file_is_skipped() {
        let (_dir, repo, outside) = repo_and_outside();
        let victim = outside.join("victim.env.encrypted");
        std::fs::write(&victim, "B=ENC[y]\n").unwrap();
        let link = repo.join("planted.env.encrypted");
        std::fs::hard_link(&victim, &link).unwrap();

        assert!(is_hard_linked(&link));
        assert!(!is_hard_linked(&repo.join("missing")));
        assert!(found(&repo, &["*.encrypted"]).is_empty());
        assert!(links(&repo, &["*.encrypted"]).is_empty());
        assert_eq!(
            skips(&repo, &["*.encrypted"]),
            vec![(link, SkipReason::HardLink)]
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_before_rewrite_refuses_a_file_swapped_for_a_link() {
        let (_dir, repo, outside) = repo_and_outside();
        let file = repo.join("own.encrypted");
        std::fs::write(&file, "A=ENC[x]\n").unwrap();
        assert!(verify_before_rewrite(&repo, &file).is_ok());

        // Swapped for a symlink after discovery.
        let victim = outside.join("victim.encrypted");
        std::fs::write(&victim, "B=ENC[y]\n").unwrap();
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&victim, &file).unwrap();
        let err = verify_before_rewrite(&repo, &file).unwrap_err();
        assert!(err.to_string().contains("refusing to rewrite"), "{err}");

        // Swapped for a hard link.
        std::fs::remove_file(&file).unwrap();
        std::fs::hard_link(&victim, &file).unwrap();
        assert!(verify_before_rewrite(&repo, &file).is_err());

        // A parent directory swapped for a symlink.
        std::fs::create_dir(repo.join("config")).unwrap();
        let nested = repo.join("config/db.encrypted");
        std::fs::write(&nested, "k: ENC[z]\n").unwrap();
        assert!(verify_before_rewrite(&repo, &nested).is_ok());
        std::fs::rename(repo.join("config"), outside.join("config")).unwrap();
        std::os::unix::fs::symlink(outside.join("config"), repo.join("config")).unwrap();
        assert!(verify_before_rewrite(&repo, &nested).is_err());

        // Gone altogether.
        assert!(verify_before_rewrite(&repo, &repo.join("missing")).is_err());
    }
}
