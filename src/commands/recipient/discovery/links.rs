//! Link safety: which symbolic and hard links discovery may cross or select,
//! and the re-check made immediately before `sops` rewrites a selected file.

use std::path::{Path, PathBuf};

use super::policy::relative;
use super::{LinkPolicy, SkipReason, Skipped};
use crate::error::{Error, Result};

/// A path reached while expanding a glob, and whether a symlink was crossed to
/// reach it.
pub(super) struct Candidate {
    pub(super) path: PathBuf,
    pub(super) via_link: bool,
}

/// Move from `parent` to its entry `path`: kept as is when it is not a link,
/// crossed when [`follow_link`] allows, otherwise recorded in `skipped`.
pub(super) fn step(
    canonical_repo: &Path,
    policy: LinkPolicy,
    skipped: &mut Vec<Skipped>,
    parent: &Candidate,
    path: PathBuf,
    is_link: bool,
) -> Option<Candidate> {
    if !is_link {
        return Some(Candidate {
            path,
            via_link: parent.via_link,
        });
    }
    if let Some(reason) = follow_link(canonical_repo, &path, policy) {
        skipped.push(Skipped { path, reason });
        return None;
    }
    Some(Candidate {
        path,
        via_link: true,
    })
}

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

/// Re-check `file` immediately before `sops` rewrites it, narrowing the window
/// in which a file vetted by [`discover_encrypted_files`] could be swapped for a
/// link. Under [`LinkPolicy::RepoOnly`] the file must still be a regular file
/// with one hard link, inside `repo`, with no symlink anywhere below `repo`.
///
/// `sops` opens the file by name itself, so the window cannot be closed from
/// here, only narrowed.
///
/// [`discover_encrypted_files`]: super::discover_encrypted_files
pub(crate) fn verify_before_rewrite(repo: &Path, file: &Path, policy: LinkPolicy) -> Result<()> {
    if policy == LinkPolicy::AllowExternal {
        return Ok(());
    }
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

/// Whether the symlink at `link` may be crossed, as `None`, or why not.
///
/// Under [`LinkPolicy::RepoOnly`] the link must resolve inside the repository.
/// Whether a file it reaches is tracked is decided later, in [`admit`].
///
/// [`admit`]: super::admission::admit
fn follow_link(canonical_repo: &Path, link: &Path, policy: LinkPolicy) -> Option<SkipReason> {
    let Ok(target) = std::fs::canonicalize(link) else {
        return Some(SkipReason::BrokenSymlink);
    };
    match policy {
        LinkPolicy::AllowExternal => None,
        LinkPolicy::RepoOnly if target.starts_with(canonical_repo) => None,
        LinkPolicy::RepoOnly => Some(SkipReason::ExternalSymlink),
    }
}

/// Why discovery would skip the existing file at `path` for being a link, or
/// `None` when it would not, or nothing is there yet. `encrypt -o` uses it to
/// warn about a destination membership changes will leave alone.
pub(crate) fn link_problem(
    canonical_repo: &Path,
    path: &Path,
    policy: LinkPolicy,
) -> Option<&'static str> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return follow_link(canonical_repo, path, policy)
            .map(|_| "a symlink that leads outside the repository, or nowhere");
    }
    (policy == LinkPolicy::RepoOnly && meta.is_file() && has_other_hard_links(&meta))
        .then_some("a file with more than one hard link")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::recipient::discovery::test_support::{
        found, git, repo_and_outside, skips, track,
    };

    /// Issue #39: a matching symlink that leaves the repository is never
    /// selected by default.
    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_file_outside_the_repo_is_skipped() {
        let (_dir, repo, outside) = repo_and_outside();
        std::fs::write(repo.join(".env.encrypted"), "A=ENC[x]\n").unwrap();
        std::fs::write(outside.join("victim.env.encrypted"), "B=ENC[y]\n").unwrap();
        let link = repo.join("planted.env.encrypted");
        std::os::unix::fs::symlink(outside.join("victim.env.encrypted"), &link).unwrap();

        let policy = LinkPolicy::RepoOnly;
        assert_eq!(
            found(&repo, &["*.encrypted"], policy),
            vec![repo.join(".env.encrypted")]
        );
        assert_eq!(
            skips(&repo, &["*.encrypted"], policy),
            vec![(link, SkipReason::ExternalSymlink)]
        );
    }

    /// `--external-symlinks` follows the same link, to the file it resolves to.
    #[cfg(unix)]
    #[test]
    fn external_symlinks_are_followed_when_allowed() {
        let (_dir, repo, outside) = repo_and_outside();
        let victim = outside.join("victim.env.encrypted");
        std::fs::write(&victim, "B=ENC[y]\n").unwrap();
        std::os::unix::fs::symlink(&victim, repo.join("planted.env.encrypted")).unwrap();

        let policy = LinkPolicy::AllowExternal;
        assert_eq!(
            found(&repo, &["*.encrypted"], policy),
            vec![std::fs::canonicalize(&victim).unwrap()]
        );
        assert!(skips(&repo, &["*.encrypted"], policy).is_empty());
    }

    /// Issue #39: a symlinked directory that leaves the repository is not
    /// entered, whether the pattern names it literally or through a wildcard.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_outside_the_repo_is_not_entered() {
        let (_dir, repo, outside) = repo_and_outside();
        std::fs::write(outside.join("db.yaml.encrypted"), "k: ENC[z]\n").unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("config")).unwrap();

        for pattern in ["config/*.yaml.encrypted", "*/db.yaml.encrypted"] {
            let policy = LinkPolicy::RepoOnly;
            assert!(
                found(&repo, &[pattern], policy).is_empty(),
                "pattern `{pattern}` reached through the symlinked directory"
            );
            assert_eq!(
                skips(&repo, &[pattern], policy),
                vec![(repo.join("config"), SkipReason::ExternalSymlink)]
            );
        }
    }

    /// A symlink to a tracked file inside the repository is followed, and the
    /// file is listed once, under its own name.
    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_tracked_file_inside_the_repo_is_followed() {
        let (_dir, repo, _outside) = repo_and_outside();
        std::fs::create_dir(repo.join("secrets")).unwrap();
        std::fs::write(repo.join("secrets/app.yaml"), "k: ENC[x]\n").unwrap();
        track(&repo, &["secrets/app.yaml"]);
        std::os::unix::fs::symlink("secrets/app.yaml", repo.join("app.encrypted")).unwrap();

        let policy = LinkPolicy::RepoOnly;
        assert_eq!(
            found(&repo, &["*.encrypted"], policy),
            vec![repo.join("secrets/app.yaml")]
        );
        assert!(skips(&repo, &["*.encrypted"], policy).is_empty());
    }

    /// A symlinked directory inside the repository is entered, and each file
    /// reached through it must be tracked.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_inside_the_repo_is_entered() {
        let (_dir, repo, _outside) = repo_and_outside();
        std::fs::create_dir(repo.join("shared")).unwrap();
        std::fs::write(repo.join("shared/db.yaml.encrypted"), "k: ENC[x]\n").unwrap();
        std::fs::write(repo.join("shared/new.yaml.encrypted"), "k: ENC[y]\n").unwrap();
        track(&repo, &["shared/db.yaml.encrypted"]);
        std::os::unix::fs::symlink("shared", repo.join("config")).unwrap();

        let policy = LinkPolicy::RepoOnly;
        let pattern = "config/*.yaml.encrypted";
        assert_eq!(
            found(&repo, &[pattern], policy),
            vec![repo.join("shared/db.yaml.encrypted")]
        );
        assert_eq!(
            skips(&repo, &[pattern], policy),
            vec![(
                repo.join("config/new.yaml.encrypted"),
                SkipReason::UntrackedSymlinkTarget(repo.join("shared/new.yaml.encrypted"))
            )]
        );
    }

    /// A symlink to an untracked file inside the repository is skipped, unless
    /// that file is selected under its own name anyway.
    #[cfg(unix)]
    #[test]
    fn a_symlink_to_an_untracked_file_is_skipped_unless_already_selected() {
        let (_dir, repo, _outside) = repo_and_outside();
        git(&repo, &["init", "-q"]);
        std::fs::write(repo.join(".env.encrypted"), "A=ENC[x]\n").unwrap();
        std::fs::write(repo.join("loose.yaml"), "k: ENC[y]\n").unwrap();
        std::os::unix::fs::symlink(".env.encrypted", repo.join("alias.encrypted")).unwrap();
        std::os::unix::fs::symlink("loose.yaml", repo.join("loose.encrypted")).unwrap();

        let policy = LinkPolicy::RepoOnly;
        assert_eq!(
            found(&repo, &["*.encrypted"], policy),
            vec![repo.join(".env.encrypted")]
        );
        assert_eq!(
            skips(&repo, &["*.encrypted"], policy),
            vec![(
                repo.join("loose.encrypted"),
                SkipReason::UntrackedSymlinkTarget(repo.join("loose.yaml"))
            )]
        );
        // Allowed explicitly, both are re-keyed, each once.
        assert_eq!(
            found(&repo, &["*.encrypted"], LinkPolicy::AllowExternal),
            vec![repo.join(".env.encrypted"), repo.join("loose.yaml")]
        );
    }

    /// A dangling symlink is reported, never followed.
    #[cfg(unix)]
    #[test]
    fn a_broken_symlink_is_reported() {
        let (_dir, repo, _outside) = repo_and_outside();
        let link = repo.join("gone.encrypted");
        std::os::unix::fs::symlink("nowhere.encrypted", &link).unwrap();

        assert!(found(&repo, &["*.encrypted"], LinkPolicy::AllowExternal).is_empty());
        assert_eq!(
            skips(&repo, &["*.encrypted"], LinkPolicy::RepoOnly),
            vec![(link, SkipReason::BrokenSymlink)]
        );
    }

    /// A hard link may share its inode with a file outside the repository,
    /// which `sops` would rewrite too, so it is skipped by default.
    #[cfg(unix)]
    #[test]
    fn a_hard_linked_file_is_skipped_unless_allowed() {
        let (_dir, repo, outside) = repo_and_outside();
        let victim = outside.join("victim.env.encrypted");
        std::fs::write(&victim, "B=ENC[y]\n").unwrap();
        let link = repo.join("planted.env.encrypted");
        std::fs::hard_link(&victim, &link).unwrap();

        assert!(found(&repo, &["*.encrypted"], LinkPolicy::RepoOnly).is_empty());
        assert_eq!(
            skips(&repo, &["*.encrypted"], LinkPolicy::RepoOnly),
            vec![(link.clone(), SkipReason::HardLink)]
        );
        assert_eq!(
            found(&repo, &["*.encrypted"], LinkPolicy::AllowExternal),
            vec![link]
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_before_rewrite_refuses_a_file_swapped_for_a_link() {
        let (_dir, repo, outside) = repo_and_outside();
        let file = repo.join("own.encrypted");
        std::fs::write(&file, "A=ENC[x]\n").unwrap();
        let strict = LinkPolicy::RepoOnly;
        assert!(verify_before_rewrite(&repo, &file, strict).is_ok());

        // Swapped for a symlink after discovery.
        let victim = outside.join("victim.encrypted");
        std::fs::write(&victim, "B=ENC[y]\n").unwrap();
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&victim, &file).unwrap();
        let err = verify_before_rewrite(&repo, &file, strict).unwrap_err();
        assert!(err.to_string().contains("refusing to rewrite"), "{err}");
        assert!(verify_before_rewrite(&repo, &file, LinkPolicy::AllowExternal).is_ok());

        // Swapped for a hard link.
        std::fs::remove_file(&file).unwrap();
        std::fs::hard_link(&victim, &file).unwrap();
        assert!(verify_before_rewrite(&repo, &file, strict).is_err());

        // A parent directory swapped for a symlink.
        std::fs::create_dir(repo.join("config")).unwrap();
        let nested = repo.join("config/db.encrypted");
        std::fs::write(&nested, "k: ENC[z]\n").unwrap();
        assert!(verify_before_rewrite(&repo, &nested, strict).is_ok());
        std::fs::rename(repo.join("config"), outside.join("config")).unwrap();
        std::os::unix::fs::symlink(outside.join("config"), repo.join("config")).unwrap();
        assert!(verify_before_rewrite(&repo, &nested, strict).is_err());

        // Gone altogether.
        assert!(verify_before_rewrite(&repo, &repo.join("missing"), strict).is_err());
    }
}
