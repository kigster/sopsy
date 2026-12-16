//! Find the managed encrypted files under a repository.
//!
//! Every membership change and data-key rotation hands each file found here to
//! `sops`, which rewrites it in place, so this module decides which files sopsy
//! is allowed to touch.
//!
//! A file is a candidate when one of `.sopsy.yml`'s `encrypted_globs` selects
//! it in the working tree, or when it is named `*.encrypted`, git lists it
//! (tracked, or untracked and not ignored) and a `.sops.yaml` creation rule
//! covers it (a rule without a `path_regex` covers everything, as in sops).
//! The second source finds nested files, which single-level globs miss (#40).
//! When the rules cannot be followed (git fails, `.sops.yaml` is unreadable,
//! has no rule, or uses regex syntax sopsy cannot read), discovery falls back
//! to the globs and says so.
//! Only candidates carrying sops ciphertext are selected.
//!
//! The link rules, under the default [`LinkPolicy::RepoOnly`], hold for both
//! sources:
//!
//! - A glob with a `..` or `.` segment, or an absolute one, selects nothing.
//!   [`crate::config::Config::load`] refuses such a config outright.
//! - A symbolic link is followed only when it resolves inside the repository
//!   and, for a file, when git tracks the file it resolves to.
//! - A file with more than one hard link is skipped, since its other names may
//!   live outside the repository.
//! - Every selected file must canonicalize to a path inside the repository.
//!
//! `--external-symlinks` ([`LinkPolicy::AllowExternal`]) lifts the link and
//! hard-link rules. The glob rule always holds.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::config::encrypted_glob_problem;
use crate::error::{Error, Result};
use crate::ui::Ui;

mod glob;
mod links;
mod policy;
mod rule_source;
#[cfg(test)]
mod test_support;

use glob::expand_glob_into;
pub(crate) use glob::globs_select;
use links::{Candidate, has_other_hard_links};
pub(crate) use links::{link_problem, verify_before_rewrite};
use policy::relative;
pub(crate) use policy::{LinkPolicy, SkipReason, Skipped};
use rule_source::{rule_covered_paths, walk_literal};

/// Collect the sops-encrypted files in `repo` that need re-keying.
///
/// The repo's `encrypted_globs` (from `.sopsy.yml`) are expanded against the
/// working tree directly, so **every** matching artifact is found regardless of
/// git status — a not-yet-committed or even `.gitignore`d `*.encrypted` still
/// has to be re-keyed when membership changes, or the new member can't decrypt
/// it. Expansion is bounded (see [`expand_glob_into`]): `*` never crosses `/`,
/// so a glob like `*.encrypted` lists one directory, never a recursive walk of
/// (say) `$HOME`. The `*.encrypted` files git lists that a `.sops.yaml`
/// creation rule covers are added at any depth. Each match must also carry the `ENC[` marker to
/// count.
///
/// Links are handled as the module documentation describes; see
/// [`discover_encrypted_files`].
pub(crate) fn collect_encrypted_files(
    repo: &Path,
    globs: &[String],
    policy: LinkPolicy,
) -> Result<Vec<PathBuf>> {
    Ok(discover_encrypted_files(repo, globs, policy).files)
}

/// What a rewriting command does when discovery cannot follow the
/// `.sops.yaml` creation rules and falls back to the globs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fallback {
    /// Warn and re-key the glob matches. For commands that grant access
    /// (`recipient add`, `approve`): a missed file is visible, since the new
    /// member cannot open it.
    Warn,
    /// Refuse unless `-y/--yes` accepts the glob-only re-key. For commands
    /// that revoke or rotate (`recipient remove`, `rotate-data-key`): a missed
    /// file keeps the old keys without anyone noticing.
    RequireYes,
}

/// [`discover_encrypted_files`], warning about every skipped path on `ui`.
/// For the commands that are about to rewrite the files it returns.
pub(crate) fn discover_and_warn(
    ui: &Ui,
    repo: &Path,
    globs: &[String],
    fallback: Fallback,
) -> Result<Vec<PathBuf>> {
    let Discovery {
        files,
        skipped,
        warnings,
    } = discover_encrypted_files(repo, globs, LinkPolicy::from_ui(ui));
    for warning in &warnings {
        ui.warn(warning);
    }
    if !warnings.is_empty() && fallback == Fallback::RequireYes && !ui.accepts_fallback() {
        return Err(fallback_refused(&warnings));
    }
    for skip in &skipped {
        ui.warn(skip.describe(repo));
    }
    Ok(files)
}

/// Refuse, before a revoking or rotating command changes anything, when its
/// re-key would miss files and `-y/--yes` has not accepted that. Checking up
/// front means a refusal needs no rollback and generates no key. Without a
/// refusal it prints nothing: the re-key itself reports what it skips.
pub(crate) fn refuse_incomplete_rekey(ui: &Ui, repo: &Path, globs: &[String]) -> Result<()> {
    if ui.accepts_fallback() {
        return Ok(());
    }
    let warnings = discover_encrypted_files(repo, globs, LinkPolicy::from_ui(ui)).warnings;
    if warnings.is_empty() {
        return Ok(());
    }
    for warning in &warnings {
        ui.warn(warning);
    }
    Err(fallback_refused(&warnings))
}

/// The refusal [`Fallback::RequireYes`] raises for discovery `warnings`.
fn fallback_refused(warnings: &[String]) -> Error {
    Error::Validation(format!(
        "{}; secrets sopsy cannot reach would keep the old keys. Fix that, or pass \
         -y/--yes to re-key only the files it can reach",
        warnings.join("; ")
    ))
}

/// What [`discover_encrypted_files`] found under a repository.
#[derive(Debug, Default)]
pub(crate) struct Discovery {
    /// Files that a glob or creation rule selects, carry sops ciphertext and pass the
    /// [`LinkPolicy`]. A file reached through a symlink is listed under the path
    /// it resolves to, so each file appears once.
    pub(crate) files: Vec<PathBuf>,
    /// Paths that were refused, and why.
    pub(crate) skipped: Vec<Skipped>,
    /// Why the creation rules could not be followed, when they could not.
    pub(crate) warnings: Vec<String>,
}

/// Expand `globs` under `repo` into the managed encrypted files, reporting what
/// was refused on the way.
///
/// A membership change hands every selected path to `sops updatekeys`, which
/// rewrites the file it is given. A planted link (symbolic or hard) or a `..`
/// glob could otherwise point that rewrite at ciphertext outside the repository
/// and grant the new recipient a stanza there (#39).
///
/// The check and the later `sops` run are separate steps; [`verify_before_rewrite`]
/// repeats the check immediately before each file is rewritten.
pub(crate) fn discover_encrypted_files(
    repo: &Path,
    globs: &[String],
    policy: LinkPolicy,
) -> Discovery {
    let canonical_repo = std::fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    let mut skipped = Vec::new();
    let mut candidates = Vec::new();
    for pattern in globs {
        if encrypted_glob_problem(pattern).is_some() {
            continue;
        }
        candidates.extend(expand_glob_into(
            repo,
            &canonical_repo,
            pattern,
            policy,
            &mut skipped,
        ));
    }
    let mut warnings = Vec::new();
    match rule_covered_paths(repo) {
        Ok(paths) => {
            for rel in &paths {
                // git lists a tracked file a sparse checkout or a deletion took
                // off disk; its committed ciphertext would keep the old keys.
                if std::fs::symlink_metadata(repo.join(rel))
                    .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
                {
                    warnings.push(format!(
                        "`{}` is tracked but missing from the working tree (a sparse \
                         checkout, or deleted); restore it so it is re-keyed",
                        rel.display()
                    ));
                    continue;
                }
                candidates.extend(walk_literal(
                    repo,
                    &canonical_repo,
                    rel,
                    policy,
                    &mut skipped,
                ));
            }
        }
        Err(reason) => warnings.push(format!(
            "{reason}; re-keying only the files `encrypted_globs` select, \
             so nested files may be missed"
        )),
    }
    let mut files = BTreeSet::new();
    for candidate in candidates {
        if let Some(file) = admit(repo, &canonical_repo, candidate, policy, &mut skipped) {
            files.insert(file);
        }
    }
    // A selected file sopsy cannot read would keep the old keys: that is
    // incomplete discovery, not a skip to mention in passing.
    skipped.retain(|skip| {
        if skip.reason != SkipReason::Unreadable {
            return true;
        }
        warnings.push(format!(
            "`{}` cannot be read, so it would keep the old keys",
            relative(repo, &skip.path)
        ));
        false
    });
    // A link to a file that was also selected under its own name costs nothing:
    // that file is re-keyed either way, so there is nothing to warn about.
    skipped.retain(|skip| match &skip.reason {
        SkipReason::UntrackedSymlinkTarget(target) => !files.contains(target),
        _ => true,
    });
    skipped.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.dedup();
    Discovery {
        files: files.into_iter().collect(),
        skipped,
        warnings,
    }
}

/// Decide whether a candidate is a managed encrypted file, returning the path
/// to rewrite. Non-files and files without ciphertext are dropped silently;
/// anything the [`LinkPolicy`] refuses is recorded in `skipped`.
fn admit(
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
    use super::test_support::git;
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

    /// Review of #40: a selected file sopsy cannot read is not silently
    /// dropped; discovery warns, which `RequireYes` turns into a refusal.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_candidate_draws_a_warning() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        std::fs::write(
            repo.join(".sops.yaml"),
            "creation_rules:\n  - path_regex: '\\.encrypted$'\n    age: age1test\n",
        )
        .unwrap();
        std::fs::create_dir_all(repo.join("a")).unwrap();
        let locked = repo.join("a/locked.env.encrypted");
        std::fs::write(&locked, "X=ENC[v]\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::read(&locked).is_ok(); // root reads anyway
        let discovery = discover_encrypted_files(repo, &[], LinkPolicy::RepoOnly);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
        if readable {
            return;
        }
        assert!(
            discovery
                .warnings
                .iter()
                .any(|w| w.contains("a/locked.env.encrypted")),
            "{:?}",
            discovery.warnings
        );
    }

    #[test]
    fn collect_encrypted_files_finds_artifacts_regardless_of_git_status() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        // Dotfile artifact and a same-prefix one that a greedy `.env.*`
        // .gitignore would have hidden — both must be found (the join/approve
        // re-key bug). Detection is filesystem-based, so git status is irrelevant.
        std::fs::write(repo.join(".env.encrypted"), "A=ENC[x]\n").unwrap();
        std::fs::write(repo.join(".env.example.encrypted"), "B=ENC[y]\n").unwrap();
        std::fs::write(repo.join("plain.env"), "A=b\n").unwrap();
        std::fs::write(repo.join(".sops.yaml"), "ENC[ignored]\n").unwrap();
        std::fs::create_dir(repo.join("config")).unwrap();
        std::fs::write(repo.join("config/db.yaml.encrypted"), "k: ENC[z]\n").unwrap();
        // A `*.encrypted` file with no ENC marker must be excluded.
        std::fs::write(repo.join("decoy.encrypted"), "not really encrypted\n").unwrap();

        let globs = vec![
            "*.encrypted".to_string(),
            "config/*.yaml.encrypted".to_string(),
        ];
        let found = collect_encrypted_files(repo, &globs, LinkPolicy::RepoOnly).unwrap();
        assert_eq!(
            found,
            vec![
                repo.join(".env.encrypted"),
                repo.join(".env.example.encrypted"),
                repo.join("config/db.yaml.encrypted"),
            ],
            "all ENC artifacts matching the globs; plain/.sops.yaml/decoy excluded"
        );
    }
}
