//! The discovery pipeline: gather candidates from the globs and the creation
//! rules, admit the managed encrypted files, and report what was refused.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::admission::admit;
use super::glob::expand_glob_into;
use super::policy::relative;
use super::rule_source::{rule_covered_paths, walk_literal};
use super::{LinkPolicy, SkipReason, Skipped};
use crate::config::encrypted_glob_problem;
use crate::error::Result;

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
///
/// [`verify_before_rewrite`]: super::verify_before_rewrite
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::recipient::discovery::test_support::git;
    use assert_fs::TempDir;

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
