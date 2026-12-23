//! The discovery pipeline: gather candidates from the globs and the creation
//! rules, admit the managed encrypted files, and report what was refused.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::admission::admit;
use super::glob::expand_glob_into;
use super::links::refuse_links;
use super::rule_source::{RuleTrouble, rule_covered_paths, walk_literal};
use super::skipped::relative;
use super::{SkipReason, Skipped};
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
/// creation rule covers are added at any depth. Each match must also carry the
/// `ENC[` marker to count.
///
/// Only the real files are returned; the symlinks met on the way are in
/// [`discover_encrypted_files`]'s report, which the rewriting commands refuse
/// on before they change anything.
pub(crate) fn collect_encrypted_files(repo: &Path, globs: &[String]) -> Result<Vec<PathBuf>> {
    Ok(discover_encrypted_files(repo, globs).files)
}

/// What [`discover_encrypted_files`] found under a repository.
#[derive(Debug, Default)]
pub(crate) struct Discovery {
    /// Real files that a glob or creation rule selects, carrying sops
    /// ciphertext and no other hard links.
    pub(crate) files: Vec<PathBuf>,
    /// The symlinks a glob or creation rule met, to a file or a directory,
    /// and a symlinked `.sops.yaml`. sopsy works on real files only, so any
    /// of them is a refusal.
    pub(crate) links: Vec<PathBuf>,
    /// Paths that were left alone, and why.
    pub(crate) skipped: Vec<Skipped>,
    /// Why the creation rules could not be followed, when they could not.
    pub(crate) warnings: Vec<String>,
}

impl Discovery {
    /// Refuse, naming each link and its target, when discovery met a symlink.
    pub(crate) fn refuse_links(&self, repo: &Path) -> Result<()> {
        refuse_links(repo, &self.links)
    }
}

/// Expand `globs` under `repo` into the managed encrypted files, reporting
/// what was refused or left alone on the way.
///
/// A membership change hands every selected path to `sops updatekeys`, which
/// rewrites the file it is given. A planted link (symbolic or hard) or a `..`
/// glob could otherwise point that rewrite at ciphertext outside the repository
/// and grant the new recipient a stanza there (#39). So no symlink is ever
/// crossed (#95): each one met is reported in [`Discovery::links`].
///
/// The check and the later `sops` run are separate steps; [`verify_before_rewrite`]
/// repeats the check immediately before each file is rewritten.
///
/// [`verify_before_rewrite`]: super::verify_before_rewrite
pub(crate) fn discover_encrypted_files(repo: &Path, globs: &[String]) -> Discovery {
    discover(repo, globs, None)
}

/// How much work a survey does before it gives up on a file or on git.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// The size of the largest file to look at, in bytes.
    pub(crate) file_size: u64,
    /// How long git may take to list the files.
    pub(crate) git_time: Duration,
}

/// [`discover_encrypted_files`] for a command that changes nothing and may look
/// at a project the user is not in: a broken one must not hang it. What the
/// `limits` leave out is reported like everything else discovery leaves alone.
pub(crate) fn survey_encrypted_files(repo: &Path, globs: &[String], limits: Limits) -> Discovery {
    discover(repo, globs, Some(limits))
}

fn discover(repo: &Path, globs: &[String], limits: Option<Limits>) -> Discovery {
    let mut skipped = Vec::new();
    let mut links = Vec::new();
    let mut candidates = Vec::new();
    for pattern in globs {
        if encrypted_glob_problem(pattern).is_some() {
            continue;
        }
        candidates.extend(expand_glob_into(repo, pattern, &mut links));
    }
    let mut warnings = Vec::new();
    match rule_covered_paths(repo, limits.map(|limits| limits.git_time)) {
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
                candidates.extend(walk_literal(repo, rel, &mut links, &mut skipped));
            }
        }
        Err(RuleTrouble::Link(sops_yaml)) => links.push(sops_yaml),
        Err(RuleTrouble::Unfollowable(reason)) => warnings.push(format!(
            "{reason}; re-keying only the files `encrypted_globs` select, \
             so nested files may be missed"
        )),
    }
    let mut files = BTreeSet::new();
    for candidate in candidates {
        if let Some(file) = admit(
            candidate,
            limits.map(|limits| limits.file_size),
            &mut skipped,
        ) {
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
    skipped.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.dedup();
    links.sort();
    links.dedup();
    Discovery {
        files: files.into_iter().collect(),
        links,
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
    #[serial_test::serial]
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
        let discovery = discover_encrypted_files(repo, &[]);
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
        let found = collect_encrypted_files(repo, &globs).unwrap();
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
