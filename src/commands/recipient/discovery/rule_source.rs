//! The rule source: the `*.encrypted` files git lists that a `.sops.yaml`
//! creation rule covers, found at any depth, and walked without crossing a
//! symlink.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{SkipReason, Skipped};
use crate::error::Error;
use crate::sops::{CreationRules, SOPS_CONFIG_FILE};

/// Why the creation rules gave no paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RuleTrouble {
    /// `.sops.yaml` is a symlink, which sopsy refuses rather than reads: a
    /// refusal, never a warning to accept with `-y`. Holds its path.
    Link(PathBuf),
    /// The rules cannot be followed, and why: a warning.
    Unfollowable(String),
}

/// The repository-relative `*.encrypted` paths git lists that a `.sops.yaml`
/// creation rule covers. Empty without a `.sops.yaml`; [`RuleTrouble::Link`]
/// when it is a symlink; [`RuleTrouble::Unfollowable`], explaining why, when
/// it is unreadable, has no rule, uses a regex sopsy cannot read, or git
/// cannot list the files, within `git_time` if there is one.
pub(super) fn rule_covered_paths(
    repo: &Path,
    git_time: Option<Duration>,
) -> Result<Vec<PathBuf>, RuleTrouble> {
    let rules = match CreationRules::load(repo) {
        Ok(Some(rules)) => rules,
        Ok(None) => return Ok(Vec::new()),
        Err(Error::Symlink(_) | Error::Symlinks(_)) => {
            return Err(RuleTrouble::Link(repo.join(SOPS_CONFIG_FILE)));
        }
        Err(err) => {
            return Err(RuleTrouble::Unfollowable(format!(
                "cannot follow the .sops.yaml creation rules ({err})"
            )));
        }
    };
    if let Some(problem) = rules.unfollowable() {
        return Err(RuleTrouble::Unfollowable(problem));
    }
    let listed = match git_time {
        Some(limit) => crate::git::candidate_files_within(repo, limit),
        None => crate::git::candidate_files(repo),
    }
    .map_err(|err| {
        RuleTrouble::Unfollowable(format!(
            "cannot list the repository's files with git ({err})"
        ))
    })?;
    Ok(rules.covered_artifacts(listed))
}

/// Walk the repository-relative path `rel` one segment at a time, like a glob
/// made only of literal segments. A segment that is a symlink is never
/// crossed: it is recorded in `links`. `None` when a segment is missing, a
/// link, or unreadable (recorded in `skipped`), or when `rel` is not a plain
/// relative path.
pub(super) fn walk_literal(
    repo: &Path,
    rel: &Path,
    links: &mut Vec<PathBuf>,
    skipped: &mut Vec<Skipped>,
) -> Option<PathBuf> {
    let mut current = repo.to_path_buf();
    for component in rel.components() {
        let std::path::Component::Normal(segment) = component else {
            return None;
        };
        let path = current.join(segment);
        // `ls-files --cached` lists deleted files, so a missing path is
        // expected; any other error is reported rather than dropped.
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                links.push(path);
                return None;
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => {
                skipped.push(Skipped {
                    path,
                    reason: SkipReason::Unreadable,
                });
                return None;
            }
        }
        current = path;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use crate::commands::recipient::discovery::discover_encrypted_files;
    use crate::commands::recipient::discovery::test_support::{
        found, git, globs, links, repo_and_outside, track, write_ciphertext, write_rules,
    };
    use assert_fs::TempDir;

    /// Issue #40: discovery follows the `.sops.yaml` creation rules, so a
    /// nested file the rule covers is selected even though no single-level
    /// glob reaches it. A gitignored one is not.
    #[test]
    #[serial_test::serial]
    fn a_nested_file_a_creation_rule_covers_is_selected() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        write_rules(repo, &[r"\.encrypted$"]);
        write_ciphertext(repo, ".env.encrypted");
        write_ciphertext(repo, "secrets/prod.env.encrypted");
        write_ciphertext(repo, "deep/er/still.yaml.encrypted");
        write_ciphertext(repo, "ignored/skip.env.encrypted");
        write_ciphertext(repo, "secrets/uncovered.txt");
        std::fs::write(repo.join(".gitignore"), "ignored/\n").unwrap();
        track(repo, &["secrets/prod.env.encrypted"]);

        assert_eq!(
            found(repo, &["*.encrypted", ".env.encrypted"]),
            vec![
                repo.join(".env.encrypted"),
                repo.join("deep/er/still.yaml.encrypted"),
                repo.join("secrets/prod.env.encrypted"),
            ]
        );
    }

    /// Review of #40: a broad rule selects only `*.encrypted` names, never a
    /// README or fixture that merely contains `ENC[`.
    #[test]
    #[serial_test::serial]
    fn a_broad_rule_selects_only_encrypted_names() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        write_rules(repo, &[".*"]);
        write_ciphertext(repo, "docs/notes.md");
        write_ciphertext(repo, "test/fixture.yaml");
        write_ciphertext(repo, "secrets/prod.env.encrypted");
        assert_eq!(
            found(repo, &[]),
            vec![repo.join("secrets/prod.env.encrypted")]
        );
    }

    /// A rule regex sopsy cannot read makes the rules unfollowable; discovery
    /// says so instead of missing nested files silently.
    #[test]
    #[serial_test::serial]
    fn rules_sopsy_cannot_read_draw_a_warning() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        std::fs::write(
            repo.join(".sops.yaml"),
            "creation_rules:\n  - path_regex: '(a|b)\\.encrypted$'\n    age: age1test\n",
        )
        .unwrap();
        let discovery = discover_encrypted_files(repo, &[]);
        assert!(
            discovery.warnings.iter().any(|w| w.contains("(a|b)")),
            "{:?}",
            discovery.warnings
        );
    }

    /// Review of #40: a tracked, rule-covered file missing from the working
    /// tree (sparse checkout, or deleted) cannot be re-keyed; discovery warns,
    /// which `RequireYes` turns into a refusal.
    #[test]
    #[serial_test::serial]
    fn a_tracked_file_missing_from_the_tree_draws_a_warning() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        std::fs::write(
            repo.join(".sops.yaml"),
            "creation_rules:\n  - path_regex: '\\.encrypted$'\n    age: age1test\n",
        )
        .unwrap();
        std::fs::create_dir_all(repo.join("a")).unwrap();
        std::fs::write(repo.join("a/gone.env.encrypted"), "X=ENC[v]\n").unwrap();
        git(repo, &["add", "a/gone.env.encrypted"]);
        std::fs::remove_file(repo.join("a/gone.env.encrypted")).unwrap();
        let discovery = discover_encrypted_files(repo, &[]);
        assert!(
            discovery
                .warnings
                .iter()
                .any(|w| w.contains("a/gone.env.encrypted")),
            "{:?}",
            discovery.warnings
        );
    }

    /// Review of #40: a rule without a `path_regex` covers every file, as in
    /// sops, so discovery follows it to nested files.
    #[test]
    #[serial_test::serial]
    fn a_catch_all_rule_reaches_nested_files() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        std::fs::write(
            repo.join(".sops.yaml"),
            "creation_rules:\n  - age: age1test\n",
        )
        .unwrap();
        std::fs::create_dir_all(repo.join("a/b")).unwrap();
        std::fs::write(repo.join("a/b/c.env.encrypted"), "X=ENC[v]\n").unwrap();
        let discovery = discover_encrypted_files(repo, &[]);
        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.files, vec![repo.join("a/b/c.env.encrypted")]);
    }

    /// Issues #40 and #95: a nested symlink reached through the creation
    /// rules is refused, like one reached through a glob.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_nested_symlink_reached_through_the_rules_is_refused() {
        let (_dir, repo, outside) = repo_and_outside();
        git(&repo, &["init", "-q"]);
        write_rules(&repo, &[r"\.encrypted$"]);
        write_ciphertext(&outside, "victim.env.encrypted");
        std::fs::create_dir(repo.join("secrets")).unwrap();
        let link = repo.join("secrets/planted.env.encrypted");
        std::os::unix::fs::symlink(outside.join("victim.env.encrypted"), &link).unwrap();

        let patterns = ["*.encrypted"];
        assert!(found(&repo, &patterns).is_empty());
        assert_eq!(links(&repo, &patterns), vec![link]);
    }

    /// Issue #40: without git the rules cannot be followed; discovery keeps
    /// the glob matches and says why it may have missed nested files.
    #[test]
    #[serial_test::serial]
    fn without_git_discovery_falls_back_to_the_globs_and_warns() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        write_rules(repo, &[r"\.encrypted$"]);
        write_ciphertext(repo, ".env.encrypted");
        write_ciphertext(repo, "secrets/prod.env.encrypted");
        // An invalid gitfile makes git fail here even when TMPDIR sits inside
        // another checkout.
        std::fs::write(repo.join(".git"), "not a gitfile\n").unwrap();

        let discovery = discover_encrypted_files(repo, &globs(&["*.encrypted"]));
        assert_eq!(discovery.files, vec![repo.join(".env.encrypted")]);
        assert_eq!(discovery.warnings.len(), 1, "{:?}", discovery.warnings);
        assert!(
            discovery.warnings[0].contains("git"),
            "{:?}",
            discovery.warnings
        );
    }

    /// `.sops.yaml` itself is never selected, even by a catch-all rule, and a
    /// repository without `.sops.yaml` raises no warning.
    #[test]
    #[serial_test::serial]
    fn the_rules_never_select_sops_yaml_and_need_a_sops_yaml() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        write_ciphertext(repo, "nested/a.env.encrypted");
        let discovery = discover_encrypted_files(repo, &[]);
        assert!(discovery.files.is_empty());
        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);

        std::fs::write(
            repo.join(".sops.yaml"),
            "creation_rules:\n  - path_regex: '.*'\n    age: age1test # ENC[\n",
        )
        .unwrap();
        assert_eq!(found(repo, &[]), vec![repo.join("nested/a.env.encrypted")]);
    }
}
