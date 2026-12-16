//! Fixtures shared by the discovery tests: temporary repositories, git, and
//! shorthands for running discovery.

use std::path::{Path, PathBuf};

use assert_fs::TempDir;

use super::{SkipReason, collect_encrypted_files, discover_encrypted_files};

/// A repository under a fresh temporary directory, with an `outside/`
/// sibling, both created. Returns `(tempdir, repo, outside)`.
pub(super) fn repo_and_outside() -> (TempDir, PathBuf, PathBuf) {
    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    (dir, repo, outside)
}

/// Run `git <args>` in `repo`, panicking on failure.
pub(super) fn git(repo: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

/// `git init` `repo` and track `paths` (relative to it).
pub(super) fn track(repo: &Path, paths: &[&str]) {
    git(repo, &["init", "-q"]);
    let mut args = vec!["add", "--"];
    args.extend_from_slice(paths);
    git(repo, &args);
}

pub(super) fn globs(patterns: &[&str]) -> Vec<String> {
    patterns.iter().map(|p| p.to_string()).collect()
}

/// The paths and reasons discovery left alone.
pub(super) fn skips(repo: &Path, patterns: &[&str]) -> Vec<(PathBuf, SkipReason)> {
    discover_encrypted_files(repo, &globs(patterns))
        .skipped
        .into_iter()
        .map(|skip| (skip.path, skip.reason))
        .collect()
}

pub(super) fn found(repo: &Path, patterns: &[&str]) -> Vec<PathBuf> {
    collect_encrypted_files(repo, &globs(patterns)).unwrap()
}

/// The symlinks discovery met, and refuses.
pub(super) fn links(repo: &Path, patterns: &[&str]) -> Vec<PathBuf> {
    discover_encrypted_files(repo, &globs(patterns)).links
}

/// Write `.sops.yaml` with one creation rule per `path_regex`.
pub(super) fn write_rules(repo: &Path, regexes: &[&str]) {
    let mut yaml = String::from("creation_rules:\n");
    for regex in regexes {
        yaml.push_str(&format!("  - path_regex: '{regex}'\n    age: age1test\n"));
    }
    std::fs::write(repo.join(".sops.yaml"), yaml).unwrap();
}

/// Write sops-looking ciphertext to `repo/rel`, creating its directory.
pub(super) fn write_ciphertext(repo: &Path, rel: &str) {
    let path = repo.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "K=ENC[x]\n").unwrap();
}
