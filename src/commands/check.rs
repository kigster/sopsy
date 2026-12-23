//! `sopsy check` — CI gate verifying encrypted-secrets hygiene.
//!
//! Runs a fixed set of invariants over the current repository, printing a
//! colorful pass/fail checklist, and exits non-zero (via [`Error::Validation`])
//! if any invariant fails. Intended for pre-commit hooks and CI. It never needs
//! decryption keys: encrypted files are validated by their on-disk sops
//! metadata, not by decrypting them.
//!
//! Invariants:
//! 1. `.env` is **not** tracked by git.
//! 2. `.env` **is** gitignored.
//! 3. `.sops.yaml` exists and parses with at least one `creation_rules` entry.
//! 4. Every encrypted file (matching `.sopsy.yml` `encrypted_globs`, or any
//!    `*.encrypted` file git lists) matches at least one `.sops.yaml`
//!    creation-rule `path_regex`.
//! 5. No plaintext secrets are tracked (`.env`/`.env.*` that isn't
//!    `.env.example`/`*.encrypted`, or any `*.key`/`*.pem`/`*.private`).
//! 6. Every encrypted file carries sops metadata (`sops` section + `ENC[`).
//! 7. A break-glass recipient exists in `.sopsy.yml`.
//! 8. No plaintext backup `encrypt`/`decrypt` made
//!    (`FILE.YYYY-MM-DD.HHMMSS[-N].bak`) is tracked by git.
//! 9. No encrypted file is a symlink: sopsy works on real files only (#95).
//!
//! It also warns, without failing, when a project in real use has encrypted
//! files that only one key opens.
//!
//! A symlinked `.sopsy.yml` or `.sops.yaml` is refused outright.

use std::path::{Path, PathBuf};

use crate::access::{EncryptedFile, Usage, usage_of};
use crate::commands::recipient::discover_encrypted_files;
use crate::commands::secrets::is_backup_name;
use crate::config::Config;
use crate::error::{Error, Result};
use crate::fs_guard::{repo_link, symlink_target};
use crate::git;
use crate::sops::{CreationRules, suffix};
use crate::ui::Ui;

/// Record a simple boolean invariant: print a `✔`/`✗` line and remember the
/// failure key so the caller can fail the process with a useful summary.
fn report(ui: &Ui, ok: bool, pass: &str, fail: &str, key: &str, failures: &mut Vec<String>) {
    if ok {
        ui.success(pass);
    } else {
        ui.failure(fail);
        failures.push(key.to_string());
    }
}

/// Run the CI check command.
///
/// Returns `Ok(())` when every invariant passes, or [`Error::Validation`]
/// (mapped to a non-zero process exit by the binary) when one or more fail.
/// The full checklist is printed regardless of the outcome.
pub fn run(ui: &Ui) -> Result<()> {
    ui.header("sopsy check");

    let cwd = std::env::current_dir()?;
    let repo = git::repo_root(&cwd)?;

    // `.sopsy.yml` is sopsy's own metadata. If it is absent the repository was
    // never initialised with sopsy, so there is nothing for the CI gate to
    // verify — report it and pass rather than failing unrelated repos.
    let config = match Config::load_from_dir(&repo) {
        Ok(cfg) => cfg,
        Err(Error::FileNotFound(_)) => {
            ui.warn("no `.sopsy.yml` found; repository is not sopsy-managed, skipping check");
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    let mut failures: Vec<String> = Vec::new();

    // 1. `.env` must not be tracked by git.
    let env_tracked = git::is_tracked(&repo, Path::new(".env"))?;
    report(
        ui,
        !env_tracked,
        ".env is not tracked by git",
        ".env is tracked by git (plaintext secrets must never be committed)",
        "env-tracked",
        &mut failures,
    );

    // 2. `.env` must be gitignored.
    let env_ignored = git::is_ignored(&repo, Path::new(".env"))?;
    report(
        ui,
        env_ignored,
        ".env is gitignored",
        ".env is not gitignored (add it to .gitignore)",
        "env-not-ignored",
        &mut failures,
    );

    // 3. `.sops.yaml` must exist and parse with at least one creation rule.
    let sops_rules = load_sops_rules(ui, &repo, &mut failures);

    // Gather the set of files sopsy considers encrypted artifacts. We look at
    // BOTH the git-tracked files AND the files present on disk that match the
    // configured `encrypted_globs`. The on-disk pass matters immediately after
    // `sopsy init`: the freshly created `.env.encrypted` is not committed yet,
    // so without it invariants 4 and 6 would pass vacuously ("no encrypted
    // files to verify") even when the real artifact is broken.
    let tracked = git::tracked_files(&repo)?;
    // Symlinks are judged by invariant 9 alone: reading through one would
    // follow it.
    let (linked_files, encrypted_files): (Vec<PathBuf>, Vec<PathBuf>) =
        gather_encrypted_files(&repo, &config, &tracked)?
            .into_iter()
            .partition(|file| symlink_target(&repo.join(file)).is_some());

    // 4. Every encrypted file must match at least one creation-rule path_regex.
    if encrypted_files.is_empty() {
        ui.success("no encrypted files to verify against creation rules");
    } else {
        for file in &encrypted_files {
            let s = file.to_string_lossy();
            let matched = sops_rules.covers(&s);
            report(
                ui,
                matched,
                &format!("encrypted file `{s}` matches a .sops.yaml creation rule"),
                &format!("encrypted file `{s}` matches no .sops.yaml creation rule"),
                "unmatched-rule",
                &mut failures,
            );
        }
    }

    // 5. No plaintext secrets tracked.
    check_plaintext_secrets(ui, &tracked, &mut failures);

    // 6. Every encrypted file must carry sops metadata (no decryption needed).
    if encrypted_files.is_empty() {
        ui.success("no encrypted files to parse");
    } else {
        for file in &encrypted_files {
            let s = file.to_string_lossy();
            let content = std::fs::read_to_string(repo.join(file)).unwrap_or_default();
            let is_sops = content.contains("ENC[") && content.contains("sops");
            report(
                ui,
                is_sops,
                &format!("encrypted file `{s}` contains valid sops metadata"),
                &format!("encrypted file `{s}` is missing sops metadata (not encrypted?)"),
                "unparseable",
                &mut failures,
            );
        }
    }

    // 7. A break-glass recipient must be configured.
    report(
        ui,
        config.break_glass_recipient().is_some(),
        "a break-glass recipient is configured in .sopsy.yml",
        "no break-glass recipient configured in .sopsy.yml",
        "no-break-glass",
        &mut failures,
    );

    warn_about_single_keys(ui, &repo, &encrypted_files);

    // 8. No plaintext backup is tracked.
    check_tracked_backups(ui, &tracked, &mut failures);

    // 9. No encrypted file is a symlink, and nothing re-keying would refuse:
    // the links discovery meets (a symlinked directory a glob crosses, a
    // symlinked `.sops.yaml`) fail here too, so CI agrees with re-keying.
    let mut links: Vec<PathBuf> = linked_files.iter().map(|file| repo.join(file)).collect();
    links.extend(discover_encrypted_files(&repo, &config.encrypted_globs).links);
    links.sort();
    links.dedup();
    check_symlinked_files(ui, &repo, &links, &mut failures);

    if failures.is_empty() {
        ui.banner_success("all checks passed");
        Ok(())
    } else {
        ui.banner_alert(format!("{} check(s) failed", failures.len()));
        Err(Error::Validation(format!(
            "{} check(s) failed: {}",
            failures.len(),
            failures.join(", ")
        )))
    }
}

/// Warn, without failing, when one key alone opens some of the `files` of a
/// project in real use. CI has no keys file, so `check` cannot say whose key it
/// is and whether it would be lost with a machine; `sopsy doctor` can.
fn warn_about_single_keys(ui: &Ui, repo: &Path, files: &[PathBuf]) {
    let files: Vec<EncryptedFile> = files
        .iter()
        .filter_map(|file| EncryptedFile::read(&repo.join(file)))
        .collect();
    let single = files
        .iter()
        .filter(|file| file.key_count() == 1 && !file.has_key_groups)
        .count();
    if single > 0 && usage_of(&files) == Usage::Real {
        ui.warn(format!(
            "only one key opens {single} of {} encrypted file(s): if it is lost, so are they. Add \
             another with `sopsy recipient break-glass`",
            files.len()
        ));
    }
}

/// Collect every file sopsy treats as an encrypted artifact: the union of
/// git-tracked files and on-disk files (anywhere under `repo`, excluding
/// `.git/`) whose repo-relative path matches one of `config.encrypted_globs`,
/// and every `*.encrypted` path git lists, at any depth (#40). The name filter
/// keeps a catch-all rule such as `.*` from turning every file into a
/// "missing sops metadata" failure.
///
/// Tracked and on-disk paths are both repo-relative, so storing them in a
/// [`BTreeSet`] both deduplicates the two sources and yields a deterministic
/// order for the printed checklist.
fn gather_encrypted_files(
    repo: &Path,
    config: &Config,
    tracked: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    use std::collections::BTreeSet;

    let matches_glob = |rel: &Path| {
        let s = rel.to_string_lossy();
        config
            .encrypted_globs
            .iter()
            .any(|glob| glob_is_match(glob, &s))
    };

    let mut found: BTreeSet<PathBuf> = BTreeSet::new();

    // Source 1: committed files matching an encrypted glob.
    for path in tracked {
        if matches_glob(path) {
            found.insert(path.clone());
        }
    }

    // Source 2: on-disk files matching an encrypted glob (skip the `.git`
    // directory; the plaintext secrets we care about are gitignored and never
    // match the encrypted globs anyway).
    let mut stack = vec![repo.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            // `DirEntry::file_type` does not follow a symlink: a linked
            // directory is not entered, and a linked file is kept for
            // invariant 9 to fail.
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                if path.file_name().is_some_and(|n| n == ".git") {
                    continue;
                }
                stack.push(path);
            } else if (file_type.is_file() || file_type.is_symlink())
                && let Ok(rel) = path.strip_prefix(repo)
                && matches_glob(rel)
            {
                found.insert(rel.to_path_buf());
            }
        }
    }

    // Source 3: every `*.encrypted` path git lists, at any depth, covered or
    // not. Invariants 4 and 6 then judge each one, so a nested artifact no
    // rule covers, or one that is plaintext, fails instead of going unseen.
    // Like source 1, a tracked path missing from the working tree is kept.
    // `run` has already listed the tracked files with git, so git works here.
    for rel in git::candidate_files(repo)? {
        if suffix::ends_with_encrypted(&rel) {
            found.insert(rel);
        }
    }

    Ok(found.into_iter().collect())
}

/// Invariant 3: load `.sops.yaml`, print its pass/fail line, and return its
/// creation rules (empty when the file is missing or invalid).
fn load_sops_rules(ui: &Ui, repo: &Path, failures: &mut Vec<String>) -> CreationRules {
    let problem = match CreationRules::load(repo) {
        Ok(Some(rules)) if !rules.is_empty() => {
            ui.success(".sops.yaml is valid and defines creation rules");
            return rules;
        }
        Ok(Some(_)) => ".sops.yaml has no creation_rules".to_string(),
        Ok(None) => ".sops.yaml is missing".to_string(),
        Err(Error::Validation(detail)) => format!(".sops.yaml is not valid YAML ({detail})"),
        Err(err) => format!(".sops.yaml cannot be read: {err}"),
    };
    report(ui, false, "", &problem, "sops.yaml", failures);
    CreationRules::default()
}

/// Invariant 5: flag tracked files that look like plaintext secrets.
fn check_plaintext_secrets(ui: &Ui, tracked: &[PathBuf], failures: &mut Vec<String>) {
    let mut offenders: Vec<String> = Vec::new();
    for file in tracked {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();

        let suspect_env = (name == ".env" || name.starts_with(".env."))
            && name != ".env.example"
            && !name.ends_with(".encrypted");
        // `.private` is the portable identity the break-glass and CI ceremonies
        // write (`<output>.private`); `init` gitignores it for the same reason.
        // Its `.public` half is not sensitive and stays allowed.
        let suspect_key =
            name.ends_with(".key") || name.ends_with(".pem") || name.ends_with(".private");

        if suspect_env || suspect_key {
            offenders.push(file.to_string_lossy().to_string());
        }
    }

    if offenders.is_empty() {
        ui.success("no plaintext secret files are tracked by git");
    } else {
        for offender in &offenders {
            ui.failure(format!(
                "tracked file `{offender}` looks like a plaintext secret"
            ));
        }
        failures.push("plaintext-secret".to_string());
    }
}

/// Invariant 8: flag tracked files named like the plaintext backups
/// `encrypt` and `decrypt` make before replacing a file. They are gitignored
/// when sopsy can manage it, so a tracked one was committed by force or
/// before the rule existed.
fn check_tracked_backups(ui: &Ui, tracked: &[PathBuf], failures: &mut Vec<String>) {
    let backups: Vec<&PathBuf> = tracked
        .iter()
        .filter(|file| {
            file.file_name()
                .is_some_and(|name| is_backup_name(&name.to_string_lossy()))
        })
        .collect();

    if backups.is_empty() {
        ui.success("no plaintext backups are tracked by git");
        return;
    }
    for backup in backups {
        let shown = backup.to_string_lossy();
        ui.failure(format!(
            "tracked file `{shown}` is a plaintext backup; untrack it with \
             `git rm --cached -- {}` (its contents stay in git history)",
            shell_quoted(&shown)
        ));
    }
    failures.push("tracked-backup".to_string());
}

/// Invariant 9: fail every link in `links` (absolute paths): an encrypted
/// file that is a symlink, and every link discovery met, so `check` fails
/// exactly what the re-keying commands refuse. Each line names the link and
/// its target in `fs_guard`'s words.
fn check_symlinked_files(ui: &Ui, repo: &Path, links: &[PathBuf], failures: &mut Vec<String>) {
    let refused: Vec<_> = links
        .iter()
        .filter_map(|link| repo_link(repo, link))
        .collect();
    if refused.is_empty() {
        ui.success("no encrypted file is a symlink");
        return;
    }
    // Worded by `fs_guard`, exactly as re-keying words the refusal.
    for link in refused {
        ui.failure(link.to_string());
    }
    failures.push("symlinked-encrypted".to_string());
}

/// `text` as one shell word: bare when it holds only characters the shell
/// leaves alone, otherwise single-quoted.
fn shell_quoted(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/+:@%,=".contains(c));
    if plain {
        text.to_string()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// Match `text` against an anchored shell-style `glob`.
///
/// Supports `*` (any run of non-`/` characters) and `?` (a single non-`/`
/// character); all other characters match literally. The whole `text` must be
/// consumed. This is deliberately tiny — enough for `.sopsy.yml` encrypted
/// globs like `*.encrypted` or `config/*.yaml.encrypted` without pulling in a
/// glob dependency.
fn glob_is_match(glob: &str, text: &str) -> bool {
    let pat: Vec<char> = glob.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    glob_match(&pat, &txt)
}

fn glob_match(pat: &[char], txt: &[char]) -> bool {
    match pat.first() {
        None => txt.is_empty(),
        Some('*') => {
            if glob_match(&pat[1..], txt) {
                return true;
            }
            match txt.first() {
                Some(&c) if c != '/' => glob_match(pat, &txt[1..]),
                _ => false,
            }
        }
        Some('?') => match txt.first() {
            Some(&c) if c != '/' => glob_match(&pat[1..], &txt[1..]),
            _ => false,
        },
        Some(&c) => match txt.first() {
            Some(&t) if t == c => glob_match(&pat[1..], &txt[1..]),
            _ => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoted_leaves_plain_paths_bare_and_quotes_the_rest() {
        assert_eq!(
            shell_quoted("config/app.yaml.2026-11-03.235007-1.bak"),
            "config/app.yaml.2026-11-03.235007-1.bak"
        );
        assert_eq!(shell_quoted("my app.bak"), "'my app.bak'");
        assert_eq!(shell_quoted("it's.bak"), "'it'\\''s.bak'");
    }

    #[test]
    fn glob_matches_basenames_and_paths() {
        assert!(glob_is_match("*.encrypted", ".env.encrypted"));
        assert!(glob_is_match(".env.encrypted", ".env.encrypted"));
        assert!(glob_is_match(
            "config/*.yaml.encrypted",
            "config/db.yaml.encrypted"
        ));
        assert!(!glob_is_match("*.encrypted", "config/db.encrypted"));
        assert!(!glob_is_match("*.encrypted", ".env"));
    }

    #[test]
    fn glob_question_mark_matches_single_non_slash() {
        // `?` matches exactly one non-`/` character.
        assert!(glob_is_match("a?c", "abc"));
        assert!(!glob_is_match("a?c", "ac")); // too short
        assert!(!glob_is_match("a?c", "a/c")); // `?` never crosses `/`
        assert!(!glob_is_match("a?c", "abbc")); // too long
    }

    #[test]
    #[serial_test::serial]
    fn gather_unions_tracked_and_on_disk_files() {
        let dir = assert_fs::TempDir::new().unwrap();
        let repo = dir.path();

        // A tracked, on-disk artifact (present in both sources → deduped).
        std::fs::write(repo.join(".env.encrypted"), "x: ENC[v]\n").unwrap();
        // A nested, *untracked* artifact only on disk.
        std::fs::create_dir(repo.join("config")).unwrap();
        std::fs::write(repo.join("config/db.yaml.encrypted"), "y: ENC[v]\n").unwrap();
        // A non-matching file is ignored.
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        // `.git/` is skipped even if it contains a matching name.
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::write(repo.join(".git/HEAD.encrypted"), "z: ENC[v]\n").unwrap();

        let mut config = Config::default();
        config
            .encrypted_globs
            .push("config/*.yaml.encrypted".into());
        let tracked = vec![PathBuf::from(".env.encrypted")];
        let found = gather_encrypted_files(repo, &config, &tracked).unwrap();

        assert_eq!(
            found,
            vec![
                PathBuf::from(".env.encrypted"),
                PathBuf::from("config/db.yaml.encrypted"),
            ],
            "expected the deduped union of tracked + on-disk artifacts, .git skipped"
        );
    }

    /// #40: check also examines every nested `*.encrypted` path git lists,
    /// covered or not, but nothing else, so a catch-all rule does not flag
    /// every file.
    #[test]
    #[serial_test::serial]
    fn gather_adds_every_nested_encrypted_path_git_lists() {
        let dir = assert_fs::TempDir::new().unwrap();
        let repo = dir.path();
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::create_dir_all(repo.join("secrets/deep")).unwrap();
        std::fs::create_dir_all(repo.join("staging")).unwrap();
        std::fs::write(repo.join("secrets/deep/prod.env.encrypted"), "plaintext\n").unwrap();
        std::fs::write(repo.join("staging/creds.env.encrypted"), "plaintext\n").unwrap();
        std::fs::write(repo.join("secrets/README.md"), "hello\n").unwrap();

        let found = gather_encrypted_files(repo, &Config::default(), &[]).unwrap();
        assert_eq!(
            found,
            vec![
                PathBuf::from("secrets/deep/prod.env.encrypted"),
                PathBuf::from("staging/creds.env.encrypted"),
            ]
        );
    }
}
