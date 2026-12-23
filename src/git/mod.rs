//! Git helpers used by `init`, `doctor`, and `check`.
//!
//! sopsy needs to know whether it is inside a repository, which files are
//! tracked (so `check` can ensure no plaintext secrets are committed), and
//! whether sensitive paths are ignored. These helpers shell out to `git`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::shell_words;
use crate::ui::{Ui, printable};

/// The name of the external binary this module drives.
pub const GIT_BIN: &str = "git";

/// Environment variable that overrides the `git` binary, so tests can inject
/// a fake.
pub const GIT_BIN_ENV: &str = "SOPSY_GIT_BIN";

/// What git prints (in the C locale) when a directory is outside any
/// repository.
const NOT_A_REPOSITORY: &str = "not a git repository";

fn bin() -> OsString {
    std::env::var_os(GIT_BIN_ENV).unwrap_or_else(|| OsString::from(GIT_BIN))
}

/// A `git -C <dir> <args...>` command, not yet run.
fn command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(bin());
    command.arg("-C").arg(dir).args(args);
    command
}

/// Run `git -C <dir> <args...>` and return the captured [`std::process::Output`].
///
/// I/O failures (e.g. `git` missing) are mapped to [`Error::Io`]; the exit
/// status is left for the caller to interpret since several git subcommands
/// communicate meaning through non-zero exit codes.
fn git(dir: &Path, args: &[&str]) -> Result<std::process::Output> {
    Ok(command(dir, args).output()?)
}

/// Locate the root of the git repository containing `start`.
///
/// Runs `git -C <start> rev-parse --show-toplevel`, returning
/// [`Error::NotAGitRepo`] only when git says `start` is not inside a
/// repository. Any other failure (an unreadable or untrusted repository, a
/// broken `.git`) is [`Error::ProcessFailed`] with git's message, so a caller
/// that skips work outside a repository does not skip it inside a broken one.
pub fn repo_root(start: &Path) -> Result<PathBuf> {
    // The C locale keeps git's "not a git repository" message in English.
    let output = command(start, &["rev-parse", "--show-toplevel"])
        .env("LC_ALL", "C")
        .output()?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if message.contains(NOT_A_REPOSITORY) {
            return Err(Error::NotAGitRepo);
        }
        return Err(Error::ProcessFailed {
            tool: GIT_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message,
        });
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        return Err(Error::NotAGitRepo);
    }
    Ok(PathBuf::from(path))
}

/// List files tracked by git under `repo`.
///
/// Runs `git -C <repo> ls-files -z`, returning one [`PathBuf`] per tracked
/// path (relative to `repo`). NUL separation keeps git from C-quoting a
/// non-ASCII or unusual name, which would hide it from `check`.
pub fn tracked_files(repo: &Path) -> Result<Vec<PathBuf>> {
    let output = git(repo, &["ls-files", "-z"])?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: GIT_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(nul_separated_paths(&output.stdout))
}

/// List the files git would consider part of the repository: tracked files plus
/// untracked ones that no ignore rule excludes, relative to `repo`.
///
/// Runs `git -C <repo> ls-files --cached --others --exclude-standard -z`. NUL
/// separation keeps unusual names (spaces, newlines) intact, and on Unix the
/// raw bytes become the path, so a non-UTF-8 name survives too.
/// A tracked file deleted from the working tree is still listed.
pub fn candidate_files(repo: &Path) -> Result<Vec<PathBuf>> {
    listed_files(git(repo, &LIST_CANDIDATES)?)
}

/// [`candidate_files`] of a repository the user may not be in. git waits for
/// ever when its `.gitignore` is a pipe, so it is stopped after `limit`, and it
/// starts no file system monitor.
pub(crate) fn candidate_files_within(repo: &Path, limit: Duration) -> Result<Vec<PathBuf>> {
    let mut arguments = vec!["-c", "core.fsmonitor=false"];
    arguments.extend(LIST_CANDIDATES);
    listed_files(crate::time_limit::output(
        &mut command(repo, &arguments),
        limit,
    )?)
}

const LIST_CANDIDATES: [&str; 5] = [
    "ls-files",
    "--cached",
    "--others",
    "--exclude-standard",
    "-z",
];

fn listed_files(output: std::process::Output) -> Result<Vec<PathBuf>> {
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: GIT_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    let mut files = nul_separated_paths(&output.stdout);
    files.sort();
    files.dedup();
    Ok(files)
}

/// A path from the raw bytes git printed.
#[cfg(unix)]
pub(crate) fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

/// The paths in git's `-z` output, each kept as the raw bytes git printed, so
/// every helper here returns the same `PathBuf` for one file.
fn nul_separated_paths(stdout: &[u8]) -> Vec<PathBuf> {
    stdout
        .split(|&byte| byte == 0)
        .filter(|name| !name.is_empty())
        .map(path_from_bytes)
        .collect()
}

/// A path from the raw bytes git printed (lossy off Unix).
#[cfg(not(unix))]
pub(crate) fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

/// Report whether `path` is tracked by git.
///
/// Runs `git -C <repo> ls-files --error-unmatch <path>`: exit 0 means tracked,
/// a non-zero exit means untracked. `path` is interpreted relative to `repo`
/// (absolute paths inside the repo also work). It is matched literally, so a
/// name holding `*` or `?` names that one file, not a pattern.
pub fn is_tracked(repo: &Path, path: &Path) -> Result<bool> {
    let path_str = path.to_string_lossy();
    let output = git(
        repo,
        &[
            "--literal-pathspecs",
            "ls-files",
            "--error-unmatch",
            "--",
            &path_str,
        ],
    )?;
    Ok(output.status.success())
}

/// Report whether `path` is ignored by git (matched by a `.gitignore` rule).
///
/// Runs `git -C <repo> check-ignore <path>`: exit 0 means ignored, exit 1 means
/// not ignored, and any other exit code is surfaced as [`Error::ProcessFailed`].
pub fn is_ignored(repo: &Path, path: &Path) -> Result<bool> {
    let mut path_str = path.to_string_lossy().into_owned();
    // git reads a leading `:` as pathspec magic, and `check-ignore` refuses
    // `--literal-pathspecs`.
    if path_str.starts_with(':') {
        path_str.insert_str(0, "./");
    }
    // `--` keeps a path that starts with `-` from reading as an option.
    let output = git(repo, &["check-ignore", "--quiet", "--", &path_str])?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        other => Err(Error::ProcessFailed {
            tool: GIT_BIN.to_string(),
            code: other.unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        }),
    }
}

/// `git add` the given committable files, skipping any that don't exist, and
/// return the ones actually staged.
///
/// Callers can therefore pass their full *managed* set even when some entries
/// are optional (e.g. an absent `.env.example`): only present paths are staged.
pub fn stage(repo: &Path, files: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let existing: Vec<PathBuf> = files.iter().filter(|path| path.exists()).cloned().collect();
    if existing.is_empty() {
        return Ok(existing);
    }
    // `--` guards against any path that looks like an option, and a name
    // holding `*` or `?` stages that one file, not its neighbours.
    let mut args: Vec<String> = ["--literal-pathspecs", "add", "--"]
        .map(String::from)
        .to_vec();
    args.extend(
        existing
            .iter()
            .map(|path| path.to_string_lossy().into_owned()),
    );
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = git(repo, &refs)?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: GIT_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(existing)
}

/// The branch a feature branch is compared with: the remote's default branch
/// when known, else `main`, else `master` (remote before local). Returns the
/// full ref name, or `None` when no such branch exists, as in a repository
/// with no commits yet.
pub fn base_branch(repo: &Path) -> Option<String> {
    [
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
        "refs/heads/main",
        "refs/remotes/origin/master",
        "refs/heads/master",
    ]
    .into_iter()
    .find(|candidate| {
        let spec = format!("{candidate}^{{commit}}");
        git(repo, &["rev-parse", "--verify", "--quiet", &spec])
            .is_ok_and(|output| output.status.success())
    })
    .map(String::from)
}

/// The files that commits on `HEAD` changed since it diverged from `base`
/// (added, modified or deleted; renames count as both paths), relative to
/// `repo`. Changes made on `base` after the fork are not included.
///
/// Fails when `HEAD` and `base` share no history, so a branch built from
/// scratch cannot dodge the comparison.
pub fn changed_since(repo: &Path, base: &str) -> Result<Vec<PathBuf>> {
    let fork = git(repo, &["merge-base", base, "HEAD"])?;
    if !fork.status.success() {
        return Err(Error::Validation(format!(
            "this branch shares no history with `{base}`, so sopsy cannot tell what it changed"
        )));
    }
    let fork = String::from_utf8_lossy(&fork.stdout).trim().to_string();
    let output = git(
        repo,
        &["diff", "--name-only", "--no-renames", "-z", &fork, "HEAD"],
    )?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: GIT_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(nul_separated_paths(&output.stdout))
}

/// Stage `files` and print copy-pasteable commit + pull-request instructions.
///
/// The entry point for the global `--git` flag: a command that just changed
/// files passes the concrete set it touched plus a commit subject. Only files
/// that exist are staged (see [`stage`]).
pub fn stage_and_advise(
    ui: &Ui,
    repo: &Path,
    files: &[PathBuf],
    commit_subject: &str,
) -> Result<()> {
    let staged = stage(repo, files)?;
    ui.header("Staged for you (--git)");
    if staged.is_empty() {
        ui.warn("no changed files were found to stage");
        return Ok(());
    }
    for path in &staged {
        let path = path.strip_prefix(repo).unwrap_or(path);
        ui.success(
            match pathspec(path).as_deref().and_then(shell_words::argument) {
                Some(argument) => format!("git add {argument}"),
                None => format!("staged {}", printable(path.display())),
            },
        );
    }

    ui.header("Next: commit and open a pull request");
    ui.command(commit_command(commit_subject));
    explain_missing_subject(ui, commit_subject);
    // Never the branch's name: a pull request chooses it, and git reads the `+`
    // of a branch `+main` as a forced push of `main`.
    ui.command("git push -u origin HEAD");
    ui.command("gh pr create --fill   # or open a pull request on your Git host");
    Ok(())
}

/// `path` as git reads it for this one file, in a command to print. git takes
/// `*`, `?`, `[…]`, `\` and a leading `:` for a pattern. `None` when `path` is
/// not UTF-8. It is not quoted for a shell.
pub(crate) fn pathspec(path: &Path) -> Option<String> {
    let path = path.to_str()?;
    let is_pattern = path.starts_with(':') || path.contains(['*', '?', '[', '\\']);
    Some(if is_pattern {
        format!(":(literal){path}")
    } else {
        path.to_string()
    })
}

/// The command that commits with `subject`, to paste. A subject that cannot be
/// shown safely is left out, and [`explain_missing_subject`] says so.
pub(crate) fn commit_command(subject: &str) -> String {
    match shell_words::option_value(subject) {
        Some(subject) => format!("git commit -m {subject}"),
        None => "git commit".into(),
    }
}

/// Say why [`commit_command`] has no message, if it has none.
pub(crate) fn explain_missing_subject(ui: &Ui, subject: &str) {
    if shell_words::option_value(subject).is_none() {
        ui.info(format!(
            "     Write the message yourself: a name in it {}.",
            shell_words::NOT_SHOWN
        ));
    }
}

/// Ensure `pattern` is present in the repository's `.gitignore`, appending it if
/// missing. Returns `true` if the file was modified, `false` if `pattern` was
/// already present. Idempotent. A symlinked `.gitignore` is refused, not
/// followed, even one swapped in before the write; the file keeps its mode.
pub fn ensure_gitignored(repo: &Path, pattern: &str) -> Result<bool> {
    let gitignore = repo.join(".gitignore");
    crate::fs_guard::require_real_repo_file(&gitignore)?;
    let existing = match std::fs::read_to_string(&gitignore) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(Error::Io(err)),
    };

    let already_present = existing
        .lines()
        .map(str::trim)
        .any(|line| line == pattern.trim());
    if already_present {
        return Ok(false);
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(pattern.trim_end());
    updated.push('\n');
    crate::fs_guard::write_real_repo_file(&gitignore, updated)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The public `stage` / `stage_and_advise` are exercised
    // against a real repo in `tests/git.rs`; here we cover only the private
    // formatting helpers, which integration tests cannot reach.

    #[test]
    fn only_a_path_git_would_read_as_a_pattern_is_marked() {
        for path in ["config/app.yaml.encrypted", "a b", "-rf", "a:b", "$(x)"] {
            assert_eq!(pathspec(Path::new(path)).unwrap(), path);
        }
        for path in ["*", "a?", "[ab]", r"a\b", ":a", ":!a"] {
            assert_eq!(
                pathspec(Path::new(path)).unwrap(),
                format!(":(literal){path}")
            );
        }
    }

    /// Issue #100: `.gitignore` is committed, so editing it keeps its mode.
    #[cfg(unix)]
    #[test]
    fn ensure_gitignored_keeps_the_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = assert_fs::TempDir::new().unwrap();
        let gitignore = dir.path().join(".gitignore");
        std::fs::write(&gitignore, ".env\n").unwrap();
        std::fs::set_permissions(&gitignore, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ensure_gitignored(dir.path(), "*.bak").unwrap());
        let mode = std::fs::metadata(&gitignore).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        assert_eq!(
            std::fs::read_to_string(&gitignore).unwrap(),
            ".env\n*.bak\n"
        );
    }

    /// Review of #102: `.gitignore` is opened without following a link
    /// swapped in after `ensure_gitignored`'s own check.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn ensure_gitignored_refuses_a_link_swapped_in_before_the_open() {
        use crate::fs_guard::race::swap_in_link;
        let dir = assert_fs::TempDir::new().unwrap();
        let gitignore = dir.path().join(".gitignore");
        std::fs::write(&gitignore, ".env\n").unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "KEEP").unwrap();
        let (result, swapped) = swap_in_link(&gitignore, &victim, || {
            ensure_gitignored(dir.path(), "*.bak")
        });
        assert!(swapped, "the write did not go through fs_guard");
        assert!(matches!(result, Err(Error::Symlink(_))), "{result:?}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");
    }

    /// Issue #95: the `.gitignore` sopsy edits must be a real file.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn ensure_gitignored_refuses_a_symlinked_gitignore() {
        let dir = assert_fs::TempDir::new().unwrap();
        std::fs::write(dir.path().join("shared-ignore"), ".env\n").unwrap();
        std::os::unix::fs::symlink("shared-ignore", dir.path().join(".gitignore")).unwrap();
        let err = ensure_gitignored(dir.path(), "*.bak").unwrap_err();
        assert!(err.to_string().contains("is a symlink to"), "{err}");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("shared-ignore")).unwrap(),
            ".env\n"
        );
    }
}
