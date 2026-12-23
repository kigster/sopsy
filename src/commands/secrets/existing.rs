//! What to do when the file `encrypt`/`decrypt` is about to write exists.
//!
//! | Situation | Encrypt | Decrypt |
//! | --- | --- | --- |
//! | target absent | write | write |
//! | `--overwrite` or `--yes` / `SOPSY_ASSUME_YES` | back up unless ciphertext, replace | back up, replace |
//! | interactive, answered Yes | replace | replace |
//! | interactive, answered No | leave it, write nothing | back up, replace |
//! | not interactive, no flag | error | error |
//!
//! A backup is for plaintext; a ciphertext backup is clutter (decision D2).
//! An `encrypt` target is replaced without one only when `sops filestatus`
//! confirms it is ciphertext ([`sops::probe_ciphertext`]). A regular file it
//! does not confirm may be someone's only plaintext copy, so it is backed up
//! before an unprompted replace, and when sops cannot tell, sopsy says why.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::plaintext;
use super::target::Direction;
use crate::error::{Error, Result};
use crate::git;
use crate::sops::{self, Ciphertext, FileType};
use crate::ui::Ui;

/// The suffix every plaintext backup ends in.
const BACKUP_SUFFIX: &str = ".bak";

/// The `.gitignore` rule that keeps every plaintext backup out of git. `init`
/// writes it, and a backup made in a repository without it adds it.
pub(crate) const BACKUP_GITIGNORE_PATTERN: &str = "*.bak";

/// How to treat the target before writing to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Disposition {
    /// Write it; nothing is there, or it may be replaced as is.
    Write,
    /// Copy the current file to a timestamped backup, then write.
    BackupThenWrite,
    /// Leave the target alone and write nothing.
    Skip,
}

/// Decide what to do with `target`, asking the user when the rules say so.
pub(super) fn decide(
    ui: &Ui,
    direction: Direction,
    target: &Path,
    overwrite: bool,
) -> Result<Disposition> {
    if !target.exists() {
        return Ok(Disposition::Write);
    }
    if overwrite || ui.consents_to_overwrite() {
        return Ok(if may_hold_plaintext(ui, direction, target) {
            Disposition::BackupThenWrite
        } else {
            Disposition::Write
        });
    }
    refuse_without_consent(ui, target, overwrite)?;
    let prompt = format!("{} exists. Overwrite?", target.display());
    let backs_up = direction == Direction::Decrypt;
    Ok(
        match (ui.confirm(&prompt, "--overwrite", false)?, backs_up) {
            (true, _) => Disposition::Write,
            (false, true) => Disposition::BackupThenWrite,
            (false, false) => Disposition::Skip,
        },
    )
}

/// Whether replacing `target` without being asked could lose plaintext: always
/// for `decrypt`; for `encrypt`, a regular file unless `sops filestatus`
/// confirms it is ciphertext. A pipe or directory is written as before.
fn may_hold_plaintext(ui: &Ui, direction: Direction, target: &Path) -> bool {
    if direction == Direction::Decrypt {
        return true;
    }
    if !std::fs::metadata(target).is_ok_and(|m| m.is_file()) {
        return false;
    }
    match sops::probe_ciphertext(target, FileType::from_path(target)) {
        Ciphertext::Confirmed => false,
        Ciphertext::Absent => true,
        Ciphertext::Unknown(why) => {
            ui.info(format!(
                "cannot tell whether {} is SOPS ciphertext ({why}); backing it up",
                target.display()
            ));
            true
        }
    }
}

/// Fail when `target` exists and nothing can consent to replacing it: no
/// `--overwrite`, no `--yes` / `SOPSY_ASSUME_YES`, and no terminal to ask.
///
/// `decrypt` calls this before it touches a YubiKey or runs sops, so a doomed
/// run fails at once instead of after the decrypt.
pub(super) fn refuse_without_consent(ui: &Ui, target: &Path, overwrite: bool) -> Result<()> {
    if target.exists() && !overwrite && !ui.consents_to_overwrite() && !ui.is_interactive() {
        return Err(Error::Validation(format!(
            "`{}` exists; pass `--overwrite` to replace it",
            target.display()
        )));
    }
    Ok(())
}

/// Refuse to back up `target` when the `.gitignore` of the repository holding
/// it is a symlink: [`ignore_backup`] may have to edit it, and sopsy works on
/// real files only. Runs before the backup or any write, so a refusal leaves
/// everything as it was. Outside a git repository there is nothing to check;
/// when git itself fails, [`ignore_backup`] reports that after the backup.
pub(super) fn refuse_linked_gitignore(target: &Path) -> Result<()> {
    match git::repo_root(parent_dir(target)) {
        Ok(root) => crate::fs_guard::require_real_repo_file(&root.join(".gitignore")),
        Err(_) => Ok(()),
    }
}

/// Make sure git ignores `backup`, which holds plaintext.
///
/// A repository set up before `init` wrote [`BACKUP_GITIGNORE_PATTERN`] does
/// not ignore backups, so the rule is added to its `.gitignore` the first time
/// one is made there. Outside a git repository there is nothing to do.
///
/// A symlinked `.gitignore` is an error ([`refuse_linked_gitignore`] has
/// normally refused it already). Any other failure leaves the backup possibly
/// committable, so it is a warning naming the backup rather than a silent
/// skip. The backup already exists, so the write it guards still goes ahead.
pub(super) fn ignore_backup(ui: &Ui, backup: &Path) -> Result<()> {
    match add_backup_rule(backup) {
        Ok(true) => ui.info(format!(
            "added `{BACKUP_GITIGNORE_PATTERN}` to .gitignore so plaintext backups stay out of git"
        )),
        Ok(false) | Err(Error::NotAGitRepo) => {}
        Err(err @ (Error::Symlink(_) | Error::Symlinks(_))) => return Err(err),
        Err(err) => ui.warn(format!(
            "{} holds plaintext and is NOT ignored by git ({err}); add `{BACKUP_GITIGNORE_PATTERN}` \
             to .gitignore before committing",
            backup.display()
        )),
    }
    Ok(())
}

/// Add [`BACKUP_GITIGNORE_PATTERN`] to the `.gitignore` of the repository
/// holding `backup` unless git already ignores it; `true` when it was added.
fn add_backup_rule(backup: &Path) -> Result<bool> {
    let root = git::repo_root(parent_dir(backup))?;
    // Canonical, so the path agrees with the root git reports (macOS `/var`
    // is a symlink to `/private/var`).
    let backup = std::fs::canonicalize(backup)?;
    if git::is_ignored(&root, &backup)? {
        return Ok(false);
    }
    git::ensure_gitignored(&root, BACKUP_GITIGNORE_PATTERN)
}

/// The directory holding `path`; `.` for a bare file name.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Copy `target` to its timestamped backup and return the backup's path.
///
/// The backup holds plaintext, so it is created mode 0600 whatever the old
/// file's mode. It never replaces anything: when a name is taken (two runs in
/// one second, or a planted symlink), the next free `-1`, `-2`, … name is used.
pub(super) fn back_up(target: &Path, now: SystemTime) -> Result<PathBuf> {
    let mut source = std::fs::File::open(target)?;
    for n in 0..MAX_SAME_SECOND_BACKUPS {
        let candidate = backup_path(target, now, n);
        match plaintext::create_new(&candidate) {
            Ok(mut backup) => {
                let copied =
                    std::io::copy(&mut source, &mut backup).and_then(|_| backup.sync_all());
                if let Err(err) = copied {
                    // The candidate was created just now; a partial copy is no backup.
                    let _ = std::fs::remove_file(&candidate);
                    return Err(err.into());
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(Error::Validation(format!(
        "{MAX_SAME_SECOND_BACKUPS} backups of `{}` already exist for this second",
        target.display()
    )))
}

/// Copy `target`, in the repository `root`, to a timestamped backup that git
/// ignores, and return its path. `None`, with no copy made, when the
/// repository's own rules would let git track it.
pub(crate) fn back_up_ignored(root: &Path, target: &Path) -> Result<Option<PathBuf>> {
    let now = SystemTime::now();
    git::ensure_gitignored(root, BACKUP_GITIGNORE_PATTERN)?;
    if !git::is_ignored(root, &backup_path(target, now, 0))? {
        return Ok(None);
    }
    back_up(target, now).map(Some)
}

/// How many backups of one file a single second may hold.
const MAX_SAME_SECOND_BACKUPS: u32 = 100;

/// The `n`th backup name for one second, stamped in UTC (decision D1):
/// `FILE.YYYY-MM-DD.HHMMSS.bak` for `n == 0`, then
/// `FILE.YYYY-MM-DD.HHMMSS-1.bak`, `-2`, ….
fn backup_path(target: &Path, now: SystemTime, n: u32) -> PathBuf {
    // `2026-11-03T23:50:07Z` → `2026-11-03` and `235007`.
    let stamp = humantime::format_rfc3339_seconds(now).to_string();
    let date = &stamp[..10];
    let time: String = stamp[11..19].chars().filter(|c| *c != ':').collect();
    let counter = if n == 0 {
        String::new()
    } else {
        format!("-{n}")
    };
    let mut name = target.as_os_str().to_os_string();
    name.push(format!(".{date}.{time}{counter}{BACKUP_SUFFIX}"));
    PathBuf::from(name)
}

/// Whether the file name `name` is one [`backup_path`] makes:
/// `FILE.YYYY-MM-DD.HHMMSS.bak`, or `FILE.YYYY-MM-DD.HHMMSS-N.bak` for a
/// same-second collision. `sopsy check` fails when git tracks one.
pub(crate) fn is_backup_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(BACKUP_SUFFIX) else {
        return false;
    };
    let Some((rest, time)) = stem.rsplit_once('.') else {
        return false;
    };
    let Some((file, date)) = rest.rsplit_once('.') else {
        return false;
    };
    !file.is_empty() && is_backup_date(date) && is_backup_time(time)
}

/// `YYYY-MM-DD`.
fn is_backup_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    matches!(parts.as_slice(), [year, month, day]
        if digits(year, 4) && digits(month, 2) && digits(day, 2))
}

/// `HHMMSS`, optionally followed by a `-N` collision counter (`N` ≥ 1).
fn is_backup_time(text: &str) -> bool {
    let (time, counter) = match text.split_once('-') {
        Some((time, counter)) => (time, Some(counter)),
        None => (text, None),
    };
    digits(time, 6)
        && counter.is_none_or(|counter| {
            !counter.is_empty() && !counter.starts_with('0') && digits(counter, counter.len())
        })
}

/// Whether `text` is exactly `len` ASCII digits.
fn digits(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::ui::Answer;

    /// 2026-11-03T23:50:07Z.
    fn instant() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_793_749_807)
    }

    fn existing(dir: &tempfile::TempDir) -> PathBuf {
        let path = dir.path().join(".env");
        std::fs::write(&path, "OLD=1\n").unwrap();
        path
    }

    fn plain_ui() -> Ui {
        Ui::new(false, false, false)
    }

    #[test]
    fn backup_path_keeps_the_extension_last() {
        assert_eq!(
            backup_path(Path::new("dir/.env"), instant(), 0),
            PathBuf::from("dir/.env.2026-11-03.235007.bak")
        );
    }

    #[test]
    fn the_gitignore_pattern_matches_every_backup_name() {
        assert_eq!(BACKUP_GITIGNORE_PATTERN, format!("*{BACKUP_SUFFIX}"));
        for n in [0, 1] {
            let name = backup_path(Path::new("config/app.yaml"), instant(), n);
            assert!(name.to_string_lossy().ends_with(BACKUP_SUFFIX), "{name:?}");
        }
    }

    #[test]
    fn is_backup_name_accepts_every_backup_name() {
        for target in ["config/app.yaml", ".env", "Makefile"] {
            for n in [0, 1, 2, 10, MAX_SAME_SECOND_BACKUPS - 1] {
                let path = backup_path(Path::new(target), instant(), n);
                let name = path.file_name().unwrap().to_string_lossy();
                assert!(is_backup_name(&name), "{name}");
            }
        }
    }

    #[test]
    fn is_backup_name_rejects_other_names() {
        for name in [
            "notes.bak",
            "notes.2026-11-03.bak",
            ".2026-11-03.235007.bak",
            "app.2026-11-03.235007",
            "app.2026-11-03.235007.bak.orig",
            "app.2026-1-03.235007.bak",
            "app.2026-11-03.23500.bak",
            "app.2026-11-03.235007-.bak",
            "app.2026-11-03.235007-0.bak",
            "app.2026-11-03.235007-x.bak",
            "app.2026_11_03.235007.bak",
        ] {
            assert!(!is_backup_name(name), "{name}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn refuse_without_consent_only_without_any_way_to_consent() {
        let _env = crate::test_support::EnvGuard::new().remove(crate::ui::ASSUME_YES_ENV);
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert!(refuse_without_consent(&plain_ui(), &missing, false).is_ok());
        let target = existing(&dir);
        assert!(refuse_without_consent(&plain_ui(), &target, true).is_ok());
        assert!(refuse_without_consent(&plain_ui().with_yes_flag(true), &target, false).is_ok());
        let err = refuse_without_consent(&plain_ui(), &target, false).unwrap_err();
        assert!(err.to_string().contains("pass `--overwrite`"), "{err}");
    }

    #[test]
    #[serial_test::serial]
    fn ignore_backup_outside_a_repository_does_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join(".env.2026-11-03.235007.bak");
        std::fs::write(&backup, "").unwrap();
        ignore_backup(&plain_ui(), &backup).unwrap();
        assert!(!dir.path().join(".gitignore").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_backup_is_private_even_when_the_original_is_not() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = existing(&dir);
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let backup = back_up(&target, instant()).unwrap();
        let mode = std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_backup_name_is_skipped_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = existing(&dir);
        let planted = backup_path(&target, instant(), 0);
        std::os::unix::fs::symlink(dir.path().join("stolen"), &planted).unwrap();
        let backup = back_up(&target, instant()).unwrap();
        assert_eq!(backup, backup_path(&target, instant(), 1));
        assert!(!dir.path().join("stolen").exists());
    }

    #[test]
    fn back_up_copies_and_never_replaces_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = existing(&dir);
        let backup = back_up(&target, instant()).unwrap();
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "OLD=1\n");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "OLD=1\n");

        std::fs::write(&target, "NEWER=2\n").unwrap();
        let second = back_up(&target, instant()).unwrap();
        assert_eq!(second, dir.path().join(".env.2026-11-03.235007-1.bak"));
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "NEWER=2\n");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "OLD=1\n");
    }

    #[test]
    fn back_up_gives_up_when_every_name_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let target = existing(&dir);
        for n in 0..MAX_SAME_SECOND_BACKUPS {
            std::fs::write(backup_path(&target, instant(), n), "").unwrap();
        }
        let err = back_up(&target, instant()).unwrap_err();
        assert!(err.to_string().contains("already exist"), "{err}");
    }

    #[test]
    fn absent_target_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("missing");
        for direction in [Direction::Encrypt, Direction::Decrypt] {
            assert_eq!(
                decide(&plain_ui(), direction, &target, false).unwrap(),
                Disposition::Write
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn overwrite_backs_up_a_target_that_is_not_ciphertext() {
        let dir = tempfile::tempdir().unwrap();
        let target = existing(&dir);
        for direction in [Direction::Decrypt, Direction::Encrypt] {
            assert_eq!(
                decide(&plain_ui(), direction, &target, true).unwrap(),
                Disposition::BackupThenWrite,
                "{direction:?}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn yes_flag_acts_like_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let target = existing(&dir);
        let ui = plain_ui().with_yes_flag(true);
        for direction in [Direction::Decrypt, Direction::Encrypt] {
            assert_eq!(
                decide(&ui, direction, &target, false).unwrap(),
                Disposition::BackupThenWrite,
                "{direction:?}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn non_interactive_without_a_flag_is_an_error() {
        let _env = crate::test_support::EnvGuard::new().remove(crate::ui::ASSUME_YES_ENV);
        let dir = tempfile::tempdir().unwrap();
        let target = existing(&dir);
        let err = decide(&plain_ui(), Direction::Decrypt, &target, false).unwrap_err();
        assert!(err.to_string().contains("pass `--overwrite`"), "{err}");
    }

    #[test]
    #[serial_test::serial]
    fn interactive_answers() {
        let _env = crate::test_support::EnvGuard::new().remove(crate::ui::ASSUME_YES_ENV);
        let dir = tempfile::tempdir().unwrap();
        let target = existing(&dir);
        let cases = [
            (Direction::Decrypt, true, Disposition::Write),
            (Direction::Decrypt, false, Disposition::BackupThenWrite),
            (Direction::Encrypt, true, Disposition::Write),
            (Direction::Encrypt, false, Disposition::Skip),
        ];
        for (direction, answer, expected) in cases {
            let ui = Ui::scripted(vec![Answer::Yes(answer)]);
            assert_eq!(decide(&ui, direction, &target, false).unwrap(), expected);
        }
    }
}
