//! `sopsy encrypt` backs up an existing target that is not SOPS ciphertext
//! before replacing it, as `decrypt` does; an existing ciphertext target is
//! replaced without a backup.
//!
//! Runs **real** `sops` and `age-keygen`. Each test builds its own temp dir and
//! passes the child its env explicitly, so the tests run in parallel.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;

/// A temp dir with a real age key and a `.sops.yaml` for `*.encrypted`.
fn repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    let out = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(dir.path().join("age.key"))
        .output()
        .expect("age-keygen should be installed");
    assert!(
        out.status.success(),
        "age-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let public_key = String::from_utf8_lossy(&out.stderr)
        .lines()
        .find_map(|l| l.split("Public key:").nth(1))
        .map(|s| s.trim().to_string())
        .expect("age-keygen should print the public key");
    std::fs::write(
        dir.path().join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {public_key}\n"),
    )
    .unwrap();
    std::fs::write(dir.path().join(".env"), "A=1\n").unwrap();
    dir
}

fn sopsy(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.current_dir(dir)
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env("SOPS_AGE_KEY_FILE", dir.join("age.key"))
        .env_remove("SOPSY_KEYS_FILE")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPSY_SOPS_BIN")
        .env_remove("SOPSY_ASSUME_YES");
    cmd
}

/// Every `.bak` file in `dir`.
fn backups(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().ends_with(".bak"))
        .collect()
}

#[test]
fn a_plaintext_target_is_backed_up_before_encrypt_replaces_it() {
    let dir = repo();
    let target = dir.path().join(".env.encrypted");
    std::fs::write(&target, "SECRET=only-copy\n").unwrap();

    sopsy(dir.path())
        .args(["encrypt", ".env", "-w", "--overwrite"])
        .assert()
        .success();

    let backups = backups(dir.path());
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(
        std::fs::read_to_string(&backups[0]).unwrap(),
        "SECRET=only-copy\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backups[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the backup holds plaintext");
    }
    let name = backups[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(name.starts_with(".env.encrypted."), "{name}");
    assert!(
        std::fs::read_to_string(&target).unwrap().contains("ENC["),
        "the target is now ciphertext"
    );
}

/// The output name need not say which type the ciphertext is: an
/// extensionless `secrets.encrypted`, or an input typed with `--type`.
/// (`tests/secrets.rs` covers the plain `.env.encrypted` case.)
#[test]
fn ciphertext_under_any_name_is_replaced_without_a_backup() {
    let dir = repo();
    std::fs::write(dir.path().join("notes"), "B=2\n").unwrap();
    let runs: [&[&str]; 2] = [
        &["encrypt", ".env", "-o", "secrets.encrypted", "--overwrite"],
        &["encrypt", "notes", "--type", "dotenv", "-w", "--overwrite"],
    ];
    for args in runs {
        for _ in 0..2 {
            sopsy(dir.path()).args(args).assert().success();
        }
    }
    assert!(backups(dir.path()).is_empty(), "{:?}", backups(dir.path()));
}

#[test]
fn assume_yes_backs_up_a_plaintext_target_too() {
    let dir = repo();
    std::fs::write(dir.path().join(".env.encrypted"), "SECRET=only-copy\n").unwrap();
    sopsy(dir.path())
        .env("SOPSY_ASSUME_YES", "1")
        .args(["encrypt", ".env", "-w"])
        .assert()
        .success();
    assert_eq!(backups(dir.path()).len(), 1);
}

/// A fake sops that encrypts to a fixed string and reports `version`;
/// `filestatus` exits 1, as a sops that cannot read the file would.
fn fake_sops(dir: &Path, version: &str) -> PathBuf {
    let fake = dir.join("fake-sops");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\n\
             [ \"$1\" = --version ] && {{ echo 'sops {version}'; exit 0; }}\n\
             [ \"$1\" = filestatus ] && {{ echo 'cannot read' >&2; exit 1; }}\n\
             echo fake-ciphertext\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fake
}

/// When sops cannot say whether the target is ciphertext (too old for
/// `filestatus`, or `filestatus` fails), the target is backed up and the
/// user is told why.
#[test]
fn an_unknown_target_is_backed_up_with_the_reason() {
    for (version, reason) in [("3.9.4", "older than 3.10"), ("3.13.2", "cannot read")] {
        let dir = repo();
        std::fs::write(dir.path().join(".env.encrypted"), "SECRET=only-copy\n").unwrap();
        let fake = fake_sops(dir.path(), version);
        let out = sopsy(dir.path())
            .env("SOPSY_SOPS_BIN", &fake)
            .args(["encrypt", ".env", "-w", "--overwrite"])
            .assert()
            .success()
            .get_output()
            .clone();
        // Status lines go to stdout when the payload goes to a file.
        let status = String::from_utf8_lossy(&out.stdout);
        assert!(
            status.contains("cannot tell") && status.contains(reason),
            "{status}"
        );
        assert_eq!(backups(dir.path()).len(), 1, "sops {version}");
    }
}

/// A directory target fails as before and leaves no empty backup behind.
#[test]
fn a_directory_target_fails_without_a_backup() {
    let dir = repo();
    std::fs::create_dir(dir.path().join(".env.encrypted")).unwrap();
    sopsy(dir.path())
        .args(["encrypt", ".env", "-w", "--overwrite"])
        .assert()
        .failure();
    assert!(backups(dir.path()).is_empty(), "{:?}", backups(dir.path()));
}

/// A named pipe is written to directly, not read for a backup, which would
/// hang waiting for a writer.
#[cfg(unix)]
#[test]
fn a_fifo_target_is_written_without_a_backup() {
    use std::io::Read;
    let dir = repo();
    let fifo = dir.path().join("out.encrypted");
    assert!(
        StdCommand::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = fifo.clone();
    std::thread::spawn(move || {
        let mut text = String::new();
        std::fs::File::open(reader)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        let _ = tx.send(text);
    });
    sopsy(dir.path())
        .args(["encrypt", ".env", "-o", "out.encrypted", "--overwrite"])
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .success();
    let text = rx.recv_timeout(std::time::Duration::from_secs(20)).unwrap();
    assert!(text.contains("ENC["), "{text}");
    assert!(backups(dir.path()).is_empty(), "{:?}", backups(dir.path()));
}

/// A fake git that fails every command with `message` on stderr and exit 128,
/// as git does both outside a repository and when it cannot read one.
fn fake_git(dir: &Path, message: &str) -> PathBuf {
    let fake = dir.join("fake-git");
    std::fs::write(
        &fake,
        format!("#!/bin/sh\necho '{message}' >&2\nexit 128\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fake
}

/// Encrypt over a plaintext target with git faked; returns stdout and stderr.
fn encrypt_with_git(dir: &TempDir, git: &Path) -> String {
    std::fs::write(dir.path().join(".env.encrypted"), "SECRET=only-copy\n").unwrap();
    let out = sopsy(dir.path())
        .env("SOPSY_GIT_BIN", git)
        .args(["encrypt", ".env", "-w", "--overwrite"])
        .assert()
        .success()
        .get_output()
        .clone();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Issue #75: a git failure other than "not a git repository" may leave the
/// plaintext backup committable, so it is reported, naming the backup.
#[test]
fn a_git_failure_warns_that_the_backup_is_not_ignored() {
    let dir = repo();
    let git = fake_git(
        dir.path(),
        "fatal: detected dubious ownership in repository at '/elsewhere'",
    );
    let output = encrypt_with_git(&dir, &git);
    let backups = backups(dir.path());
    assert_eq!(backups.len(), 1, "{backups:?}");
    let name = backups[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(
        output.contains(&name) && output.contains("NOT ignored"),
        "{output}"
    );
    assert!(output.contains("dubious ownership"), "{output}");
}

/// Issue #75: outside a repository there is nothing to ignore, and no warning.
#[test]
fn outside_a_repository_the_backup_needs_no_warning() {
    let dir = repo();
    let git = fake_git(
        dir.path(),
        "fatal: not a git repository (or any of the parent directories): .git",
    );
    let output = encrypt_with_git(&dir, &git);
    assert_eq!(backups(dir.path()).len(), 1);
    assert!(!output.contains("NOT ignored"), "{output}");
}
