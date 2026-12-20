//! Integration tests for `sopsy dotenv decrypt` and `sopsy dotenv run`
//! against real `sops` and `age`, driving the compiled binary.

mod support;

use std::process::Command as StdCommand;

use predicates::prelude::*;
use support::{encrypted_dotenv, sopsy_in};

/// Values a naive `sed 's/^/export /'` or direnv's dotenv parser mangles.
const TRICKY: &str = "PLAIN=bar\n\
                      # a comment\n\
                      HASH=pa#ss\n\
                      DOLLAR=ab$cd\n\
                      SPACES=hello world\n\
                      QUOTE=it's\n";

fn decrypt(dir: &std::path::Path) -> String {
    let out = sopsy_in(dir).args(["dotenv", "decrypt"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn decrypt_prints_one_quoted_export_per_value_and_no_comments() {
    let dir = encrypted_dotenv(TRICKY);
    let exports = decrypt(dir.path());
    assert_eq!(
        exports,
        "export PLAIN='bar'\n\
         export HASH='pa#ss'\n\
         export DOLLAR='ab$cd'\n\
         export SPACES='hello world'\n\
         export QUOTE='it'\\''s'\n"
    );
}

#[test]
fn decrypted_exports_survive_eval_in_a_shell() {
    let dir = encrypted_dotenv(TRICKY);
    let exports = decrypt(dir.path());
    let out = StdCommand::new("/bin/sh")
        .arg("-c")
        .arg("eval \"$1\"; printf '%s|%s|%s|%s|%s' \"$PLAIN\" \"$HASH\" \"$DOLLAR\" \"$SPACES\" \"$QUOTE\"")
        .arg("sh")
        .arg(&exports)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "bar|pa#ss|ab$cd|hello world|it's"
    );
}

#[test]
fn decrypt_takes_another_file() {
    let dir = encrypted_dotenv("FOO=bar\n");
    std::fs::rename(
        dir.path().join(".env.encrypted"),
        dir.path().join("staging.env.encrypted"),
    )
    .unwrap();
    sopsy_in(dir.path())
        .args(["dotenv", "decrypt", "staging.env.encrypted"])
        .assert()
        .success()
        .stdout("export FOO='bar'\n");
}

#[test]
fn run_expands_values_in_the_command_line_and_passes_the_exit_code() {
    let dir = encrypted_dotenv(TRICKY);
    sopsy_in(dir.path())
        .args(["dotenv", "run", "--", r#"printf '%s|%s' "$HASH" "$SPACES""#])
        .assert()
        .success()
        .stdout("pa#ss|hello world");
    sopsy_in(dir.path())
        .args(["dotenv", "run", "--", "exit 7"])
        .assert()
        .code(7);
}

#[test]
fn run_leaves_no_plaintext_file_behind() {
    let dir = encrypted_dotenv("FOO=bar\n");
    let tmp = assert_fs::TempDir::new().unwrap();
    sopsy_in(dir.path())
        .env("TMPDIR", tmp.path())
        .args([
            "dotenv",
            "run",
            "--",
            "ls -A \"$TMPDIR\"; printf '[%s]' \"$FOO\"",
        ])
        .assert()
        .success()
        .stdout("[bar]");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn run_takes_a_file_before_the_command() {
    let dir = encrypted_dotenv("FOO=bar\n");
    std::fs::rename(
        dir.path().join(".env.encrypted"),
        dir.path().join("staging.env.encrypted"),
    )
    .unwrap();
    sopsy_in(dir.path())
        .args([
            "dotenv",
            "run",
            "staging.env.encrypted",
            "--",
            "printf '%s' \"$FOO\"",
        ])
        .assert()
        .success()
        .stdout("bar");
}

#[test]
fn run_needs_the_command_after_a_double_dash() {
    let dir = encrypted_dotenv("FOO=bar\n");
    sopsy_in(dir.path())
        .args(["dotenv", "run", "true"])
        .assert()
        .failure();
    assert!(!dir.path().join("ran").exists());
}

#[test]
fn run_pristine_passes_only_the_secrets() {
    let dir = encrypted_dotenv("FOO=bar\n");
    sopsy_in(dir.path())
        .env("SOPSY_TEST_INHERITED", "leak")
        .args([
            "dotenv",
            "run",
            "--pristine",
            "--",
            r#"printf '%s|%s' "$FOO" "${SOPSY_TEST_INHERITED-unset}""#,
        ])
        .assert()
        .success()
        .stdout("bar|unset")
        .stderr(predicate::str::contains("--pristine: starting /bin/sh"));
}

#[test]
fn both_refuse_variables_that_steer_the_shell_or_the_loader() {
    let names = sopsy::commands::dotenv::SHELL_VARIABLES
        .iter()
        .copied()
        .chain(["LD_PRELOAD", "PATH", "BASH_ENV"]);
    for name in names {
        let dir = encrypted_dotenv(&format!("FOO=bar\n{name}=x\n"));
        for args in [
            vec!["dotenv", "decrypt"],
            vec!["dotenv", "run", "--", "touch ran"],
        ] {
            sopsy_in(dir.path())
                .args(&args)
                .assert()
                .failure()
                .stdout("")
                .stderr(predicate::str::contains(format!("`{name}`")));
        }
        assert!(!dir.path().join("ran").exists(), "{name}: the command ran");
    }
}

#[test]
fn a_missing_file_is_reported() {
    let dir = encrypted_dotenv("FOO=bar\n");
    sopsy_in(dir.path())
        .args(["dotenv", "decrypt", "nope.env.encrypted"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("nope.env.encrypted"));
}

#[test]
fn decrypt_writes_a_private_output_file() {
    let dir = encrypted_dotenv("FOO=bar\n");
    sopsy_in(dir.path())
        .args(["dotenv", "decrypt", "-o", ".env.exports"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bar").not());
    let out = dir.path().join(".env.exports");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "export FOO='bar'\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn decrypt_output_backs_up_a_file_it_replaces() {
    let dir = encrypted_dotenv("FOO=bar\n");
    let out = dir.path().join(".env.exports");
    std::fs::write(&out, "export MINE='keep'\n").unwrap();
    sopsy_in(dir.path())
        .args(["dotenv", "decrypt", "-o", ".env.exports"])
        .assert()
        .success()
        .stdout(predicate::str::contains("backed up .env.exports"));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "export FOO='bar'\n");
    let backups: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with(".env.exports.") && name.ends_with(".bak"))
        .collect();
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join(&backups[0])).unwrap(),
        "export MINE='keep'\n"
    );
}
