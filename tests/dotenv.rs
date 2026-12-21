//! Integration tests for `sopsy dotenv decrypt` and `sopsy dotenv run`
//! against real `sops` and `age`, driving the compiled binary.

mod support;

use std::process::Command as StdCommand;

use predicates::prelude::*;
use support::{encrypted_dotenv, sopsy_in};

/// Every quoting rule of dotenv syntax, as sops stores it (the text after
/// `=` verbatim), with the value each must arrive as.
const SYNTAX: &[(&str, &str, &str)] = &[
    ("PLAIN", "bar", "bar"),
    ("DQ", r#""hello world""#, "hello world"),
    ("SQ", "'single $quoted'", "single $quoted"),
    (
        "DQ_ESCAPES",
        r#""she said \"hi\" and \\o/""#,
        r#"she said "hi" and \o/"#,
    ),
    ("APOSTROPHE", r#""it's""#, "it's"),
    ("DQ_IN_SQ", r#"'say "hi"'"#, r#"say "hi""#),
    ("DOLLAR", "ab$cd", "ab$cd"),
    ("HASH", "pa#ss", "pa#ss"),
    ("INLINE", "value # comment", "value"),
    ("NEWLINE", r#""two\nlines""#, "two\nlines"),
    ("BACKTICK", r#""run `this`""#, "run `this`"),
    ("OPERATORS", r#""a;b && c | d > e""#, "a;b && c | d > e"),
    ("UNICODE", r#""héllo 🔐""#, "héllo 🔐"),
    ("EMPTY", "", ""),
    ("HOST", "db.example", "db.example"),
    (
        "URL",
        r#""postgres://${HOST}/app""#,
        "postgres://db.example/app",
    ),
    ("FALLBACK", "${MISSING:-local}", "local"),
    ("NO_COMMANDS", "$(whoami)", "$(whoami)"),
];

fn syntax_file() -> String {
    SYNTAX
        .iter()
        .map(|(key, stored, _)| format!("{key}={stored}\n"))
        .collect()
}

/// `/bin/sh` prints every [`SYNTAX`] value, `|`-separated, after `setup`.
fn print_all(setup: &str) -> String {
    let names: Vec<String> = SYNTAX.iter().map(|(k, _, _)| format!("\"${k}\"")).collect();
    format!("{setup}printf '%s|' {}", names.join(" "))
}

fn expected_all() -> String {
    SYNTAX.iter().map(|(_, _, v)| format!("{v}|")).collect()
}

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
fn decrypt_prints_one_single_quoted_export_per_value() {
    let dir = encrypted_dotenv("# a comment\nPLAIN=bar\nQUOTE=\"it's\"\nDOLLAR=ab$cd\n");
    assert_eq!(
        decrypt(dir.path()),
        "export PLAIN='bar'\n\
         export QUOTE='it'\\''s'\n\
         export DOLLAR='ab$cd'\n"
    );
}

#[test]
fn every_quoting_rule_survives_decrypt_and_eval() {
    let dir = encrypted_dotenv(&syntax_file());
    let out = sopsy_in(dir.path())
        .args(["dotenv", "decrypt"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shell = StdCommand::new("/bin/sh")
        .arg("-c")
        .arg(print_all("eval \"$1\"; "))
        .arg("sh")
        .arg(String::from_utf8_lossy(&out.stdout).as_ref())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&shell.stdout), expected_all());
}

#[test]
fn every_quoting_rule_survives_dotenv_run() {
    let dir = encrypted_dotenv(&syntax_file());
    sopsy_in(dir.path())
        .args(["dotenv", "run", "--", &print_all("")])
        .assert()
        .success()
        .stdout(expected_all());
}

/// Values written before sopsy read dotenv syntax keep their stored text,
/// with a warning on stderr that names the key, never the value.
#[test]
fn values_that_are_not_dotenv_syntax_arrive_as_stored() {
    let dir = encrypted_dotenv("RAW=hello world\nWIN=C:\\temp\\x\n");
    let out = sopsy_in(dir.path())
        .args(["dotenv", "decrypt"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "export RAW='hello world'\nexport WIN='C:\\temp\\x'\n"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`RAW` is not valid dotenv syntax"),
        "{stderr}"
    );
    assert!(
        stderr.contains("`WIN` is not valid dotenv syntax"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("hello world") && !stderr.contains("temp"),
        "{stderr}"
    );
}

#[test]
fn expansion_reads_only_the_allowed_environment() {
    let dir = encrypted_dotenv("CACHE=${HOME}/cache\nLEAK=${SOPSY_TEST_SECRET}\n");
    let out = sopsy_in(dir.path())
        .env("HOME", "/home/ada")
        .env("SOPSY_TEST_SECRET", "topsecret")
        .args(["dotenv", "decrypt"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "export CACHE='/home/ada/cache'\nexport LEAK=''\n"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("`LEAK` refers with `${…}`"), "{stderr}");
    assert!(!stderr.contains("topsecret"), "{stderr}");
    // The name inside `${…}` is text of the value, so it is not printed either.
    assert!(!stderr.contains("SOPSY_TEST_SECRET"), "{stderr}");
}

#[test]
fn sopsy_yml_decides_which_environment_variables_expand() {
    let dir = encrypted_dotenv("CACHE=${HOME}/cache\nTOKEN=${SOPSY_TEST_SECRET}\n");
    assert!(
        StdCommand::new("git")
            .arg("init")
            .arg("-q")
            .current_dir(dir.path())
            .status()
            .unwrap()
            .success()
    );
    let mut config = sopsy::config::Config::default();
    config.dotenv = Some(sopsy::config::DotenvPolicy {
        environment: lists(&["SOPSY_TEST_SECRET"], &[]),
    });
    config.save_to_dir(dir.path()).unwrap();
    sopsy_in(dir.path())
        .env("HOME", "/home/ada")
        .env("SOPSY_TEST_SECRET", "allowed")
        .args(["dotenv", "decrypt"])
        .assert()
        .success()
        .stdout("export CACHE='/cache'\nexport TOKEN='allowed'\n");
}

#[test]
fn a_tampered_sopsy_yml_warns_and_falls_back_to_the_defaults() {
    let dir = encrypted_dotenv("TOKEN=${SOPSY_TEST_SECRET}\n");
    assert!(
        StdCommand::new("git")
            .arg("init")
            .arg("-q")
            .current_dir(dir.path())
            .status()
            .unwrap()
            .success()
    );
    let mut config = sopsy::config::Config::default();
    config.dotenv = Some(sopsy::config::DotenvPolicy {
        environment: lists(&["HOME"], &[]),
    });
    config.save_to_dir(dir.path()).unwrap();
    let yml = dir.path().join(".sopsy.yml");
    let raw = std::fs::read_to_string(&yml).unwrap();
    std::fs::write(&yml, raw.replace("- HOME", "- SOPSY_TEST_SECRET")).unwrap();
    sopsy_in(dir.path())
        .env("SOPSY_TEST_SECRET", "smuggled")
        .args(["dotenv", "decrypt"])
        .assert()
        .success()
        .stdout("export TOKEN=''\n")
        .stderr(predicate::str::contains("integrity check"));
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
    let dir = encrypted_dotenv("HASH=pa#ss\nSPACES=\"hello world\"\n");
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

/// Prints `$FOO` (decrypted), then the inherited `SOPSY_TEST_KEPT` and
/// `SOPSY_TEST_SECRET`, `unset` for each that did not arrive.
const PRINT_INHERITED: &str =
    r#"printf '%s|%s|%s' "$FOO" "${SOPSY_TEST_KEPT-unset}" "${SOPSY_TEST_SECRET-unset}""#;

fn run_with(dir: &std::path::Path, flags: &[&str]) -> assert_cmd::assert::Assert {
    let mut args = vec!["dotenv", "run"];
    args.extend_from_slice(flags);
    args.extend_from_slice(&["--", PRINT_INHERITED]);
    sopsy_in(dir)
        .env("SOPSY_TEST_KEPT", "kept")
        .env("SOPSY_TEST_SECRET", "leak")
        .args(args)
        .assert()
}

#[test]
fn run_passes_only_allowlisted_inherited_variables_by_default() {
    let dir = encrypted_dotenv("FOO=bar\n");
    with_lists(
        dir.path(),
        &["PATH", "SOPSY_TEST_KEPT"],
        &["SOPSY_TEST_SECRET"],
    );
    run_with(dir.path(), &[]).success().stdout("bar|kept|unset");
}

#[test]
fn run_without_a_sopsy_yml_passes_only_the_default_allowlist() {
    let dir = encrypted_dotenv("FOO=bar\n");
    run_with(dir.path(), &[])
        .success()
        .stdout("bar|unset|unset");
}

#[test]
fn run_with_current_env_holds_back_only_the_disallowlist() {
    let dir = encrypted_dotenv("FOO=bar\n");
    with_lists(dir.path(), &["PATH"], &["SOPSY_TEST_SECRET"]);
    run_with(dir.path(), &["--with-current-env"])
        .success()
        .stdout("bar|kept|unset");
    run_with(
        dir.path(),
        &["--with-current-env", "--ignore-disallow-list"],
    )
    .success()
    .stdout("bar|kept|leak");
}

#[test]
fn ignore_disallow_list_needs_with_current_env() {
    let dir = encrypted_dotenv("FOO=bar\n");
    run_with(dir.path(), &["--ignore-disallow-list"])
        .failure()
        .stderr(predicate::str::contains("--with-current-env"));
}

#[test]
fn with_current_env_refuses_when_the_disallowlist_cannot_be_read() {
    let dir = encrypted_dotenv("FOO=bar\n");
    with_lists(dir.path(), &["PATH"], &["SOPSY_TEST_SECRET"]);
    let yml = dir.path().join(".sopsy.yml");
    let raw = std::fs::read_to_string(&yml).unwrap();
    std::fs::write(
        &yml,
        raw.replace("- SOPSY_TEST_SECRET", "- SOPSY_TEST_OTHER"),
    )
    .unwrap();
    run_with(dir.path(), &["--with-current-env"])
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("integrity check"))
        .stderr(predicate::str::contains("--ignore-disallow-list"));
    // The clean default passes less than the defaults would hold back: it warns and runs.
    run_with(dir.path(), &[])
        .success()
        .stdout("bar|unset|unset");
}

#[test]
fn a_name_on_both_lists_is_refused_when_the_config_loads() {
    let dir = encrypted_dotenv("FOO=bar\n");
    git_init(dir.path());
    let yml = "recipients: []\nencrypted_globs: ['*.encrypted']\n\
               dotenv:\n  environment:\n    allowlist: [PATH, AWS_REGION]\n    \
               disallowlist: ['AWS_*']\n";
    std::fs::write(dir.path().join(".sopsy.yml"), yml).unwrap();
    let err = sopsy::config::Config::load_from_dir(dir.path()).unwrap_err();
    assert!(err.to_string().contains("`AWS_REGION`"), "{err}");
    assert!(err.to_string().contains("`AWS_*`"), "{err}");
}

fn git_init(dir: &std::path::Path) {
    assert!(
        StdCommand::new("git")
            .args(["init", "-q"])
            .current_dir(dir)
            .status()
            .unwrap()
            .success()
    );
}

fn lists(allow: &[&str], disallow: &[&str]) -> sopsy::env_policy::EnvironmentLists {
    sopsy::env_policy::EnvironmentLists {
        allowlist: allow.iter().map(|s| s.to_string()).collect(),
        disallowlist: disallow.iter().map(|s| s.to_string()).collect(),
    }
}

/// Make `dir` a repository whose `.sopsy.yml` sets these lists.
fn with_lists(dir: &std::path::Path, allow: &[&str], disallow: &[&str]) {
    git_init(dir);
    let mut config = sopsy::config::Config::default();
    config.dotenv = Some(sopsy::config::DotenvPolicy {
        environment: lists(allow, disallow),
    });
    config.save_to_dir(dir).unwrap();
}

#[test]
fn both_refuse_variables_that_steer_the_shell_or_the_loader() {
    let names = sopsy::commands::dotenv::SHELL_VARIABLES
        .iter()
        .copied()
        .chain(["LD_PRELOAD", "PATH", "BASH_ENV"])
        .chain(["GIT_CONFIG_COUNT", "GIT_SSH_COMMAND", "PAGER", "LESSOPEN"]);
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

#[test]
fn with_current_env_refuses_a_dangling_sopsy_yml_link() {
    let dir = encrypted_dotenv("FOO=bar\n");
    git_init(dir.path());
    std::os::unix::fs::symlink("missing.yml", dir.path().join(".sopsy.yml")).unwrap();
    // A dangling link is not "no config": the disallowlist it may have held
    // cannot be read, so passing the environment is refused.
    run_with(dir.path(), &["--with-current-env"])
        .failure()
        .stdout("")
        .stderr(predicate::str::contains(".sopsy.yml"));
}
