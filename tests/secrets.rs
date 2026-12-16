//! Integration tests for `sopsy secrets {encrypt,decrypt}` and
//! `sopsy list-supported-types`, against **real** `sops` + `age`.
//!
//! Each test builds a temp dir with a real age key and a `.sops.yaml` whose rule
//! covers `\.encrypted$`, then drives the compiled binary. The child process
//! gets its own cwd and `SOPS_AGE_KEY_FILE`, so nothing mutates global state and
//! the tests run in parallel (no `#[serial]`).

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_fs::TempDir;
use predicates::prelude::*;

/// Generate a real age keypair in `dir`, returning `(public_key, key_file)`.
fn age_key(dir: &Path) -> (String, PathBuf) {
    let key_file = dir.join("age.key");
    let out = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(&key_file)
        .output()
        .expect("age-keygen should be installed");
    assert!(out.status.success(), "age-keygen failed");
    let public_key = String::from_utf8_lossy(&out.stderr)
        .lines()
        .find_map(|l| l.split("Public key:").nth(1))
        .map(|s| s.trim().to_string())
        .expect("age-keygen should print the public key");
    (public_key, key_file)
}

/// Write a `.sops.yaml` whose single rule encrypts any `*.encrypted` to `key`.
fn write_sops_yaml(dir: &Path, key: &str) {
    std::fs::write(
        dir.join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {key}\n"),
    )
    .unwrap();
}

/// A `sopsy` command rooted in `dir` (child cwd, so it finds `.sops.yaml`).
fn sopsy(dir: &Path) -> assert_cmd::Command {
    let mut cmd = assert_cmd::Command::cargo_bin("sopsy").expect("binary builds");
    cmd.env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew"); // never run a real `brew` from tests
    cmd.current_dir(dir);
    cmd
}

#[test]
fn encrypt_to_file_then_decrypt_dotenv_roundtrip() {
    let dir = TempDir::new().unwrap();
    let (public_key, key_file) = age_key(dir.path());
    write_sops_yaml(dir.path(), &public_key);
    let plain = "PASSWORD=hunter2\nAPI_KEY=abc123\n"; // pragma: allowlist secret
    std::fs::write(dir.path().join(".env"), plain).unwrap();

    sopsy(dir.path())
        .args(["secrets", "encrypt", ".env", "-o", ".env.encrypted"])
        .assert()
        .success();

    let enc = std::fs::read_to_string(dir.path().join(".env.encrypted")).unwrap();
    assert!(enc.contains("ENC["), "values should be encrypted");
    assert!(enc.contains("PASSWORD"), "dotenv keys stay visible");
    assert!(!enc.contains("hunter2"), "the value must not be plaintext");

    let out = sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", &key_file)
        .args(["secrets", "decrypt", ".env.encrypted"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), plain);
}

#[test]
fn encrypt_json_to_stdout_then_decrypt() {
    let dir = TempDir::new().unwrap();
    let (public_key, key_file) = age_key(dir.path());
    write_sops_yaml(dir.path(), &public_key);
    std::fs::write(
        dir.path().join("data.json"),
        "{\n  \"token\": \"s3cr3t\"\n}\n",
    )
    .unwrap(); // pragma: allowlist secret

    // Encrypt to stdout (default), then materialize the artifact.
    let enc = sopsy(dir.path())
        .args(["secrets", "encrypt", "data.json"])
        .output()
        .unwrap();
    assert!(
        enc.status.success(),
        "{}",
        String::from_utf8_lossy(&enc.stderr)
    );
    let ciphertext = String::from_utf8_lossy(&enc.stdout);
    assert!(ciphertext.contains("ENC["));
    assert!(ciphertext.contains("token"), "json keys stay visible");
    std::fs::write(
        dir.path().join("data.json.encrypted"),
        ciphertext.as_bytes(),
    )
    .unwrap();

    let dec = sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", &key_file)
        .args(["secrets", "decrypt", "data.json.encrypted"])
        .output()
        .unwrap();
    assert!(
        dec.status.success(),
        "{}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert!(String::from_utf8_lossy(&dec.stdout).contains("\"token\": \"s3cr3t\"")); // pragma: allowlist secret
}

#[test]
fn encrypt_ini_roundtrip() {
    let dir = TempDir::new().unwrap();
    let (public_key, key_file) = age_key(dir.path());
    write_sops_yaml(dir.path(), &public_key);
    std::fs::write(dir.path().join("app.ini"), "[db]\npassword = s3cr3t\n").unwrap(); // pragma: allowlist secret

    sopsy(dir.path())
        .args(["secrets", "encrypt", "app.ini", "-o", "app.ini.encrypted"])
        .assert()
        .success();
    let enc = std::fs::read_to_string(dir.path().join("app.ini.encrypted")).unwrap();
    assert!(
        enc.contains("ENC[") && enc.contains("[db]"),
        "ini structure preserved"
    );

    let dec = sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", &key_file)
        .args(["secrets", "decrypt", "app.ini.encrypted"])
        .output()
        .unwrap();
    assert!(
        dec.status.success(),
        "{}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert!(String::from_utf8_lossy(&dec.stdout).contains("password = s3cr3t")); // pragma: allowlist secret
}

/// #35: `encrypt -o` writes any name. Outside a sopsy repository nothing is
/// re-keyed, so a name outside the `.encrypted` convention draws a warning.
#[test]
fn encrypt_writes_any_output_name_and_warns_outside_the_convention() {
    let dir = TempDir::new().unwrap();
    let (public_key, key_file) = age_key(dir.path());
    write_sops_yaml(dir.path(), &public_key);
    let plain = "A=b\n";
    std::fs::write(dir.path().join(".env"), plain).unwrap();

    sopsy(dir.path())
        .args(["secrets", "encrypt", ".env", "-o", "backup.bin"])
        .assert()
        .success()
        .stdout(predicate::str::contains("will not re-key"))
        .stdout(predicate::str::contains("--type dotenv backup.bin"));
    let enc = std::fs::read_to_string(dir.path().join("backup.bin")).unwrap();
    assert!(enc.contains("ENC["), "values should be encrypted: {enc}");

    let out = sopsy(dir.path())
        .env("SOPS_AGE_KEY_FILE", &key_file)
        .args(["decrypt", "--type", "dotenv", "backup.bin"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), plain);
}

/// The convention itself draws no warning outside a sopsy repository.
#[test]
fn encrypt_to_an_encrypted_name_does_not_warn() {
    let dir = TempDir::new().unwrap();
    let (public_key, _key_file) = age_key(dir.path());
    write_sops_yaml(dir.path(), &public_key);
    std::fs::create_dir(dir.path().join("config")).unwrap();
    std::fs::write(dir.path().join("config/app.yaml"), "a: b\n").unwrap();

    sopsy(dir.path())
        .args([
            "encrypt",
            "config/app.yaml",
            "-o",
            "config/app.yaml.encrypted",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("wrote ciphertext to"))
        .stdout(predicate::str::contains("⚠").not());
    let enc = std::fs::read_to_string(dir.path().join("config/app.yaml.encrypted")).unwrap();
    assert!(enc.contains("ENC["), "{enc}");
}

/// Recipients come from the destination: a path-scoped rule wins for any `-o`
/// name, conventional or not, never the rule the input's name would match.
#[test]
fn encrypt_picks_recipients_by_the_destination_path() {
    let dir = TempDir::new().unwrap();
    let (prod_key, _) = age_key(dir.path());
    let (dev_key, _) = {
        let sub = dir.path().join("dev-key");
        std::fs::create_dir(&sub).unwrap();
        age_key(&sub)
    };
    std::fs::write(
        dir.path().join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^prod/.*\\.encrypted$\n    age: {prod_key}\n  \
             - path_regex: \\.encrypted$\n    age: {dev_key}\n"
        ),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("prod")).unwrap();
    std::fs::write(dir.path().join("db.env"), "A=b\n").unwrap();

    for output in ["prod/db.env", "prod/db.env.encrypted"] {
        sopsy(dir.path())
            .args(["encrypt", "db.env", "-o", output])
            .assert()
            .success();
        let enc = std::fs::read_to_string(dir.path().join(output)).unwrap();
        assert!(enc.contains(&prod_key), "{output} not encrypted for prod");
        assert!(!enc.contains(&dev_key), "{output} encrypted for dev");
    }
}

/// A `sopsy` repository whose `.sopsy.yml` keeps the pre-#35 default glob.
fn legacy_repo() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let (public_key, key_file) = age_key(dir.path());
    let ok = StdCommand::new("git")
        .arg("-C")
        .arg(dir.path())
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success();
    assert!(ok);
    write_sops_yaml(dir.path(), &public_key);
    std::fs::write(
        dir.path().join(".sopsy.yml"),
        format!(
            "recipients:\n  - name: admin\n    public_key: {public_key}\n\
             encrypted_globs:\n  - \"*.encrypted\"\n  - \".env.encrypted\"\n  \
             - \"config/*.encrypted.yaml\"\n"
        ),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("config")).unwrap();
    std::fs::write(dir.path().join("app.yaml"), "a: b\n").unwrap();
    (dir, key_file)
}

/// Review of #35: the warning follows what sopsy will re-key, the
/// `encrypted_globs`, not the suffix alone.
#[test]
fn encrypt_warns_by_what_the_repository_rekeys() {
    let (dir, _key_file) = legacy_repo();

    // A glob selects it, but the name breaks the suffix rule: re-keying it
    // would fail, so name the form that works.
    sopsy(dir.path())
        .args(["encrypt", "app.yaml", "-o", "config/app.encrypted.yaml"])
        .assert()
        .success()
        .stdout(predicate::str::contains("config/app.yaml.encrypted"))
        .stdout(predicate::str::contains("fail"));

    // Conventional and selected: no warning.
    sopsy(dir.path())
        .args(["encrypt", "app.yaml", "-o", "app.yaml.encrypted"])
        .assert()
        .success()
        .stdout(predicate::str::contains("⚠").not());

    // Conventional and nested: the creation rule covers it, so membership
    // changes re-key it (#40). No warning.
    sopsy(dir.path())
        .args(["encrypt", "app.yaml", "-o", "config/app.yaml.encrypted"])
        .assert()
        .success()
        .stdout(predicate::str::contains("⚠").not());

    // Covered by the rule, but gitignored: git does not list it, so neither
    // discovery nor `check` sees it.
    std::fs::write(dir.path().join(".gitignore"), "local/\n").unwrap();
    std::fs::create_dir(dir.path().join("local")).unwrap();
    sopsy(dir.path())
        .args(["encrypt", "app.yaml", "-o", "local/app.yaml.encrypted"])
        .assert()
        .success()
        .stdout(predicate::str::contains("will not re-key"))
        .stdout(predicate::str::contains("git ignores"));
}

/// Review of #35/#40: a destination whose name reads as another format gets
/// the `--type` hint even when sopsy manages it.
#[test]
fn encrypt_hints_the_type_when_the_name_reads_as_another_format() {
    let (dir, _key_file) = legacy_repo();
    std::fs::write(dir.path().join(".env"), "A=b\n").unwrap();
    sopsy(dir.path())
        .args(["encrypt", ".env", "-o", "backup.json.encrypted"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "--type dotenv backup.json.encrypted",
        ));
}

/// Review of #40: encryption picks the rule re-keying will use. When a rule
/// covers the destination's own name, sops uses that name; otherwise the
/// `.encrypted` form, and sopsy says so. Re-keying happens in a repository.
#[test]
fn encrypt_picks_the_rule_rekeying_will_use() {
    let dir = TempDir::new().unwrap();
    let ok = StdCommand::new("git")
        .arg("-C")
        .arg(dir.path())
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let (suffix_key, _) = age_key(dir.path());
    let (prefix_key, _) = {
        let sub = dir.path().join("prefix-key");
        std::fs::create_dir(&sub).unwrap();
        age_key(&sub)
    };
    std::fs::write(
        dir.path().join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^prod/.*\\.encrypted$\n    age: {suffix_key}\n  \
             - path_regex: ^prod/\n    age: {prefix_key}\n"
        ),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("prod")).unwrap();
    std::fs::write(dir.path().join("db.env"), "A=b\n").unwrap();

    sopsy(dir.path())
        .args(["encrypt", "db.env", "-o", "prod/db.env"])
        .assert()
        .success();
    let enc = std::fs::read_to_string(dir.path().join("prod/db.env")).unwrap();
    assert!(
        enc.contains(&prefix_key),
        "not encrypted by the ^prod/ rule"
    );
    assert!(!enc.contains(&suffix_key), "encrypted by the suffix rule");

    // No rule covers `other/db.env`: the `.encrypted` name picks, visibly.
    std::fs::write(
        dir.path().join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {suffix_key}\n"),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("other")).unwrap();
    sopsy(dir.path())
        .args(["encrypt", "db.env", "-o", "other/db.env"])
        .assert()
        .success()
        .stdout(predicate::str::contains("other/db.env.encrypted"));
}

/// Review of #35: an uppercase `.ENCRYPTED` is not the `.encrypted` the
/// rules match, so it encrypts by the appended lowercase name.
#[test]
fn encrypt_to_an_uppercase_suffix_finds_a_rule() {
    let dir = TempDir::new().unwrap();
    let (public_key, _key_file) = age_key(dir.path());
    write_sops_yaml(dir.path(), &public_key);
    std::fs::write(dir.path().join(".env"), "A=b\n").unwrap();
    sopsy(dir.path())
        .args(["encrypt", ".env", "-o", "backup.ENCRYPTED"])
        .assert()
        .success();
}

/// Review of #35: a `.sopsy.yml` sopsy cannot load is not "no repository".
#[test]
fn encrypt_says_when_the_config_cannot_be_loaded() {
    let (dir, _key_file) = legacy_repo();
    std::fs::write(dir.path().join(".sopsy.yml"), "recipients: [\n").unwrap();
    sopsy(dir.path())
        .args(["encrypt", "app.yaml", "-o", "app.yaml.encrypted"])
        .assert()
        .success()
        .stdout(predicate::str::contains("cannot tell"));
}

/// Issue #95: a symlinked destination is refused and left alone. Review of
/// #35/#40: discovery skips a hard-linked file, so a destination that is one
/// draws a warning.
#[test]
fn encrypt_refuses_a_linked_destination_and_warns_about_a_hard_link() {
    let (dir, _key_file) = legacy_repo();
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("ext.yaml.encrypted"), "x").unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("ext.yaml.encrypted"),
        dir.path().join("ext.yaml.encrypted"),
    )
    .unwrap();
    sopsy(dir.path())
        .env("SOPSY_ASSUME_YES", "1")
        .args(["encrypt", "app.yaml", "-o", "ext.yaml.encrypted"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "`ext.yaml.encrypted` is a symlink to",
        ));
    assert_eq!(
        std::fs::read_to_string(outside.path().join("ext.yaml.encrypted")).unwrap(),
        "x"
    );

    std::fs::write(dir.path().join("one.yaml.encrypted"), "x").unwrap();
    std::fs::hard_link(
        dir.path().join("one.yaml.encrypted"),
        dir.path().join("two.yaml.encrypted"),
    )
    .unwrap();
    sopsy(dir.path())
        .env("SOPSY_ASSUME_YES", "1")
        .args(["encrypt", "app.yaml", "-o", "two.yaml.encrypted"])
        .assert()
        .stdout(predicate::str::contains("hard link"));
}

/// Review of #35, and #95: a destination reached through a symlinked
/// directory is matched by the alias, as written, which discovery refuses, so
/// `encrypt` warns and names the real path.
#[test]
fn encrypt_warns_about_a_destination_through_a_directory_alias() {
    let (dir, _key_file) = legacy_repo();
    std::fs::write(
        dir.path().join(".sopsy.yml"),
        format!(
            "recipients:\n  - name: admin\n    public_key: {}\n\
             encrypted_globs:\n  - \"alias/*.yaml.encrypted\"\n",
            "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
        ),
    )
    .unwrap();
    let sops = std::fs::read_to_string(dir.path().join(".sops.yaml"))
        .unwrap()
        .replace("\\.encrypted$", "^alias/");
    std::fs::write(dir.path().join(".sops.yaml"), sops).unwrap();
    std::fs::create_dir(dir.path().join("shared")).unwrap();
    std::os::unix::fs::symlink("shared", dir.path().join("alias")).unwrap();
    sopsy(dir.path())
        .args(["encrypt", "app.yaml", "-o", "alias/db.yaml.encrypted"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("reached through a symlinked directory")
                .and(predicate::str::contains("`shared/db.yaml.encrypted`")),
        );
}

#[test]
fn list_supported_types_lists_all_formats() {
    let dir = TempDir::new().unwrap();
    sopsy(dir.path())
        .arg("list-supported-types")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("dotenv")
                .and(predicate::str::contains("yaml"))
                .and(predicate::str::contains("json"))
                .and(predicate::str::contains("ini"))
                .and(predicate::str::contains("binary")),
        );
}

/// A temp repo with a real age key, its `.sops.yaml`, and `SOPS_AGE_KEY_FILE`
/// already set on every command [`WriteRepo::sopsy`] returns.
struct WriteRepo {
    dir: TempDir,
    key_file: PathBuf,
}

impl WriteRepo {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let (public_key, key_file) = age_key(dir.path());
        write_sops_yaml(dir.path(), &public_key);
        Self { dir, key_file }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn sopsy(&self) -> assert_cmd::Command {
        let mut cmd = sopsy(self.dir.path());
        cmd.env("SOPS_AGE_KEY_FILE", &self.key_file);
        cmd.env_remove("SOPSY_ASSUME_YES");
        cmd
    }

    /// Every `.bak` file in the repo.
    fn backups(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().ends_with(".bak"))
            .collect()
    }
}

#[test]
fn write_flag_round_trips_dotenv_yaml_and_json() {
    let cases = [
        (".env", "PASSWORD=hunter2\n"),      // pragma: allowlist secret
        ("app.yaml", "password: hunter2\n"), // pragma: allowlist secret
        ("app.json", "{\n\t\"password\": \"hunter2\"\n}"), // pragma: allowlist secret
    ];
    for (name, plain) in cases {
        let repo = WriteRepo::new();
        std::fs::write(repo.path(name), plain).unwrap();
        repo.sopsy()
            .args(["encrypt", name, "-w"])
            .assert()
            .success();
        let encrypted = format!("{name}.encrypted");
        let ciphertext = std::fs::read_to_string(repo.path(&encrypted)).unwrap();
        assert!(!ciphertext.contains("hunter2"), "{name} must be encrypted");

        std::fs::remove_file(repo.path(name)).unwrap();
        repo.sopsy()
            .args(["decrypt", &encrypted, "--write"])
            .assert()
            .success();
        let restored = std::fs::read_to_string(repo.path(name)).unwrap();
        assert!(restored.contains("hunter2"), "{name}: {restored}");
        if name == ".env" {
            assert_eq!(restored, plain);
        }
    }
}

#[test]
fn secrets_alias_write_flag_behaves_the_same() {
    let repo = WriteRepo::new();
    std::fs::write(repo.path(".env"), "A=1\n").unwrap();
    repo.sopsy()
        .args(["secrets", "encrypt", ".env", "-w"])
        .assert()
        .success();
    std::fs::remove_file(repo.path(".env")).unwrap();
    repo.sopsy()
        .args(["secrets", "decrypt", ".env.encrypted", "-w"])
        .assert()
        .success();
    assert_eq!(std::fs::read_to_string(repo.path(".env")).unwrap(), "A=1\n");
}

#[test]
fn write_flag_rejects_the_wrong_suffix() {
    let repo = WriteRepo::new();
    std::fs::write(repo.path("x.encrypted"), "A=1\n").unwrap();
    std::fs::write(repo.path(".env"), "A=1\n").unwrap();
    repo.sopsy()
        .args(["encrypt", "x.encrypted", "-w"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already ends in"));
    repo.sopsy()
        .args(["decrypt", ".env", "-w"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("use `-o`"));
}

#[test]
fn existing_target_without_a_flag_is_an_error_and_left_untouched() {
    let repo = WriteRepo::new();
    std::fs::write(repo.path(".env"), "A=1\n").unwrap();
    repo.sopsy()
        .args(["encrypt", ".env", "-w"])
        .assert()
        .success();
    std::fs::write(repo.path(".env"), "LOCAL=edit\n").unwrap();

    repo.sopsy()
        .args(["decrypt", ".env.encrypted", "-w"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("pass `--overwrite`"));
    assert_eq!(
        std::fs::read_to_string(repo.path(".env")).unwrap(),
        "LOCAL=edit\n"
    );

    // `-o` follows the same rules.
    repo.sopsy()
        .args(["decrypt", ".env.encrypted", "-o", ".env"])
        .assert()
        .failure();
    let before = std::fs::read(repo.path(".env.encrypted")).unwrap();
    repo.sopsy()
        .args(["encrypt", ".env", "-w"])
        .assert()
        .failure();
    assert_eq!(std::fs::read(repo.path(".env.encrypted")).unwrap(), before);
    assert!(repo.backups().is_empty());
}

#[test]
fn overwrite_on_decrypt_backs_up_the_old_plaintext() {
    let repo = WriteRepo::new();
    std::fs::write(repo.path(".env"), "A=1\n").unwrap();
    repo.sopsy()
        .args(["encrypt", ".env", "-w"])
        .assert()
        .success();
    std::fs::write(repo.path(".env"), "LOCAL=edit\n").unwrap();

    repo.sopsy()
        .args(["decrypt", ".env.encrypted", "-w", "-O"])
        .assert()
        .success();
    assert_eq!(std::fs::read_to_string(repo.path(".env")).unwrap(), "A=1\n");
    let backups = repo.backups();
    assert_eq!(backups.len(), 1, "{backups:?}");
    let name = backups[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(
        name.starts_with(".env.") && name.ends_with(".bak"),
        "{name}"
    );
    assert_eq!(
        std::fs::read_to_string(&backups[0]).unwrap(),
        "LOCAL=edit\n"
    );
}

#[test]
fn overwrite_on_encrypt_replaces_without_a_backup() {
    let repo = WriteRepo::new();
    std::fs::write(repo.path(".env"), "A=1\n").unwrap();
    repo.sopsy()
        .args(["encrypt", ".env", "-w"])
        .assert()
        .success();
    std::fs::write(repo.path(".env"), "A=2\n").unwrap();
    repo.sopsy()
        .args(["encrypt", ".env", "-w", "--overwrite"])
        .assert()
        .success();
    assert!(repo.backups().is_empty());
    repo.sopsy()
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout("A=2\n");
}

#[test]
fn yes_flag_and_assume_yes_env_overwrite_with_a_backup() {
    let repo = WriteRepo::new();
    std::fs::write(repo.path(".env"), "A=1\n").unwrap();
    repo.sopsy()
        .args(["encrypt", ".env", "-w"])
        .assert()
        .success();

    std::fs::write(repo.path(".env"), "LOCAL=1\n").unwrap();
    repo.sopsy()
        .args(["--yes", "decrypt", ".env.encrypted", "-w"])
        .assert()
        .success();
    assert_eq!(std::fs::read_to_string(repo.path(".env")).unwrap(), "A=1\n");
    assert_eq!(repo.backups().len(), 1);

    std::fs::write(repo.path(".env"), "LOCAL=2\n").unwrap();
    // Backups are stamped to the second; wait so the second one gets a new name.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    repo.sopsy()
        .env("SOPSY_ASSUME_YES", "1")
        .args(["decrypt", ".env.encrypted", "-w"])
        .assert()
        .success();
    assert_eq!(std::fs::read_to_string(repo.path(".env")).unwrap(), "A=1\n");
    assert_eq!(repo.backups().len(), 2);
}

#[test]
fn failed_decrypt_leaves_an_existing_target_unchanged() {
    let repo = WriteRepo::new();
    std::fs::write(repo.path(".env.encrypted"), "not sops at all\n").unwrap();
    std::fs::write(repo.path(".env"), "KEEP=me\n").unwrap();
    repo.sopsy()
        .args(["decrypt", ".env.encrypted", "-w", "-O"])
        .assert()
        .failure();
    assert_eq!(
        std::fs::read_to_string(repo.path(".env")).unwrap(),
        "KEEP=me\n"
    );
    assert!(repo.backups().is_empty());
}

/// Without a TTY or a flag, a decrypt over an existing file can only fail, so
/// it fails before sops (or a YubiKey touch) runs at all.
#[test]
fn a_doomed_decrypt_fails_before_running_sops() {
    let repo = WriteRepo::new();
    std::fs::write(repo.path(".env.encrypted"), "never read\n").unwrap();
    std::fs::write(repo.path(".env"), "KEEP=me\n").unwrap();
    repo.sopsy()
        .env("SOPSY_SOPS_BIN", "/nonexistent/sopsy-test-sops")
        .args(["decrypt", ".env.encrypted", "-w"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("pass `--overwrite`"));
    assert_eq!(
        std::fs::read_to_string(repo.path(".env")).unwrap(),
        "KEEP=me\n"
    );
}

/// A repository set up before `init` wrote `*.bak` gets the rule the first
/// time a plaintext backup is made in it, so the backup can't be committed.
#[test]
fn a_backup_in_a_repo_without_the_rule_adds_it_to_gitignore() {
    let repo = WriteRepo::new();
    let git = |args: &[&str]| {
        let status = StdCommand::new("git")
            .arg("-C")
            .arg(repo.dir.path())
            .args(args)
            .status()
            .unwrap();
        status.success()
    };
    assert!(git(&["init", "-q"]));
    std::fs::write(repo.path(".gitignore"), "age.key\n").unwrap();
    std::fs::write(repo.path("app.yaml"), "password: old\n").unwrap();
    repo.sopsy()
        .args(["encrypt", "app.yaml", "-w"])
        .assert()
        .success();
    repo.sopsy()
        .args(["decrypt", "app.yaml.encrypted", "-w", "-O"])
        .assert()
        .success()
        .stdout(predicate::str::contains("added `*.bak` to .gitignore"));

    let backups = repo.backups();
    assert_eq!(backups.len(), 1, "{backups:?}");
    let backup = backups[0].to_string_lossy().to_string();
    assert!(
        git(&["check-ignore", "-q", &backup]),
        "{backup} must be ignored"
    );
    let gitignore = std::fs::read_to_string(repo.path(".gitignore")).unwrap();
    assert_eq!(gitignore, "age.key\n*.bak\n");
}
