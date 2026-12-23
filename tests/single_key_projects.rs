//! `sopsy doctor` and `sopsy check` warn about projects with one way in. The
//! encrypted files are made by hand, since nothing here decrypts them.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;
use predicates::str::contains;

const HERE: &str = "age1se1qhere";
const ALSO_HERE: &str = "age1se1qalsohere";
const YUBIKEY: &str = "age1yubikey1qmine";
const OTHER_MAC: &str = "age1se1qother";
const BREAK_GLASS: &str = "age1qbreakglass";
const UNDECLARED: &str = "age1qwho";

const SAFE: &str = "✔ this project: a key outside this machine opens every encrypted file";
const CANNOT_TELL: &str =
    "⚠ this project: sopsy cannot tell whether a key outside this machine opens 1 file";

/// A home with a keys file for two Enclave keys and a YubiKey.
struct Home {
    dir: TempDir,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            dir: TempDir::new().unwrap(),
        };
        home.write_keys(&format!(
            "# public key: {HERE}\nAGE-PLUGIN-SE-1VESKKEFS3385X7\n\
             # public key: {ALSO_HERE}\nAGE-PLUGIN-SE-1VESKKEF3V8NPMV\n\
             # public key: {YUBIKEY}\nAGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX\n"
        ));
        home
    }

    fn write_keys(&self, contents: &str) {
        std::fs::write(self.dir.path().join("keys.txt"), contents).unwrap();
    }

    /// A project whose `.env.encrypted` has `variables` for `recipients`.
    fn project(&self, name: &str, variables: &[&str], recipients: &[&str]) -> PathBuf {
        let root = self.dir.path().canonicalize().unwrap().join(name);
        std::fs::create_dir_all(&root).unwrap();
        let git = std::process::Command::new("git")
            .args(["init", "-q"])
            .arg(&root)
            .status()
            .unwrap();
        assert!(git.success());
        let write =
            |name: &str, contents: String| std::fs::write(root.join(name), contents).unwrap();
        write(
            ".sopsy.yml",
            format!(
                "recipients:\n  - name: ada\n    public_key: {HERE}\n    username: ada\n  \
                 - name: bob\n    public_key: {OTHER_MAC}\n    username: bob\n    store: enclave\n  \
                 - name: break-glass\n    public_key: {BREAK_GLASS}\n    break_glass: true\n"
            ),
        );
        write(
            ".sops.yaml",
            format!(
                "creation_rules:\n  - path_regex: \\.encrypted$\n    age: '{}'\n",
                recipients.join(",")
            ),
        );
        write(".gitignore", ".env\n".into());
        write(".env.encrypted", encrypted(variables, recipients));
        root
    }

    fn sopsy(&self, project: &Path) -> Command {
        let mut command = support::sopsy();
        command
            .current_dir(project)
            .env("SOPSY_KEYS_FILE", self.dir.path().join("keys.txt"))
            .env("SOPSY_CONFIG_DIR", self.dir.path().join("config"))
            .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
            .env("USER", "ada")
            .timeout(std::time::Duration::from_secs(60))
            .env_remove("CI")
            .env_remove("SOPSY_REMEMBER_PROJECTS");
        command
    }

    /// Let sopsy know `projects`, each `(location, mount point, path)`.
    fn list_projects(&self, projects: &[(&str, &str, &Path)]) {
        let mut list = "first_used,location,mount_point,path\n".to_string();
        for (location, point, path) in projects {
            list.push_str(&format!(
                "2026-01-02T03:04:05Z,{location},{point},\"{}\"\n",
                path.display()
            ));
        }
        std::fs::create_dir_all(self.dir.path().join("config")).unwrap();
        std::fs::write(self.dir.path().join("config/projects.csv"), list).unwrap();
    }

    /// [`Home::doctor`] for a project where something never answers.
    fn impatient_doctor(&self, project: &Path) -> String {
        let run = self
            .sopsy(project)
            .env("SOPSY_TOOL_ANSWER_SECONDS", "1")
            .arg("doctor")
            .assert()
            .success();
        String::from_utf8(run.get_output().stdout.clone())
            .unwrap()
            .split_once("If this machine were lost")
            .map_or(String::new(), |(_, section)| section.to_string())
    }

    /// What the doctor says about lost machines when run in `project`.
    fn doctor(&self, project: &Path, options: &[&str]) -> String {
        let output = self
            .sopsy(project)
            .arg("doctor")
            .args(options)
            .assert()
            .success();
        let output = String::from_utf8(output.get_output().stdout.clone()).unwrap();
        output
            .split_once("If this machine were lost")
            .map_or(String::new(), |(_, section)| section.to_string())
    }
}

fn encrypted(variables: &[&str], recipients: &[&str]) -> String {
    let mut text = String::new();
    for name in variables {
        text.push_str(&format!("{name}=ENC[AES256_GCM,data:hidden]\n"));
    }
    for (index, recipient) in recipients.iter().enumerate() {
        text.push_str(&format!(
            "sops_age__list_{index}__map_recipient={recipient}\n"
        ));
    }
    text + "sops_mac=ENC[AES256_GCM,data:mac]\n"
}

#[test]
fn keys_of_one_machine_are_one_way_in() {
    let home = Home::new();
    for recipients in [&[HERE][..], &[HERE, ALSO_HERE]] {
        let project = home.project("real", &["APP_TOKEN"], recipients);
        let report = home.doctor(&project, &[]);
        assert!(
            report.contains("✗ this project: nobody could open it again"),
            "{report}"
        );
        assert!(report.contains("sopsy recipient break-glass"), "{report}");
        assert!(report.contains("--store yubikey"), "{report}");
        for hidden in ["APP_TOKEN", ".env.encrypted", "data:hidden"] {
            assert!(!report.contains(hidden), "{report}");
        }
    }
}

#[test]
fn a_key_known_to_be_elsewhere_is_another_way_in() {
    let home = Home::new();
    for (other, expected) in [
        (YUBIKEY, SAFE),
        (OTHER_MAC, SAFE),
        (BREAK_GLASS, SAFE),
        (UNDECLARED, CANNOT_TELL),
    ] {
        let project = home.project("safe", &["APP_TOKEN"], &[HERE, other]);
        let report = home.doctor(&project, &[]);
        assert!(report.contains(expected), "{other}: {report}");
        assert!(!report.contains("nobody"), "{other}: {report}");
        assert_eq!(report.contains('✔'), expected == SAFE, "{other}: {report}");
    }
}

/// The keys file in use may hide the one with this machine's own keys.
#[test]
fn keys_in_the_default_keys_file_are_seen_too() {
    let home = Home::new();
    let project = home.project("real", &["APP_TOKEN"], &[HERE, "age1qkeychain"]);
    let user_home = home.dir.path().join("home");
    for directory in ["Library/Application Support/sops/age", ".config/sops/age"] {
        let directory = user_home.join(directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::copy(home.dir.path().join("keys.txt"), directory.join("keys.txt")).unwrap();
        std::fs::write(directory.join("sopsy-keychain.txt"), "age1qkeychain\n").unwrap();
    }
    home.write_keys("");
    let run = |home_directory: &Path| {
        home.sopsy(&project)
            .env("HOME", home_directory)
            .env_remove("XDG_CONFIG_HOME")
            .arg("doctor")
            .assert()
            .success()
    };
    run(&user_home).stdout(contains("✗ this project: nobody could open it again"));
    run(&home.dir.path().join("empty"))
        .stdout(contains("it finds none of the keys on this machine"));
}

/// The names are printed only for someone who asks, and never a value.
#[test]
fn verbose_names_files_and_variables() {
    let home = Home::new();
    let project = home.project("real", &["APP_TOKEN", "NAME"], &[HERE]);
    let report = home.doctor(&project, &["-v"]);
    assert!(report.contains(".env.encrypted"), "{report}");
    assert!(report.contains("variables: APP_TOKEN, NAME"), "{report}");
    assert!(!report.contains("hidden"), "{report}");
}

#[test]
fn a_trial_gets_a_mild_note() {
    let home = Home::new();
    let project = home.project("trial", &["HELLO"], &[HERE]);
    let report = home.doctor(&project, &[]);
    assert!(report.contains("ℹ this project: nobody"), "{report}");
    assert!(report.contains("looks like a trial"), "{report}");
    assert!(!report.contains('✗'), "{report}");
}

/// Nothing useful is in the file yet, whatever its variables are named.
#[test]
fn a_project_straight_from_init_is_a_trial() {
    let home = Home::new();
    for (variables, mark) in [
        (&["DATABASE_URL", "API_KEY"][..], 'ℹ'),
        (&["DATABASE_URL"], 'ℹ'),
        (&["DATABASE_URL", "API_KEY", "HELLO"], '✗'),
    ] {
        let project = home.project("fresh", variables, &[HERE]);
        let report = home.doctor(&project, &[]);
        assert!(
            report.contains(&format!("{mark} this project: nobody could open it again")),
            "{variables:?}: {report}"
        );
    }
}

/// Any one key of such a file is not enough, so counting them would mislead.
#[test]
fn a_file_with_key_groups_is_not_judged() {
    let home = Home::new();
    let project = home.project("grouped", &["APP_TOKEN"], &[HERE, YUBIKEY]);
    let grouped = format!(
        "APP_TOKEN=ENC[x]\n\
         sops_key_groups__list_0__map_age__list_0__map_recipient={HERE}\n\
         sops_key_groups__list_1__map_age__list_0__map_recipient={YUBIKEY}\nsops_mac=ENC[y]\n"
    );
    std::fs::write(project.join("app.encrypted"), &grouped).unwrap();
    let report = home.doctor(&project, &[]);
    assert!(
        report.contains("cannot tell who can open 1 file: keys from several key groups"),
        "{report}"
    );
    assert!(!report.contains('✔'), "{report}");
    std::fs::write(project.join(".env.encrypted"), &grouped).unwrap();
    let report = home.doctor(&project, &[]);
    assert!(
        report.contains("cannot tell who can open 2 files"),
        "{report}"
    );
    assert!(!report.contains('✔'), "{report}");
}

#[test]
fn files_are_judged_one_by_one() {
    let home = Home::new();
    let project = home.project("mixed", &["APP_TOKEN"], &[HERE, YUBIKEY]);
    std::fs::write(
        project.join("app.yaml.encrypted"),
        format!("a: ENC[x]\nsops:\n  age:\n    - recipient: {HERE}\n"),
    )
    .unwrap();
    std::fs::write(project.join("broken.encrypted"), "ENC[x]\n").unwrap();
    let report = home.doctor(&project, &[]);
    assert!(
        report.contains("nobody could open 1 of its 2 files again"),
        "{report}"
    );
    assert!(
        report.contains("1 file is encrypted for other keys than .sops.yaml lists"),
        "{report}"
    );
    assert!(
        report.contains("cannot read who can open 1 file"),
        "{report}"
    );
}

/// People paste the report, so the other projects are only counted.
#[test]
fn other_projects_are_counted_and_named_only_on_request() {
    let home = Home::new();
    let current = home.project("current", &["HELLO"], &[HERE, YUBIKEY]);
    let real = home.project("real", &["APP_TOKEN"], &[HERE]);
    let trial = home.project("trial", &["HELLO"], &[HERE]);
    let safe = home.project("safe", &["APP_TOKEN"], &[HERE, YUBIKEY]);
    let empty = home.project("empty", &["APP_TOKEN"], &[HERE]);
    std::fs::remove_file(empty.join(".env.encrypted")).unwrap();
    std::fs::write(
        safe.join(".sops.yaml"),
        "creation_rules:\n  - age: age1qx\n",
    )
    .unwrap();
    let unknown = home.project("unknown", &["APP_TOKEN"], &[HERE, UNDECLARED]);
    let gone = home.dir.path().join("gone");
    let broken = home.project("broken", &["APP_TOKEN"], &[HERE]);
    std::fs::write(broken.join(".sopsy.yml"), "recipients: 1\n").unwrap();
    home.list_projects(&[
        ("local", "", &current),
        ("local", "", &real),
        ("local", "", &trial),
        ("local", "", &safe),
        ("local", "", &empty),
        ("local", "", &unknown),
        ("local", "", &gone),
        ("local", "", &broken),
        ("network", "/net/share", Path::new("/net/share/app")),
        ("mounted", "/Volumes/None", Path::new("/Volumes/None/app")),
        ("unknown", "", Path::new("/somewhere/app")),
    ]);

    let report = home.doctor(&current, &[]);
    for expected in [
        SAFE,
        "✗ 1 other project can be opened in full only by this machine: run `sopsy doctor --all`",
        "ℹ 1 other project can be opened in full only by this machine, but may be trials",
        "⚠ 2 other projects: cannot tell",
        "✔ 1 other project can be opened with a key outside this machine",
        "1 other project without encrypted files",
        "1 other project with files encrypted for other keys",
        "1 other project skipped: on a network drive",
        "1 other project skipped: on a volume that is not mounted",
        "1 other project skipped: sopsy cannot tell what drive",
        "only the projects sopsy has seen on this machine",
    ] {
        assert!(report.contains(expected), "{expected}: {report}");
    }
    assert!(!report.contains('/'), "a path is in {report}");
    for options in [&["doctor"][..], &["doctor", "-v"]] {
        let run = home.sopsy(&current).args(options).assert().success();
        let output = run.get_output();
        for printed in [&output.stdout, &output.stderr] {
            let printed = String::from_utf8_lossy(printed);
            for project in [&current, &real, &trial, &safe, &empty, &unknown, &broken] {
                let path = project.to_str().unwrap();
                assert!(!printed.contains(path), "{options:?}: {path}: {printed}");
            }
            assert!(!printed.contains("/net/share"), "{options:?}: {printed}");
        }
    }
    let verbose = home.doctor(&current, &["-v"]);
    assert!(verbose.contains("✗ 1 other project"), "{verbose}");
    assert!(!verbose.contains("APP_TOKEN"), "{verbose}");

    let report = home.doctor(&current, &["--all"]);
    for expected in [
        "names your other projects".to_string(),
        format!("✗ {}: nobody could open it again", real.display()),
        format!("✔ {}: a key outside this machine", safe.display()),
        format!("⚠ {}: sopsy cannot tell whether", unknown.display()),
        format!("⚠ {}: cannot be checked: ", broken.display()),
        "/net/share/app: skipped, on a network drive".into(),
    ] {
        assert!(report.contains(&expected), "{expected}: {report}");
    }
    assert!(!report.contains("gone"), "{report}");
    assert!(
        !report.contains(&format!("{}:", current.display())),
        "{report}"
    );

    home.sopsy(&current)
        .env("SOPSY_REMEMBER_PROJECTS", "0")
        .arg("doctor")
        .assert()
        .success()
        .stdout(contains("this project:").and(contains("other project").not()));
}

/// Whatever sopsy did not look at may be a file only this machine opens.
#[test]
fn a_file_sopsy_did_not_look_at_leaves_no_good_news() {
    type Hide = fn(&Path);
    let one_way = |path: &Path| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, encrypted(&["APP_TOKEN"], &[HERE])).unwrap();
    };
    let cases: [(&str, &str, Hide); 7] = [
        ("symlink", "`link.encrypted`: it is a symlink", |root| {
            std::os::unix::fs::symlink(".env.encrypted", root.join("link.encrypted")).unwrap();
        }),
        (
            "hard link",
            "`twin.encrypted`: it has other hard links",
            |root| {
                std::fs::hard_link(root.join("a/one.encrypted"), root.join("twin.encrypted"))
                    .unwrap();
            },
        ),
        ("rules", "uses regex syntax sopsy cannot follow", |root| {
            let rules = "creation_rules:\n  - path_regex: (a|b)?\\.encrypted$\n    age: age1qx\n";
            std::fs::write(root.join(".sops.yaml"), rules).unwrap();
        }),
        (
            "missing",
            "`gone.encrypted` is tracked but missing",
            |root| {
                std::fs::copy(root.join(".env.encrypted"), root.join("gone.encrypted")).unwrap();
                let git = std::process::Command::new("git")
                    .arg("-C")
                    .arg(root)
                    .args(["add", "gone.encrypted"])
                    .status();
                assert!(git.unwrap().success());
                std::fs::remove_file(root.join("gone.encrypted")).unwrap();
            },
        ),
        ("glob", "`../*.encrypted` climbs out", |root| {
            let path = root.join(".sopsy.yml");
            let config = std::fs::read_to_string(&path).unwrap();
            std::fs::write(path, config + "encrypted_globs: ['../*.encrypted']\n").unwrap();
        }),
        ("huge", "`huge.encrypted`: it is too large", |root| {
            let file = std::fs::File::create(root.join("huge.encrypted")).unwrap();
            file.set_len(100 << 30).unwrap();
        }),
        ("pipe", "`.gitignore`", |root| {
            std::fs::remove_file(root.join(".gitignore")).unwrap();
            make_fifo(&root.join(".gitignore"));
        }),
    ];
    for (name, expected, hide) in cases {
        let home = Home::new();
        let project = home.project("hiding", &["APP_TOKEN"], &[HERE, YUBIKEY]);
        assert!(home.doctor(&project, &[]).contains(SAFE), "{name}");
        if name == "hard link" {
            one_way(&project.join("a/one.encrypted"));
        }
        hide(&project);
        let report = if name == "pipe" {
            home.impatient_doctor(&project)
        } else {
            home.doctor(&project, &[])
        };
        let expected = if name == "pipe" {
            "no answer within"
        } else {
            expected
        };
        assert!(
            report.contains("did not look at every file"),
            "{name}: {report}"
        );
        assert!(report.contains(expected), "{name}: {report}");
        assert!(!report.contains('✔'), "{name}: {report}");
    }
}

/// A pipe has no end until someone writes to it.
#[test]
fn a_pipe_in_a_project_hangs_nothing() {
    for name in [
        ".sopsy.yml",
        ".sops.yaml",
        ".gitignore",
        ".env.encrypted",
        ".sopsy.sha",
    ] {
        let home = Home::new();
        let current = home.project("current", &["HELLO"], &[HERE, YUBIKEY]);
        let other = home.project("other", &["APP_TOKEN"], &[HERE, YUBIKEY]);
        home.list_projects(&[("local", "", &other)]);
        for root in [&other, &current] {
            let _ = std::fs::remove_file(root.join(name));
            make_fifo(&root.join(name));
            let report = home.impatient_doctor(&current);
            assert!(
                name == ".sopsy.sha" || !report.contains("✔ 1 other project"),
                "{name}: {report}"
            );
        }
    }
}

fn make_fifo(path: &Path) {
    let status = std::process::Command::new("mkfifo").arg(path).status();
    assert!(status.unwrap().success());
}

/// A command that reads or writes the checksum must not wait either.
#[test]
fn a_pipe_as_the_checksum_is_refused() {
    let home = Home::new();
    let project = home.project("piped", &["APP_TOKEN"], &[HERE]);
    make_fifo(&project.join(".sopsy.sha"));
    home.sopsy(&project)
        .arg("doctor")
        .assert()
        .success()
        .stdout(contains("cannot read .sopsy.sha, so it was left alone"));
    home.sopsy(&project)
        .args(["recipient", "add", "cyd", "-p", "age1se1qcyd", "-y"])
        .assert()
        .failure()
        .stderr(contains("cannot read").and(contains(".sopsy.sha")));
}

/// The private half of a "break-glass" key may be in any place `sops` reads.
#[test]
fn a_key_in_any_place_of_sops_leaves_no_good_news() {
    let home = Home::new();
    let project = home.project("real", &["APP_TOKEN"], &[HERE, BREAK_GLASS]);
    assert!(home.doctor(&project, &[]).contains(SAFE));
    let xdg = home.dir.path().join("xdg");
    std::fs::create_dir_all(xdg.join("sops/age")).unwrap();
    let stand_in = "AGE-SECRET-KEY-1STANDIN";
    let vault = format!("# public key: {BREAK_GLASS}\n{stand_in}\n");
    std::fs::write(xdg.join("sops/age/keys.txt"), vault).unwrap();
    let ran = home.dir.path().join("ran");
    for (name, value) in [
        ("XDG_CONFIG_HOME", xdg.display().to_string()),
        ("SOPS_AGE_KEY", stand_in.into()),
        ("SOPS_AGE_KEY_CMD", format!("touch {}", ran.display())),
    ] {
        let run = home.sopsy(&project).env(name, value).arg("doctor").assert();
        let output = run.success().get_output().stdout.clone();
        let report = String::from_utf8(output).unwrap();
        assert!(report.contains(CANNOT_TELL), "{name}: {report}");
        assert!(!report.contains(SAFE), "{name}: {report}");
        assert!(!report.contains("STANDIN"), "{name}: {report}");
    }
    assert!(!ran.exists(), "the command was run");
}

/// The secret keys `age-keygen` makes now, with their public keys: one of each
/// kind it knows.
fn new_plaintext_keys() -> Vec<(String, String)> {
    let mut made = Vec::new();
    for kind in ["-pq=false", "-pq"] {
        let output = std::process::Command::new("age-keygen")
            .arg(kind)
            .output()
            .unwrap();
        let printed = String::from_utf8(output.stdout).unwrap();
        let line = |start: &str| printed.lines().find_map(|line| line.strip_prefix(start));
        if let (Some(public), Some(rest)) = (line("# public key: "), line("AGE-SECRET-KEY-")) {
            made.push((format!("AGE-SECRET-KEY-{rest}"), public.to_string()));
        }
    }
    made
}

/// A plaintext key is a known key of this machine, whatever its comment says.
#[test]
fn a_plaintext_key_is_recognised_without_its_comment() {
    let home = Home::new();
    let made = new_plaintext_keys();
    assert!(!made.is_empty(), "age-keygen made no key");
    for (secret, public) in made {
        home.write_keys(&format!("# public key: {OTHER_MAC}\n{secret}\n"));
        let project = home.project("plain", &["APP_TOKEN"], &[&public]);
        let report = home.doctor(&project, &[]);
        assert!(report.contains("✗ this project: nobody"), "{report}");
        let project = home.project("vault", &["APP_TOKEN"], &[&public, BREAK_GLASS]);
        let report = home.doctor(&project, &[]);
        assert!(report.contains(SAFE), "{report}");
    }
}

/// Without an answer from age, sopsy cannot tell, and it never shows the key.
#[test]
fn a_plaintext_key_age_does_not_know_leaves_a_doubt() {
    let home = Home::new();
    let project = home.project("plain", &["APP_TOKEN"], &[HERE, BREAK_GLASS]);
    let (secret, _) = new_plaintext_keys().remove(0);
    home.write_keys(&format!("{secret}\n"));
    let seen = home.dir.path().join("seen");
    let path = home.dir.path().join("age-keygen");
    for (tool, body) in [
        ("missing", None),
        ("failing", Some("cat >&2; exit 1")),
        ("silent", Some("exit 0")),
        ("babbling", Some("cat")),
        ("malformed", Some("echo age1notakey")),
        ("rude", Some("printf 'age1\\033[2J\\n'")),
        ("hanging", Some("exec sleep 60")),
    ] {
        let _ = std::fs::remove_file(&path);
        if let Some(body) = body {
            let script = format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\n\
                 {version}{body}\n",
                seen.display(),
                // One that hangs does so for every question.
                version = if tool == "hanging" {
                    ""
                } else {
                    "[ \"$1\" = --version ] && echo v1.4.0 && exit\n"
                }
            );
            support::write_executable(&path, &script);
        }
        let mut command = home.sopsy(&project);
        if tool == "hanging" {
            command.env("SOPSY_TOOL_ANSWER_SECONDS", "1");
        }
        let run = command
            .env("SOPSY_AGE_KEYGEN_BIN", &path)
            .args(["doctor", "-v"])
            .assert()
            .success();
        let output = run.get_output();
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(report.contains(CANNOT_TELL), "{tool}: {report}");
        assert!(!report.contains(SAFE), "{tool}: {report}");
        let named = format!(
            "{} holds a plaintext private key",
            home.dir.path().join("keys.txt").display()
        );
        assert!(report.contains(&named), "{tool}: {report}");
        for printed in [&output.stdout, &output.stderr] {
            let printed = String::from_utf8_lossy(printed);
            assert!(!printed.contains(&secret), "{tool} shows the key");
            assert!(!printed.contains("notakey"), "{tool}: {printed}");
        }
    }
    let arguments = std::fs::read_to_string(&seen).unwrap();
    assert!(arguments.contains("-y"), "{arguments}");
    assert!(!arguments.contains("SECRET"), "the key is an argument");
}

/// Neither the keychain list nor `vaults.txt` is evidence of the same thing.
/// sopsy does not ask 1Password, so the ✔ says what it takes for granted.
#[test]
fn a_key_in_one_password_is_another_way_in() {
    const CONDITION: &str = "as long as the item is still in 1Password";
    let home = Home::new();
    let project = home.project("vault", &["APP_TOKEN"], &[HERE, "age1qmine"]);
    let keychain = home.dir.path().join("sopsy-keychain.txt");
    std::fs::write(&keychain, "age1qmine\n").unwrap();
    let report = home.doctor(&project, &[]);
    assert!(report.contains("✗ this project: nobody"), "{report}");
    assert!(!report.contains(CONDITION), "{report}");
    std::fs::remove_file(keychain).unwrap();

    let list = "# sopsy: ada\n1password age1qmine op://a/b/c\n";
    std::fs::write(home.dir.path().join("vaults.txt"), list).unwrap();
    let safe = "a key outside this machine opens every encrypted file sopsy manages";
    let report = home.doctor(&project, &[]);
    let line = format!("✔ this project: {safe}, {CONDITION}\n");
    assert!(report.contains(&line), "{report}");

    // Another way in needs no such condition.
    let sound = home.project("sound", &["APP_TOKEN"], &[HERE, "age1qmine", YUBIKEY]);
    let report = home.doctor(&sound, &[]);
    let line = format!("✔ this project: {safe}\n");
    assert!(report.contains(&line), "{report}");

    let current = home.project("current", &["HELLO"], &[HERE, YUBIKEY]);
    let opened = "can be opened with a key outside this machine";
    for (others, expected) in [
        (
            &[("local", "", project.as_path())][..],
            format!("✔ 1 other project {opened}, {CONDITION}\n"),
        ),
        (
            &[("local", "", &project), ("local", "", &sound)],
            format!("✔ 2 other projects {opened}, 1 of them only {CONDITION}\n"),
        ),
        (
            &[("local", "", &sound)],
            format!("✔ 1 other project {opened}\n"),
        ),
    ] {
        home.list_projects(others);
        let report = home.doctor(&current, &[]);
        assert!(report.contains(&expected), "{expected}: {report}");
    }
    home.list_projects(&[("local", "", &project), ("local", "", &sound)]);
    let report = home.doctor(&current, &["--all"]);
    for expected in [
        format!("✔ {}: {safe}, {CONDITION}\n", project.display()),
        format!("✔ {}: {safe}\n", sound.display()),
    ] {
        assert!(report.contains(&expected), "{expected}: {report}");
    }
}

/// The whole story: a red line, the fix it names, and then a ✔. An unrelated
/// plaintext key on the same machine does not stand in the way.
#[test]
fn a_break_glass_key_settles_the_warning() {
    let home = Home::new();
    let project = home.project("story", &["APP_TOKEN"], &[HERE]);
    let member = format!("recipients:\n  - name: ada\n    public_key: {HERE}\n    username: ada\n");
    std::fs::write(project.join(".sopsy.yml"), member).unwrap();
    let (secret, _) = new_plaintext_keys().remove(0);
    let default = home.dir.path().join("home/.config/sops/age");
    std::fs::create_dir_all(&default).unwrap();
    std::fs::write(default.join("keys.txt"), format!("{secret}\n")).unwrap();
    // Re-keys the file for the recipients of .sops.yaml. The real one would ask
    // the Secure Enclave.
    let sops = home.dir.path().join("sops");
    support::write_executable(
        &sops,
        "#!/bin/sh\ncase \"$*\" in *--version*) echo 'sops 3.13.3'; exit;; esac\n\
         for file; do :; done\n\
         { echo 'APP_TOKEN=ENC[x]'; n=0\n\
         for key in $(grep -oE 'age1[0-9a-z]+' .sops.yaml | sort -u); do\n\
         echo \"sops_age__list_${n}__map_recipient=$key\"; n=$((n+1)); done\n\
         echo 'sops_mac=ENC[y]'; } > \"$file\"\n",
    );
    let sopsy = || {
        let mut command = home.sopsy(&project);
        command
            .env("HOME", home.dir.path().join("home"))
            .env("XDG_CONFIG_HOME", home.dir.path().join("home/.config"))
            .env("SOPSY_SOPS_BIN", &sops);
        command
    };
    sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(contains("✗ this project: nobody could open it again"))
        .stdout(contains("sopsy recipient break-glass").and(contains("cannot tell").not()));
    sopsy()
        .args(["recipient", "break-glass", "-o", "vault-key"])
        .env("SOPSY_ASSUME_YES", "1")
        .assert()
        .success();
    assert!(!project.join("vault-key.private").exists());
    sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(contains(SAFE).and(contains("cannot tell").not()));
}

/// The comment of a lost line is above the entry of a YubiKey.
#[test]
fn a_lost_key_is_not_taken_for_the_yubikey_below_it() {
    let home = Home::new();
    let project = home.project("lost", &["APP_TOKEN"], &[HERE]);
    for between in ["# sopsy: yk\n", "", "\n# sopsy: yk\n"] {
        home.write_keys(&format!(
            "# sopsy: ada\n# public key: {HERE}\n{between}# public key: {YUBIKEY}\n\
             AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX\n"
        ));
        let report = home.doctor(&project, &[]);
        assert!(report.contains(CANNOT_TELL), "{report}");
        assert!(
            report.contains("`sopsy recipient break-glass` adds one that does"),
            "{report}"
        );
    }
}

/// A cloned project must not clear or rewrite the report on the others.
#[test]
fn control_characters_from_a_project_are_escaped() {
    let home = Home::new();
    let evil = "\u{1b}[2J\u{1b}[31mEVIL";
    let current = home.project("current", &["APP_TOKEN"], &[HERE]);
    let folder = home.project(&format!("a{evil}"), &[evil, "APP_TOKEN"], &[HERE]);
    std::fs::rename(
        folder.join(".env.encrypted"),
        folder.join(format!("{evil}.encrypted")),
    )
    .unwrap();
    let error = home.project("error", &["APP_TOKEN"], &[HERE]);
    let config = "recipients:\n  - name: ada\n    public_key: age1q\n    \
                  state: \"\\e[2J\\e[31mEVIL\"\n";
    std::fs::write(error.join(".sopsy.yml"), config).unwrap();
    home.list_projects(&[("local", "", &folder), ("local", "", &error)]);
    for (project, options) in [
        (&current, &["-v", "--all"][..]),
        (&folder, &["-v"]),
        (&error, &[]),
        (&error, &["-v"]),
    ] {
        let run = home.sopsy(project).arg("doctor").args(options).assert();
        let output = run.success().get_output().clone();
        let shown = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(shown.contains("EVIL"), "{shown}");
        assert!(!output.stdout.contains(&0x1b), "{shown:?}");
        assert!(!output.stderr.contains(&0x1b), "{shown:?}");
    }
}

#[test]
fn a_key_without_a_noted_public_key_leaves_a_doubt() {
    let home = Home::new();
    home.write_keys("AGE-PLUGIN-SE-1VESKKEFS3385X7\n");
    let project = home.project("real", &["APP_TOKEN"], &[HERE, OTHER_MAC]);
    let report = home.doctor(&project, &[]);
    assert!(report.contains("no public key is noted"), "{report}");
    assert!(report.contains("(line 1)"), "{report}");
    assert!(
        report.contains(CANNOT_TELL) && !report.contains('✔'),
        "{report}"
    );
    home.write_keys("age-encryption.org/v1\n");
    let report = home.doctor(&project, &[]);
    assert!(report.contains("encrypted with a passphrase"), "{report}");
    assert!(
        report.contains(CANNOT_TELL) && !report.contains('✔'),
        "{report}"
    );
}

#[test]
fn outside_a_project_there_is_nothing_to_say() {
    let home = Home::new();
    let empty = home.dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    assert_eq!(home.doctor(&empty, &[]), "");
    let project = home.project("new", &[], &[HERE]);
    std::fs::remove_file(project.join(".env.encrypted")).unwrap();
    let report = home.doctor(&project, &[]);
    assert!(report.contains("no encrypted files yet"), "{report}");
}

/// CI has no keys file, so `check` can only count.
#[test]
fn check_warns_about_a_single_key_and_still_passes() {
    let home = Home::new();
    for (variables, recipients, warns) in [
        (&["APP_TOKEN"][..], &[HERE][..], true),
        (&["APP_TOKEN"], &[HERE, ALSO_HERE], false),
        (&["HELLO"], &[HERE], false),
        (&["DATABASE_URL", "API_KEY"], &[HERE], false),
    ] {
        let project = home.project("checked", variables, recipients);
        let warning = contains("only one key opens 1 of 1 encrypted file(s)");
        let run = home
            .sopsy(&project)
            .env("CI", "true")
            .arg("check")
            .assert()
            .success();
        if warns {
            run.stdout(warning);
        } else {
            run.stdout(warning.not());
        }
    }
}
