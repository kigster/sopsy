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
                "recipients:\n  - name: ada\n    public_key: {HERE}\n  - name: break-glass\n    \
                 public_key: {BREAK_GLASS}\n    break_glass: true\n"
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
            .env_remove("CI")
            .env_remove("SOPSY_REMEMBER_PROJECTS");
        command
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
fn a_key_that_would_survive_is_another_way_in() {
    let home = Home::new();
    for other in [YUBIKEY, OTHER_MAC, BREAK_GLASS] {
        let project = home.project("safe", &["APP_TOKEN"], &[HERE, other]);
        let report = home.doctor(&project, &[]);
        assert!(
            report.contains("✔ this project: another key can open it"),
            "{other}: {report}"
        );
        assert!(!report.contains("nobody"), "{other}: {report}");
    }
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
        report.contains("cannot judge 1 file, which needs keys from several key groups"),
        "{report}"
    );
    assert!(
        report.contains("another key can open its other files"),
        "{report}"
    );
    std::fs::write(project.join(".env.encrypted"), &grouped).unwrap();
    let report = home.doctor(&project, &[]);
    assert!(report.contains("cannot judge 2 files"), "{report}");
    assert!(!report.contains("another key can open"), "{report}");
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

#[test]
fn every_other_project_within_reach_is_checked() {
    let home = Home::new();
    let current = home.project("current", &["HELLO"], &[HERE, YUBIKEY]);
    let real = home.project("real", &["APP_TOKEN"], &[HERE]);
    let gone = home.dir.path().join("gone");
    let broken = home.project("broken", &["APP_TOKEN"], &[HERE]);
    std::fs::write(broken.join(".sopsy.yml"), "recipients: 1\n").unwrap();
    std::fs::create_dir_all(home.dir.path().join("config")).unwrap();
    let mut list = "first_used,location,mount_point,path\n".to_string();
    for (location, point, path) in [
        ("local", "", current.as_path()),
        ("local", "", &real),
        ("local", "", &gone),
        ("local", "", &broken),
        ("network", "/net/share", Path::new("/net/share/app")),
        ("mounted", "/Volumes/None", Path::new("/Volumes/None/app")),
        ("unknown", "", Path::new("/somewhere/app")),
    ] {
        list.push_str(&format!(
            "2026-01-02T03:04:05Z,{location},{point},{}\n",
            path.display()
        ));
    }
    std::fs::write(home.dir.path().join("config/projects.csv"), list).unwrap();

    let report = home.doctor(&current, &[]);
    for expected in [
        "✔ this project: another key can open it".to_string(),
        format!("✗ {}: nobody could open it again", real.display()),
        format!("⚠ {}: cannot be checked", broken.display()),
        "/net/share/app: skipped, it is on a network drive".into(),
        "/Volumes/None/app: skipped, its volume is not mounted".into(),
        "/somewhere/app: skipped, sopsy cannot tell".into(),
        "only the projects sopsy has seen on this machine".into(),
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
        .stdout(contains("this project:").and(contains("/net/share").not()));
}

#[test]
fn a_key_without_a_noted_public_key_leaves_a_doubt() {
    let home = Home::new();
    home.write_keys("AGE-PLUGIN-SE-1VESKKEFS3385X7\n");
    let project = home.project("real", &["APP_TOKEN"], &[HERE]);
    let report = home.doctor(&project, &[]);
    assert!(report.contains("no public key is noted"), "{report}");
    assert!(report.contains("(line 1)"), "{report}");
    home.write_keys("age-encryption.org/v1\n");
    let report = home.doctor(&project, &[]);
    assert!(report.contains("encrypted with a passphrase"), "{report}");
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
