//! `sopsy init` run a second time: it loses nothing, admits nobody and refuses
//! what it cannot read, unless `--overwrite` starts over.
//!
//! Runs the real `sops` and `age` with two members' portable keys.

#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;
use serde_yaml_ng::Value;
use sopsy::age::{KeyType, generate_keypair_for};
use sopsy::config::{Config, Recipient};
use sopsy::hardware::Store;
use support::sandbox::Sandbox;

/// The flags of an unattended `init`; key stores do not matter here.
const INIT: [&str; 3] = ["init", "--skip-deps", "--no-emergency-keys"];

/// A person with a portable key.
struct Person {
    public_key: String,
    keys_file: PathBuf,
}

/// The repository of `ada`, the admin, with `grace` approved and `joan` still
/// waiting. `.env.encrypted` and `config/app.env.encrypted` hold secrets, there
/// is no plaintext, and every setting has a value of its own.
struct Repository {
    sandbox: Sandbox,
    people: tempfile::TempDir,
    ada: Person,
    grace: Person,
}

impl Repository {
    fn new() -> Self {
        let sandbox = Sandbox::new();
        let people = tempfile::tempdir().unwrap();
        let ada = person(people.path(), "ada");
        let grace = person(people.path(), "grace");
        let repository = Self {
            sandbox,
            people,
            ada,
            grace,
        };
        let ada = repository.ada.public_key.as_str();
        repository.succeeds(&[
            &INIT[..],
            &["-A", "any", "-n", "ada", "-u", "ada", "-p", ada],
        ]);
        std::fs::create_dir(repository.path("config")).unwrap();
        std::fs::write(repository.path("config/app.env"), "APP=1\n").unwrap();
        let app = "config/app.env.encrypted";
        repository.succeeds(&[&["encrypt", "config/app.env", "-o", app]]);
        std::fs::remove_file(repository.path("config/app.env")).unwrap();
        let grace = repository.grace.public_key.as_str();
        repository.succeeds(&[&["join", "grace", "-p", grace]]);
        repository.succeeds(&[&["approve", "grace"]]);
        let joan = repository.newcomer("joan").public_key;
        repository.succeeds(&[&["join", "joan", "-p", &joan]]);
        std::fs::remove_file(repository.path(".env")).unwrap();

        repository.edit(|raw| {
            let raw = raw
                .replace("join_request_ttl: 72h", "join_request_ttl: 5h")
                .replace("disallowlist: []", "disallowlist: [AWS_*]")
                .replace(
                    "- .env.encrypted\n",
                    "- .env.encrypted\n- 'deep/*.encrypted'\n",
                );
            format!("# Ask Ada before you change this.\n{raw}key_policy: {{allowed: [software]}}\n")
        });
        repository
    }

    fn path(&self, name: &str) -> PathBuf {
        self.sandbox.path().join(name)
    }

    fn newcomer(&self, name: &str) -> Person {
        person(self.people.path(), name)
    }

    /// sopsy as `ada`, with prompts off (`-y`).
    fn sopsy(&self) -> Command {
        let mut command = self.sandbox.sopsy();
        command
            .env("SOPSY_KEYS_FILE", &self.ada.keys_file)
            .env("SOPSY_ASSUME_YES", "1");
        command
    }

    #[track_caller]
    fn succeeds(&self, args: &[&[&str]]) -> String {
        let output = self.sopsy().args(args.concat()).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Edit `.sopsy.yml` by hand and accept the edit.
    fn edit(&self, edit: impl FnOnce(String) -> String) {
        self.edit_only(edit);
        std::fs::remove_file(self.path(".sopsy.sha")).unwrap();
        self.succeeds(&[&["doctor"]]);
        assert!(Config::load_from_dir(self.sandbox.path()).is_ok());
    }

    /// Edit `.sopsy.yml` by hand and leave its checksum stale.
    fn edit_only(&self, edit: impl FnOnce(String) -> String) {
        let edited = edit(self.sandbox.read(".sopsy.yml"));
        std::fs::write(self.path(".sopsy.yml"), edited).unwrap();
    }

    fn settings(&self) -> Value {
        serde_yaml_ng::from_str(&self.sandbox.read(".sopsy.yml")).unwrap()
    }

    fn config(&self) -> Config {
        Config::load_from_dir(self.sandbox.path()).unwrap()
    }

    /// Every file outside `.git`, with its contents.
    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut directories = vec![self.sandbox.path().to_path_buf()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() && !path.ends_with(".git") {
                    directories.push(path);
                } else if path.is_file() {
                    files.insert(path.clone(), std::fs::read(path).unwrap());
                }
            }
        }
        files
    }

    /// Assert that `init` with `args` fails, says `why` and changes no file.
    #[track_caller]
    fn refuses(&self, args: &[&str], why: &str) {
        let before = self.files();
        self.sopsy()
            .args(INIT)
            .args(args)
            .assert()
            .failure()
            .stderr(contains(why));
        assert!(self.files() == before, "a refused init changed a file");
    }

    /// What `who` reads in `file`, or `None` when they cannot.
    fn read_by(&self, who: &Person, file: &str) -> Option<String> {
        let output = self
            .sopsy()
            .env("SOPSY_KEYS_FILE", &who.keys_file)
            .args(["decrypt", file])
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        output.status.success().then_some(text)
    }

    #[track_caller]
    fn assert_both_read_everything(&self) {
        for who in [&self.ada, &self.grace] {
            for (file, secret) in [
                (".env.encrypted", "PASSWORD=hunter2"), // pragma: allowlist secret
                ("config/app.env.encrypted", "APP=1"),
            ] {
                let text = self.read_by(who, file).expect("a member should read it");
                assert!(text.contains(secret), "{file}: {text}");
            }
        }
    }

    /// Assert that `.sops.yaml` lists `people` and nobody else.
    #[track_caller]
    fn assert_rules_list(&self, people: &[&Person]) {
        let rules = self.sandbox.read(".sops.yaml");
        for person in people {
            assert!(rules.contains(&person.public_key), "{rules}");
        }
        let found = rules.matches("age1").count();
        assert_eq!(found, 2 * people.len(), "two rules each: {rules}");
    }
}

fn person(directory: &Path, name: &str) -> Person {
    let pair = generate_keypair_for(KeyType::Classic, true).unwrap();
    let keys_file = directory.join(format!("{name}.txt"));
    std::fs::write(&keys_file, &pair.identity).unwrap();
    Person {
        public_key: pair.public_key.clone(),
        keys_file,
    }
}

fn names(config: &Config) -> Vec<&str> {
    let names = config.recipients.iter().map(|member| member.name.as_str());
    names.collect()
}

#[test]
fn a_second_init_changes_no_file_and_makes_no_key() {
    let repository = Repository::new();
    let before = repository.files();
    let ada = repository.ada.public_key.as_str();
    for flags in [
        &[][..],
        &["--store", "keychain"],
        &["-n", "ada", "-u", "ada", "-p", ada],
        &["-A", "software"],
    ] {
        let printed = repository.succeeds(&[&INIT, flags]);
        assert!(printed.contains("no key is made"), "{printed}");
        assert!(repository.files() == before, "{flags:?} changed a file");
    }
    assert!(!repository.path("keyring").exists());
    repository.assert_both_read_everything();
}

#[test]
fn a_flag_changes_only_its_own_setting() {
    let repository = Repository::new();
    let grace = repository.grace.public_key.clone();
    let original = repository.settings();
    let mut expected = original.clone();

    repository.succeeds(&[&INIT, &["-A", "enclave,keychain"]]);
    expected["key_policy"]["allowed"] = vec!["enclave", "keychain"].into();
    assert_eq!(repository.settings(), expected);

    repository.succeeds(&[&INIT, &["-n", "Grace Hopper", "-p", &grace]]);
    expected["recipients"][1]["name"] = "Grace Hopper".into();
    assert_eq!(repository.settings(), expected);

    repository.succeeds(&[&INIT, &["-u", "ghopper", "-p", &grace]]);
    expected["recipients"][1]["username"] = "ghopper".into();
    assert_eq!(repository.settings(), expected);

    repository.succeeds(&[&INIT, &["-A", "any"]]);
    let settings = expected.as_mapping_mut().unwrap();
    settings.remove("key_policy").unwrap();
    assert_eq!(repository.settings(), expected);

    // The checksum follows, and nobody lost access.
    assert_eq!(names(&repository.config()), ["ada", "Grace Hopper", "joan"]);
    repository.assert_both_read_everything();
}

/// Before, the new key went into `.sops.yaml` unapproved, replaced every member
/// in `.sopsy.yml`, and still could not read a single secret.
#[test]
fn a_new_key_or_person_is_refused() {
    let repository = Repository::new();
    let newcomer = repository.newcomer("newcomer").public_key;
    for flags in [
        &["-p", &newcomer][..],
        &["-n", "ada", "-p", &newcomer],
        &["-n", "newcomer"],
        &["-u", "newcomer"],
        &["-n", "ada", "-u", "newcomer"],
    ] {
        repository.refuses(flags, "sopsy join");
    }
    let grace = repository.grace.public_key.clone();
    repository.refuses(&["-n", "ada", "-p", &grace], "already called `ada`");
}

#[test]
fn a_file_that_cannot_be_read_is_refused() {
    for (edit, problem) in [
        ("recipients: [unclosed", "failed to parse"),
        ("  store: tpm\n", "unknown key store `tpm`"),
        ("  state: suspended\n", "unknown variant `suspended`"),
    ] {
        let repository = Repository::new();
        repository.edit_only(|raw| match edit.strip_prefix("  ") {
            Some(_) => raw.replacen("  username: ada\n", &format!("  username: ada\n{edit}"), 1),
            None => edit.to_string(),
        });
        repository.refuses(&[], problem);
        repository.refuses(&[], "Nothing was changed");
        repository.refuses(&[], "sopsy init --overwrite");
    }
}

/// `init` must not accept an edit that nobody looked at.
#[test]
fn a_file_that_fails_its_checksum_is_refused() {
    let repository = Repository::new();
    repository.edit_only(|raw| raw.replace("5h", "500h"));
    repository.refuses(&[], "run `sopsy doctor`");
}

#[test]
fn a_missing_checksum_is_written_for_the_file_as_it_is() {
    let repository = Repository::new();
    let before = repository.files();
    std::fs::remove_file(repository.path(".sopsy.sha")).unwrap();
    repository.succeeds(&[&INIT]);
    assert!(repository.files() == before);
}

/// Before, the new `.sops.yaml` listed the admin alone, so the next secret was
/// unreadable to everyone else.
#[test]
fn a_missing_sops_yaml_is_written_for_every_active_member() {
    let repository = Repository::new();
    std::fs::remove_file(repository.path(".sops.yaml")).unwrap();
    let printed = repository.succeeds(&[&INIT]);
    assert!(printed.contains("active members: ada, grace."), "{printed}");
    repository.assert_rules_list(&[&repository.ada, &repository.grace]);

    std::fs::write(repository.path("new.env"), "NEW=1\n").unwrap();
    repository.succeeds(&[&["encrypt", "new.env", "-w"]]);
    let read = repository.read_by(&repository.grace, "new.env.encrypted");
    assert_eq!(read.as_deref(), Some("NEW=1\n"));
}

#[test]
fn a_missing_encrypted_file_is_made_for_every_active_member() {
    let repository = Repository::new();
    std::fs::remove_file(repository.path(".env.encrypted")).unwrap();
    repository.succeeds(&[&INIT]);
    assert_eq!(names(&repository.config()), ["ada", "grace", "joan"]);
    for who in [&repository.ada, &repository.grace] {
        let text = repository.read_by(who, ".env.encrypted").unwrap();
        assert!(text.contains("API_KEY=replace-me"), "{text}");
    }
}

/// Neither side is changed: `init` cannot know which one is right.
#[test]
fn a_disagreement_is_reported_and_left_alone() {
    let repository = Repository::new();
    let grace = repository.grace.public_key.clone();
    let rules = repository.sandbox.read(".sops.yaml");
    let without_grace: String = rules
        .replace(&format!(",{grace}"), "")
        .replace(&format!(", {grace}"), "");
    assert_ne!(without_grace, rules);
    std::fs::write(repository.path(".sops.yaml"), without_grace).unwrap();
    let before = repository.files();
    let printed = repository.succeeds(&[&INIT]);
    assert!(
        printed.contains("1 active member is in .sopsy.yml but not in .sops.yaml"),
        "{printed}"
    );
    assert!(printed.contains("`grace`"), "{printed}");
    assert!(repository.files() == before);

    // The other way round: `.sopsy.yml` is gone, so `init` starts a new one.
    std::fs::write(repository.path(".sops.yaml"), rules).unwrap();
    std::fs::remove_file(repository.path(".sopsy.yml")).unwrap();
    std::fs::remove_file(repository.path(".sopsy.sha")).unwrap();
    let ada = repository.ada.public_key.as_str();
    let printed = repository.succeeds(&[&INIT, &["-A", "any", "-n", "ada", "-p", ada]]);
    assert!(
        printed.contains("1 key is in .sops.yaml but not in .sopsy.yml"),
        "{printed}"
    );
    repository.assert_both_read_everything();
}

/// A file with settings but no active member still needs an admin.
#[test]
fn an_admin_is_added_to_a_file_without_active_members() {
    let repository = Repository::new();
    repository.edit(|raw| {
        let mut settings: Value = serde_yaml_ng::from_str(&raw).unwrap();
        let members = settings["recipients"].as_sequence_mut().unwrap();
        members.retain(|member| member["name"] == "joan");
        serde_yaml_ng::to_string(&settings).unwrap()
    });
    let ada = repository.ada.public_key.as_str();
    let mut expected = repository.config();
    let key = ["-s", "keychain", "-p", ada];
    let as_joan = [&["-n", "joan"], &key[..]].concat();
    repository.refuses(&as_joan, "pending request of `joan`");

    repository.succeeds(&[&INIT, &["-n", "ada"], &key]);
    let admin = Recipient::new("ada", ada).with_store(Some(Store::KEYCHAIN));
    expected.recipients.insert(0, admin);
    assert_eq!(repository.config(), expected);
}

#[test]
fn overwrite_lists_what_is_lost_and_needs_consent() {
    let repository = Repository::new();
    let ada = repository.ada.public_key.clone();
    let overwrite = ["--overwrite", "-A", "any", "-n", "ada", "-p", &ada];
    let assert_lists_losses = |printed: &str| {
        for loss in [
            "the members' entries: ada, grace, joan (pending)",
            "your own values of: key_policy.allowed, encrypted_globs, join_request_ttl, \
             dotenv.environment.disallowlist",
            "the creation rules in .sops.yaml, which list 2 key(s)",
            "replaced by placeholders: there is no .env here",
            "Other encrypted files are not re-keyed",
        ] {
            assert!(printed.contains(loss), "{loss}: {printed}");
        }
        // Only the list itself: a random key may well contain "5h".
        let list = printed.lines().filter(|line| line.contains("  - "));
        for line in list {
            for value in ["5h", "AWS_", "software"] {
                assert!(!line.contains(value), "{value}: {line}");
            }
        }
    };

    // No terminal, and no `-y`.
    let before = repository.files();
    let output = support::sopsy()
        .current_dir(repository.sandbox.path())
        .env_remove("SOPSY_ASSUME_YES")
        .args(INIT)
        .args(overwrite)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--yes"));
    assert_lists_losses(&String::from_utf8_lossy(&output.stdout));
    assert!(repository.files() == before);

    let printed = repository.succeeds(&[&INIT, &overwrite]);
    assert_lists_losses(&printed);
    let config = repository.config();
    assert_eq!(names(&config), ["ada"]);
    assert_eq!(config.join_request_ttl, Config::default().join_request_ttl);
    repository.assert_rules_list(&[&repository.ada]);

    // As it said: grace keeps what was encrypted for her, and no more.
    let grace = &repository.grace;
    assert_eq!(repository.read_by(grace, ".env.encrypted"), None);
    let app = repository.read_by(grace, "config/app.env.encrypted");
    assert_eq!(app.as_deref(), Some("APP=1\n"));
}

#[test]
fn overwrite_in_a_new_repository_has_nothing_to_ask() {
    let sandbox = Sandbox::new();
    let people = tempfile::tempdir().unwrap();
    let ada = person(people.path(), "ada");
    support::sopsy()
        .current_dir(sandbox.path())
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env_remove("SOPSY_ASSUME_YES")
        .args(INIT)
        .args(["--overwrite", "-A", "any", "-p", &ada.public_key])
        .assert()
        .success()
        .stdout(contains("You lose").not());
}

#[test]
fn overwrite_replaces_an_unreadable_file_and_keeps_an_ignored_copy() {
    use std::os::unix::fs::PermissionsExt;
    const BROKEN: &str = "agent: {allow_caching: false}\nrecipients: 5\n";
    // `.gitignore` lets git track backups in the second repository.
    for (tracks_backups, copies) in [(false, 1), (true, 0)] {
        let repository = Repository::new();
        repository.edit_only(|_| BROKEN.to_string());
        if tracks_backups {
            let rules = repository.sandbox.read(".gitignore") + "!*.bak\n";
            std::fs::write(repository.path(".gitignore"), rules).unwrap();
        }
        let ada = repository.ada.public_key.as_str();
        let printed = repository.succeeds(&[&INIT, &["--overwrite", "-A", "any", "-p", ada]]);
        assert!(printed.contains("everything in .sopsy.yml"), "{printed}");
        assert_eq!(names(&repository.config()), ["admin"]);

        let is_copy = |path: &PathBuf| path.extension().is_some_and(|end| end == "bak");
        let found: Vec<PathBuf> = repository.files().into_keys().filter(is_copy).collect();
        assert_eq!(found.len(), copies, "{found:?}");
        assert_eq!(printed.contains("No copy of the old"), tracks_backups);
        for copy in found {
            assert_eq!(std::fs::read_to_string(&copy).unwrap(), BROKEN);
            let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let ignored = std::process::Command::new("git")
                .arg("-C")
                .arg(repository.sandbox.path())
                .args(["check-ignore", "-q"])
                .arg(copy)
                .status();
            assert!(ignored.unwrap().success());
        }
    }
}

/// The globs of an unreadable `.sopsy.yml` are unknown, so a file only they
/// select is never found: say that there may be one.
#[test]
fn overwrite_says_that_an_unreadable_file_may_hide_encrypted_files() {
    let repository = Repository::new();
    std::fs::create_dir(repository.path("deep")).unwrap();
    std::fs::rename(
        repository.path("config/app.env.encrypted"),
        repository.path("deep/app.enc"),
    )
    .unwrap();
    std::fs::remove_file(repository.path(".sops.yaml")).unwrap();
    let ada = repository.ada.public_key.as_str();
    let overwrite = ["--overwrite", "-A", "any", "-p", ada];

    repository.edit_only(|raw| raw.replace("deep/*.encrypted", "deep/*.enc") + "x: 1\nx: 2\n");
    let printed = repository.succeeds(&[&INIT, &overwrite]);
    assert!(
        printed.contains("there may be other encrypted files"),
        "{printed}"
    );

    // The new file can be read and selects nothing else, so nothing is hidden.
    let printed = repository.succeeds(&[&INIT, &overwrite]);
    assert!(!printed.contains("ther encrypted files"), "{printed}");
}

/// Nothing says who the members are, and a newcomer's key opens none of the
/// files that are here.
#[test]
fn a_first_init_lists_the_encrypted_files_it_cannot_open() {
    let repository = Repository::new();
    for name in [".sopsy.yml", ".sopsy.sha", ".sops.yaml"] {
        std::fs::remove_file(repository.path(name)).unwrap();
    }
    // Neither is encrypted.
    std::fs::write(repository.path("notes.encrypted"), "plain\n").unwrap();
    std::fs::write(repository.path("notes.txt"), "ENC[\n").unwrap();
    let newcomer = repository.newcomer("newcomer").public_key;
    let before = repository.files();

    // Refused at the first thing it needs, and the files are already listed.
    let output = repository
        .sopsy()
        .env("SOPSY_SOPS_BIN", "/nonexistent/sops")
        .args(INIT)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let printed = String::from_utf8(output.stdout).unwrap();
    assert!(printed.contains("a new key cannot read them"), "{printed}");
    let listed: Vec<&str> = printed
        .lines()
        .filter(|line| line.contains("  - "))
        .collect();
    assert_eq!(listed.len(), 2, "{printed}");
    assert!(listed[0].ends_with("  - .env.encrypted"), "{printed}");
    assert!(
        listed[1].ends_with("  - config/app.env.encrypted"),
        "{printed}"
    );
    assert!(repository.files() == before);

    let printed = repository.succeeds(&[&INIT, &["-A", "any", "-p", &newcomer]]);
    assert!(
        printed.contains("not encrypted for the key you passed"),
        "{printed}"
    );
    assert!(
        printed.contains("  - config/app.env.encrypted"),
        "{printed}"
    );
    assert!(printed.contains("from git"), "{printed}");
    assert!(
        printed.contains("Files without `.encrypted` in the name are not checked"),
        "{printed}"
    );
}

/// Anyone can have named the files, and there may be thousands.
#[test]
fn a_first_init_prints_a_short_list_of_harmless_names() {
    let sandbox = Sandbox::new();
    let encrypted = |name: &str| {
        std::fs::write(sandbox.path().join(name), "A=ENC[x]\n").unwrap();
    };
    let list = || {
        let output = sandbox
            .sopsy()
            .env("SOPSY_SOPS_BIN", "/nonexistent/sops")
            .args(INIT)
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    // git sorts these before the numbered ones.
    encrypted("!clear\u{1b}[2J.encrypted");
    encrypted("!line\nbreak.encrypted");
    encrypted("!turn\u{202e}txt.encrypted");
    for number in 0..17 {
        encrypted(&format!("{number:02}.encrypted"));
    }
    let names = |printed: &str| {
        let names = printed.lines().filter_map(|line| line.split_once("  - "));
        names.map(|(_, name)| name.to_string()).collect::<Vec<_>>()
    };

    // Twenty files are all named, and nothing is counted.
    let printed = list();
    let named = names(&printed);
    assert_eq!(named.len(), 20, "{printed:?}");
    assert_eq!(
        named[..4],
        [
            r"!clear\u{1b}[2J.encrypted",
            r"!line\nbreak.encrypted",
            r"!turn\u{202e}txt.encrypted",
            "00.encrypted",
        ]
    );
    for raw in ['\u{1b}', '\u{202e}'] {
        assert!(!printed.contains(raw), "{printed:?}");
    }
    assert!(!printed.contains("more"), "{printed:?}");

    encrypted("17.encrypted");
    encrypted("18.encrypted");
    let printed = list();
    assert_eq!(names(&printed), named);
    assert!(printed.contains("  … and 2 more\n"), "{printed:?}");
}

/// The former admin's key opens every file, so there is nothing to warn about.
#[test]
fn a_first_init_is_quiet_about_files_the_key_opens() {
    let repository = Repository::new();
    for name in [".sopsy.yml", ".sopsy.sha", ".sops.yaml"] {
        std::fs::remove_file(repository.path(name)).unwrap();
    }
    let ada = repository.ada.public_key.as_str();
    let printed = repository.succeeds(&[&INIT, &["-A", "any", "-p", ada]]);
    assert!(
        !printed.contains("already has encrypted files"),
        "{printed}"
    );
}

#[test]
fn git_stages_only_what_a_flag_changed() {
    let repository = Repository::new();
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(repository.sandbox.path())
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    git(&[
        "add",
        ".sops.yaml",
        ".sopsy.yml",
        ".sopsy.sha",
        ".gitignore",
    ]);
    git(&["add", ".env.example", ".env.encrypted"]);
    git(&["-c", "commit.gpgsign=false", "commit", "-qm", "First"]);
    repository.succeeds(&[&["--git"], &INIT, &["-A", "enclave"]]);
    let staged = git(&["diff", "--cached", "--name-only"]);
    assert_eq!(staged, ".sopsy.sha\n.sopsy.yml\n");
}
