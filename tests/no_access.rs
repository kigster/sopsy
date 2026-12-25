//! What sopsy says when a file cannot be opened. `sops` is a fake: it says a
//! file is encrypted, and fails every other call as the real one does when no
//! key fits.

#![cfg(unix)]

mod support;

use std::path::Path;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;

/// A post-quantum recipient is about 2,000 characters.
fn long_key(fill: char) -> String {
    format!("age1tagpq1{}", fill.to_string().repeat(1950))
}

fn grace() -> String {
    long_key('g')
}

/// What `long_key('g')` is shortened to.
const GRACE_SHORT: &str = "age1tagpq1gggggg…";

/// A project with a fake sops, and a keys file holding one real classic key.
struct Project {
    dir: TempDir,
    my_key: String,
}

impl Project {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys.txt");
        let made = std::process::Command::new("age-keygen")
            .arg("-o")
            .arg(&keys)
            .output()
            .expect("age-keygen should be installed");
        assert!(made.status.success());
        let my_key = std::fs::read_to_string(&keys)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("# public key: ").map(str::to_string))
            .unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let project = Self { dir, my_key };
        project.encrypted_for(&[&grace()]);
        project
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `.env.encrypted` for `recipients`, and a fake sops that names them.
    fn encrypted_for(&self, recipients: &[&str]) {
        let mut file = String::from("API_KEY=ENC[AES256_GCM,data:x,type:str]\n");
        let mut said = String::from(
            "Failed to get the data key required to decrypt the SOPS file.\n\nGroup 0: FAILED\n",
        );
        for (index, key) in recipients.iter().enumerate() {
            file.push_str(&format!("sops_age__list_{index}__map_recipient={key}\n"));
            said.push_str(&format!(
                "  {key}: FAILED\n    - | identity did not match\n"
            ));
        }
        file.push_str("sops_mac=ENC[x]\nsops_version=3.13.3\n");
        std::fs::write(self.path().join(".env.encrypted"), file).unwrap();
        std::fs::write(self.path().join("said.txt"), said).unwrap();
        support::write_executable(
            self.path().join("sops"),
            "#!/bin/sh\n\
             case \"$1\" in\n\
             --version) echo 'sops 3.13.3' ;;\n\
             filestatus) echo '{\"encrypted\":true}' ;;\n\
             *) cat \"$(dirname \"$0\")/said.txt\" >&2; exit 128 ;;\n\
             esac\n",
        );
    }

    /// What the fake sops says in place of the usual.
    fn says(&self, said: &str) {
        std::fs::write(self.path().join("said.txt"), said).unwrap();
    }

    fn members(&self, members: &str) {
        std::fs::write(
            self.path().join(".sopsy.yml"),
            format!("recipients:\n{members}"),
        )
        .unwrap();
    }

    fn sopsy(&self) -> Command {
        let mut command = support::sopsy();
        command
            .current_dir(self.path())
            .env("SOPSY_SOPS_BIN", self.path().join("sops"))
            .env("SOPSY_KEYS_FILE", self.path().join("keys.txt"))
            .env("USER", "ada")
            .env_remove("SOPS_AGE_KEY")
            .env_remove("SOPS_AGE_KEY_CMD")
            .env_remove("SOPS_AGE_KEY_FILE")
            .arg("--non-interactive");
        command
    }

    /// The stderr of a `sopsy decrypt` that fails and prints nothing else.
    fn refusal(&self) -> String {
        let output = self
            .sopsy()
            .args(["decrypt", ".env.encrypted"])
            .assert()
            .code(1)
            .stdout("");
        let stderr = String::from_utf8(output.get_output().stderr.clone()).unwrap();
        println!("{stderr}");
        stderr
    }
}

fn member(name: &str, key: &str, more: &str) -> String {
    format!("- name: \"{name}\"\n  public_key: {key}\n{more}")
}

fn grace_on_a_yubikey() -> String {
    member(
        "Grace Hopper",
        &grace(),
        "  username: grace\n  store: yubikey\n",
    )
}

const CANNOT_TELL: &str = "✗ sops could not open .env.encrypted, and sopsy can't tell whether \
                           one of your keys is on its list.\n";

/// A Secure Enclave key and its handle, and another such key.
const MAC: &str = "age1se1qvysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjlrp25q";
const MAC_HANDLE: &str = "AGE-PLUGIN-SE-1VESKKEGWFK8LM";
const OTHER_MAC: &str = "age1se1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2g8m3hv";

const NOT_ON_THE_LIST: &str =
    "✗ You can't open .env.encrypted yet: none of your keys is on its list.\n";

#[test]
fn somebody_who_is_no_member_is_told_how_to_ask() {
    let project = Project::new();
    project.members(&grace_on_a_yubikey());
    assert_eq!(
        project.refusal(),
        format!(
            "{NOT_ON_THE_LIST}\n  It opens for: Grace Hopper (YubiKey)\n\n  \
             To ask for access:  sopsy join \"Your Name\"\n  \
             To see the full message from sops, add --verbose\n"
        )
    );
}

#[test]
fn every_command_that_opens_a_file_says_so() {
    let project = Project::new();
    project.members(&grace_on_a_yubikey());
    for arguments in [
        &["run", "-f", ".env.encrypted", "--", "true"][..],
        &["edit", "--editor", "true", ".env.encrypted"],
        &["set", "A", "1", "-f", ".env.encrypted"],
        &["unset", "API_KEY", "-f", ".env.encrypted"],
    ] {
        project
            .sopsy()
            .args(arguments)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("none of your keys is on its list"))
            .stderr(predicate::str::contains("identity did not match").not());
    }
}

/// A missing plugin or a key that is gone is a reason of its own.
#[test]
fn a_reason_from_a_plugin_is_kept() {
    let project = Project::new();
    project.says(&format!(
        "  {}: FAILED\n    - | age: se plugin: cannot load this identity\n",
        grace()
    ));
    let said = project.refusal();
    assert!(!said.contains("You can't open"), "{said}");
    assert!(said.contains("cannot load this identity"), "{said}");
    assert!(!said.contains(&grace()), "{said}");
}

/// It goes on with the next file, so each refusal is a warning of its own.
#[test]
fn rotating_a_data_key_says_so_for_each_file() {
    let project = Project::new();
    project.members(&grace_on_a_yubikey());
    project
        .sopsy()
        .args(["rotate-data-key", ".env.encrypted"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("none of your keys is on its list"))
        .stdout(predicate::str::contains(grace()).not());
}

#[test]
fn verbose_shows_what_sops_said_unchanged() {
    let project = Project::new();
    project.members(&grace_on_a_yubikey());
    for arguments in [
        &["decrypt", ".env.encrypted"][..],
        &["edit", "--editor", "true", ".env.encrypted"],
    ] {
        project
            .sopsy()
            .arg("--verbose")
            .args(arguments)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("identity did not match").or(
                // `edit` leaves what sops says on the terminal, unread.
                predicate::str::contains("while editing"),
            ))
            .stderr(predicate::str::contains(grace()))
            .stderr(predicate::str::contains("You can't open").not());
    }
}

#[test]
fn a_waiting_request_names_who_can_approve_it() {
    let project = Project::new();
    project.members(&format!(
        "{}{}",
        grace_on_a_yubikey(),
        member(
            "Ada Lovelace",
            &project.my_key,
            "  username: ada\n  state: pending\n"
        )
    ));
    assert_eq!(
        project.refusal(),
        "✗ You can't open .env.encrypted yet: your request to join is waiting for approval.\n\n  \
         It opens for: Grace Hopper (YubiKey)\n\n  \
         A member it opens for can approve it:  sopsy approve 'Ada Lovelace'\n  \
         To see the full message from sops, add --verbose\n"
    );
}

#[test]
fn a_member_the_file_is_not_encrypted_for_is_not_told_to_join() {
    let project = Project::new();
    project.members(&format!(
        "{}{}",
        grace_on_a_yubikey(),
        member("Ada Lovelace", &project.my_key, "  username: ada\n")
    ));
    assert_eq!(
        project.refusal(),
        "✗ You can't open .env.encrypted yet: none of your keys is on its list.\n\n  \
         It opens for: Grace Hopper (YubiKey)\n\n  \
         .sopsy.yml names you as the member Ada Lovelace, but this file is not encrypted for \
         that key.\n  \
         Pull the latest changes. If it still fails, a member it opens for has to encrypt it \
         for you.\n  \
         To see the full message from sops, add --verbose\n"
    );
}

#[test]
fn without_sopsy_yml_keys_are_named_by_their_start() {
    let project = Project::new();
    assert_eq!(
        project.refusal(),
        format!(
            "{NOT_ON_THE_LIST}\n  It opens for: the key {GRACE_SHORT}\n\n  \
             To ask for access, send your public key to someone it opens for.\n  \
             To see the full message from sops, add --verbose\n"
        )
    );
}

#[test]
fn many_recipients_are_cut_short_and_hostile_names_escaped() {
    let project = Project::new();
    let keys: Vec<String> = "abcdefg".chars().map(long_key).collect();
    project.encrypted_for(&keys.iter().map(String::as_str).collect::<Vec<_>>());
    project.members(&member("Eve\\u001b[2J", &keys[0], ""));
    let said = project.refusal();
    assert!(
        said.contains(
            "It opens for: Eve\\u{1b}[2J, the key age1tagpq1bbbbbb…, the key \
             age1tagpq1cccccc…, the key age1tagpq1dddddd…, the key age1tagpq1eeeeee…, and 2 more\n"
        ),
        "{said}"
    );
}

/// The key is on the list, so whatever failed, it is not membership.
#[test]
fn a_recipient_keeps_the_reason_with_short_keys() {
    let project = Project::new();
    project.encrypted_for(&[&project.my_key, &grace()]);
    project.members(&grace_on_a_yubikey());
    let said = project.refusal();
    assert!(!said.contains("You can't open"), "{said}");
    assert!(said.contains("`sops` exited with status 128"), "{said}");
    assert!(said.contains("identity did not match"), "{said}");
    assert!(
        said.contains(&format!("Grace Hopper ({GRACE_SHORT}): FAILED")),
        "{said}"
    );
    assert!(!said.contains(&grace()), "{said}");
}

/// Whatever sopsy cannot match leaves the reason of sops, with short keys.
#[test]
fn keys_sopsy_cannot_match_are_not_guessed_about() {
    let project = Project::new();
    let guesses_nothing = |said: String| {
        assert!(!said.contains("You can't open"), "{said}");
        assert!(said.contains("identity did not match"), "{said}");
        assert!(!said.contains(&grace()), "{said}");
    };
    for (variable, value) in [
        ("SOPS_AGE_KEY", "AGE-SECRET-KEY-1NOTREAL"),
        ("SOPS_AGE_KEY_CMD", "false"),
    ] {
        let output = project
            .sopsy()
            .env(variable, value)
            .args(["decrypt", ".env.encrypted"])
            .assert()
            .code(1);
        guesses_nothing(String::from_utf8(output.get_output().stderr.clone()).unwrap());
    }

    project.encrypted_for(&["ssh-ed25519 AAAAC3Nz", &grace()]);
    guesses_nothing(project.refusal());

    project.encrypted_for(&[&grace()]);
    let keys = project.path().join("keys.txt");
    let good = std::fs::read_to_string(&keys).unwrap();
    std::fs::write(&keys, format!("{good}not an identity\n")).unwrap();
    guesses_nothing(project.refusal());
}

/// With one identity, age names the plugin when the key merely does not fit,
/// and sops wraps the line.
#[test]
fn a_plugin_named_in_a_plain_no_match_is_no_reason() {
    let project = Project::new();
    for plugin in ["se", "yubikey"] {
        project.says(&format!(
            "  {}: FAILED\n    - | failed to create reader for decrypting sops data key with\n      \
             | age: identity did not match any of the recipients: {plugin}\n      \
             | plugin: incorrect identity for recipient block. Did not find\n      \
             | keys in locations 'SOPS_AGE_KEY'.\n",
            grace()
        ));
        let said = project.refusal();
        assert!(said.starts_with(NOT_ON_THE_LIST), "{plugin}: {said}");
    }
}

/// A project whose file is for `recipient`, and whose keys file holds an
/// Enclave handle noted as `noted`'s. The fake plugin says it is `proven`'s,
/// or fails without it.
fn enclave_project(recipient: &str, noted: &str, proven: Option<&str>) -> Project {
    let project = Project::new();
    project.encrypted_for(&[recipient]);
    std::fs::write(
        project.path().join("keys.txt"),
        format!("# public key: {noted}\n{MAC_HANDLE}\n"),
    )
    .unwrap();
    let answer = proven.map_or("exit 1".to_string(), |key| format!("echo {key}"));
    support::write_executable(
        project.path().join("age-plugin-se"),
        format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
             --version) echo 'v0.3.0' ;;\n\
             recipients) cat > \"$(dirname \"$0\")/asked\"; {answer} ;;\n\
             *) exit 64 ;;\n\
             esac\n"
        ),
    );
    project
}

impl Project {
    fn with_plugin(&self, arguments: &[&str]) -> Command {
        let mut command = self.sopsy();
        command
            .env("SOPSY_AGE_PLUGIN_SE_BIN", self.path().join("age-plugin-se"))
            .args(arguments);
        command
    }

    fn said_with_plugin(&self, arguments: &[&str]) -> String {
        let output = self.with_plugin(arguments).assert().code(1);
        let stderr = String::from_utf8(output.get_output().stderr.clone()).unwrap();
        println!("{stderr}");
        stderr
    }
}

const DECRYPT: &[&str] = &["decrypt", ".env.encrypted"];
const EDIT: &[&str] = &["edit", "--editor", "true", ".env.encrypted"];

/// A cancelled Touch ID reads like a key that does not fit, so a stale comment
/// must not decide: the plugin tells which key the handle is for.
#[test]
fn an_enclave_handle_proves_its_own_key() {
    for arguments in [DECRYPT, EDIT] {
        let listed = enclave_project(MAC, OTHER_MAC, Some(MAC));
        let said = listed.said_with_plugin(arguments);
        assert!(!said.contains("You can't open"), "{said}");
        assert!(!said.contains("can't tell"), "{said}");
        let asked = std::fs::read_to_string(listed.path().join("asked")).unwrap();
        assert_eq!(asked, format!("{MAC_HANDLE}\n"), "on stdin");

        let not_listed = enclave_project(MAC, MAC, Some(OTHER_MAC));
        let said = not_listed.said_with_plugin(arguments);
        assert!(said.contains("none of your keys is on its list"), "{said}");
    }
}

#[test]
fn an_unproven_handle_leaves_it_open() {
    for arguments in [DECRYPT, EDIT] {
        for noted in [MAC, OTHER_MAC] {
            let project = enclave_project(MAC, noted, None);
            project.members(&member("Grace Hopper", MAC, "  username: grace\n"));
            let said = project.said_with_plugin(arguments);
            assert!(
                said.contains(&format!(
                    "{CANNOT_TELL}\n  It opens for: Grace Hopper (Secure Enclave)\n\n  \
                     If none of these is yours, ask for access:  sopsy join \"Your Name\"\n  \
                     To see the full message from sops, add --verbose\n"
                )),
                "{said}"
            );
        }
    }
}

/// The plugin is only asked once `sops` has failed.
#[test]
fn edit_starts_sops_before_the_plugin_is_asked() {
    let project = enclave_project(MAC, OTHER_MAC, Some(MAC));
    support::write_executable(
        project.path().join("sops"),
        "#!/bin/sh\n\
         case \"$1\" in\n\
         --version) echo 'sops 3.13.3' ;;\n\
         filestatus) echo '{\"encrypted\":true}' ;;\n\
         *) test ! -e \"$(dirname \"$0\")/asked\" || echo ASKED-TOO-EARLY >&2 ;;\n\
         esac\n",
    );
    project
        .with_plugin(EDIT)
        .assert()
        .success()
        .stderr(predicate::str::contains("ASKED-TOO-EARLY").not());
    assert!(!project.path().join("asked").exists());
}

#[test]
fn a_listed_key_of_yours_that_is_not_here_is_no_stranger() {
    let project = Project::new();
    let listed = member(
        "Ada Lovelace",
        &grace(),
        "  username: ada\n  store: yubikey\n",
    );
    let expected = "✗ You can't open .env.encrypted yet: the key listed for Ada Lovelace is not on \
                    this machine.\n\n  It opens for: Ada Lovelace (YubiKey)\n\n  \
                    Ada Lovelace has your user name. If that is you, get that key back on this \
                    machine first.\n  If it is somebody else, or the key is gone, ask for access:  \
                    sopsy join \"Your Name\"\n  To see the full message from sops, add --verbose\n";
    project.members(&listed);
    assert_eq!(project.refusal(), expected);
    // Also with another entry whose key is here and not listed.
    let other = member("Ada on a laptop", &project.my_key, "  username: ada\n");
    project.members(&format!("{listed}{other}"));
    assert_eq!(project.refusal(), expected);
}

/// `$USER` is often `root` or `dev`.
#[test]
fn a_request_found_by_user_name_alone_is_named() {
    let project = Project::new();
    project.members(&format!(
        "{}{}",
        grace_on_a_yubikey(),
        member(
            "Ada Lovelace",
            OTHER_MAC,
            "  username: ada\n  state: pending\n"
        )
    ));
    let said = project.refusal();
    assert!(
        said.starts_with(
            "✗ You can't open .env.encrypted yet: the request of Ada Lovelace to join is waiting \
             for approval.\n"
        ),
        "{said}"
    );
}

/// A key service has keys that are on no list of this machine.
#[test]
fn a_key_service_leaves_it_to_sops() {
    let project = Project::new();
    let quiet = |mut command: Command| {
        command
            .assert()
            .code(1)
            .stderr(predicate::str::contains("You can't open").not())
            .stderr(predicate::str::contains("can't tell").not());
    };
    for arguments in [DECRYPT, EDIT] {
        let mut command = project.sopsy();
        command
            .env("SOPS_KEYSERVICE", "tcp://localhost:5000")
            .args(arguments);
        quiet(command);
    }
    for flag in [
        &["--keyservice", "tcp://localhost:5000"][..],
        &["--keyservice=tcp://localhost:5000"],
        &["-keyservice", "tcp://localhost:5000"],
    ] {
        let mut command = project.sopsy();
        command.args(EDIT).arg("--").args(flag);
        quiet(command);
    }
}
