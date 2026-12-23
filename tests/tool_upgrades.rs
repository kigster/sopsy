//! Integration tests for outdated tools: which ones sopsy notices, when, and
//! how it upgrades each the way it was installed.
//!
//! Every tool and both package managers are fakes in a temp directory. The fake
//! `brew upgrade` and `cargo install` only write a new version number there.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;
use predicates::str::contains;

const TAG_REPOSITORY: &str = "age1tag1qteammate";

/// A machine with current tools, all Homebrew's, that a test makes older.
struct Machine {
    dir: TempDir,
}

impl Machine {
    fn new() -> Self {
        let machine = Self {
            dir: TempDir::new().unwrap(),
        };
        for directory in ["bin", "cargo/bin", "homebrew/bin", "repo"] {
            std::fs::create_dir_all(machine.path(directory)).unwrap();
        }
        machine.write_package_managers();
        support::fake_keyring::install(machine.dir.path());
        machine.homebrew("sops", "sops", "3.13.3");
        machine.homebrew("age", "age-keygen", "1.4.0");
        machine.homebrew("age", "age", "1.4.0");
        machine.homebrew("age-plugin-yubikey", "age-plugin-yubikey", "0.6.0");
        machine.age_ships_helpers();
        for tool in ["age-plugin-se", "ykman"] {
            support::write_executable(
                machine.path("bin").join(tool),
                "#!/bin/sh\necho 'tool 9.9.9'\n",
            );
        }
        support::write_executable(
            machine.path("usb"),
            "#!/bin/sh\necho 'YubiKey OTP+FIDO+CCID'\n",
        );
        let git = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(machine.path("repo"))
            .status()
            .unwrap();
        assert!(git.success());
        machine
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn log(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(&format!("{name}.log"))).unwrap_or_default()
    }

    /// What each package manager was told to change.
    fn upgrades(&self) -> Vec<String> {
        [("brew", "upgrade "), ("cargo", "install --locked ")]
            .iter()
            .flat_map(|(manager, command)| {
                self.log(manager)
                    .lines()
                    .filter(|line| line.starts_with(command))
                    .map(|line| format!("{manager} {line}"))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn write_package_managers(&self) {
        let root = self.dir.path().display().to_string();
        // `brew upgrade` succeeds unless `brew.broken` exists. An upgraded age
        // comes with its helpers.
        support::write_executable(
            self.path("brew"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{root}/brew.log'\ncase \"$1\" in\n\
                 list) [ -f \"{root}/homebrew/$3.version\" ] || exit 1\n\
                   echo \"$3 $(cat \"{root}/homebrew/$3.version\")\";;\n\
                 --prefix) echo \"{root}/homebrew/opt/$2\";;\n\
                 upgrade) echo 'brew output'\n\
                   [ -f '{root}/brew.broken' ] && exit 1\n\
                   echo 9.0.0 > \"{root}/homebrew/$2.version\"\n\
                   [ \"$2\" = age ] && cp '{root}/helper' '{root}/bin/age-plugin-tag' \
                     && cp '{root}/helper' '{root}/bin/age-plugin-tagpq'\n\
                   exit 0;;\nesac\n"
            ),
        );
        support::write_executable(self.path("helper"), "#!/bin/sh\nexit 0\n");
        support::write_executable(
            self.path("cargo-fake"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{root}/cargo.log'\n\
                 if [ \"$2\" = --list ]; then\n\
                 printf 'yubikey-crate v0.5.1:\\n    age-plugin-yubikey\\n'; exit 0\nfi\n\
                 echo 'cargo output'\n\
                 [ -f '{root}/cargo.broken' ] && exit 101\n\
                 echo 0.6.0 > '{root}/cargo/age-plugin-yubikey.version'\n"
            ),
        );
    }

    /// The script of a fake tool that reads its version from `version_file`.
    fn tool(&self, executable: &str, version_file: &Path) -> String {
        let root = self.dir.path().display();
        let version = version_file.display();
        let body = match executable {
            "sops" => {
                "case \"$*\" in *filestatus*) echo '{\"encrypted\":true}';; \
                 *decrypt*) echo 'A=1';; esac"
            }
            "age-keygen" => {
                "if [ \"$1\" = -pq ]; then\n\
                 echo '# public key: age1pq1hybrid'; echo AGE-SECRET-KEY-PQ-1X\nelse\n\
                 echo '# public key: age1classic'; echo AGE-SECRET-KEY-1X\nfi"
            }
            "age-plugin-yubikey" => {
                "case \"$*\" in\n\
                 *--list*) cat \"$ROOT/slots\" 2>/dev/null;;\n\
                 *--identity*) cat \"$ROOT/slots\"; echo AGE-PLUGIN-YUBIKEY-1OLD;;\n\
                 *--generate*) echo '#       Serial: 1, Slot: 2'\n\
                   case \"$VERSION\" in\n\
                   0.5.*) echo '#    Recipient: age1yubikey1qnew';;\n\
                   *) echo '#    Recipient: age1tagpq1qnew';; esac\n\
                   echo AGE-PLUGIN-YUBIKEY-1NEW;;\nesac"
            }
            _ => "",
        };
        format!(
            "#!/bin/sh\nROOT='{root}'\nVERSION=$(cat '{version}')\n\
             echo \"$*\" >> \"$ROOT/{executable}.log\"\n\
             [ \"$1\" = --version ] && echo \"{executable} $VERSION\" && exit 0\n{body}\nexit 0\n"
        )
    }

    /// Install `executable` from Homebrew's `formula` at `version`.
    fn homebrew(&self, formula: &str, executable: &str, version: &str) {
        let version_file = self.path(&format!("homebrew/{formula}.version"));
        std::fs::write(&version_file, format!("{version}\n")).unwrap();
        let prefix = self.path(&format!("homebrew/opt/{formula}/bin"));
        std::fs::create_dir_all(&prefix).unwrap();
        support::write_executable(
            prefix.join(executable),
            self.tool(executable, &version_file),
        );
        let link = self.path("homebrew/bin").join(executable);
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(prefix.join(executable), link).unwrap();
    }

    /// Install the plugin at 0.5.1 with Cargo, ahead of Homebrew's on `PATH`.
    fn cargo_plugin(&self) -> PathBuf {
        let version_file = self.path("cargo/age-plugin-yubikey.version");
        std::fs::write(&version_file, "0.5.1\n").unwrap();
        let binary = self.path("cargo/bin/age-plugin-yubikey");
        support::write_executable(&binary, self.tool("age-plugin-yubikey", &version_file));
        binary
    }

    /// Install `executable` at `version` by hand, ahead of Homebrew's.
    fn by_hand(&self, executable: &str, version: &str) -> PathBuf {
        let version_file = self.path(&format!("{executable}.version"));
        std::fs::write(&version_file, format!("{version}\n")).unwrap();
        let binary = self.path("cargo/bin").join(executable);
        support::write_executable(&binary, self.tool(executable, &version_file));
        binary
    }

    fn age_ships_helpers(&self) {
        for helper in ["age-plugin-tag", "age-plugin-tagpq"] {
            support::write_executable(self.path("bin").join(helper), "#!/bin/sh\nexit 0\n");
        }
    }

    fn without_helpers(&self) {
        for helper in ["age-plugin-tag", "age-plugin-tagpq"] {
            std::fs::remove_file(self.path("bin").join(helper)).unwrap();
        }
    }

    /// List `recipient` in the repository, and add an encrypted file.
    fn repository_lists(&self, recipient: &str) {
        std::fs::write(
            self.path("repo/.sops.yaml"),
            format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {recipient}\n"),
        )
        .unwrap();
        std::fs::write(self.path("repo/.env.encrypted"), "A=ENC[x]\nsops_mac=x\n").unwrap();
        std::fs::write(self.path("repo/.env"), "A=1\n").unwrap();
    }

    /// Put a YubiKey identity for `recipient` in the user's keys file.
    fn owns_yubikey_key(&self, recipient: &str) {
        std::fs::write(
            self.path("keys.txt"),
            format!("# sopsy: me\n# public key: {recipient}\nAGE-PLUGIN-YUBIKEY-1MINE\n"),
        )
        .unwrap();
    }

    /// Put an existing age key with sopsy's default policies in slot 1.
    fn yubikey_holds(&self, recipient: &str) {
        self.yubikey_holds_with_touch(recipient, "Cached");
    }

    fn yubikey_holds_with_touch(&self, recipient: &str, touch_policy: &str) {
        std::fs::write(
            self.path("slots"),
            format!(
                "#       Serial: 1, Slot: 1\n#   PIN policy: Once   (x)\n\
                 # Touch policy: {touch_policy} (x)\n#    Recipient: {recipient}\n"
            ),
        )
        .unwrap();
    }

    /// sopsy in the repository, as in a pipe: no terminal and no `--yes`.
    fn piped(&self, arguments: &[&str]) -> assert_cmd::assert::Assert {
        self.command(arguments).assert()
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = support::sopsy();
        let root = self.dir.path().display();
        command
            .current_dir(self.path("repo"))
            .env(
                "PATH",
                format!("{root}/cargo/bin:{root}/homebrew/bin:{root}/bin:/usr/bin:/bin"),
            )
            .env("HOME", self.dir.path())
            .env("CARGO_HOME", self.path("cargo"))
            .env("SOPSY_BREW_BIN", self.path("brew"))
            .env("SOPSY_CARGO_BIN", self.path("cargo-fake"))
            .env("SOPSY_KEYS_FILE", self.path("keys.txt"))
            .env("SOPSY_USB_LIST_BIN", self.path("usb"))
            .env("SOPSY_KEYCHAIN_BIN", self.path("fake-keyring"))
            .env("NO_COLOR", "1");
        for name in [
            "CARGO_INSTALL_ROOT",
            "SOPS_AGE_KEY",
            "SOPS_AGE_KEY_FILE",
            "SOPSY_AGE_KEYGEN_BIN",
            "SOPSY_AGE_PLUGIN_YUBIKEY_BIN",
            "SOPSY_ASSUME_YES",
            "SOPSY_PRIVATE_KEY_STORE_PRIORITY",
            "SOPSY_SOPS_BIN",
        ] {
            command.env_remove(name);
        }
        command.args(arguments);
        command
    }

    /// Everything in the repository but git's own files, with its contents.
    fn repository_files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files: Vec<_> = std::fs::read_dir(self.path("repo"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .map(|path| (path.clone(), std::fs::read(path).unwrap()))
            .collect();
        files.sort();
        files
    }

    /// As [`Self::with_yes`], confirming the vouch and the portable-key prompts.
    fn with_consent(&self, arguments: &[&str]) -> assert_cmd::assert::Assert {
        self.command(arguments)
            .env("SOPSY_ASSUME_YES", "1")
            .assert()
    }

    fn with_yes(&self, arguments: &[&str]) -> assert_cmd::assert::Assert {
        self.piped(&[arguments, &["--yes"]].concat())
    }
}

const NEW_YUBIKEY_KEY: [&str; 4] = ["recipient", "keygen", "--store", "yubikey"];
const NEW_KEYCHAIN_KEY: [&str; 4] = ["recipient", "keygen", "--store", "keychain"];

// ----- sopsy deps -----------------------------------------------------------

#[test]
fn deps_shows_versions_minimums_and_a_hidden_homebrew_copy() {
    let machine = Machine::new();
    let cargo_copy = machine.cargo_plugin();
    let homebrew_copy = machine.path("homebrew/opt/age-plugin-yubikey/bin/age-plugin-yubikey");
    machine
        .piped(&["deps", "--check"])
        .success()
        .stdout(contains("sops 3.13.3 found at"))
        .stdout(contains("(minimum 3.12.0)"))
        .stdout(contains("age 1.4.0 found at"))
        .stdout(contains("(minimum 1.3.0)"))
        .stdout(contains(format!(
            "age-plugin-yubikey 0.5.1 found at {} (minimum 0.6.0)",
            cargo_copy.display()
        )))
        .stdout(contains(format!(
            "age-plugin-yubikey 0.5.1 at {} comes first on PATH and hides Homebrew's newer 0.6.0 \
             at {}",
            cargo_copy.display(),
            homebrew_copy.display()
        )));
    assert!(machine.upgrades().is_empty());
}

#[test]
fn deps_with_current_tools_has_nothing_to_do() {
    let machine = Machine::new();
    machine
        .with_yes(&["deps"])
        .success()
        .stdout(contains("nothing to do"))
        .stdout(contains("hides").not())
        .stdout(contains("⚠").not());
}

#[test]
fn deps_upgrades_a_cargo_copy_with_cargo() {
    let machine = Machine::new();
    machine.cargo_plugin();
    machine
        .piped(&["deps", "--dry-run"])
        .success()
        .stdout(contains("would run: cargo install --locked yubikey-crate"));
    machine
        .piped(&["deps"])
        .success()
        .stdout(contains("Skipped; run `sopsy deps --yes`"));
    assert!(machine.upgrades().is_empty());

    machine
        .with_yes(&["deps"])
        .success()
        .stdout(contains("upgraded age-plugin-yubikey to 0.6.0"))
        .stderr(contains(
            "Cargo compiles it from source, which can take minutes",
        ));
    assert_eq!(
        machine.upgrades(),
        ["cargo install --locked yubikey-crate"],
        "Homebrew's copy is not the one on PATH"
    );
}

#[test]
fn deps_names_the_path_when_an_upgrade_fails() {
    let machine = Machine::new();
    let copy = machine.cargo_plugin();
    std::fs::write(machine.path("cargo.broken"), "").unwrap();
    machine
        .with_yes(&["deps"])
        .failure()
        .stderr(contains("could not upgrade age-plugin-yubikey"))
        .stderr(contains(format!(
            "upgrade {} yourself to 0.6.0 or newer",
            copy.display()
        )));
}

#[test]
fn deps_reports_every_failed_upgrade() {
    let machine = Machine::new();
    machine.homebrew("sops", "sops", "3.11.0");
    machine.cargo_plugin();
    for broken in ["cargo.broken", "brew.broken"] {
        std::fs::write(machine.path(broken), "").unwrap();
    }
    machine
        .with_yes(&["deps"])
        .failure()
        .stderr(contains("could not upgrade sops"))
        .stderr(contains("could not upgrade age-plugin-yubikey"));
}

#[test]
fn deps_only_explains_a_copy_nobody_manages() {
    let machine = Machine::new();
    let copy = machine.by_hand("sops", "3.11.0");
    let explained = contains(format!("upgrade {} yourself to 3.12.0", copy.display()));
    machine
        .piped(&["deps", "--dry-run"])
        .success()
        .stdout(explained.clone());
    machine.with_yes(&["deps"]).success().stdout(explained);
    assert!(machine.upgrades().is_empty());
}

#[test]
fn deps_upgrades_age_for_its_helpers_before_the_plugin() {
    let machine = Machine::new();
    machine.homebrew("age", "age-keygen", "1.3.1");
    machine.without_helpers();
    machine.cargo_plugin();
    machine
        .with_yes(&["deps"])
        .success()
        .stdout(contains("`age-plugin-tag` is not on PATH"));
    assert_eq!(
        machine.upgrades(),
        ["brew upgrade age", "cargo install --locked yubikey-crate"]
    );
}

#[test]
fn deps_keeps_the_old_plugin_while_its_successor_could_not_be_used() {
    let machine = Machine::new();
    machine.by_hand("age-keygen", "1.3.1");
    machine.without_helpers();
    machine.cargo_plugin();
    machine
        .with_yes(&["deps"])
        .success()
        .stdout(contains("age-plugin-yubikey stays at 0.5.1"));
    assert!(machine.upgrades().is_empty());
}

#[test]
fn deps_check_fails_only_when_the_repository_needs_the_newer_tool() {
    let machine = Machine::new();
    machine.cargo_plugin();
    machine.without_helpers();
    machine.repository_lists("age1yubikey1qmine");
    machine.piped(&["deps", "--check"]).success();

    machine.repository_lists(TAG_REPOSITORY);
    machine
        .piped(&["deps", "--check"])
        .failure()
        .stderr(contains("`age-plugin-tag`"))
        .stderr(contains("this repository's .sops.yaml lists one"))
        // The tag key is a teammate's: encrypting to it does not use the plugin.
        .stderr(contains("age-plugin-yubikey 0.5.1").not());

    machine.age_ships_helpers();
    machine.piped(&["deps", "--check"]).success();
    machine.owns_yubikey_key(TAG_REPOSITORY);
    machine
        .piped(&["deps", "--check"])
        .failure()
        .stderr(contains("age-plugin-yubikey 0.5.1 is older than 0.6.0"));
}

#[test]
fn an_older_age_with_its_helpers_on_path_is_good_enough() {
    let machine = Machine::new();
    machine.homebrew("age", "age-keygen", "1.3.2");
    machine.repository_lists("age1tag1qone,age1tagpq1qtwo");
    machine
        .piped(&["deps", "--check"])
        .success()
        .stdout(contains("⚠").not());
    machine.with_yes(&["encrypt", ".env"]);
    machine.with_yes(&NEW_YUBIKEY_KEY).success();
    assert!(machine.upgrades().is_empty());
}

// ----- sopsy doctor ---------------------------------------------------------

#[test]
fn doctor_reports_old_tools_and_what_the_repository_needs() {
    let machine = Machine::new();
    machine.cargo_plugin();
    machine.repository_lists(TAG_REPOSITORY);
    machine.owns_yubikey_key(TAG_REPOSITORY);
    machine
        .with_yes(&["doctor"])
        .success()
        .stdout(contains("age 1.4.0 found at"))
        .stdout(contains("ykman 9.9.9 found at"))
        .stdout(contains("hides Homebrew's newer 0.6.0"))
        .stdout(contains("⚠ age-plugin-yubikey 0.5.1 is older than 0.6.0"))
        .stdout(contains(
            "✗ .sops.yaml lists a recipient this machine cannot serve: age-plugin-yubikey 0.5.1",
        ));
    assert!(machine.upgrades().is_empty(), "doctor changes nothing");
}

#[test]
fn doctor_and_deps_name_a_missing_helper() {
    let machine = Machine::new();
    machine.without_helpers();
    machine.repository_lists("age1tagpq1qteammate");
    machine
        .with_yes(&["doctor"])
        .success()
        .stdout(contains(
            "✗ .sops.yaml lists a recipient this machine cannot serve",
        ))
        .stdout(contains("`age-plugin-tagpq`"));
    machine
        .piped(&["deps"])
        .success()
        .stdout(contains("⚠ `age-plugin-tag`"));
    machine
        .piped(&["deps", "--check"])
        .failure()
        .stderr(contains("`age-plugin-tagpq`"));
}

// ----- Before a command that uses the repository ----------------------------

#[test]
fn encrypting_to_a_tag_recipient_offers_the_helpers() {
    let machine = Machine::new();
    machine.homebrew("age", "age-keygen", "1.3.1");
    machine.without_helpers();
    machine.repository_lists(TAG_REPOSITORY);
    machine
        .piped(&["encrypt", ".env"])
        .stderr(contains("`age-plugin-tag` is not on PATH"))
        .stderr(contains("until then, encrypting and re-keying fail"));
    assert!(machine.upgrades().is_empty(), "no terminal and no --yes");

    machine
        .with_yes(&["encrypt", ".env"])
        .stderr(contains("upgraded age to 9.0.0"))
        .stderr(contains("brew output"))
        .stdout(contains("brew output").not());
    assert_eq!(machine.upgrades(), ["brew upgrade age"]);
}

#[test]
fn a_new_age_without_its_helpers_on_path_is_explained() {
    let machine = Machine::new();
    machine.without_helpers();
    machine.repository_lists("age1tagpq1qteammate");
    machine.with_yes(&["encrypt", ".env"]).stderr(contains(
        "`age-plugin-tagpq`, which age 1.4.0 and newer ship, is not on PATH",
    ));
    assert!(machine.upgrades().is_empty());
}

/// A repository of "me" (a YubiKey key), with "carol" waiting for approval, on
/// a machine whose age is too old, is nobody's to upgrade and has no helpers.
fn team_without_helpers(my_key: &str, carols_key: &str) -> Machine {
    let machine = Machine::new();
    machine.by_hand("age-keygen", "1.3.1");
    machine.without_helpers();
    machine.repository_lists(my_key);
    let me = std::env::var("USER").unwrap_or_else(|_| "tester".into());
    std::fs::write(
        machine.path("repo/.sopsy.yml"),
        format!(
            "recipients:\n\
             - name: me\n  username: {me}\n  public_key: {my_key}\n  state: active\n\
             - name: other\n  public_key: age1qother\n  state: active\n\
             - name: carol\n  public_key: {carols_key}\n  store: yubikey\n  state: pending\n"
        ),
    )
    .unwrap();
    machine
}

/// Run a command that must fail for the missing helper and change no file.
fn refused_without_changes(machine: &Machine, arguments: &[&str]) {
    let before = machine.repository_files();
    machine
        .with_consent(arguments)
        .failure()
        .stderr(contains("`age-plugin-tag"))
        .stderr(contains("1.4.0 ships it"))
        .stderr(contains("make your age key available").not());
    assert_eq!(machine.repository_files(), before, "{arguments:?}");
    let plugin = machine.log("age-plugin-yubikey");
    assert!(!plugin.contains("--generate"), "a slot was used: {plugin}");
}

#[test]
fn approving_and_adding_a_tag_key_are_refused_before_any_change() {
    let machine = team_without_helpers("age1qmine", "age1tagpq1qcarol");
    refused_without_changes(&machine, &["approve", "carol"]);
    let add = ["recipient", "add", "dave", "--store", "yubikey", "-p"];
    refused_without_changes(&machine, &[&add[..], &["age1tag1qdave"]].concat());

    // Without re-keying nothing is encrypted, and a classic key needs no helper.
    machine
        .with_consent(&["approve", "carol", "--no-updatekeys"])
        .success();
    let machine = team_without_helpers("age1qmine", "age1yubikey1qcarol");
    machine
        .with_consent(&["approve", "carol"])
        .stderr(contains("age-plugin-tag").not());
}

#[test]
fn every_rekeying_command_is_refused_while_a_teammate_has_a_tag_key() {
    let machine = team_without_helpers("age1tag1qmine", "age1yubikey1qcarol");
    refused_without_changes(&machine, &["recipient", "remove", "other"]);
    refused_without_changes(&machine, &["recipient", "ci"]);
    refused_without_changes(&machine, &["approve", "carol", "--allow-expired"]);
}

#[test]
fn rotating_to_a_tag_key_is_refused_before_a_slot_is_used() {
    let machine = team_without_helpers("age1yubikey1qmine", "age1qcarol");
    let rotate = [
        "recipient",
        "rotate",
        "me",
        "--skip-owner-check",
        "--always-new-slot",
        "--store",
        "yubikey",
    ];
    refused_without_changes(&machine, &rotate);
    // Plugin 0.5.x makes a key that needs no helper, so the new key is fine. The
    // key being replaced does not count.
    let machine = team_without_helpers("age1tag1qmine", "age1qcarol");
    machine.cargo_plugin();
    machine
        .with_consent(&rotate)
        .stdout(contains("replaced `me`'s key"))
        .stderr(contains("No file was changed").not());
    // A teammate's tag key does, before the new key is made.
    let machine = team_without_helpers("age1yubikey1qmine", "age1qcarol");
    machine.cargo_plugin();
    machine.repository_lists("age1yubikey1qmine,age1tag1qteammate");
    refused_without_changes(&machine, &rotate);
}

#[test]
fn init_is_refused_before_a_slot_or_a_file_is_used() {
    let init = [
        "init",
        "--store",
        "yubikey",
        "--skip-deps",
        "--no-emergency-keys",
    ];
    let machine = Machine::new();
    machine.by_hand("age-keygen", "1.3.1");
    machine.without_helpers();
    refused_without_changes(&machine, &init);
    assert!(machine.repository_files().is_empty());

    machine.yubikey_holds("age1tag1qold");
    refused_without_changes(&machine, &init);
    refused_without_changes(
        &machine,
        &[
            "init",
            "--skip-deps",
            "--age-public-key",
            "age1tag1qmine",
            "--store",
            "yubikey",
        ],
    );
}

/// Plugin 0.5.x makes a key that needs no helper, but a kept `.sops.yaml` may
/// list a teammate's tag key.
#[test]
fn init_checks_the_recipients_of_a_kept_sops_yaml() {
    let machine = Machine::new();
    machine.by_hand("age-keygen", "1.3.1");
    machine.without_helpers();
    machine.cargo_plugin();
    machine.repository_lists(TAG_REPOSITORY);
    let init = [
        "init",
        "--store",
        "yubikey",
        "--skip-deps",
        "--no-emergency-keys",
    ];
    refused_without_changes(&machine, &init);
    // `--overwrite` replaces it, so its recipients do not count.
    machine
        .with_consent(&[&init[..], &["--overwrite"]].concat())
        .stdout(contains("Wrote .sops.yaml creation rules"));
}

#[test]
fn without_touch_id_finds_the_key_that_needs_no_touch() {
    let machine = Machine::new();
    machine.without_helpers();
    machine.yubikey_holds_with_touch("age1yubikey1qtouchless", "Never");
    machine
        .with_consent(&[&NEW_YUBIKEY_KEY[..], &["--without-touch-id"]].concat())
        .success()
        .stdout(contains("age1yubikey1qtouchless"))
        .stderr(contains("age-plugin-tag").not());
}

#[test]
fn a_key_someone_else_encrypts_to_gets_a_warning_only() {
    let warning = contains("the member who approves it needs the same helper");
    let machine = team_without_helpers("age1qmine", "age1qcarol");
    machine
        .with_consent(&NEW_YUBIKEY_KEY)
        .success()
        .stderr(warning.clone());
    machine
        .with_consent(&["join", "dave", "--store", "yubikey"])
        .success()
        .stderr(warning);
}

#[test]
fn decrypting_starts_no_version_checks_but_sops() {
    let machine = Machine::new();
    machine.cargo_plugin();
    machine.without_helpers();
    machine.repository_lists(TAG_REPOSITORY);
    machine.owns_yubikey_key("age1yubikey1qmine");
    machine
        .piped(&["decrypt", ".env.encrypted"])
        .success()
        .stdout("A=1\n")
        .stderr("");
    for tool in ["age-keygen", "age-plugin-yubikey", "brew", "cargo"] {
        assert_eq!(machine.log(tool), "", "{tool} ran");
    }
}

#[test]
fn decrypting_with_an_own_tag_key_checks_the_plugin() {
    let machine = Machine::new();
    machine.cargo_plugin();
    machine.repository_lists(TAG_REPOSITORY);
    machine.owns_yubikey_key(TAG_REPOSITORY);
    machine
        .piped(&["decrypt", ".env.encrypted"])
        .success()
        .stdout("A=1\n")
        .stderr(contains("hides Homebrew's newer 0.6.0"))
        .stderr(contains("decrypting with your YubiKey may fail"));
    assert!(machine.upgrades().is_empty());
    machine
        .with_yes(&["decrypt", ".env.encrypted"])
        .success()
        .stdout("A=1\n")
        .stderr(contains("cargo output"));
    assert_eq!(machine.upgrades(), ["cargo install --locked yubikey-crate"]);
}

#[test]
fn an_unreadable_version_only_warns() {
    let machine = Machine::new();
    machine.by_hand("age-plugin-yubikey", "unknown");
    machine.repository_lists(TAG_REPOSITORY);
    machine.owns_yubikey_key(TAG_REPOSITORY);
    machine
        .with_yes(&["decrypt", ".env.encrypted"])
        .success()
        .stdout("A=1\n")
        .stderr(contains("could not read the age-plugin-yubikey version"));
    machine
        .with_yes(&["deps"])
        .success()
        .stdout(contains("age-plugin-yubikey (version unknown) found at"))
        .stdout(contains("could not read the age-plugin-yubikey version"));
    assert!(machine.upgrades().is_empty());
}

// ----- Before a new key -----------------------------------------------------

#[test]
fn a_new_yubikey_key_upgrades_the_plugin_with_consent() {
    let machine = Machine::new();
    machine.cargo_plugin();
    machine
        .piped(&NEW_YUBIKEY_KEY)
        .success()
        .stdout(contains("age1yubikey1qnew"))
        .stderr(contains("until then, new YubiKey keys are `age1yubikey1…`"));
    assert!(machine.upgrades().is_empty());
    machine
        .with_yes(&NEW_YUBIKEY_KEY)
        .success()
        .stdout(contains("age1tagpq1qnew"));
    assert_eq!(machine.upgrades(), ["cargo install --locked yubikey-crate"]);
}

#[test]
fn the_old_plugin_stays_while_its_successors_keys_could_not_be_used() {
    let machine = Machine::new();
    machine.by_hand("age-keygen", "1.3.1");
    machine.without_helpers();
    machine.cargo_plugin();
    machine
        .with_yes(&NEW_YUBIKEY_KEY)
        .success()
        .stdout(contains("age1yubikey1qnew"));
    assert!(machine.upgrades().is_empty());
}

#[test]
fn only_the_helper_for_the_key_type_is_needed() {
    let machine = Machine::new();
    std::fs::remove_file(machine.path("bin/age-plugin-tagpq")).unwrap();
    machine
        .with_yes(&NEW_YUBIKEY_KEY)
        .stderr(contains("`age-plugin-tagpq`"));
    machine
        .with_yes(&[&NEW_YUBIKEY_KEY[..], &["--no-pq"]].concat())
        .success()
        .stderr(contains("age-plugin-tag").not());
    machine
        .piped(&[&NEW_YUBIKEY_KEY[..], &["--yes", "--", "--type=tag"]].concat())
        .success()
        .stderr(contains("age-plugin-tag").not());
}

#[test]
fn pq_offers_the_plugin_that_makes_it() {
    let machine = Machine::new();
    machine.cargo_plugin();
    let arguments = [&NEW_YUBIKEY_KEY[..], &["--pq"]].concat();
    machine
        .piped(&arguments)
        .failure()
        .stderr(contains("needs age-plugin-yubikey 0.6.0 or newer"));
    machine
        .with_yes(&arguments)
        .success()
        .stdout(contains("age1tagpq1qnew"));
}

#[test]
fn a_reused_yubikey_key_needs_no_upgrade() {
    let machine = Machine::new();
    machine.by_hand("age-keygen", "1.3.1");
    machine.without_helpers();
    machine.yubikey_holds("age1yubikey1qold");
    machine
        .with_yes(&NEW_YUBIKEY_KEY)
        .success()
        .stdout(contains("age1yubikey1qold"))
        .stderr("");
    machine.yubikey_holds("age1tag1qold");
    machine
        .with_yes(&NEW_YUBIKEY_KEY)
        .success()
        .stderr(contains("This machine cannot encrypt to the key"));
}

#[test]
fn an_old_age_makes_a_classic_key_unless_upgraded() {
    let machine = Machine::new();
    machine.homebrew("age", "age-keygen", "1.2.1");
    machine
        .piped(&NEW_KEYCHAIN_KEY)
        .success()
        .stdout(contains("age1classic"))
        .stderr(contains("age 1.2.1 is older than 1.3.0"))
        .stderr(contains("new keys are classic X25519"));
    machine
        .piped(&[&NEW_KEYCHAIN_KEY[..], &["--no-pq"]].concat())
        .success()
        .stderr("");
    assert!(machine.upgrades().is_empty());
    machine
        .with_yes(&NEW_KEYCHAIN_KEY)
        .success()
        .stdout(contains("age1pq1hybrid"));
    assert_eq!(machine.upgrades(), ["brew upgrade age"]);
}

#[test]
fn pq_names_what_is_wrong_with_an_old_or_unknown_age() {
    let machine = Machine::new();
    let arguments = [&NEW_KEYCHAIN_KEY[..], &["--pq"]].concat();
    for (version, warning) in [
        ("1.2.1", "age 1.2.1 is older than 1.3.0"),
        ("unknown", "could not read the age version"),
    ] {
        machine.by_hand("age-keygen", version);
        // The fake makes the key all the same; a real old age rejects `-pq`.
        machine
            .with_yes(&arguments)
            .success()
            .stderr(contains(warning));
    }
}
