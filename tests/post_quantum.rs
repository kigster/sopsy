//! Integration tests for post-quantum age keys and the sops version that
//! reads them (3.12.0+): the startup check that upgrades an outdated sops with
//! Homebrew, the fallback to classic X25519 keys, and `doctor` / `deps`.
//!
//! Everything external is faked: a `sops` that only answers `--version` (from
//! a file, so the fake `brew upgrade` can bump it), a `brew` that logs its
//! arguments, and an `age-keygen` that behaves like age 1.4.0 (post-quantum
//! unless passed `-pq=false`).

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;

/// What the fake `brew` knows about sops.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Brew {
    /// No Homebrew at all.
    Missing,
    /// Homebrew installed the sops on `PATH`; `upgrade` exits with this code
    /// (and bumps sops to 3.13.3 when it is 0).
    Manages { upgrade_exit: i32 },
    /// Homebrew is installed but did not install the sops on `PATH`.
    DoesNotManage,
    /// Homebrew installed sops, and `upgrade` succeeds but leaves it as old.
    UpgradeKeepsVersion,
}

struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    /// A git repository holding a fake sops at `version`, and a fake brew.
    fn new(sops_version: &str, brew: Brew) -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "test@example.com"],
            &["config", "user.name", "Sopsy Test"],
        ] {
            assert!(
                StdCommand::new("git")
                    .arg("-C")
                    .arg(root)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::fs::create_dir_all(root.join("homebrew/bin")).unwrap();
        std::fs::write(root.join("sops.version"), format!("{sops_version}\n")).unwrap();
        support::write_executable(
            root.join("homebrew/bin/sops"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{log}'\n\
                 [ \"$1\" = --version ] && echo \"sops $(cat '{version}')\"\nexit 0\n",
                log = root.join("sops.log").display(),
                version = root.join("sops.version").display(),
            ),
        );
        let prefix = match brew {
            Brew::DoesNotManage => root.join("elsewhere"),
            _ => root.join("homebrew"),
        };
        let upgrade_exit = match brew {
            Brew::Manages { upgrade_exit } => upgrade_exit,
            _ => 0,
        };
        let new_version = if brew == Brew::UpgradeKeepsVersion {
            sops_version
        } else {
            "3.13.3"
        };
        support::write_executable(
            root.join("brew"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{log}'\n\
                 case \"$1\" in\n\
                 --prefix) echo '{prefix}';;\n\
                 list) echo 'sops {sops_version}';;\n\
                 upgrade) echo 'brew progress on stdout'\n\
                   [ {upgrade_exit} -eq 0 ] && echo {new_version} > '{version}'\n\
                   exit {upgrade_exit};;\n\
                 esac\n",
                log = root.join("brew.log").display(),
                prefix = prefix.display(),
                version = root.join("sops.version").display(),
            ),
        );
        if brew == Brew::Missing {
            std::fs::remove_file(root.join("brew")).unwrap();
        }
        support::write_executable(
            root.join("age-keygen"),
            format!(
                "#!/bin/sh\n[ \"$1\" = --version ] && echo v1.4.0 && exit 0\n\
                 echo \"args:$*\" >> '{log}'\n\
                 if [ \"$1\" = -pq=false ]; then\n\
                 echo '# public key: age1classicqqqq'\necho 'AGE-SECRET-KEY-1CLASSIC'\nexit 0\n\
                 fi\n\
                 echo '# public key: age1pq1hybridqqqq'\necho 'AGE-SECRET-KEY-PQ-1HYBRID'\n",
                log = root.join("keygen.log").display(),
            ),
        );
        support::fake_keyring::install(root);
        support::write_executable(root.join("no-usb"), "#!/bin/sh\necho 'Apple Keyboard'\n");
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path().join(name)
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.file(name)).unwrap_or_default()
    }

    /// sopsy with `--yes`, which consents to upgrading sops.
    fn sopsy(&self) -> Command {
        let mut cmd = self.sopsy_without_yes();
        cmd.arg("--non-interactive");
        cmd
    }

    /// sopsy with no `--yes` and stdout captured, as in a pipe or direnv.
    fn sopsy_without_yes(&self) -> Command {
        let mut cmd = support::sopsy();
        cmd.current_dir(self.path())
            .env("SOPSY_BREW_BIN", self.file("brew"))
            .env("SOPSY_CARGO_BIN", self.file("no-such-cargo"))
            .env("CARGO_HOME", self.file("cargo-home"))
            .env_remove("CARGO_INSTALL_ROOT")
            .env(
                "SOPSY_AGE_PLUGIN_YUBIKEY_BIN",
                self.file("no-such-yubikey-plugin"),
            )
            .env("SOPSY_SOPS_BIN", self.file("homebrew/bin/sops"))
            .env("SOPSY_AGE_KEYGEN_BIN", self.file("age-keygen"))
            .env("SOPSY_KEYS_FILE", self.file("age-keys.txt"))
            .env("SOPSY_CONFIG_DIR", self.file("config"))
            .env("SOPSY_USB_LIST_BIN", self.file("no-usb"))
            .env("SOPSY_AGE_PLUGIN_SE_BIN", self.file("no-such-plugin"))
            .env("SOPSY_KEYCHAIN_BIN", self.file("fake-keyring"))
            .env("NO_COLOR", "1")
            .env_remove("SOPSY_PRIVATE_KEY_STORE_PRIORITY")
            .env_remove("SOPS_AGE_KEY")
            .env_remove("SOPS_AGE_KEY_FILE")
            .env_remove("SOPSY_ASSUME_YES");
        cmd
    }

    /// A `PATH` holding a fake of every tool `deps` installs except `absent`,
    /// then only the system directories, so the host's tools do not count.
    fn path_with_tools_except(&self, absent: &[&str]) -> String {
        let bin = self.file("fake-bin");
        std::fs::create_dir_all(&bin).unwrap();
        for tool in [
            "sops",
            "age",
            "age-plugin-se",
            "age-plugin-yubikey",
            "ykman",
        ] {
            if !absent.contains(&tool) {
                support::write_executable(bin.join(tool), "#!/bin/sh\nexit 0\n");
            }
        }
        format!("{}:/usr/bin:/bin", bin.display())
    }

    fn keygen_keychain(&self) -> assert_cmd::assert::Assert {
        self.sopsy()
            .args(["recipient", "keygen", "--store", "keychain"])
            .assert()
            .success()
    }
}

#[test]
fn yes_upgrades_a_brew_sops_and_keeps_the_post_quantum_key() {
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 0 });
    sb.keygen_keychain()
        .stderr(predicate::str::contains(
            "sops 3.11.0 is older than 3.12.0, which post-quantum age keys need",
        ))
        .stderr(predicate::str::contains("upgraded sops to 3.13.3"))
        // Homebrew's own output goes to stderr too.
        .stderr(predicate::str::contains("brew progress on stdout"))
        .stdout(predicate::str::contains("brew progress").not());
    assert!(sb.read("brew.log").contains("upgrade sops"));
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-PQ-1HYBRID")
    );
    assert_eq!(sb.read("keygen.log"), "args:-pq\n");
}

#[test]
fn a_piped_run_without_yes_never_upgrades_sops() {
    // `eval "$(sopsy decrypt …)"` in direnv, a git hook, `$(sopsy …)`.
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 0 });
    sb.sopsy_without_yes()
        .arg("types")
        .assert()
        .success()
        .stdout(predicate::str::contains("dotenv"))
        .stderr(predicate::str::contains(
            "new keys are classic X25519, not post-quantum",
        ))
        .stderr(predicate::str::contains("sopsy deps"));
    assert!(
        !sb.read("brew.log").contains("upgrade"),
        "{}",
        sb.read("brew.log")
    );
}

#[test]
fn an_unreadable_sops_version_warns_and_keeps_keys_classic() {
    let sb = Sandbox::new("garbled", Brew::Manages { upgrade_exit: 0 });
    sb.keygen_keychain()
        .stderr(predicate::str::contains("could not read the sops version"));
    assert!(!sb.read("brew.log").contains("upgrade"));
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-1CLASSIC")
    );
    assert_eq!(sb.read("keygen.log"), "args:-pq=false\n");
}

#[test]
fn an_old_sops_with_a_classic_repository_does_not_warn_about_recipients() {
    let sb = Sandbox::new("3.11.0", Brew::Missing);
    std::fs::write(
        sb.file(".sops.yaml"),
        "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1qclassicqqqq\n",
    )
    .unwrap();
    sb.sopsy()
        .arg("types")
        .assert()
        .success()
        .stderr(predicate::str::contains("new keys are classic X25519"))
        .stderr(predicate::str::contains("lists post-quantum recipients").not());
}

#[test]
fn without_homebrew_new_keys_fall_back_to_classic() {
    let sb = Sandbox::new("3.11.0", Brew::Missing);
    sb.keygen_keychain()
        .stderr(predicate::str::contains("sops 3.11.0 is older than 3.12.0"))
        .stderr(predicate::str::contains(
            "new keys are classic X25519, not post-quantum",
        ))
        .stderr(predicate::str::contains(format!(
            "upgrade {} yourself to 3.12.0 or newer",
            sb.file("homebrew/bin/sops").display()
        )));
    let keys = sb.read("keyring.secret");
    assert!(keys.contains("AGE-SECRET-KEY-1CLASSIC"), "{keys}");
    assert!(!keys.contains("AGE-SECRET-KEY-PQ"), "{keys}");
    assert_eq!(
        sb.read("keygen.log"),
        "args:-pq=false\n",
        "no post-quantum key is made"
    );
}

#[test]
fn a_sops_homebrew_did_not_install_is_not_upgraded() {
    let sb = Sandbox::new("3.11.0", Brew::DoesNotManage);
    sb.keygen_keychain()
        .stderr(predicate::str::contains("new keys are classic X25519"));
    assert!(!sb.read("brew.log").contains("upgrade"));
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-1CLASSIC")
    );
}

#[test]
fn a_failed_upgrade_warns_and_falls_back() {
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 1 });
    sb.keygen_keychain()
        .stderr(predicate::str::contains("could not upgrade sops"))
        .stderr(predicate::str::contains("new keys are classic X25519"));
    assert!(sb.read("brew.log").contains("upgrade sops"));
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-1CLASSIC")
    );
}

#[test]
fn a_current_sops_is_left_alone() {
    let sb = Sandbox::new("3.12.0", Brew::Manages { upgrade_exit: 0 });
    sb.keygen_keychain()
        .stderr(predicate::str::contains("older than").not());
    assert_eq!(sb.read("brew.log"), "", "brew must not run");
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-PQ-1HYBRID")
    );
}

#[test]
fn the_check_runs_before_any_command_and_keeps_stdout_clean() {
    let sb = Sandbox::new("3.10.2", Brew::Manages { upgrade_exit: 0 });
    sb.sopsy()
        .arg("types")
        .assert()
        .success()
        .stdout(predicate::str::contains("dotenv"))
        .stdout(predicate::str::contains("sops").not())
        .stderr(predicate::str::contains("upgraded sops to 3.13.3"));
}

#[test]
fn an_old_sops_with_post_quantum_recipients_warns_what_fails() {
    let sb = Sandbox::new("3.11.0", Brew::Missing);
    std::fs::write(
        sb.file(".sops.yaml"),
        "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1pq1hybridqqqq\n",
    )
    .unwrap();
    sb.sopsy()
        .arg("types")
        .assert()
        .success()
        .stderr(predicate::str::contains(
            ".sops.yaml lists post-quantum recipients, so encrypting, editing and re-keying fail",
        ));
}

#[test]
fn completion_skips_the_check() {
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 0 });
    sb.sopsy()
        .args(["completion", "bash"])
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
    assert_eq!(sb.read("brew.log"), "");
    assert_eq!(sb.read("sops.log"), "", "not even `sops --version`");
}

#[test]
fn doctor_reports_an_old_sops_without_upgrading_it() {
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 0 });
    std::fs::write(
        sb.file(".sops.yaml"),
        "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1pq1hybridqqqq\n",
    )
    .unwrap();
    sb.sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "✗ sops 3.11.0 is older than 3.12.0, which post-quantum age keys need: run `sopsy deps`, or upgrade it",
        ))
        .stdout(predicate::str::contains(
            "✗ .sops.yaml lists post-quantum recipients, which this sops cannot read",
        ));
    assert!(!sb.read("brew.log").contains("upgrade"));
}

#[test]
fn doctor_does_not_judge_a_sops_whose_version_is_unreadable() {
    let sb = Sandbox::new("garbled", Brew::Missing);
    std::fs::write(
        sb.file(".sops.yaml"),
        "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1pq1hybridqqqq\n",
    )
    .unwrap();
    sb.sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            ".sops.yaml lists post-quantum recipients, and the version of sops is not known",
        ))
        .stdout(predicate::str::contains("cannot read").not());
}

#[test]
fn doctor_confirms_a_current_sops() {
    let sb = Sandbox::new("3.13.3", Brew::Missing);
    sb.sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "✔ sops 3.13.3 reads post-quantum age keys",
        ));
}

#[test]
fn deps_check_only_warns_on_an_old_sops_in_a_classic_repository() {
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 0 });
    sb.sopsy()
        .env("PATH", sb.path_with_tools_except(&[]))
        .args(["deps", "--check"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "⚠ sops 3.11.0 is older than 3.12.0",
        ))
        .stdout(predicate::str::contains("all dependencies are installed"));
    sb.sopsy()
        .args(["deps", "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("would run: brew upgrade sops"));
    assert!(!sb.read("brew.log").contains("upgrade"));
}

#[test]
fn deps_check_fails_on_an_old_sops_in_a_post_quantum_repository() {
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 0 });
    std::fs::write(
        sb.file(".sops.yaml"),
        "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1pq1hybridqqqq\n",
    )
    .unwrap();
    sb.sopsy()
        .env("PATH", sb.path_with_tools_except(&[]))
        .args(["deps", "--check"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "sops 3.11.0 is older than 3.12.0, which post-quantum age keys need, \
             and this repository's .sops.yaml lists one",
        ));
}

#[test]
fn deps_without_yes_or_a_terminal_leaves_an_old_sops_alone() {
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 0 });
    sb.sopsy_without_yes()
        .env("PATH", sb.path_with_tools_except(&[]))
        .arg("deps")
        .assert()
        .success()
        .stdout(predicate::str::contains("Skipped; run `sopsy deps --yes`"));
    assert!(!sb.read("brew.log").contains("upgrade"));
}

#[test]
fn deps_upgrades_an_old_sops() {
    let sb = Sandbox::new("3.11.0", Brew::Manages { upgrade_exit: 0 });
    sb.sopsy()
        .arg("deps")
        .assert()
        .success()
        .stdout(predicate::str::contains("upgraded sops to 3.13.3"));
    assert!(sb.read("brew.log").contains("upgrade sops"));
}

#[test]
fn deps_only_warns_about_a_sops_homebrew_did_not_install() {
    let sb = Sandbox::new("3.11.0", Brew::DoesNotManage);
    sb.sopsy()
        .env("PATH", sb.path_with_tools_except(&[]))
        .arg("deps")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "sopsy cannot tell how it was installed",
        ));
    assert!(!sb.read("brew.log").contains("upgrade"));
}

#[test]
fn deps_without_homebrew_and_nothing_missing_still_succeeds() {
    // As before 2.3.0: a distribution's older sops is not a failure.
    let sb = Sandbox::new("3.11.0", Brew::Missing);
    sb.sopsy()
        .env("PATH", sb.path_with_tools_except(&[]))
        .arg("deps")
        .assert()
        .success()
        .stdout(predicate::str::contains("yourself to 3.12.0 or newer"));
}

#[test]
fn an_upgrade_that_leaves_sops_old_warns_and_falls_back() {
    let sb = Sandbox::new("3.11.0", Brew::UpgradeKeepsVersion);
    sb.keygen_keychain()
        .stderr(predicate::str::contains(
            "`brew upgrade sops` ran, but sops is still 3.11.0",
        ))
        .stderr(predicate::str::contains("new keys are classic X25519"));
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-1CLASSIC")
    );
}

#[test]
fn deps_fails_when_the_upgrade_leaves_sops_old() {
    let sb = Sandbox::new("3.11.0", Brew::UpgradeKeepsVersion);
    sb.sopsy()
        .arg("deps")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "`brew upgrade sops` ran, but sops is still 3.11.0",
        ));
}

#[test]
fn deps_without_homebrew_names_brew_sh() {
    let sb = Sandbox::new("3.11.0", Brew::Missing);
    sb.sopsy()
        .env("PATH", sb.path_with_tools_except(&["ykman"]))
        .arg("deps")
        .assert()
        .failure()
        .stderr(predicate::str::contains("https://brew.sh"));
}

#[test]
fn deps_check_passes_with_a_current_sops_when_nothing_is_missing() {
    let sb = Sandbox::new("3.13.3", Brew::Missing);
    // Every other tool is faked onto PATH, so only sops's version decides.
    let path = sb.path_with_tools_except(&[]);
    sb.sopsy()
        .env("PATH", path)
        .args(["deps", "--check"])
        .assert()
        .success()
        .stdout(predicate::str::contains("all dependencies are installed"));
}

#[test]
fn no_pq_makes_a_classic_key_with_a_current_sops() {
    let sb = Sandbox::new("3.13.3", Brew::Missing);
    sb.sopsy()
        .args(["recipient", "keygen", "--store", "keychain", "--no-pq"])
        .assert()
        .success()
        .stderr(predicate::str::contains("older than").not());
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-1CLASSIC")
    );
    assert_eq!(sb.read("keygen.log"), "args:-pq=false\n");
}

#[test]
fn pq_with_an_old_sops_fails_instead_of_falling_back() {
    let sb = Sandbox::new("3.11.0", Brew::Missing);
    sb.sopsy()
        .args(["recipient", "keygen", "--store", "keychain", "--pq"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--pq makes a post-quantum key, which needs sops 3.12.0 or newer",
        ))
        .stderr(predicate::str::contains("--no-pq"));
    assert_eq!(sb.read("keyring.log"), "", "nothing saved");
    assert_eq!(sb.read("keygen.log"), "", "age never ran");
}

#[test]
fn the_last_of_pq_and_no_pq_wins() {
    let sb = Sandbox::new("3.13.3", Brew::Missing);
    sb.sopsy()
        .args([
            "recipient",
            "keygen",
            "--store",
            "keychain",
            "--pq",
            "--no-pq",
        ])
        .assert()
        .success();
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-1CLASSIC")
    );

    let sb = Sandbox::new("3.13.3", Brew::Missing);
    sb.sopsy()
        .args([
            "recipient",
            "keygen",
            "--store",
            "keychain",
            "--no-pq",
            "--pq",
        ])
        .assert()
        .success();
    assert!(
        sb.read("keyring.secret")
            .contains("AGE-SECRET-KEY-PQ-1HYBRID")
    );
}
