//! The 1Password key store through the real binary, with the real `sops` and
//! `age` and a fake `op`: what sops gets, how often it asks, and what is said
//! when it gets nothing. Nothing here reaches a real 1Password.

#![cfg(unix)]

mod support;

use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use support::fake_op::FakeOp;
use support::sandbox::{Sandbox, write_script};

/// A repository on a machine with 1Password.
struct Machine {
    sandbox: Sandbox,
    op: FakeOp,
    _op_dir: assert_fs::TempDir,
}

impl Machine {
    fn new() -> Self {
        let op_dir = assert_fs::TempDir::new().unwrap();
        Self {
            sandbox: Sandbox::new(),
            op: FakeOp::install(op_dir.path()),
            _op_dir: op_dir,
        }
    }

    /// A machine whose owner keeps their key in 1Password.
    fn with_key() -> Self {
        let machine = Self::new();
        machine.init("1password").assert().success();
        machine.op.take_calls();
        machine
    }

    fn sopsy(&self) -> Command {
        let mut command = self.sandbox.sopsy();
        self.op.attach(&mut command);
        command
    }

    fn init(&self, store: &str) -> Command {
        let mut command = self.sopsy();
        command.args(["init", "--allow-stores", "any", "--store", store]);
        command.args(["--no-emergency-keys", "--skip-deps"]);
        command
    }

    fn decrypt(&self) -> Command {
        let mut command = self.sopsy();
        command.args(["decrypt", ".env.encrypted"]);
        command
    }

    fn path(&self) -> &Path {
        self.sandbox.path()
    }

    /// How often `op read` ran since the last count.
    fn reads(&self) -> usize {
        let calls = self.op.take_calls();
        calls.iter().filter(|call| call.contains("read ")).count()
    }

    /// Encrypt another file for the repository's recipients.
    fn add_secret(&self, name: &str) {
        std::fs::write(self.path().join(name), "OTHER=value\n").unwrap();
        self.sopsy()
            .args(["encrypt", name, "-o", &format!("{name}.encrypted")])
            .assert()
            .success();
    }
}

fn plaintext() -> impl Predicate<str> {
    predicate::str::contains("PASSWORD=hunter2")
}

#[test]
fn init_keeps_the_key_in_the_personal_vault_and_nowhere_else() {
    let machine = Machine::new();
    machine
        .init("1password")
        .assert()
        .success()
        .stdout(predicate::str::contains("sopsy 2.4.0 or newer"));

    let secret = machine.op.read("items/item0");
    assert!(secret.starts_with("AGE-SECRET-KEY-"), "{secret}");
    let calls = machine.op.take_calls().join("\n");
    assert!(
        calls.contains("item create - --vault myvault"),
        "the built-in vault, by ID: {calls}"
    );
    assert!(!calls.contains("AGE-SECRET-KEY"), "{calls}");
    for entry in std::fs::read_dir(machine.path()).unwrap() {
        let path = entry.unwrap().path();
        let contents = std::fs::read(&path).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&contents).contains(secret.trim()),
            "the secret is in {}",
            path.display()
        );
    }
    assert!(
        machine
            .sandbox
            .read(".sopsy.yml")
            .contains("store: 1password")
    );
    machine.decrypt().assert().success().stdout(plaintext());
}

/// sops asks sopsy for each recipient; only the member's own reaches `op`.
#[test]
fn each_file_costs_one_read_however_many_recipients_it_has() {
    let machine = Machine::with_key();
    let other = std::process::Command::new("age-keygen").output().unwrap();
    let other = String::from_utf8(other.stdout).unwrap();
    let other = other
        .lines()
        .find_map(|l| l.strip_prefix("# public key: "))
        .unwrap();
    // First in the list, so sops asks for it first.
    let config = machine.sandbox.read(".sops.yaml");
    let own = config
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|word| word.starts_with("age1"))
        .unwrap();
    std::fs::write(
        machine.path().join(".sops.yaml"),
        config.replace(own, &format!("{other},{own}")),
    )
    .unwrap();
    machine.add_secret("more.env");
    assert_eq!(machine.reads(), 0, "encrypting needs no key");
    machine
        .sopsy()
        .args(["decrypt", "more.env.encrypted"])
        .assert()
        .success()
        .stdout(predicate::str::contains("OTHER=value"));
    assert_eq!(machine.reads(), 1);
    let encrypted = machine.sandbox.read("more.env.encrypted");
    assert!(encrypted.contains(other), "{encrypted}");
}

#[test]
fn run_edit_and_set_work_through_the_command() {
    let machine = Machine::with_key();
    machine
        .sopsy()
        .args(["run", "--", "sh", "-c", "echo got-$PASSWORD-$SOPS_AGE_KEY"])
        .assert()
        .success()
        .stdout(predicate::str::contains("got-hunter2-\n"));
    let editor = machine.path().join("editor");
    write_script(&editor, "echo 'EDITED=yes' >> \"$1\"\n");
    machine
        .sopsy()
        .args(["edit", ".env.encrypted", "--editor"])
        .arg(&editor)
        .assert()
        .success();
    machine
        .sopsy()
        .args(["set", "ADDED", "1"])
        .assert()
        .success();
    machine
        .decrypt()
        .assert()
        .success()
        .stdout(predicate::str::contains("EDITED=yes").and(predicate::str::contains("ADDED=1")));
}

#[test]
fn rotate_moves_a_keychain_key_to_1password() {
    let machine = Machine::new();
    machine.init("keychain").assert().success();
    machine.add_secret("more.env");
    let mut rotate = machine.sopsy();
    rotate.args(["recipient", "rotate", "--store", "1password"]);
    rotate.args(["--skip-owner-check", "admin"]);
    rotate.assert().success();
    assert!(
        machine
            .sandbox
            .read(".sopsy.yml")
            .contains("store: 1password")
    );

    // The old key is gone from the keyring too, so only 1Password can help.
    std::fs::remove_dir_all(machine.path().join("keyring")).unwrap();
    machine.op.take_calls();
    machine.decrypt().assert().success().stdout(plaintext());
    assert_eq!(machine.reads(), 1);
}

#[test]
fn a_locked_1password_is_explained() {
    let machine = Machine::with_key();
    machine.op.lock();
    machine
        .decrypt()
        .assert()
        .failure()
        .stderr(predicate::str::contains("op signin"));
    machine.op.stop_app();
    for arguments in [
        &["decrypt", ".env.encrypted"][..],
        &["edit", ".env.encrypted"],
        &["set", "ADDED", "1"],
    ] {
        machine
            .sopsy()
            .args(arguments)
            .assert()
            .failure()
            .stderr(predicate::str::contains("the 1Password app is not running"));
    }
}

/// A vault that cannot answer must not stop another key of the same person.
#[test]
fn another_identity_still_decrypts_when_1password_is_locked() {
    let machine = Machine::with_key();
    let secret = machine.op.read("items/item0");
    machine.op.lock();
    std::fs::write(machine.sandbox.keys_file(), secret).unwrap();
    machine.decrypt().assert().success().stdout(plaintext());
}

#[test]
fn a_key_command_of_the_users_own_is_kept_and_mentioned() {
    let machine = Machine::with_key();
    let key = machine.path().join("own.txt");
    std::fs::write(&key, machine.op.read("items/item0")).unwrap();
    machine
        .decrypt()
        .env("SOPS_AGE_KEY_CMD", format!("cat '{}'", key.display()))
        .assert()
        .success()
        .stdout(plaintext())
        .stderr(predicate::str::contains("SOPS_AGE_KEY_CMD is set"));
    assert_eq!(machine.reads(), 0);
    machine
        .sopsy()
        .arg("doctor")
        .env("SOPS_AGE_KEY_CMD", "true")
        .assert()
        .success()
        .stdout(predicate::str::contains("SOPS_AGE_KEY_CMD is set"));
    // A literal key turns every other source off, as before.
    machine
        .decrypt()
        .env("SOPS_AGE_KEY", machine.op.read("items/item0"))
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
}

#[test]
fn sopsy_may_be_installed_in_an_awkward_directory() {
    let machine = Machine::with_key();
    let directory = machine.path().join("ada's own bin");
    std::fs::create_dir(&directory).unwrap();
    let copy = directory.join("sopsy");
    support::copy_executable(support::private_home::binary(), &copy);
    let mut command = Command::new(&copy);
    command.envs(support::private_home::variables());
    machine.op.attach(&mut command);
    command
        .current_dir(machine.path())
        .env("SOPSY_KEYS_FILE", machine.sandbox.keys_file())
        .env("SOPSY_CONFIG_DIR", machine.path())
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_KEY_FILE")
        .args(["--non-interactive", "decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout(plaintext());
    assert_eq!(machine.reads(), 1);
}

/// `sops` 3.11 names no recipient, and 3.10 gives up on every identity when a
/// command fails, so neither gets one.
#[test]
fn a_sops_that_names_no_recipient_is_refused_and_later_told_apart() {
    let machine = Machine::with_key();
    let old_sops = machine.path().join("old-sops");
    write_script(
        &old_sops,
        "[ \"$1\" = --version ] && { echo 'sops 3.11.0'; exit; }\nexec sops \"$@\"\n",
    );
    machine
        .decrypt()
        .env("SOPSY_SOPS_BIN", &old_sops)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "your key in 1Password is not used: it needs sops 3.12.0 or newer",
        ));
    assert_eq!(machine.reads(), 0);

    let before = machine.op.read("items/item1");
    machine
        .sopsy()
        .args(["recipient", "keygen", "--store", "1password"])
        .env("SOPSY_SOPS_BIN", &old_sops)
        .assert()
        .failure()
        .stderr(predicate::str::contains("needs sops 3.12.0 or newer"));
    assert_eq!(machine.op.read("items/item1"), before, "no key was made");
}

#[test]
fn the_hidden_command_answers_only_for_the_users_own_key() {
    let machine = Machine::with_key();
    let vault_key = |recipient: Option<&str>| {
        let mut command = machine.sopsy();
        command.arg("vault-key").env_remove("SOPS_AGE_RECIPIENT");
        if let Some(recipient) = recipient {
            command.env("SOPS_AGE_RECIPIENT", recipient);
        }
        command.assert()
    };
    vault_key(Some("age1qsomeoneelse"))
        .success()
        .stdout(predicate::str::is_empty());
    assert_eq!(machine.op.take_calls(), Vec::<String>::new());
    vault_key(None)
        .failure()
        .stderr(predicate::str::contains("SOPS_AGE_RECIPIENT"));
}

#[test]
fn a_shared_vault_is_refused_before_a_key_is_made() {
    let machine = Machine::new();
    machine
        .init("1password")
        .args(["--op-vault", "Team"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--allow-shared-vault"));
    assert_eq!(machine.op.read("op.stdin"), "", "nothing was sent");
    machine
        .init("1password")
        .args(["--op-vault", "Team", "--allow-shared-vault"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "The 1Password vault `Team` may be shared",
        ));
    let calls = machine.op.take_calls().join("\n");
    assert!(calls.contains("--vault teamvault"), "{calls}");
    machine.decrypt().assert().success().stdout(plaintext());
}

#[test]
fn the_vault_options_belong_to_1password() {
    let machine = Machine::new();
    for option in [&["--op-vault", "Team"][..], &["--allow-shared-vault"]] {
        machine
            .init("keychain")
            .args(option)
            .assert()
            .failure()
            .stderr(predicate::str::contains("apply to `--store 1password`"));
    }
}

/// Each command that makes a key checks 1Password first.
#[test]
fn no_key_is_made_when_1password_is_not_running() {
    let machine = Machine::with_key();
    machine.op.stop_app();
    let keygen = machine.path().join("age-keygen");
    write_script(&keygen, "touch \"$(dirname \"$0\")/keygen-ran\"\nexit 1\n");
    for arguments in [
        &["join", "alan"][..],
        &["recipient", "keygen"],
        &["recipient", "rotate", "admin", "--skip-owner-check"],
    ] {
        machine
            .sopsy()
            .env("SOPSY_AGE_KEYGEN_BIN", &keygen)
            .args(arguments)
            .args(["--store", "1password"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("open and unlock it"));
    }
    assert!(!machine.path().join("keygen-ran").exists());
    // Decrypting does not run the checks: `op read` speaks for itself.
    machine.op.take_calls();
    machine.decrypt().assert().success();
    assert_eq!(machine.op.take_calls().len(), 1);
}

#[test]
fn join_stores_the_newcomers_key_and_approve_lets_it_decrypt() {
    let machine = Machine::new();
    machine.init("keychain").assert().success();
    machine
        .sopsy()
        .args(["join", "alan", "--store", "1password"])
        .assert()
        .success();
    let item = machine.op.read("op.stdin");
    assert!(item.contains("sopsy age key: alan ("), "{item}");
    machine
        .sopsy()
        .env("SOPSY_ASSUME_YES", "1")
        .args(["approve", "alan"])
        .assert()
        .success();
    std::fs::remove_dir_all(machine.path().join("keyring")).unwrap();
    machine.decrypt().assert().success().stdout(plaintext());
}

#[test]
fn auto_names_1password_but_never_picks_it() {
    let machine = Machine::new();
    machine
        .sopsy()
        .args(["init", "--allow-stores", "1password"])
        .args(["--no-emergency-keys", "--skip-deps"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("pass --store 1password"));
    assert_eq!(machine.op.take_calls(), Vec::<String>::new());
}

#[test]
fn doctor_reports_1password_as_ready_locked_stopped_or_missing() {
    let machine = Machine::new();
    let doctor = |bin: Option<&str>| {
        let mut command = machine.sopsy();
        if let Some(bin) = bin {
            command.env("SOPSY_OP_BIN", bin);
        }
        let output = command.arg("doctor").assert().success();
        String::from_utf8(output.get_output().stdout.clone()).unwrap()
    };
    let report = doctor(None);
    for line in [
        "used only with --store",
        "is the 1Password CLI",
        "`op` is 2.44.0 or newer",
        "the 1Password app is running",
        "authorized in this terminal",
    ] {
        assert!(report.contains(line), "{line}: {report}");
    }
    let calls = machine.op.take_calls();
    assert_eq!(calls, ["--help", "--version", "whoami"], "no prompt");

    machine.op.lock();
    assert!(doctor(None).contains("not authorized in this terminal"));
    machine.op.stop_app();
    assert!(doctor(None).contains("ℹ   the 1Password app is not running"));
    assert!(doctor(Some("/nonexistent/op")).contains("`op` is not installed"));

    let machine = Machine::with_key();
    machine.op.stop_app();
    let report = machine.sopsy().arg("doctor").assert().success();
    let report = String::from_utf8(report.get_output().stdout.clone()).unwrap();
    assert!(report.contains("holds a key of yours"), "{report}");
    assert!(
        report.contains("⚠   the 1Password app is not running"),
        "{report}"
    );
}

/// sopsy passes the good keys of a damaged keys file itself. The 1Password key
/// must reach sops all the same.
#[test]
fn a_damaged_keys_file_does_not_hide_the_1password_key() {
    let machine = Machine::with_key();
    let other = std::process::Command::new("age-keygen").output().unwrap();
    assert!(other.status.success());
    let mut keys = String::from_utf8(other.stdout).unwrap();
    keys.push_str("nonsense\n");
    std::fs::write(machine.sandbox.keys_file(), keys).unwrap();
    machine
        .decrypt()
        .assert()
        .success()
        .stdout(plaintext())
        .stderr(predicate::str::contains("is damaged"));
}

/// `doctor` always ends, whatever `op` does.
#[test]
fn doctor_ends_when_op_does_not_answer() {
    std::thread::scope(|scope| {
        for (call, said) in [
            ("--help", "`op --help` did not answer within 10 seconds"),
            ("whoami", "`op whoami` did not answer within 10 seconds"),
        ] {
            scope.spawn(move || {
                let machine = Machine::new();
                machine.op.set("hangs", call);
                let mut doctor = machine.sopsy();
                doctor
                    .arg("doctor")
                    .timeout(std::time::Duration::from_secs(60))
                    .assert()
                    .success()
                    .stdout(predicate::str::contains(said));
            });
        }
    });
}

/// `sops` waits for its key command without a limit of its own.
#[test]
fn decrypting_ends_when_1password_does_not_answer() {
    let machine = Machine::with_key();
    machine.op.set("hangs", "read op://");
    machine
        .decrypt()
        .env("SOPSY_VAULT_TIMEOUT", "1")
        .timeout(std::time::Duration::from_secs(60))
        .assert()
        .failure()
        .stderr(predicate::str::contains("unlock the app"));
}

/// `sops` drops what its key command prints, so the sopsy the user started warns.
#[test]
fn an_unusable_time_limit_is_told_once() {
    let machine = Machine::with_key();
    let output = machine
        .decrypt()
        .env("SOPSY_VAULT_TIMEOUT", "7s")
        .assert()
        .success()
        .stdout(plaintext())
        .get_output()
        .clone();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        stderr.matches("SOPSY_VAULT_TIMEOUT is \"7s\"").count(),
        1,
        "{stderr}"
    );
    assert!(stderr.contains("waits 120 seconds"), "{stderr}");
}

/// The list of vault keys is checked first, or the item would be left in
/// 1Password for nothing.
#[test]
fn no_item_is_made_when_the_key_could_not_be_listed() {
    let machine = Machine::with_key();
    machine.op.take_calls();
    std::fs::remove_file(machine.path().join("vaults.txt")).unwrap();
    std::fs::create_dir(machine.path().join("vaults.txt")).unwrap();
    machine
        .sopsy()
        .args(["join", "alan", "--store", "1password"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("could not read"));
    let calls = machine.op.take_calls();
    assert!(
        !calls.iter().any(|call| call.contains("item create")),
        "{calls:?}"
    );
}
