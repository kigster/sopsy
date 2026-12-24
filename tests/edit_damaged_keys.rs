//! A damaged keys file makes sopsy pass its identities to `sops` in
//! `SOPS_AGE_KEY`. No private key may reach a program of the user's choice
//! that way: the editor of `sopsy edit`, or the command of `sopsy run`.

#![cfg(unix)]

mod support;

use std::path::PathBuf;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;
use predicates::str::contains;

const DAMAGED_LINE: &str = "AGE-PLUGIN-SE-1QFAKEIDENTITY";
const ENCLAVE_HANDLE: &str = "AGE-PLUGIN-SE-1VESKKEFS3385X7";
const YUBIKEY_HANDLE: &str = "AGE-PLUGIN-YUBIKEY-1VESKKEGQRTNPX";

/// A Bech32 identity of no real key, made here so that no text in the
/// repository looks like a private key.
fn identity(prefix: &str) -> String {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let step = |checksum: u32, value: u8| {
        let generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        let top = checksum >> 25;
        let mut next = ((checksum & 0x1ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in generators.iter().enumerate() {
            if (top >> bit) & 1 == 1 {
                next ^= generator;
            }
        }
        next
    };
    let human = prefix.to_ascii_lowercase();
    // 32 zero bytes, in groups of five bits.
    let data = [0u8; 52];
    let expanded = human
        .bytes()
        .map(|byte| byte >> 5)
        .chain([0])
        .chain(human.bytes().map(|byte| byte & 31))
        .chain(data)
        .chain([0; 6]);
    let checksum = expanded.fold(1, step) ^ 1;
    let tail = (0..6).map(|at| (checksum >> (5 * (5 - at))) as u8 & 31);
    let text: String = data
        .into_iter()
        .chain(tail)
        .map(|value| char::from(CHARSET[usize::from(value)]))
        .collect();
    format!("{human}1{text}").to_ascii_uppercase()
}

/// An encrypted file, a fake `sops` that starts the editor with its own
/// environment, and an editor that writes that environment down.
struct Machine {
    dir: TempDir,
}

impl Machine {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(".env.encrypted"), "A=ENC[x]\n").unwrap();
        support::write_executable(
            dir.path().join("fake-sops"),
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'sops 3.13.0'; exit 0; fi\n\
             echo \"$*\" >> \"$HOME/sops.log\"\n\
             for last; do :; done\nexec \"$EDITOR\" \"$last\"\n",
        );
        support::write_executable(
            dir.path().join("editor"),
            "#!/bin/sh\n/usr/bin/env > \"$HOME/editor.env\"\n",
        );
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write_keys(&self, lines: &[&str]) {
        std::fs::write(self.path("keys.txt"), lines.join("\n") + "\n").unwrap();
    }

    fn sopsy(&self) -> Command {
        let mut command = support::sopsy();
        command
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("SOPSY_CONFIG_DIR", self.path("config"))
            .env("SOPSY_KEYS_FILE", self.path("keys.txt"))
            .env("SOPSY_SOPS_BIN", self.path("fake-sops"))
            .env_remove("SOPS_AGE_KEY")
            .env_remove("SOPS_AGE_KEY_FILE")
            .arg("--non-interactive");
        command
    }

    fn edit(&self) -> Command {
        let mut command = self.sopsy();
        command
            .args(["edit", ".env.encrypted", "--editor"])
            .arg(self.path("editor"));
        command
    }

    fn editor_environment(&self) -> Option<String> {
        std::fs::read_to_string(self.path("editor.env")).ok()
    }

    fn assert_nothing_started(&self) {
        assert_eq!(self.editor_environment(), None);
        assert!(!self.path("sops.log").exists(), "sops was started");
    }

    fn backup_names(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.path("config/keys-backups")) else {
            return Vec::new();
        };
        entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("keys-"))
            .collect()
    }
}

#[test]
fn edit_refuses_when_a_private_key_would_reach_the_editor() {
    for prefix in [
        "AGE-SECRET-KEY-",
        "AGE-SECRET-KEY-PQ-",
        "AGE-PLUGIN-PQ-",
        // Other plugins, whatever their names begin with.
        "AGE-PLUGIN-SE-FOO-",
        "AGE-PLUGIN-YUBIKEY-X-",
    ] {
        let machine = Machine::new();
        let private = identity(prefix);
        machine.write_keys(&[ENCLAVE_HANDLE, &private, DAMAGED_LINE]);
        let before = std::fs::read(machine.path(".env.encrypted")).unwrap();
        machine.edit().assert().failure().stderr(
            contains("keys.txt is damaged at line 3 (damaged: its checksum does not match)")
                .and(contains("SOPS_AGE_KEY"))
                .and(contains("Correct line 3"))
                .and(contains(DAMAGED_LINE).not())
                .and(contains(private.as_str()).not())
                .and(contains(ENCLAVE_HANDLE).not())
                // Nothing to restore, and `doctor` repairs no keys file.
                .and(contains("keys restore").not())
                .and(contains("sopsy doctor").not())
                .and(contains("goes on with").not()),
        );
        machine.assert_nothing_started();
        assert_eq!(
            std::fs::read(machine.path(".env.encrypted")).unwrap(),
            before
        );
        assert!(machine.backup_names().is_empty(), "{prefix}: written");
    }
}

#[test]
fn edit_goes_on_when_every_valid_identity_is_a_hardware_handle() {
    let machine = Machine::new();
    machine.write_keys(&[ENCLAVE_HANDLE, DAMAGED_LINE, YUBIKEY_HANDLE]);
    machine
        .edit()
        .assert()
        .success()
        .stderr(contains("is damaged (line 2)"));
    let environment = machine.editor_environment().unwrap();
    assert!(environment.contains(YUBIKEY_HANDLE), "{environment}");
}

/// Such a line looks right to the eye, so the reason is what helps.
#[test]
fn the_refusal_says_what_is_wrong_with_each_line() {
    let machine = Machine::new();
    let spaced = format!(" {} ", identity("AGE-SECRET-KEY-"));
    machine.write_keys(&[&spaced, "nonsense"]);
    machine.edit().assert().failure().stderr(
        contains("at line 1 (has spaces around the identity), line 2 (not an age identity)")
            .and(contains("Correct lines 1, 2"))
            .and(contains(spaced.trim()).not()),
    );
}

#[test]
fn the_printed_repair_by_hand_works() {
    let machine = Machine::new();
    let private = identity("AGE-SECRET-KEY-");
    machine.write_keys(&[&private, DAMAGED_LINE]);
    machine.edit().assert().failure();
    machine.write_keys(&[&private, &format!("# {DAMAGED_LINE}")]);
    machine.edit().assert().success();
    let environment = machine.editor_environment().unwrap();
    assert!(!environment.contains(&private), "{environment}");
}

#[test]
fn a_restore_is_offered_when_there_is_a_backup_and_it_repairs_the_file() {
    let machine = Machine::new();
    let private = identity("AGE-SECRET-KEY-");
    support::write_executable(
        machine.path("fake-plugin"),
        "#!/bin/sh\nprintf '# public key: age1se1qada\\nAGE-PLUGIN-SE-1VESKKEF3V8NPMV\\n'\n",
    );
    machine.write_keys(&[&private]);
    // Saving a key makes a backup of the file first.
    machine
        .sopsy()
        .args(["recipient", "keygen", "--store", "enclave"])
        .env("SOPSY_AGE_PLUGIN_SE_BIN", machine.path("fake-plugin"))
        .assert()
        .success();
    let mut keys = std::fs::read_to_string(machine.path("keys.txt")).unwrap();
    keys.push_str(DAMAGED_LINE);
    machine.write_keys(&[&keys]);
    let names = machine.backup_names();
    assert_eq!(names.len(), 1);

    machine
        .edit()
        .assert()
        .failure()
        .stderr(contains(format!("sopsy keys restore {}", names[0])));
    machine
        .sopsy()
        .args(["keys", "restore", &names[0], "--yes"])
        .assert()
        .success();
    machine.edit().assert().success();
    assert!(!machine.editor_environment().unwrap().contains(&private));
}

/// With the real `sops`: everything but `edit` works on a damaged file, and
/// what sopsy starts for the user never gets the key.
#[test]
fn other_commands_work_and_hand_no_key_to_what_they_start() {
    let dir = support::encrypted_dotenv("A=one\n");
    let key_file = dir.path().join("key.txt");
    let mut keys = std::fs::read_to_string(&key_file).unwrap();
    keys.push_str(&format!("{DAMAGED_LINE}\n"));
    std::fs::write(&key_file, keys).unwrap();
    let sopsy = |args: &[&str]| support::sopsy_in(dir.path()).args(args).assert();
    let no_key = || {
        contains("AGE-SECRET-KEY")
            .not()
            .and(contains("SOPS_AGE_KEY=").not())
    };

    sopsy(&["decrypt", ".env.encrypted"])
        .success()
        .stdout(contains("A=one"));
    sopsy(&["run", "-f", ".env.encrypted", "--", "/usr/bin/env"])
        .success()
        .stdout(contains("A=one").and(no_key()));
    sopsy(&["dotenv", "run", ".env.encrypted", "--", "/usr/bin/env"])
        .success()
        .stdout(contains("A=one").and(no_key()));
    sopsy(&["set", "B", "two"]).success();
    let editor = dir.path().join("editor");
    support::write_executable(&editor, "#!/bin/sh\necho started > \"$HOME/editor.ran\"\n");
    support::sopsy_in(dir.path())
        .env("HOME", dir.path())
        .args(["edit", ".env.encrypted", "--editor"])
        .arg(&editor)
        .assert()
        .failure()
        .stderr(contains("so nothing was edited"));
    assert!(!dir.path().join("editor.ran").exists());
}
