//! The keys file survives sopsy's own changes, other programs and damage.

#![cfg(unix)]

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;
use predicates::str::contains;

/// Valid handles of no real key.
const HANDLES: [&str; 6] = [
    "AGE-PLUGIN-SE-1VESKKEFS3385X7",
    "AGE-PLUGIN-SE-1VESKKEF3V8NPMV",
    "AGE-PLUGIN-SE-1VESKKEFJZ5XH4N",
    "AGE-PLUGIN-SE-1VESKKEFNLZJZGP",
    "AGE-PLUGIN-SE-1VESKKEF57M9JFY",
    "AGE-PLUGIN-SE-1VESKKEF4RD385K",
];

const DAMAGED_LINE: &str = "AGE-PLUGIN-SE-1QFAKEIDENTITY";

/// A home directory with its own keys file, backups and fake Enclave plugin.
struct Home {
    dir: TempDir,
}

impl Home {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        // Prints the handle in $HANDLE, as `age-plugin-se keygen` would.
        support::write_executable(
            dir.path().join("fake-plugin"),
            "#!/bin/sh\necho \"$*\" >> \"$HOME/plugin.log\"\n\
             printf '# public key: age1se1q%s\\n%s\\n' \"$NAME\" \"$HANDLE\"\n",
        );
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn keys_file(&self) -> PathBuf {
        self.path("keys.txt")
    }

    fn read_keys(&self) -> String {
        std::fs::read_to_string(self.keys_file()).unwrap()
    }

    fn write_keys(&self, contents: &str) {
        std::fs::write(self.keys_file(), contents).unwrap();
        std::fs::set_permissions(self.keys_file(), std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn sopsy(&self) -> Command {
        let mut command = support::sopsy();
        command
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("SOPSY_CONFIG_DIR", self.path("config"))
            .env("SOPSY_KEYS_FILE", self.keys_file())
            .env("SOPSY_AGE_PLUGIN_SE_BIN", self.path("fake-plugin"))
            .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
            .env_remove("SOPSY_ASSUME_YES");
        command
    }

    /// `sopsy recipient keygen`, which saves `handle` for the user `name`.
    fn keygen(&self, name: &str, handle: &str) -> Command {
        let mut command = self.sopsy();
        command
            .args(["recipient", "keygen", "--store", "enclave"])
            .env("USER", name)
            .env("NAME", name)
            .env("HANDLE", handle);
        command
    }

    /// The names of the backups, newest first.
    fn backups(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.path("config/keys-backups")) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("keys-"))
            .collect();
        names.sort_unstable_by(|one, other| other.cmp(one));
        names
    }

    /// A keys file with `ada`, `bob` and a backup from when `ada` was alone.
    fn with_two_keys() -> Self {
        let home = Self::new();
        home.keygen("ada", HANDLES[0]).assert().success();
        home.keygen("bob", HANDLES[1]).assert().success();
        assert_eq!(home.backups().len(), 1);
        home
    }
}

fn entry(name: &str, handle: &str) -> String {
    format!("# sopsy: {name}\n# public key: age1se1q{name}\n{handle}\n")
}

#[test]
fn a_new_key_is_added_after_a_backup() {
    let home = Home::with_two_keys();
    assert_eq!(
        home.read_keys(),
        entry("ada", HANDLES[0]) + &entry("bob", HANDLES[1])
    );
    let backup = home.path("config/keys-backups").join(&home.backups()[0]);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&backup), 0o600);
    assert_eq!(mode(backup.parent().unwrap()), 0o700);
    assert_eq!(mode(&home.keys_file()), 0o600);
    assert!(
        std::fs::read_to_string(backup)
            .unwrap()
            .ends_with(&entry("ada", HANDLES[0]))
    );
}

/// A key made first would exist with nowhere to save its handle.
#[test]
fn no_key_is_made_when_the_keys_file_cannot_take_it() {
    let refused_before_a_key_is_made = |home: &Home, reason: &str| {
        home.keygen("ada", HANDLES[0])
            .assert()
            .failure()
            .stderr(contains(reason));
        let plugin = std::fs::read_to_string(home.path("plugin.log")).unwrap_or_default();
        assert!(!plugin.contains("keygen"), "{reason}: {plugin}");
    };
    let encrypted = Home::new();
    encrypted.write_keys("-----BEGIN AGE ENCRYPTED FILE-----\n");
    refused_before_a_key_is_made(&encrypted, "encrypted with a passphrase");

    let too_large = Home::new();
    too_large.write_keys(&"#\n".repeat(1 << 20));
    refused_before_a_key_is_made(&too_large, "file too large");

    let pipe = Home::new();
    let made = std::process::Command::new("mkfifo")
        .arg(pipe.keys_file())
        .status();
    assert!(made.unwrap().success());
    refused_before_a_key_is_made(&pipe, "not a regular file");

    let accepted = Home::new();
    accepted.keygen("ada", HANDLES[0]).assert().success();
    let plugin = std::fs::read_to_string(accepted.path("plugin.log")).unwrap();
    assert!(plugin.contains("keygen"), "the check above looks for this");
}

#[test]
fn a_malformed_key_is_never_saved() {
    let home = Home::with_two_keys();
    let before = home.read_keys();
    for (name, handle) in [("eve", DAMAGED_LINE), ("eve\nmallory", HANDLES[2])] {
        home.keygen(name, handle)
            .assert()
            .failure()
            .stderr(contains("malformed").and(contains(handle).not()));
    }
    assert_eq!(home.read_keys(), before);
    assert_eq!(home.backups().len(), 1);
}

#[test]
fn an_encrypted_keys_file_is_not_added_to() {
    let home = Home::new();
    home.write_keys("age-encryption.org/v1\n-> scrypt\n");
    home.keygen("ada", HANDLES[0])
        .assert()
        .failure()
        .stderr(contains("encrypted with a passphrase"));
    assert_eq!(home.read_keys(), "age-encryption.org/v1\n-> scrypt\n");
}

#[test]
fn a_plaintext_private_key_is_left_out_of_the_backup_with_a_warning() {
    let home = Home::new();
    let secret = "AGE-SECRET-KEY-1FAKE";
    home.write_keys(&format!("{secret}\n"));
    home.keygen("ada", HANDLES[0])
        .assert()
        .success()
        .stderr(contains("lacks the plaintext private key").and(contains(secret).not()));
    let backup = home.path("config/keys-backups").join(&home.backups()[0]);
    assert!(!std::fs::read_to_string(backup).unwrap().contains(secret));
    assert!(home.read_keys().starts_with(secret));
}

#[test]
fn keys_saved_at_the_same_time_are_all_kept() {
    let home = Home::new();
    std::thread::scope(|scope| {
        for (number, handle) in HANDLES.iter().enumerate() {
            let home = &home;
            scope.spawn(move || {
                home.keygen(&format!("member{number}"), handle)
                    .assert()
                    .success();
            });
        }
    });
    let keys = home.read_keys();
    for handle in HANDLES {
        assert_eq!(keys.matches(handle).count(), 1, "{keys}");
    }
}

#[test]
fn restore_lists_the_backups() {
    let home = Home::new();
    home.sopsy()
        .args(["keys", "restore"])
        .assert()
        .success()
        .stdout(contains("no backups yet"));
    let home = Home::with_two_keys();
    home.sopsy()
        .args(["keys", "restore"])
        .assert()
        .success()
        .stdout(contains(&home.backups()[0]).and(contains("1 key: ada")))
        .stdout(contains("AGE-PLUGIN").not());
    // A backup of another keys file says so.
    home.sopsy()
        .env("SOPSY_KEYS_FILE", home.path("other.txt"))
        .args(["keys", "restore"])
        .assert()
        .success()
        .stdout(contains(format!("(of {})", home.keys_file().display())));
}

/// Backups of files other programs wrote have entries without a name.
#[test]
fn the_list_says_what_is_in_each_backup() {
    let home = Home::new();
    let [one, two, three] = [HANDLES[0], HANDLES[1], HANDLES[2]];
    for (contents, handle) in [
        ("# nothing yet\n".to_string(), HANDLES[3]),
        (format!("{one}\n{two}\n{DAMAGED_LINE}\n"), HANDLES[4]),
        (format!("{three}\n"), HANDLES[5]),
    ] {
        home.write_keys(&contents);
        home.keygen("ada", handle).assert().success();
    }
    home.sopsy()
        .args(["keys", "restore"])
        .assert()
        .success()
        .stdout(contains(", no keys\n").and(contains(", 1 key: no name\n")))
        .stdout(contains(", 2 keys: no name, no name, 1 malformed\n"));
    home.sopsy()
        .env("SOPSY_KEYS_FILE", home.path("other.txt"))
        .args(["keys", "restore", &home.backups()[0], "-y"])
        .assert()
        .success()
        .stdout(contains("this is a backup of").and(contains("add: the key on line 1,")));
    assert_eq!(
        std::fs::read_to_string(home.path("other.txt")).unwrap(),
        format!("{three}\n")
    );
}

#[test]
fn a_restored_backup_brings_no_malformed_line() {
    let home = Home::new();
    home.write_keys(&(entry("ada", HANDLES[0]) + &entry("eve", DAMAGED_LINE)));
    home.keygen("bob", HANDLES[1]).assert().success();
    std::fs::remove_file(home.keys_file()).unwrap();
    home.sopsy()
        .args(["keys", "restore", &home.backups()[0], "-y"])
        .assert()
        .success()
        .stdout(contains("do not restore line 6 (damaged"));
    assert_eq!(home.read_keys(), entry("ada", HANDLES[0]));
}

#[test]
fn a_dry_run_shows_the_changes_and_makes_none() {
    let home = Home::with_two_keys();
    let (before, backup) = (home.read_keys(), home.backups().remove(0));
    home.sopsy()
        .args(["keys", "restore", &backup, "--replace-existing", "-n"])
        .assert()
        .success()
        .stdout(contains("remove, not in the backup: bob (age1se1qbob)"))
        .stdout(contains("dry run").and(contains("AGE-PLUGIN").not()));
    assert_eq!(home.read_keys(), before);
    assert_eq!(home.backups().len(), 1);
}

#[test]
fn restore_merges_unless_told_to_replace() {
    let home = Home::with_two_keys();
    let backup = home.backups().remove(0);
    home.write_keys(&entry("bob", HANDLES[1]));
    let restore = |options: &[&str]| {
        home.sopsy()
            .args(["keys", "restore", &backup])
            .args(options)
            .assert()
    };

    // Nobody to ask, and no -y.
    restore(&[]).failure().stderr(contains("--yes"));
    assert_eq!(home.read_keys(), entry("bob", HANDLES[1]));

    restore(&["-y"])
        .success()
        .stdout(contains("add: ada (age1se1qada)"))
        .stdout(contains("only on the Mac that made it"))
        .stdout(contains("keep, not in the backup: bob"));
    let merged = entry("bob", HANDLES[1]) + &entry("ada", HANDLES[0]);
    assert_eq!(home.read_keys(), merged);

    restore(&["-y"])
        .success()
        .stdout(contains("nothing to restore"));
    assert_eq!(home.backups().len(), 2);

    restore(&["-y", "--replace-existing"])
        .success()
        .stdout(contains("remove, not in the backup: bob"));
    assert_eq!(home.read_keys(), entry("ada", HANDLES[0]));

    // What was removed is in the backup made just before.
    let latest = home.backups().remove(0);
    home.sopsy()
        .args(["keys", "restore", &latest, "-y"])
        .assert()
        .success()
        .stdout(contains("add: bob"));
}

#[test]
fn restore_repairs_a_damaged_file() {
    let home = Home::with_two_keys();
    let backup = home.backups().remove(0);
    home.write_keys(&(entry("ada", HANDLES[0]) + &entry("eve", DAMAGED_LINE)));
    home.sopsy()
        .args(["keys", "restore", &backup, "-y"])
        .assert()
        .success()
        .stdout(contains("comment out line 6 (damaged").and(contains("no good copy of it")))
        .stdout(contains(DAMAGED_LINE).not());
    assert_eq!(
        home.read_keys(),
        entry("ada", HANDLES[0]) + &entry("eve", &format!("# malformed: {DAMAGED_LINE}"))
    );
    home.sopsy()
        .arg("doctor")
        .assert()
        .success()
        .stdout(contains("1 key valid").and(contains("is malformed").not()));
}

/// Our own docs tell members to comment out an old plaintext key, and no backup
/// has it.
#[test]
fn restore_keeps_a_commented_out_private_key() {
    let home = Home::with_two_keys();
    let backup = home.backups().remove(0);
    let secret = "# AGE-SECRET-KEY-1STANDIN";
    let damaged = format!(
        "{}# sopsy: old\n{secret}\n{}",
        entry("ada", HANDLES[0]),
        entry("bob", DAMAGED_LINE)
    );
    home.write_keys(&damaged);
    home.sopsy()
        .args(["keys", "restore", &backup, "-y", "--replace-existing"])
        .assert()
        .failure()
        .stderr(contains("plaintext private key (line 5)").and(contains("STANDIN").not()));
    assert_eq!(home.read_keys(), damaged);
    home.sopsy()
        .args(["keys", "restore", &backup, "-y"])
        .assert()
        .success()
        .stdout(contains("comment out line 8"))
        .stdout(contains("noted as bob (age1se1qbob)").and(contains("STANDIN").not()));
    assert_eq!(
        home.read_keys(),
        damaged.replace(DAMAGED_LINE, &format!("# malformed: {DAMAGED_LINE}"))
    );
}

/// Someone may have written it on the line that holds the name.
#[test]
fn a_private_key_in_place_of_a_name_is_not_printed() {
    let home = Home::with_two_keys();
    let backup = home.backups().remove(0);
    let labelled = entry("AGE-SECRET-KEY-1STANDIN", HANDLES[2]);
    home.write_keys(&labelled);
    for arguments in [
        &["keys", "restore"][..],
        &["keys", "restore", &backup, "-y"],
        &["doctor", "-v"],
    ] {
        let run = home.sopsy().args(arguments).assert().success();
        let output = run.get_output();
        for printed in [&output.stdout, &output.stderr] {
            let printed = String::from_utf8_lossy(printed);
            assert!(!printed.contains("STANDIN"), "{arguments:?}: {printed}");
        }
    }
    assert!(home.read_keys().starts_with(&labelled));
}

/// Saving only ever adds at the end, whatever is in the file.
#[test]
fn a_new_key_leaves_every_other_line_alone() {
    let home = Home::new();
    let before = format!(
        "# a note\r\n\n# AGE-SECRET-KEY-1STANDIN\n{}{}{DAMAGED_LINE}\n# last",
        entry("ada", HANDLES[0]),
        entry("ada", HANDLES[0])
    );
    home.write_keys(&before);
    home.keygen("bob", HANDLES[1]).assert().success();
    assert_eq!(
        home.read_keys(),
        format!("{before}\n{}", entry("bob", HANDLES[1]))
    );
}

#[test]
fn an_unknown_backup_is_an_error() {
    let home = Home::with_two_keys();
    for name in ["nope", "../keys-backups", ".lock"] {
        home.sopsy()
            .args(["keys", "restore", name, "-y"])
            .assert()
            .failure()
            .stderr(contains("there is no backup"));
    }
}

/// `sopsy decrypt` in a directory where only `keys` can open the file.
fn decrypt_with(dir: &TempDir, keys: &Path) -> Command {
    let mut command = support::sopsy_in(dir.path());
    command
        .env("SOPSY_KEYS_FILE", keys)
        .args(["decrypt", ".env.encrypted"]);
    command
}

#[test]
fn a_damaged_keys_file_still_decrypts_with_its_good_keys() {
    let dir = support::encrypted_dotenv("NAME=value\n");
    let good = std::fs::read_to_string(dir.path().join("key.txt")).unwrap();
    let keys = dir.path().join("damaged.txt");
    let damaged = format!("{good}nonsense\n{DAMAGED_LINE}\n");
    std::fs::write(&keys, &damaged).unwrap();
    let line = good.lines().count() + 1;
    decrypt_with(&dir, &keys)
        .assert()
        .success()
        .stdout("NAME=value\n")
        .stderr(contains(format!("(lines {line}, {})", line + 1)).count(1))
        .stderr(contains("its one valid identity").and(contains(DAMAGED_LINE).not()));
    assert_eq!(std::fs::read_to_string(&keys).unwrap(), damaged);
}

#[test]
fn the_warning_counts_the_keys_that_are_left() {
    let dir = support::encrypted_dotenv("NAME=value\n");
    let keys = dir.path().join("damaged.txt");
    for (contents, left) in [
        ("nonsense\n".to_string(), "It has no valid identity"),
        (
            format!("nonsense\n{}\n{}\n", HANDLES[0], HANDLES[1]),
            "goes on with its 2 valid identities",
        ),
    ] {
        std::fs::write(&keys, contents).unwrap();
        decrypt_with(&dir, &keys)
            .assert()
            .failure()
            .stderr(contains("(line 1)").and(contains(left)));
    }
}

/// `sops` always reads its default file as well, whatever sopsy tells it.
#[test]
fn a_damaged_file_in_the_default_place_still_decrypts() {
    let dir = support::encrypted_dotenv("NAME=value\n");
    let good = std::fs::read_to_string(dir.path().join("key.txt")).unwrap();
    let directory = if cfg!(target_os = "macos") {
        "Library/Application Support/sops/age"
    } else {
        ".config/sops/age"
    };
    let directory = dir.path().join(directory);
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("keys.txt"), format!("{good}nonsense\n")).unwrap();
    support::sopsy_in(dir.path())
        .env("HOME", dir.path())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("SOPSY_KEYS_FILE")
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout("NAME=value\n")
        .stderr(contains("is damaged"));
}

#[test]
fn a_good_keys_file_is_handed_to_sops_as_it_is() {
    let dir = support::encrypted_dotenv("NAME=value\n");
    let log = dir.path().join("sops.log");
    support::write_executable(
        dir.path().join("fake-sops"),
        format!(
            "#!/bin/sh\necho \"$1|${{SOPS_AGE_KEY-unset}}|$SOPS_AGE_KEY_FILE\" >> '{}'\n\
             case \"$1\" in --version) echo 'sops 9.9.9';; filestatus) echo '{{\"encrypted\":true}}';; esac\n",
            log.display()
        ),
    );
    let keys = dir.path().join("key.txt");
    decrypt_with(&dir, &keys)
        .env("SOPSY_SOPS_BIN", dir.path().join("fake-sops"))
        .assert()
        .success()
        .stderr("");
    let calls = std::fs::read_to_string(&log).unwrap();
    let decryptions: Vec<&str> = calls
        .lines()
        .filter(|l| !l.starts_with("--version") && !l.starts_with("filestatus"))
        .collect();
    assert_eq!(decryptions.len(), 1, "{calls}");
    assert!(
        decryptions[0].ends_with(&format!("|unset|{}", keys.display())),
        "{calls}"
    );
}

/// `sops <(printf …)`: reading the pipe here would leave nothing for `sops`.
#[test]
fn a_keys_file_that_is_a_pipe_is_left_to_sops() {
    let dir = support::encrypted_dotenv("NAME=value\n");
    let pipe = dir.path().join("pipe");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let good = std::fs::read(dir.path().join("key.txt")).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| std::fs::write(&pipe, good).unwrap());
        decrypt_with(&dir, &pipe)
            .timeout(std::time::Duration::from_secs(20))
            .assert()
            .success()
            .stdout("NAME=value\n");
    });
}

#[test]
fn doctor_reports_on_the_keys_file() {
    let home = Home::with_two_keys();
    let doctor = || {
        home.sopsy()
            .arg("doctor")
            .assert()
            .success()
            .stdout(contains("AGE-PLUGIN").not())
    };
    doctor().stdout(contains("2 keys valid").and(contains("1 backup of the keys file")));

    let twice = entry("ada", HANDLES[0]).repeat(2);
    std::fs::write(home.keys_file(), format!("{twice}{DAMAGED_LINE}\n")).unwrap();
    std::fs::set_permissions(home.keys_file(), std::fs::Permissions::from_mode(0o644)).unwrap();
    doctor()
        .stdout(contains("line 7 of").and(contains("is malformed: damaged")))
        .stdout(contains("lists one key twice (lines 3, 6)"))
        .stdout(contains("mode 644").and(contains("chmod 600")))
        .stdout(contains("`sopsy keys restore`"));

    let leftover = std::fs::File::create(home.path(".sopsy-abc")).unwrap();
    leftover
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
    doctor().stdout(contains(".sopsy-abc was left behind"));

    home.write_keys("age-encryption.org/v1\n");
    doctor().stdout(contains("encrypted with a passphrase"));
    std::fs::remove_file(home.keys_file()).unwrap();
    doctor().stdout(contains("no keys file yet"));
    std::fs::create_dir(home.keys_file()).unwrap();
    doctor().stdout(contains("not a regular file"));
}
