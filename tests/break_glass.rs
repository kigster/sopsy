//! `sopsy recipient break-glass` and the emergency key of `sopsy init`: the only
//! local copy of the key is deleted, and the key registered, only after a
//! person typed `stored`.

#![cfg(unix)]

mod support;

use std::path::PathBuf;

use predicates::prelude::*;
use predicates::str::contains;
use support::machine::Machine;
use support::terminal::Terminal;
use support::write_executable;

const PUBLIC_KEY: &str = "age1pq1hybrid"; // the fake age-keygen's
const CEREMONY: [&str; 4] = ["recipient", "break-glass", "-o", "bg"];
const INIT: [&str; 7] = [
    "init",
    "--recipient-name=me",
    "--username=me",
    "--age-public-key=age1qmine",
    "--store=keychain",
    "--allow-stores=any",
    "--skip-deps",
];
const QUESTION: &str = "Type `stored`";

/// A repository with one member and an encrypted file, on a machine whose
/// `age-keygen` is slow enough to type ahead of the question.
fn repository() -> Machine {
    let machine = Machine::new();
    machine.repository_lists("age1qmine");
    std::fs::write(
        machine.path("repo/.sopsy.yml"),
        "recipients:\n- name: me\n  public_key: age1qmine\n  state: active\n",
    )
    .unwrap();
    write_executable(
        machine.path("cargo/bin/age-keygen"),
        format!(
            "#!/bin/sh\n[ \"$1\" = --version ] || sleep 1\nexec '{}' \"$@\"\n",
            machine.path("homebrew/bin/age-keygen").display()
        ),
    );
    machine
}

/// The machine before `init`: only the plaintext is there.
fn uninitialized() -> Machine {
    let machine = repository();
    for name in [".sopsy.yml", ".sops.yaml", ".env.encrypted"] {
        std::fs::remove_file(machine.path("repo").join(name)).unwrap();
    }
    machine
}

/// Where each of [`commands`] runs.
const MACHINES: [fn() -> Machine; 2] = [repository, uninitialized];

/// Each command that makes the key, with the files it writes.
fn commands(machine: &Machine) -> [(&'static [&'static str], [PathBuf; 2]); 2] {
    let files =
        |name: &str| ["private", "public"].map(|half| machine.path(&format!("repo/{name}.{half}")));
    [(&CEREMONY, files("bg")), (&INIT, files("break-glass"))]
}

fn is_registered(machine: &Machine) -> bool {
    ["repo/.sopsy.yml", "repo/.sops.yaml"].iter().any(|file| {
        std::fs::read_to_string(machine.path(file)).is_ok_and(|s| s.contains(PUBLIC_KEY))
    })
}

#[test]
fn what_was_typed_ahead_neither_deletes_nor_registers_the_key() {
    for (at, machine) in MACHINES.iter().enumerate() {
        let machine = machine();
        let (command, files) = commands(&machine)[at].clone();
        let mut terminal = Terminal::start(machine.at_a_terminal(command));
        terminal
            .expect("sopsy recipient break-glass")
            .send("\rstored\r")
            .expect(QUESTION)
            // Still waiting: a bare ENTER only brings the question back.
            .send("\r")
            .expect(QUESTION);
        assert!(files.iter().all(|file| file.exists()), "{command:?}");
        assert!(!is_registered(&machine), "{command:?}");

        terminal
            .send("stored\r")
            .expect("removed the local key files")
            .expect("break-glass recipient `break-glass` added");
        assert!(terminal.finish().success(), "{}", terminal.output);
        assert!(!files.iter().any(|file| file.exists()), "{command:?}");
        assert!(is_registered(&machine), "{command:?}");
    }
}

#[test]
fn an_interrupted_ceremony_leaves_no_key_and_registers_none() {
    // Ctrl-C, Ctrl-D, Ctrl-\ and a signal from elsewhere.
    for keys in [Some("\x03"), Some("\x04"), Some("\x1c"), None] {
        let machine = repository();
        let before = machine.repository_files();
        let mut terminal = Terminal::start(machine.at_a_terminal(&CEREMONY));
        terminal.expect(QUESTION);
        match keys {
            Some(keys) => {
                terminal.send(keys);
            }
            None => terminal.signal(libc::SIGTERM),
        }
        assert!(!terminal.finish().success(), "{}", terminal.output);
        assert_eq!(machine.repository_files(), before, "{keys:?}");
    }
}

/// The key that was stored may then be another one than the one registered.
#[test]
fn a_file_that_changed_meanwhile_is_kept_and_nothing_is_registered() {
    let machine = repository();
    let private = machine.path("repo/bg.private");
    let mut terminal = Terminal::start(machine.at_a_terminal(&CEREMONY));
    terminal.expect(QUESTION);
    std::fs::write(&private, "AGE-SECRET-KEY-1ANOTHER\n").unwrap();
    terminal
        .send("stored\r")
        .expect("is not what sopsy wrote, so sopsy left it there")
        .expect("no longer holds the key sopsy made");
    assert!(!terminal.finish().success());
    assert_eq!(
        std::fs::read_to_string(private).unwrap(),
        "AGE-SECRET-KEY-1ANOTHER\n"
    );
    assert!(!is_registered(&machine));
}

/// A pipe on standard input would answer for the person who stores the key.
#[test]
fn a_piped_answer_is_refused_before_anything_is_made() {
    for (at, advice) in ["SOPSY_ASSUME_YES", "--no-emergency-keys"]
        .iter()
        .enumerate()
    {
        let machine = MACHINES[at]();
        let before = machine.repository_files();
        let (command, _) = commands(&machine)[at].clone();
        let sopsy = machine.at_a_terminal(command);
        let mut terminal = Terminal::start_through_sh("echo stored | \"$0\" \"$@\"", &sopsy);
        terminal.expect(advice);
        assert!(!terminal.finish().success());
        assert_eq!(machine.repository_files(), before, "{command:?}");
        assert!(!machine.log("age-keygen").contains("-pq"), "{command:?}");
    }
}

/// A background job is stopped when it reads, which would leave the key on disk.
#[test]
fn in_the_background_no_key_is_made() {
    let machine = repository();
    let before = machine.repository_files();
    let sopsy = machine.at_a_terminal(&CEREMONY);
    let script = "set -m; \"$0\" \"$@\" & wait $!";
    let mut terminal = Terminal::start_through_sh(script, &sopsy);
    terminal.expect("in the foreground");
    assert!(!terminal.finish().success());
    assert_eq!(machine.repository_files(), before);
    assert!(!machine.log("age-keygen").contains("-pq"));
}

#[test]
fn sopsy_assume_yes_still_stands_in_for_the_answer() {
    let machine = repository();
    machine
        .with_consent(&CEREMONY)
        .success()
        .stdout(contains("assuming the keys are stored"))
        .stdout(contains(QUESTION).not());
    assert!(is_registered(&machine));
    assert!(!machine.path("repo/bg.private").exists());
}

/// The key is in the vault by then, and its files are gone.
#[test]
fn a_failed_rekey_says_that_the_stored_key_opens_nothing() {
    let machine = repository();
    write_executable(
        machine.path("cargo/bin/sops"),
        "#!/bin/sh\ncase \"$*\" in --version*) echo 'sops 3.13.3';;\n\
         *filestatus*) echo '{\"encrypted\":true}';;\n\
         *updatekeys*) echo 'no identity matched' >&2; exit 1;; esac\n",
    );
    let before = machine.repository_files();
    machine
        .with_consent(&CEREMONY)
        .failure()
        .stderr(contains("no identity matched"))
        .stderr(contains("already in the store you put it in"))
        .stderr(contains("decrypts nothing. Do not keep it"))
        .stderr(contains("run `sopsy recipient break-glass` again"));
    assert_eq!(machine.repository_files(), before);
}
