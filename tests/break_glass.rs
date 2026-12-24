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
    machine.owns_a_key();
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
        terminal.expect("A copy you already stored opens nothing");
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

/// Something took the only copy, so nobody can say that it was stored.
#[test]
fn a_file_that_is_gone_registers_nothing() {
    let machine = repository();
    let before = machine.repository_files();
    let mut terminal = Terminal::start(machine.at_a_terminal(&CEREMONY));
    terminal.expect("do not move them").expect(QUESTION);
    std::fs::remove_file(machine.path("repo/bg.private")).unwrap();
    terminal.send("stored\r").expect("cannot find");
    assert!(!terminal.finish().success());
    assert_eq!(machine.repository_files(), before, "{}", terminal.output);
}

/// An `age-keygen` that takes a second and makes another key each time.
fn with_a_new_key_each_time() -> Machine {
    let machine = repository();
    write_executable(
        machine.path("cargo/bin/age-keygen"),
        "#!/bin/sh\n[ \"$1\" = --version ] && echo 'age-keygen 1.4.0' && exit\nsleep 1\n\
         echo \"# public key: age1pq1key$$\"; echo \"AGE-SECRET-KEY-PQ-1KEY$$\"\n",
    );
    machine
}

/// Both look for the files before either writes them.
#[test]
fn of_two_runs_at_once_only_one_makes_a_key() {
    let machine = with_a_new_key_each_time();
    let mut runs = [(), ()].map(|()| Terminal::start(machine.at_a_terminal(&CEREMONY)));
    // One ends by itself; the other waits for the word.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let (refused, waits) = loop {
        assert!(std::time::Instant::now() < deadline, "both runs made a key");
        if let Some(at) = (0..2).find(|&at| runs[at].has_ended()) {
            break (at, 1 - at);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    runs[refused].expect("already exists");
    runs[waits].expect(QUESTION);
    let stored = std::fs::read_to_string(machine.path("repo/bg.private")).unwrap();
    let number = stored.split("PQ-1KEY").nth(1).unwrap().trim();
    runs[waits].send("stored\r").expect("`break-glass` added");
    assert!(runs[waits].finish().success());
    let members = std::fs::read_to_string(machine.path("repo/.sopsy.yml")).unwrap();
    assert!(
        members.contains(&format!("age1pq1key{number}")),
        "{members}"
    );
}

#[test]
fn a_run_whose_key_was_replaced_registers_nothing() {
    let machine = with_a_new_key_each_time();
    let mut first = Terminal::start(machine.at_a_terminal(&CEREMONY));
    first.expect(QUESTION);
    let replacing = [&CEREMONY[..], &["--overwrite"]].concat();
    let mut second = Terminal::start(machine.at_a_terminal(&replacing));
    second.expect(QUESTION).send("stored\r").expect("added");
    assert!(second.finish().success());
    first.send("stored\r").expect("cannot find");
    assert!(!first.finish().success());
    let members = std::fs::read_to_string(machine.path("repo/.sopsy.yml")).unwrap();
    assert_eq!(members.matches("age1pq1key").count(), 1, "{members}");
}

/// Ada pulls while sopsy waits.
#[test]
fn members_that_arrive_during_the_wait_are_kept() {
    let machine = repository();
    let members = machine.path("repo/.sopsy.yml");
    let pull = |name: &str| {
        let mut text = std::fs::read_to_string(&members).unwrap();
        text.push_str(&format!("- name: {name}\n  public_key: age1q{name}\n"));
        std::fs::write(&members, text).unwrap();
    };
    let mut terminal = Terminal::start(machine.at_a_terminal(&CEREMONY));
    terminal.expect(QUESTION);
    pull("grace");
    terminal.send("stored\r").expect("`break-glass` added");
    assert!(terminal.finish().success());
    let text = std::fs::read_to_string(&members).unwrap();
    assert!(
        text.contains("age1qgrace") && text.contains(PUBLIC_KEY),
        "{text}"
    );
}

/// The name was free when sopsy started.
#[test]
fn a_name_taken_during_the_wait_is_refused() {
    let machine = repository();
    let members = machine.path("repo/.sopsy.yml");
    let mut terminal = Terminal::start(machine.at_a_terminal(&CEREMONY));
    terminal.expect(QUESTION);
    let pulled = "recipients:\n- name: break-glass\n  public_key: age1qpulled\n";
    std::fs::write(&members, pulled).unwrap();
    terminal
        .send("stored\r")
        .expect("`break-glass` already exists")
        .expect("decrypts nothing");
    assert!(!terminal.finish().success());
    assert_eq!(std::fs::read_to_string(&members).unwrap(), pulled);
}

/// A directory that became read-only keeps the plaintext key: say where.
#[test]
fn a_key_file_that_cannot_be_deleted_is_named() {
    use std::os::unix::fs::PermissionsExt;
    for keys in ["\x03", "stored\r"] {
        let machine = repository();
        let keys_directory = machine.path("keys");
        std::fs::create_dir(&keys_directory).unwrap();
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&keys_directory, mode).unwrap();
        };
        let ceremony = ["recipient", "break-glass", "-o", "../keys/bg"];
        let mut terminal = Terminal::start(machine.at_a_terminal(&ceremony));
        terminal.expect(QUESTION);
        mode(0o500);
        if std::fs::File::create(keys_directory.join("probe")).is_ok() {
            return; // root may write anywhere
        }
        terminal
            .send(keys)
            .expect("could not delete ../keys/bg.private")
            .expect("in plaintext: delete it yourself")
            .expect("no recipient was");
        assert!(!terminal.finish().success());
        mode(0o700);
        assert!(!is_registered(&machine));
    }
}

/// It has an emergency key, so nobody has to store one.
#[test]
fn init_needs_no_terminal_for_input_when_it_makes_no_key() {
    let machine = repository();
    let members = machine.path("repo/.sopsy.yml");
    let mut text = std::fs::read_to_string(&members).unwrap();
    text.push_str("- name: break-glass\n  public_key: age1qvault\n  break_glass: true\n");
    std::fs::write(&members, text).unwrap();
    let sopsy = machine.at_a_terminal(&["init", "--skip-deps"]);
    let mut terminal = Terminal::start_through_sh("\"$0\" \"$@\" </dev/null", &sopsy);
    assert!(terminal.finish().success(), "{}", terminal.output);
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

/// Registering the emergency key re-keys, which takes a private key.
#[test]
fn init_stops_before_writing_when_it_could_not_register_the_emergency_key() {
    let started_over = [&INIT[..], &["--overwrite"]].concat();
    type Case<'a> = (fn() -> Machine, &'a [&'a str]);
    let cases: [Case; 3] = [
        (uninitialized, &INIT),
        // Set up earlier, without an emergency key.
        (repository, &INIT),
        (repository, &started_over),
    ];
    for (machine, arguments) in cases {
        let machine = machine();
        let keys_file = machine.path("keys.txt");
        if keys_file.exists() {
            std::fs::remove_file(&keys_file).unwrap();
        }
        let before = machine.repository_files();
        // Only a run at a terminal makes an emergency key.
        let mut sopsy = machine.at_a_terminal(arguments);
        sopsy.env("SOPSY_ASSUME_YES", "1");
        let mut terminal = Terminal::start(sopsy);
        terminal.expect("which does not exist");
        assert!(!terminal.finish().success());
        assert_eq!(machine.repository_files(), before, "{arguments:?}");
    }
}

#[test]
fn init_without_an_emergency_key_needs_no_private_key() {
    let machine = uninitialized();
    std::fs::remove_file(machine.path("keys.txt")).unwrap();
    let mut sopsy = machine.at_a_terminal(&[&INIT[..], &["--no-emergency-keys"]].concat());
    sopsy.env("SOPSY_ASSUME_YES", "1");
    let mut terminal = Terminal::start(sopsy);
    assert!(terminal.finish().success(), "{}", terminal.output);
}

/// Rules that list a key no keys file holds are left to `sops`, as the re-key
/// itself does.
#[test]
fn init_leaves_rules_with_another_kind_of_key_to_sops() {
    // A first `init`, and one in a repository that has members.
    for has_members in [false, true] {
        let machine = if has_members {
            repository()
        } else {
            uninitialized()
        };
        std::fs::write(
            machine.path("repo/.sops.yaml"),
            "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1qmine\n    pgp: ABCD\n",
        )
        .unwrap();
        let _ = std::fs::remove_file(machine.path("repo/.env.encrypted"));
        std::fs::remove_file(machine.path("keys.txt")).unwrap();
        let mut sopsy = machine.at_a_terminal(&INIT);
        sopsy.env("SOPSY_ASSUME_YES", "1");
        let mut terminal = Terminal::start(sopsy);
        assert!(terminal.finish().success(), "{}", terminal.output);
        assert!(is_registered(&machine), "{has_members}");
    }
}

/// The rules are kept, and encrypt to age keys alone.
#[test]
fn init_stops_before_writing_when_the_kept_rules_list_age_keys_only() {
    for has_members in [false, true] {
        let machine = if has_members {
            repository()
        } else {
            uninitialized()
        };
        machine.repository_lists("age1qmine");
        std::fs::remove_file(machine.path("repo/.env.encrypted")).unwrap();
        std::fs::remove_file(machine.path("keys.txt")).unwrap();
        let before = machine.repository_files();
        let mut sopsy = machine.at_a_terminal(&INIT);
        sopsy.env("SOPSY_ASSUME_YES", "1");
        let mut terminal = Terminal::start(sopsy);
        terminal.expect("which does not exist");
        assert!(!terminal.finish().success());
        assert_eq!(machine.repository_files(), before, "{has_members}");
    }
}
