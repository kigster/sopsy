//! `sopsy recipient ci`: the private key goes to a command's standard input or
//! onto the screen once, never to disk, and only a stored key is registered.
//!
//! The tools are fakes, but for the last test, which decrypts with the key.

#![cfg(unix)]

mod support;

use std::path::Path;

use predicates::prelude::*;
use predicates::str::contains;
use support::machine::Machine;
use support::terminal::Terminal;
use support::write_executable;

const PRIVATE_KEY: &str = "AGE-SECRET-KEY-PQ-1X"; // the fake age-keygen's
const PUBLIC_KEY: &str = "age1pq1hybrid";
const STORE: [&str; 4] = ["recipient", "ci", "--pipe-to", "cat > ../stored"];
const CLEARED: &str = "\x1b[2J\x1b[1;1H\x1b[?1049l";

/// A repository with one member and an encrypted file.
fn repository() -> Machine {
    let machine = Machine::new();
    machine.repository_lists("age1qmine");
    machine.owns_a_key();
    std::fs::write(
        machine.path("repo/.sopsy.yml"),
        "recipients:\n- name: me\n  public_key: age1qmine\n  state: active\n",
    )
    .unwrap();
    machine
}

/// The files below `directory` that hold the private key, but for the fake
/// tools, which have it in their source.
fn files_with_the_key(directory: &Path) -> Vec<String> {
    let found = std::process::Command::new("grep")
        .args(["-rl", PRIVATE_KEY])
        .arg(directory)
        .output()
        .unwrap();
    String::from_utf8(found.stdout)
        .unwrap()
        .lines()
        .filter(|path| !path.ends_with("/age-keygen"))
        .map(|path| path.rsplit('/').next().unwrap().to_string())
        .collect()
}

fn is_registered(machine: &Machine) -> bool {
    let read = |name: &str| std::fs::read_to_string(machine.path(name)).unwrap();
    let (members, rules) = (read("repo/.sopsy.yml"), read("repo/.sops.yaml"));
    assert_eq!(
        members.contains(PUBLIC_KEY),
        rules.contains(PUBLIC_KEY),
        "{members}\n{rules}"
    );
    members.contains(PUBLIC_KEY)
}

// ----- --pipe-to ------------------------------------------------------------

#[test]
fn the_command_gets_the_key_and_nothing_else_does() {
    let machine = repository();
    let command =
        "cat > ../stored; env > ../environment; ps -o args= -p $$ -p $PPID > ../arguments";
    machine
        .piped(&["recipient", "ci", "--pipe-to", command])
        .success()
        .stdout(contains("CI recipient `ci` added"))
        .stdout(contains(PRIVATE_KEY).not())
        .stderr(contains(PRIVATE_KEY).not());
    let stored = std::fs::read_to_string(machine.path("stored")).unwrap();
    assert_eq!(stored, format!("{PRIVATE_KEY}\n"));
    assert!(!std::fs::read(machine.path("arguments")).unwrap().is_empty());
    assert_eq!(files_with_the_key(&machine.path("")), ["stored"]);
    assert!(is_registered(&machine));
    assert!(machine.log("sops").contains("updatekeys"));
}

#[test]
fn a_command_that_did_not_store_the_key_registers_nothing() {
    for (command, problem) in [
        ("cat > /dev/null; exit 3", "exit status: 3"),
        ("true", "without reading the key"),
    ] {
        let machine = repository();
        let before = machine.repository_files();
        machine
            .with_consent(&["recipient", "ci", "--pipe-to", command])
            .failure()
            .stderr(contains(problem))
            .stderr(contains("No recipient was added"))
            .stderr(contains(PRIVATE_KEY).not());
        assert_eq!(machine.repository_files(), before, "{command}");
        assert!(!machine.log("sops").contains("updatekeys"), "{command}");
    }
}

#[test]
fn without_a_terminal_the_flag_is_required_before_a_key_is_made() {
    let machine = repository();
    let before = machine.repository_files();
    for run in [Machine::piped, Machine::with_yes, Machine::with_consent] {
        run(&machine, &["recipient", "ci"])
            .failure()
            .stderr(contains("--pipe-to '<command>'"));
    }
    assert_eq!(machine.repository_files(), before);
    assert!(!machine.log("age-keygen").contains("-pq"));
}

#[test]
fn a_failed_rekey_after_storing_says_where_things_stand() {
    let machine = repository();
    write_executable(
        machine.path("cargo/bin/sops"),
        "#!/bin/sh\ncase \"$*\" in --version*) echo 'sops 3.13.3';;\n\
         *filestatus*) echo '{\"encrypted\":true}';;\n\
         *updatekeys*) echo 'no identity matched' >&2; exit 1;; esac\n",
    );
    let before = machine.repository_files();
    machine
        .piped(&STORE)
        .failure()
        .stderr(contains("no identity matched"))
        .stderr(contains("already in your CI secret store"))
        .stderr(contains(PUBLIC_KEY))
        .stderr(contains("not a recipient, so it decrypts nothing"))
        .stderr(contains("must replace the stored one"))
        .stderr(contains(PRIVATE_KEY).not());
    assert_eq!(machine.repository_files(), before);
}

#[test]
fn ctrl_c_while_rekeying_puts_the_files_back() {
    let machine = repository();
    write_executable(
        machine.path("cargo/bin/sops"),
        "#!/bin/sh\ncase \"$*\" in --version*) echo 'sops 3.13.3';;\n\
         *filestatus*) echo '{\"encrypted\":true}';;\n\
         *updatekeys*) echo changed >> .env.encrypted; echo rekeying > ../started\n\
           exec sleep 30;; esac\n",
    );
    let before = machine.repository_files();
    let mut terminal = Terminal::start(machine.at_a_terminal(&STORE));
    terminal.expect("re-encrypting secrets");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !machine.path("started").exists() {
        assert!(std::time::Instant::now() < deadline, "{}", terminal.output);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    terminal
        .send("\x03")
        .expect("interrupted while re-keying, so the change was rolled back")
        .expect("already in your CI secret store")
        .expect("not a recipient, so it decrypts nothing");
    assert!(!terminal.finish().success());
    assert_eq!(machine.repository_files(), before, "{}", terminal.output);
}

/// The new key may replace a secret that works, so what can be known to fail
/// fails before the command runs.
#[test]
fn a_repository_that_cannot_be_rekeyed_is_refused_before_a_key_is_made() {
    let broken_rules = |machine: &Machine| {
        std::fs::write(machine.path("repo/.sops.yaml"), "creation_rules: [").unwrap();
    };
    let no_age_keys = |machine: &Machine| {
        let rules = "creation_rules:\n- path_regex: x\n  pgp: ABCD\n";
        std::fs::write(machine.path("repo/.sops.yaml"), rules).unwrap();
    };
    let not_a_recipient = |machine: &Machine| {
        write_executable(
            machine.path("cargo/bin/sops"),
            "#!/bin/sh\ncase \"$*\" in --version*) echo 'sops 3.13.3';;\n\
             *filestatus*) echo '{\"encrypted\":true}';;\n\
             *decrypt*) echo 'no identity matched' >&2; exit 1;; esac\n",
        );
    };
    let read_only = |machine: &Machine| {
        use std::os::unix::fs::PermissionsExt;
        let file = machine.path("repo/.env.encrypted");
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o400)).unwrap();
    };
    type Break<'a> = &'a dyn Fn(&Machine);
    let cases: [(Break, &str); 4] = [
        (&broken_rules, ".sops.yaml"),
        (&no_age_keys, "lists age keys"),
        (&not_a_recipient, "you cannot decrypt"),
        (&read_only, "cannot write"),
    ];
    for (break_it, problem) in cases {
        let machine = repository();
        break_it(&machine);
        let secrets = machine.path("repo/.env.encrypted");
        if problem == "cannot write" && std::fs::File::options().write(true).open(secrets).is_ok() {
            continue; // root may write anything
        }
        machine.piped(&STORE).failure().stderr(contains(problem));
        assert!(!machine.path("stored").exists(), "{problem}");
        assert!(!machine.log("age-keygen").contains("-pq"), "{problem}");
    }
}

#[test]
fn a_name_in_use_is_refused_before_the_command_runs() {
    let machine = repository();
    machine
        .piped(&[&STORE[..], &["--name", "me"]].concat())
        .failure()
        .stderr(contains("`me` already exists"));
    assert!(!machine.path("stored").exists());
}

#[test]
fn the_flags_for_key_files_are_gone() {
    for flag in [&["-o", "ci"][..], &["--output", "ci"], &["--overwrite"]] {
        support::sopsy()
            .args([&["recipient", "ci"], flag].concat())
            .assert()
            .code(2)
            .stderr(contains("unexpected argument"));
    }
}

// ----- On the screen --------------------------------------------------------

/// `recipient ci` at a terminal, with the key on the screen.
fn showing(machine: &Machine, name: &str) -> Terminal {
    let mut command = machine.at_a_terminal(&["recipient", "ci", "--name", name]);
    // Nobody could have read the key, so this must not skip the wait.
    command.env("SOPSY_ASSUME_YES", "1");
    let mut terminal = Terminal::start(command);
    terminal
        .expect("\x1b[?1049h")
        .expect(PRIVATE_KEY)
        .expect("Type `stored`");
    terminal
}

#[test]
fn the_key_is_shown_once_cleared_and_then_registered() {
    let machine = repository();
    let mut terminal = showing(&machine, "ci");
    assert!(!is_registered(&machine), "registered before it was stored");
    terminal
        .send("\r")
        // A bare ENTER is not an answer.
        .expect("Type `stored`")
        .send("stored\r")
        .expect(CLEARED)
        .expect("scrollback, tmux or a session recording may still hold it")
        .expect("CI recipient `ci` added");
    assert!(terminal.finish().success(), "{}", terminal.output);
    assert_eq!(terminal.output.matches(PRIVATE_KEY).count(), 1);
    assert!(is_registered(&machine));
    assert!(files_with_the_key(&machine.path("")).is_empty());
}

#[test]
fn an_interrupted_run_clears_the_screen_and_registers_nothing() {
    let machine = repository();
    let before = machine.repository_files();
    // Ctrl-C, Ctrl-D, Ctrl-\, Ctrl-Z and a signal from elsewhere.
    for keys in [Some("\x03"), Some("\x04"), Some("\x1c"), Some("\x1a"), None] {
        let mut terminal = showing(&machine, "ci");
        match keys {
            Some(keys) => {
                terminal.send(keys);
            }
            None => terminal.signal(libc::SIGTERM),
        }
        terminal.expect(CLEARED);
        assert!(!terminal.finish().success(), "{}", terminal.output);
        assert_eq!(machine.repository_files(), before, "{keys:?}");
    }
    assert!(files_with_the_key(&machine.path("")).is_empty());
}

/// A `git pull` in another window brings a member.
#[test]
fn members_that_arrive_during_the_wait_are_kept() {
    let machine = repository();
    let members = machine.path("repo/.sopsy.yml");
    let mut terminal = showing(&machine, "ci");
    let mut text = std::fs::read_to_string(&members).unwrap();
    text.push_str("- name: grace\n  public_key: age1qgrace\n");
    std::fs::write(&members, text).unwrap();
    terminal.send("stored\r").expect("`ci` added");
    assert!(terminal.finish().success(), "{}", terminal.output);
    assert!(is_registered(&machine));
    let text = std::fs::read_to_string(&members).unwrap();
    assert!(text.contains("age1qgrace"), "{text}");
}

/// What was typed while sopsy was still making the key answers nothing.
#[test]
fn an_answer_typed_before_the_key_is_shown_does_not_count() {
    let machine = repository();
    let slow = "#!/bin/sh\n[ \"$1\" = --version ] || sleep 1\nexec ";
    let real = machine.path("homebrew/bin/age-keygen");
    write_executable(
        machine.path("cargo/bin/age-keygen"),
        format!("{slow}'{}' \"$@\"\n", real.display()),
    );
    let before = machine.repository_files();
    let mut terminal = Terminal::start(machine.at_a_terminal(&["recipient", "ci"]));
    terminal
        .expect("checking that you can decrypt")
        .send("stored\r")
        .expect(PRIVATE_KEY)
        .expect("Type `stored`")
        // Still waiting: a bare ENTER only brings the question back.
        .send("\r")
        .expect("Type `stored`");
    assert_eq!(machine.repository_files(), before, "{}", terminal.output);
    terminal.send("\x03").expect(CLEARED);
    assert!(!terminal.finish().success());
}

/// A pipe on standard input would answer for the person who must read the key.
#[test]
fn a_piped_answer_is_refused_before_a_key_is_made() {
    let machine = repository();
    let before = machine.repository_files();
    let sopsy = machine.at_a_terminal(&["recipient", "ci"]);
    let mut terminal = Terminal::start_through_sh("echo stored | \"$0\" \"$@\"", &sopsy);
    terminal.expect("--pipe-to '<command>'");
    assert!(!terminal.finish().success());
    assert!(!terminal.output.contains(PRIVATE_KEY));
    assert_eq!(machine.repository_files(), before);
    assert!(!machine.log("age-keygen").contains("-pq"));
}

/// A background job is stopped when it reads, which would leave the key on the
/// screen of the shell.
#[test]
fn in_the_background_no_key_is_made() {
    let machine = repository();
    let before = machine.repository_files();
    let sopsy = machine.at_a_terminal(&["recipient", "ci"]);
    let script = "set -m; \"$0\" \"$@\" & wait $!";
    let mut terminal = Terminal::start_through_sh(script, &sopsy);
    terminal.expect("in the foreground of a terminal");
    assert!(!terminal.finish().success());
    assert!(!terminal.output.contains(PRIVATE_KEY));
    assert_eq!(machine.repository_files(), before);
    assert!(!machine.log("age-keygen").contains("-pq"));
}

// ----- With the real sops and age -------------------------------------------

#[test]
fn the_stored_key_decrypts_the_secrets() {
    let dir = support::encrypted_dotenv("PASSWORD=hunter2\n"); // pragma: allowlist secret
    let repo = dir.path();
    let git = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo)
        .status();
    assert!(git.unwrap().success());
    let rules = std::fs::read_to_string(repo.join(".sops.yaml")).unwrap();
    let admin = rules.split("age: ").nth(1).unwrap().trim();
    std::fs::write(
        repo.join(".sopsy.yml"),
        format!("recipients:\n- name: me\n  public_key: {admin}\n  state: active\n"),
    )
    .unwrap();
    let elsewhere = assert_fs::TempDir::new().unwrap();
    let stored = elsewhere.path().join("stored");
    support::sopsy_in(repo)
        .args(["recipient", "ci", "--pipe-to"])
        .arg(format!("cat > '{}'", stored.display()))
        .assert()
        .success();

    // As a CI job would, without the member's key.
    support::sopsy_in(repo)
        .env("SOPSY_KEYS_FILE", elsewhere.path().join("none"))
        .env("SOPS_AGE_KEY", std::fs::read_to_string(stored).unwrap())
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .success()
        .stdout(contains("PASSWORD=hunter2"));
}
