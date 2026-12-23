//! At a terminal on a Mac with a Secure Enclave but no `age-plugin-se`: sopsy
//! offers to install the plugin, and never slides to the keychain.
//!
//! These drive the real prompts on a pseudo-terminal, with a fake Homebrew,
//! plugin and keyring. Whether Homebrew has the plugin depends on the real
//! machine, so they do nothing on a Mac where it has not; the unit tests of
//! `commands::enclave_offer` cover the same choices everywhere.

#![cfg(target_os = "macos")]

mod support;

use support::machine::Machine;
use support::terminal::Terminal;
use support::write_executable;

const ENTER: &str = "\r";
const CTRL_C: &str = "\x03";
const DOWN: &str = "\x1b[B";
const EXPLANATION: &str = "This Mac has a Secure Enclave";
const OFFER: &str = "Install age-plugin-se now? (brew install age-plugin-se)";
const MENU: &str = "where should your private key live?";
const NEW_KEY: &str = "age1se1qfake";
/// Its handle: zeros with a valid checksum.
const NEW_IDENTITY: &str = "AGE-PLUGIN-SE-1QQQQQQQQQQQQQQQQV37D7J";

fn homebrew_has_the_plugin() -> bool {
    let version = std::process::Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .output()
        .unwrap();
    let version = String::from_utf8(version.stdout).unwrap();
    let major: u32 = version.split('.').next().unwrap().trim().parse().unwrap();
    let has_it = cfg!(target_arch = "aarch64") && major >= 26;
    if !has_it {
        eprintln!("skipped: Homebrew has no age-plugin-se for this Mac");
    }
    has_it
}

/// A Mac with neither the plugin nor a YubiKey, whose repository has the
/// member "me", or is new when `command` is `init`. `brew install
/// age-plugin-se` installs a fake that makes [`NEW_KEY`], unless `brew.broken`
/// exists.
fn mac_without_the_plugin(command: &[&str]) -> Machine {
    let machine = Machine::new();
    machine.remove("age-plugin-se");
    write_executable(machine.path("usb"), "#!/bin/sh\necho 'Apple Keyboard'\n");
    write_executable(
        machine.path("fake-plugin"),
        format!("#!/bin/sh\necho '# public key: {NEW_KEY}'\necho {NEW_IDENTITY}\n"),
    );
    let root = machine.path("");
    let root = root.display();
    write_executable(
        machine.path("brew"),
        format!(
            "#!/bin/sh\necho \"$*\" >> '{root}/brew.log'\ncase \"$1\" in\n\
             --prefix) echo '{root}/homebrew';;\n\
             install) [ -f '{root}/brew.broken' ] && echo 'no bottle' && exit 1\n\
               cp '{root}/fake-plugin' '{root}/homebrew/bin/age-plugin-se';;\nesac\n"
        ),
    );
    if command[0] == "init" {
        return machine;
    }
    machine.repository_lists("age1qmine");
    let me = std::env::var("USER").unwrap_or_else(|_| "tester".into());
    std::fs::write(
        machine.path("repo/.sopsy.yml"),
        format!(
            "recipients:\n- name: me\n  username: {me}\n  public_key: age1qmine\n  state: active\n"
        ),
    )
    .unwrap();
    machine
}

/// Each command that makes a member key, up to the offer.
fn at_the_offer(machine: &Machine, command: &[&str]) -> Terminal {
    let mut terminal = Terminal::start(machine.at_a_terminal(command));
    if command[0] == "init" {
        terminal.expect("Generate a new identity").send(ENTER);
    }
    terminal.expect(EXPLANATION).expect(OFFER);
    terminal
}

const INIT: [&str; 5] = [
    "init",
    "--allow-stores",
    "any",
    "--skip-deps",
    "--no-emergency-keys",
];
const COMMANDS: [&[&str]; 4] = [
    &["join", "grace"],
    &["recipient", "keygen"],
    &["recipient", "rotate", "me"],
    &INIT,
];

/// The command ended with an error, and neither a file nor the keyring changed.
fn assert_nothing_happened(
    machine: &Machine,
    before: &[(std::path::PathBuf, Vec<u8>)],
    terminal: &mut Terminal,
) {
    assert!(!terminal.finish().success(), "{}", terminal.output);
    assert_eq!(machine.repository_files(), before, "{}", terminal.output);
    assert_eq!(machine.log("keyring"), "", "{}", terminal.output);
    assert!(!machine.path("keys.txt").exists(), "{}", terminal.output);
}

#[test]
fn a_yes_installs_the_plugin_and_uses_the_enclave() {
    if !homebrew_has_the_plugin() {
        return;
    }
    for command in COMMANDS {
        let machine = mac_without_the_plugin(command);
        let mut terminal = at_the_offer(&machine, command);
        terminal
            .send(ENTER)
            .expect("installed: age-plugin-se")
            .expect("Created a Secure Enclave-backed identity")
            .expect("Stored your identity in");
        if command == ["recipient", "keygen"] {
            terminal.expect(NEW_IDENTITY);
        }
        assert!(!terminal.output.contains(MENU), "{}", terminal.output);
        drop(terminal);
        assert!(machine.log("brew").contains("install age-plugin-se"));
        let keys = std::fs::read_to_string(machine.path("keys.txt")).unwrap_or_default();
        assert!(keys.contains(NEW_IDENTITY), "{command:?}: {keys}");
        assert_eq!(machine.log("keyring"), "", "{command:?}");
    }
}

#[test]
fn after_a_no_enter_alone_makes_no_key() {
    if !homebrew_has_the_plugin() {
        return;
    }
    for command in COMMANDS {
        let machine = mac_without_the_plugin(command);
        let before = machine.repository_files();
        let mut terminal = at_the_offer(&machine, command);
        terminal.send("n\r").expect(MENU).send(ENTER);
        assert_nothing_happened(&machine, &before, &mut terminal);
        assert!(terminal.output.contains("no key was made"));
        assert!(!machine.log("brew").contains("install"));
    }
}

#[test]
fn after_a_no_the_keychain_is_a_named_choice() {
    if !homebrew_has_the_plugin() {
        return;
    }
    for command in COMMANDS {
        let machine = mac_without_the_plugin(command);
        let mut terminal = at_the_offer(&machine, command);
        terminal
            .send("n\r")
            .expect(MENU)
            .expect("keep the key in the macOS Keychain instead (software, weaker)")
            .send(&DOWN.repeat(2))
            .send(ENTER)
            .expect("a software key, weaker than a Secure Enclave")
            .expect("Stored your identity in macOS Keychain");
        drop(terminal);
        assert!(!machine.log("keyring").is_empty(), "{command:?}");
        assert!(!machine.log("brew").contains("install"));
    }
}

#[test]
fn ctrl_c_at_either_question_changes_nothing() {
    if !homebrew_has_the_plugin() {
        return;
    }
    for command in COMMANDS {
        for decline_first in [false, true] {
            let machine = mac_without_the_plugin(command);
            let before = machine.repository_files();
            let mut terminal = at_the_offer(&machine, command);
            if decline_first {
                terminal.send("n\r").expect(MENU);
            }
            terminal.send(CTRL_C);
            assert_nothing_happened(&machine, &before, &mut terminal);
            assert!(!machine.log("brew").contains("install"));
        }
    }
}

#[test]
fn a_failed_install_stops_with_the_reason() {
    if !homebrew_has_the_plugin() {
        return;
    }
    for command in COMMANDS {
        let machine = mac_without_the_plugin(command);
        std::fs::write(machine.path("brew.broken"), "").unwrap();
        let before = machine.repository_files();
        let mut terminal = at_the_offer(&machine, command);
        terminal
            .send(ENTER)
            .expect("no bottle")
            .expect("age-plugin-se could not be installed")
            .expect("`brew install age-plugin-se` failed");
        assert_nothing_happened(&machine, &before, &mut terminal);
    }
}

#[test]
fn without_a_terminal_it_stops_and_installs_nothing() {
    if !homebrew_has_the_plugin() {
        return;
    }
    for command in COMMANDS {
        let machine = mac_without_the_plugin(command);
        let before = machine.repository_files();
        for run in [Machine::piped, Machine::with_yes, Machine::with_consent] {
            run(&machine, command)
                .failure()
                .stderr(predicates::str::contains(
                    "run `brew install age-plugin-se`",
                ));
        }
        assert_eq!(machine.repository_files(), before, "{command:?}");
        assert_eq!(machine.log("keyring"), "");
        assert!(!machine.log("brew").contains("install"));
    }
}
