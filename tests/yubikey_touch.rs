//! sopsy says that the YubiKey has to be touched before `sops` waits for it, and
//! what may have gone wrong when `sops` then fails.
//!
//! `sops` is a fake, and no YubiKey takes part: the keys file holds a handle whose
//! digest fits the made-up public key [`MINE`].

#![cfg(unix)]

mod support;

use std::os::unix::process::CommandExt;
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;

use support::sandbox::{Sandbox, write_script};
use support::terminal::Terminal;

const MINE: &str = "age1tag1qvrswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswdyr9ys";
const HANDLE: &str = "AGE-PLUGIN-YUBIKEY-1QYQQQQYZJAHD40S6G7AZ0";
const OTHERS: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
const MAC: &str = "age1se1qvysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjlrp25q";
const MAC_HANDLE: &str = "AGE-PLUGIN-SE-1VESKKEGWFK8LM";

const NOTICE: &str =
    "Your YubiKey needs your PIN (once per session), then a touch when it blinks.\n";
const FAILURE: &str = "age: yubikey plugin: Failed to decrypt YubiKey stanza";

/// Every command that needs the private key for one file.
const COMMANDS: [&[&str]; 8] = [
    &["decrypt", ".env.encrypted"],
    &["run", "--", "true"],
    &["dotenv", "decrypt", ".env.encrypted"],
    &["edit", ".env.encrypted"],
    &["set", "ADDED", "yes"],
    &["unset", "PASSWORD"],
    &["rotate-data-key"],
    &["recipient", "add", "bob", "--public-key", OTHERS],
];

struct Machine(Sandbox);

impl Machine {
    /// A repository whose file only [`MINE`] opens, with these policies noted.
    fn new(pin: &str, touch: &str) -> Self {
        let machine = Self(Sandbox::new());
        machine.keys(&format!(
            "# PIN policy: {pin}\n# Touch policy: {touch}\n{HANDLE}\n"
        ));
        machine.encrypted(".env.encrypted", &[MINE]);
        machine.write(
            ".sops.yaml",
            &format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {MINE}\n"),
        );
        machine.write(
            ".sopsy.yml",
            &format!("recipients:\n  - name: ada\n    public_key: {MINE}\n    store: yubikey\n"),
        );
        machine.sops("true");
        // sopsy wants it on PATH before it encrypts to a tag key.
        let helpers = machine.0.path().join("helpers");
        std::fs::create_dir(&helpers).unwrap();
        write_script(&helpers.join("age-plugin-tag"), "exit 1\n");
        machine
    }

    fn write(&self, name: &str, contents: &str) {
        std::fs::write(self.0.path().join(name), contents).unwrap();
    }

    fn keys(&self, contents: &str) {
        self.write("age-keys.txt", contents);
    }

    fn encrypted(&self, name: &str, recipients: &[&str]) {
        let lines: String = recipients
            .iter()
            .enumerate()
            .map(|(at, key)| format!("sops_age__list_{at}__map_recipient={key}\n"))
            .collect();
        self.write(
            name,
            &format!("PASSWORD=ENC[x]\n{lines}sops_mac=ENC[y]\nsops_version=3.13.3\n"),
        );
    }

    /// A `sops` that runs `outcome` whenever it needs a private key.
    fn sops(&self, outcome: &str) {
        write_script(
            &self.0.path().join("sops"),
            &format!(
                "case \"$*\" in\n\
                 --version*) echo 'sops 9.9.9'; exit 0;;\n\
                 filestatus*) echo '{{\"encrypted\":true}}'; exit 0;;\n\
                 *--encrypt*) echo 'ENC[fake]'; exit 0;;\n\
                 esac\n\
                 echo 'sops starts' >&2\n\
                 {outcome} || exit $?\n\
                 case \"$*\" in\n\
                 *--output-type\\ json*) echo '{{\"PASSWORD\":\"hunter2\"}}';;\n\
                 *--decrypt*) echo 'PASSWORD=hunter2';;\n\
                 esac\n"
            ),
        );
    }

    fn sopsy(&self, arguments: &[&str]) -> Command {
        let mut command = self.0.sopsy();
        let mut path = vec![self.0.path().join("helpers")];
        path.extend(std::env::split_paths(&support::private_home::search_path()));
        command
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("SOPSY_SOPS_BIN", self.0.path().join("sops"))
            .env("EDITOR", "true")
            .args(arguments);
        command
    }

    /// What `arguments` print to stderr. Nothing about a YubiKey may be on stdout.
    fn stderr_of(&self, arguments: &[&str]) -> String {
        let assert = self
            .sopsy(arguments)
            .assert()
            .append_context("arguments", format!("{arguments:?}"))
            .stdout(contains("Your YubiKey").not());
        String::from_utf8(assert.get_output().stderr.clone()).unwrap()
    }
}

#[test]
fn every_command_that_decrypts_says_it_once_and_on_stderr() {
    for arguments in COMMANDS {
        let machine = Machine::new("once", "cached");
        let assert = machine.sopsy(arguments).assert().success();
        let output = assert.get_output();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.matches(NOTICE).count(), 1, "{arguments:?}: {stderr}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("Your YubiKey"), "{arguments:?}: {stdout}");
        if arguments[0] == "decrypt" {
            assert_eq!(stdout, "PASSWORD=hunter2\n");
        }
        if arguments[0] == "edit" {
            // Only `edit` lets what `sops` writes through.
            let (before, after) = stderr.split_once("sops starts").unwrap();
            assert!(
                before.contains(NOTICE) && !after.contains(NOTICE),
                "{stderr}"
            );
        }
    }
}

#[test]
fn what_needs_no_private_key_says_nothing() {
    let machine = Machine::new("once", "cached");
    for arguments in [
        &["encrypt", ".env", "-o", "-"][..],
        &["recipient", "list"],
        &["check"],
    ] {
        let stderr = machine.stderr_of(arguments);
        assert!(!stderr.contains("Your YubiKey"), "{arguments:?}: {stderr}");
    }
}

#[test]
fn a_touch_for_every_decryption_is_said_for_every_file() {
    for (touch, expected) in [("always", 2), ("cached", 1)] {
        let machine = Machine::new("never", touch);
        machine.encrypted("app.env.encrypted", &[MINE]);
        let stderr = machine.stderr_of(&["recipient", "add", "bob", "--public-key", OTHERS]);
        let notice = "Your YubiKey needs a touch when it blinks";
        assert_eq!(stderr.matches(notice).count(), expected, "{stderr}");
        for name in [".env.encrypted", "app.env.encrypted"] {
            let named = format!("{notice}, for {name}.\n");
            assert_eq!(stderr.contains(&named), touch == "always", "{stderr}");
        }
    }
}

#[test]
fn only_a_key_that_is_used_and_wants_a_touch_is_mentioned() {
    let handle = format!("# PIN policy: once\n# Touch policy: cached\n{HANDLE}\n");
    let mac = format!("# public key: {MAC}\n{MAC_HANDLE}\n");
    let may = "Your YubiKey may need your PIN, then a touch when it blinks.\n";
    for (what, keys, recipients, expected) in [
        (
            "no touch",
            format!("# PIN policy: once\n# Touch policy: never\n{HANDLE}\n"),
            vec![MINE],
            None,
        ),
        ("another's file", handle.clone(), vec![OTHERS], None),
        (
            "the Mac first",
            format!("{handle}{mac}"),
            vec![MAC, MINE],
            None,
        ),
        (
            "the YubiKey first",
            format!("{mac}{handle}"),
            vec![MINE, MAC],
            Some(NOTICE),
        ),
        ("only a Mac", mac.clone(), vec![MAC], None),
        (
            "policies not noted",
            format!("# public key: {MINE}\n{HANDLE}\n"),
            vec![MINE],
            Some(may),
        ),
    ] {
        let machine = Machine::new("once", "cached");
        machine.keys(&keys);
        machine.encrypted(".env.encrypted", &recipients);
        let stderr = machine.stderr_of(&["decrypt", ".env.encrypted"]);
        match expected {
            Some(notice) => assert!(stderr.contains(notice), "{what}: {stderr}"),
            None => assert!(!stderr.contains("Your YubiKey"), "{what}: {stderr}"),
        }
    }
}

#[test]
fn a_missed_touch_is_named_before_the_errors_of_sops() {
    let machine = Machine::new("once", "cached");
    machine.sops(&format!("{{ echo '{FAILURE}' >&2; (exit 128); }}"));
    for arguments in COMMANDS {
        let assert = machine.sopsy(arguments).assert().failure();
        let output = assert.get_output();
        // `rotate-data-key` reports each file on stdout, and goes on.
        let shown = if arguments[0] == "rotate-data-key" {
            &output.stdout
        } else {
            &output.stderr
        };
        let shown = String::from_utf8_lossy(shown);
        let at = |text: &str| {
            shown
                .find(text)
                .unwrap_or_else(|| panic!("{arguments:?} lacks {text:?}: {shown}"))
        };
        if arguments[0] == "edit" {
            assert!(at(FAILURE) < at("Perhaps a touch of your YubiKey was missed"));
            continue;
        }
        let advice = at("perhaps a touch was missed. Run the command again");
        assert!(advice < at("status 128"), "{shown}");
        assert!(advice < at(FAILURE), "{shown}");
    }
}

#[test]
fn another_failure_does_not_blame_the_yubikey() {
    let machine = Machine::new("once", "never");
    machine.sops("{ echo 'no identity matched' >&2; (exit 128); }");
    for (command, shown) in [("decrypt", "no identity matched"), ("edit", "status 128")] {
        machine
            .sopsy(&[command, ".env.encrypted"])
            .assert()
            .failure()
            .stderr(contains(shown))
            .stderr(contains("touch").not());
    }
}

#[test]
fn the_line_stands_out_only_on_a_terminal_with_color() {
    let machine = Machine::new("once", "cached");
    let painted = "\u{1b}[30;43;5m Your YubiKey needs";
    let decrypt = &["decrypt", ".env.encrypted"][..];
    for (arguments, script, expected) in [
        (decrypt, "\"$0\" \"$@\"", true),
        (
            &["--no-color", "decrypt", ".env.encrypted"],
            "\"$0\" \"$@\"",
            false,
        ),
        (decrypt, "NO_COLOR=1 \"$0\" \"$@\"", false),
        (decrypt, "TERM=dumb \"$0\" \"$@\"", false),
    ] {
        let sopsy = machine.sopsy(arguments);
        let mut command = StdCommand::new(sopsy.get_program());
        command
            .args(sopsy.get_args())
            .current_dir(machine.0.path())
            .env_remove("NO_COLOR");
        for (name, value) in sopsy.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        let mut terminal = Terminal::start_through_sh(script, &command);
        assert!(terminal.finish().success(), "{}", terminal.output);
        let output = &terminal.output;
        assert_eq!(output.contains(painted), expected, "{output:?}");
        assert_eq!(output.contains('\u{1b}'), expected, "{output:?}");
        assert!(output.contains("Your YubiKey needs your PIN"), "{output:?}");
    }
}

#[test]
fn approve_says_how_each_member_unlocks_the_secrets() {
    let machine = Machine::new("once", "cached");
    let member = |name: &str, key: &str, store: &str| {
        format!("  - name: {name}\n    public_key: {key}\n    state: pending\n{store}")
    };
    machine.write(
        ".sopsy.yml",
        &format!(
            "recipients:\n  - name: ada\n    public_key: {MINE}\n    store: yubikey\n{}{}{}",
            member("grace", "age1yubikey1qgrace", "    store: yubikey\n"),
            member("alan", MAC, "    store: enclave\n"),
            member("bob", OTHERS, ""),
        ),
    );
    // Anyone can write a request, so its name must not reach the terminal as it is.
    let config = std::fs::read_to_string(machine.0.path().join(".sopsy.yml")).unwrap();
    machine.write(
        ".sopsy.yml",
        &config.replace("name: alan", "name: \"alan\\e[2J\""),
    );
    machine
        .sopsy(&["approve", "grace", "alan\u{1b}[2J", "bob"])
        .env("SOPSY_ASSUME_YES", "1")
        .assert()
        .success()
        .stdout(contains("grace: their YubiKey unlocks it"))
        .stdout(contains("alan\\u{1b}[2J: Touch ID unlocks it"))
        .stdout(contains("bob: ").not())
        .stdout(contains(
            "grace, alan\\u{1b}[2J, bob then pull main and can",
        ))
        // The printed command must not name the member wrongly.
        .stdout(contains("git add -A && git commit\n"))
        .stderr(contains(NOTICE));
}

/// How long one command may take. A stuck one is killed with all it started.
const TIME_LIMIT: Duration = Duration::from_secs(20);

/// Run the bash `script` in the repository, where `"$0"` is `sopsy` with the
/// environment of `machine`. `None` when it does not end in time.
fn bash_in_time(machine: &Machine, script: &str) -> Option<(bool, String)> {
    let sopsy = machine.sopsy(&[]);
    let printed = machine.0.path().join("printed");
    let log = std::fs::File::create(&printed).unwrap();
    let mut command = StdCommand::new("/bin/bash");
    command
        .args(["-c", script])
        .arg(sopsy.get_program())
        .current_dir(machine.0.path())
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .process_group(0);
    for (name, value) in sopsy.get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + TIME_LIMIT;
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break Some(status),
            None if Instant::now() > deadline => break None,
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    // The group is the shell's own, and may still hold a writer nobody reads.
    // SAFETY: kill takes no pointers.
    unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
    let _ = child.wait();
    let printed = std::fs::read_to_string(printed).unwrap();
    status.map(|status| (status.success(), printed))
}

/// Make the pipe `name` in the repository.
fn make_fifo(machine: &Machine, name: &str) {
    let path = machine.0.path().join(name);
    let made = StdCommand::new("mkfifo").arg(path).status();
    assert!(made.unwrap().success());
}

/// The commands that take an encrypted file from anywhere, given as `FILE`.
const READERS: [&str; 3] = [
    r#""$0" decrypt --type dotenv FILE"#,
    r#""$0" run --type dotenv -f FILE -- sh -c 'echo PASSWORD=$PASSWORD'"#,
    r#""$0" dotenv decrypt FILE"#,
];

/// `sops` gets the data of a pipe only if nobody opened it before: that alone
/// lets the writer go on, and its data is lost.
#[test]
fn a_pipe_is_left_to_sops() {
    let machine = Machine::new("once", "cached");
    // It needs the whole file, which is its last argument.
    machine.sops("{ for file; do :; done; grep -q sops_mac \"$file\"; }");
    make_fifo(&machine, "fifo");
    // On Linux bash names its pipe with a link, which sopsy refuses.
    let refused = "is a symlink";
    let mut problems = Vec::new();
    for sopsy in READERS {
        for (file, script, other_outcomes) in [
            ("fifo", "cat .env.encrypted > fifo & SOPSY", &[][..]),
            ("<(cat .env.encrypted)", "SOPSY", &[refused]),
            // sopsy gives `sops` no standard input. It has to end all the same.
            (
                "/dev/stdin",
                "cat .env.encrypted | SOPSY",
                &[refused, "status 1"],
            ),
            (
                "/dev/fd/0",
                "cat .env.encrypted | SOPSY",
                &[refused, "status 1"],
            ),
        ] {
            let script = script.replace("SOPSY", &sopsy.replace("FILE", file));
            let outcome = bash_in_time(&machine, &script);
            let is_expected = outcome.as_ref().is_some_and(|(is_success, printed)| {
                if *is_success {
                    printed.contains("hunter2")
                } else {
                    other_outcomes.iter().any(|text| printed.contains(text))
                }
            });
            if !is_expected {
                problems.push(format!("{script}: {outcome:?}"));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_keys_file_that_is_a_pipe_is_left_to_sops() {
    let machine = Machine::new("once", "cached");
    machine.sops("grep -q AGE-PLUGIN \"$SOPS_AGE_KEY_FILE\"");
    make_fifo(&machine, "keys-fifo");
    for sopsy in READERS {
        let script = format!(
            "export SOPSY_KEYS_FILE=\"$PWD/keys-fifo\"\ncat age-keys.txt > keys-fifo & {}",
            sopsy.replace("FILE", ".env.encrypted")
        );
        let outcome = bash_in_time(&machine, &script);
        assert!(
            matches!(&outcome, Some((true, printed)) if printed.contains("hunter2")),
            "{script}: {outcome:?}"
        );
    }
}

/// `sops` gets the YubiKey's handle first, and the notice still tells of that
/// key, with the policies noted for it in the keys file.
#[test]
fn the_notice_names_the_same_key_when_the_identities_are_reordered() {
    for command in COMMANDS {
        let machine = Machine::new("once", "cached");
        machine.keys(&format!(
            "# public key: {MAC}\n{MAC_HANDLE}\n\n\
             # PIN policy: once\n# Touch policy: cached\n{HANDLE}\n"
        ));
        machine.sops(&format!(
            "[ -z \"$SOPS_AGE_KEY_FILE\" ] && \
             [ \"$(printf '%s\\n' \"$SOPS_AGE_KEY\" | sed -n 1p)\" = {HANDLE} ]"
        ));
        machine
            .sopsy(command)
            .assert()
            .success()
            .stderr(contains(NOTICE));
    }
}
