//! The commands sopsy prints to be pasted, given to a real shell.
//!
//! A member's name comes from `.sopsy.yml`, which a pull request can change,
//! so a printed command must carry it as one word and run nothing in it.

mod support;

use std::path::Path;
use std::process::Command;

use assert_fs::TempDir;

const ALICE: &str = "recipients:\n  - name: alice\n    public_key: age1alice\n";
const GRACE: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kudwx8crqsv0s8a";
const TAG: &str = "age1tag1qwe0kq9pt0vs8krpkjqw5vc45xxr6crwthk6wvzw30wwlk2y5jq5sa7vscq";

const NAMES: [&str; 16] = [
    "grace",
    "grace h",
    "grace $(touch ran)",
    "grace `touch ran`",
    "grace $HOME",
    "grace o'hara",
    "grace \"gh\" h",
    "grace'; touch ran; '",
    "grace\"; touch ran; \"",
    "grace; touch ran",
    "grace\\",
    "-rf",
    "--no-updatekeys",
    "~",
    "=ls #*!!",
    "Jose\u{301}",
];

/// Names a terminal would not show as they are.
const UNSAFE_NAMES: [&str; 4] = [
    "grace\u{1b}[2J",
    "grace\ntouch ran",
    "gra\rce",
    "a\u{202e}b",
];

/// A repository on `branch` with one more entry in `.sopsy.yml`, called `name`.
fn repository(branch: &str, name: &str, key: &str, rest: &str) -> TempDir {
    let directory = TempDir::new().unwrap();
    let git = Command::new("git")
        .args(["init", "-q", "-b", branch])
        .current_dir(directory.path())
        .status();
    assert!(git.unwrap().success());
    // YAML reads a JSON string.
    let name = serde_json::to_string(name).unwrap();
    let entry = match rest {
        "" => String::new(),
        _ => format!("  - name: {name}\n    public_key: {key}\n{rest}"),
    };
    std::fs::write(
        directory.path().join(".sopsy.yml"),
        format!("{ALICE}{entry}"),
    )
    .unwrap();
    std::fs::write(
        directory.path().join(".sops.yaml"),
        "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1alice\n",
    )
    .unwrap();
    directory
}

/// Everything `sopsy` prints.
fn sopsy(directory: &Path, arguments: &[&str]) -> String {
    let output = support::sopsy()
        .current_dir(directory)
        .env("SOPSY_ASSUME_YES", "1")
        .args(arguments)
        .output()
        .unwrap();
    let mut text = String::from_utf8(output.stdout).unwrap();
    text.push_str(std::str::from_utf8(&output.stderr).unwrap());
    text
}

/// The text between `start` and `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text
        .find(start)
        .unwrap_or_else(|| panic!("{start}: {text}"))
        + start.len();
    let length = text[from..].find(end);
    &text[from..from + length.unwrap_or_else(|| panic!("{end}: {text}"))]
}

/// Paste `command` into `sh`, where `program` only notes its arguments. Returns
/// those of its last call, and fails if anything else left a trace.
fn paste(command: &str, program: &str) -> Vec<String> {
    let directory = TempDir::new().unwrap();
    let tools = TempDir::new().unwrap();
    support::write_executable(
        tools.path().join(program),
        format!(
            "#!/bin/sh\nprintf '%s\\0' \"$@\" > '{}/noted'\n",
            tools.path().display()
        ),
    );
    let output = Command::new("/bin/sh")
        .args(["-c", command])
        .current_dir(directory.path())
        .env("PATH", format!("{}:/usr/bin:/bin", tools.path().display()))
        .output()
        .unwrap();
    assert!(output.status.success(), "{command}: {output:?}");
    let left: Vec<_> = std::fs::read_dir(directory.path()).unwrap().collect();
    assert!(left.is_empty(), "{command} ran something: {left:?}");
    let noted = std::fs::read_to_string(tools.path().join("noted")).unwrap();
    noted.split_terminator('\0').map(str::to_string).collect()
}

/// The ways to be told to remove an entry: its key and settings, the command
/// that says so, and the words around the printed command.
const REMOVALS: [(&str, &str, &[&str], &str); 5] = [
    (
        GRACE,
        "    state: pending\n    store: file\n",
        &["approve"],
        "`, and ask them",
    ),
    (
        GRACE,
        "    state: pending\n    requested_at: 2020-01-01T00:00:00Z\n",
        &["approve", "--"],
        "` and ask them",
    ),
    (
        TAG,
        "    state: pending\nkey_policy:\n  allowed: [enclave]\n",
        &["approve", "--"],
        "` and ask them",
    ),
    (
        GRACE,
        "    state: pending\n",
        &["recipient", "rotate"],
        "` and ask them",
    ),
    (
        GRACE,
        // sopsy keeps the last break-glass key, so there is another one.
        "    break_glass: true\n  - name: spare\n    public_key: age1spare\n    break_glass: true\n",
        &["recipient", "rotate"],
        "`\n",
    ),
];

/// `arguments` for the entry `name`; `None` if it cannot be typed there.
fn with_name<'a>(arguments: &[&'a str], name: &'a str) -> Option<Vec<&'a str>> {
    let mut arguments = arguments.to_vec();
    match arguments[..] {
        // Without a name it takes every request: nobody typed this one.
        ["approve"] => {}
        // What follows a `--` goes to the plugin.
        ["recipient", "rotate"] if name.starts_with('-') => return None,
        _ => arguments.push(name),
    }
    Some(arguments)
}

#[test]
fn the_command_that_removes_an_entry_names_it_exactly() {
    for (key, settings, arguments, end) in REMOVALS {
        for name in NAMES {
            let repository = repository("main", name, key, settings);
            let Some(arguments) = with_name(arguments, name) else {
                continue;
            };
            let text = sopsy(repository.path(), &arguments);
            let name_in_it = between(&text, " with `sopsy recipient remove ", end);
            let command = format!("sopsy recipient remove {name_in_it}");
            let pasted = paste(&command, "sopsy");
            assert_eq!(pasted[..2], ["recipient", "remove"], "{command}");
            assert_eq!(pasted.last().unwrap(), name, "{command}");

            // sopsy itself takes it as a name, a leading dash included. The
            // command is the same each time, so once per name is enough.
            if arguments != ["approve"] {
                continue;
            }
            let config = repository.path().join(".sopsy.yml");
            let words: Vec<&str> = pasted.iter().map(String::as_str).collect();
            let text = sopsy(repository.path(), &words);
            let left = std::fs::read_to_string(config).unwrap();
            assert!(!left.contains(key), "{command}: {text}");
        }
    }
}

#[test]
fn no_command_is_printed_for_a_name_that_cannot_be_shown() {
    for (key, settings, arguments, _) in REMOVALS {
        for name in UNSAFE_NAMES {
            let repository = repository("main", name, key, settings);
            let arguments = with_name(arguments, name).unwrap();
            let text = sopsy(repository.path(), &arguments);
            assert!(!text.contains(name), "{text:?}");
            assert!(!text.contains("sopsy recipient remove"), "{text}");
            assert!(text.contains("by hand"), "{text}");
        }
    }
}

#[test]
fn join_prints_commands_that_name_the_newcomer_exactly() {
    for name in NAMES.into_iter().filter(|name| !name.starts_with('-')) {
        let repository = repository("main", "", "", "");
        let text = sopsy(repository.path(), &["join", name, "-p", GRACE]);
        let command = format!(
            "sopsy approve {}",
            between(&text, "     sopsy approve ", "\n")
        );
        assert_eq!(paste(&command, "sopsy"), ["approve", name]);

        let command = between(&text, "Commit the change:  ", "\n");
        let subject = format!("join: request access for {name}");
        assert_eq!(paste(command, "git"), ["commit", "-m", &subject]);
    }
    for name in UNSAFE_NAMES {
        let repository = repository("main", "", "", "");
        // `join` drops spaces and line ends around a name.
        let text = sopsy(
            repository.path(),
            &["join", &format!("{name}x"), "-p", GRACE],
        );
        assert!(!text.contains(name), "{text:?}");
        assert!(!text.contains("sopsy approve g"), "{text}");
        assert!(!text.contains("commit -m"), "{text}");
        assert!(text.contains("cannot be shown safely"), "{text}");
    }
}

#[test]
fn approve_prints_a_commit_that_names_the_newcomer_exactly() {
    for name in NAMES {
        let repository = repository("main", name, GRACE, "    state: pending\n");
        let approve = ["approve", "--no-updatekeys", "--", name];
        let text = sopsy(repository.path(), &approve);
        let command = between(&text, "Commit the changes:  ", "\n");
        assert_eq!(
            paste(command, "git"),
            ["commit", "-m", &format!("approve: {name}")]
        );
    }
    for name in UNSAFE_NAMES {
        let repository = repository("main", name, GRACE, "    state: pending\n");
        let approve = ["approve", "--no-updatekeys", "--", name];
        let text = sopsy(repository.path(), &approve);
        assert!(text.contains("git commit"), "{text}");
        assert!(!text.contains("commit -m"), "{text}");
        assert!(!text.contains(name), "{text:?}");
    }
}

/// A pull request chooses its branch name as well, and `git push` reads a `+`
/// in front of one as force. So the branch is not named.
#[test]
fn the_git_commands_after_staging_run_nothing_else() {
    for (branch, names) in [
        ("grace-$(touch${IFS}ran)-`touch${IFS}ran`-it's", &NAMES[..]),
        ("+main", &NAMES[..1]),
        ("heads/main", &NAMES[..1]),
    ] {
        for name in names {
            let repository = repository(branch, name, GRACE, "    state: pending\n");
            let approve = ["--git", "approve", "--no-updatekeys", "--", name];
            let text = sopsy(repository.path(), &approve);
            let commit = format!("git commit {}", between(&text, "git commit ", "\n"));
            assert_eq!(
                paste(&commit, "git"),
                ["commit", "-m", &format!("Approve sopsy access for {name}")]
            );
            let push = format!("git push {}", between(&text, "git push ", "\n"));
            assert_eq!(paste(&push, "git"), ["push", "-u", "origin", "HEAD"]);
        }
    }
}

/// git reads `*`, `?`, `[…]`, `\` and a leading `:` in a path as a pattern.
/// This test runs the real git, in the test's own repository.
#[test]
fn check_prints_a_command_that_untracks_one_file_only() {
    let backup = |name: &str| format!("{name}.2026-11-03.235007.bak");
    for name in [
        "a", "a b", "*", "?", "[ab]", "a\\b", ":a", ":!a", ":(top)a", "-rf",
    ] {
        let repository = repository("main", "", "", "");
        let git = |arguments: &[&str]| {
            let output = Command::new("git")
                .args(arguments)
                .current_dir(repository.path())
                .output()
                .unwrap();
            assert!(output.status.success(), "{arguments:?}: {output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        let mut files = vec![backup(name), backup("b"), backup("other")];
        for file in &files {
            std::fs::write(repository.path().join(file), "A=1\n").unwrap();
        }
        git(&["add", "-A", "-f"]);
        let text = sopsy(repository.path(), &["check"]);
        let start = format!(
            "tracked file `{}` is a plaintext backup; untrack it with `",
            files[0]
        );
        let command = between(&text, &start, "` (its");
        let output = Command::new("/bin/sh")
            .args(["-c", command])
            .current_dir(repository.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");
        let tracked = git(&["ls-files", "-z", "--", "*.bak"]);
        let tracked: Vec<&str> = tracked.split_terminator('\0').collect();
        files.remove(0);
        assert_eq!(tracked, files, "{command}");
    }
}
