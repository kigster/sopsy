//! What sopsy tells people to do about a join request, and how old it is.

mod support;

use std::path::Path;

use assert_fs::TempDir;
use predicates::prelude::*;

const ALICE: &str = "recipients:\n  - name: alice\n    public_key: age1alice\n";
const GRACE: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kudwx8crqsv0s8a";

fn repository(config: &str) -> TempDir {
    let directory = TempDir::new().unwrap();
    let git = std::process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(directory.path())
        .status();
    assert!(git.unwrap().success());
    std::fs::write(directory.path().join(".sopsy.yml"), config).unwrap();
    let rules = "creation_rules:\n  - path_regex: \\.encrypted$\n    age: age1alice\n";
    std::fs::write(directory.path().join(".sops.yaml"), rules).unwrap();
    directory
}

fn sopsy(directory: &Path, arguments: &[&str]) -> assert_cmd::assert::Assert {
    support::sopsy()
        .current_dir(directory)
        .args(arguments)
        .assert()
}

#[test]
fn join_says_when_the_request_expires() {
    let directory = repository(ALICE);
    sopsy(directory.path(), &["join", "grace", "-p", GRACE])
        .success()
        .stdout(predicate::str::contains(
            "this request expires after 3 days (set by",
        ));
}

/// A name with a space must reach `approve` as one name.
#[test]
fn join_prints_a_command_that_can_be_pasted() {
    let directory = repository(ALICE);
    sopsy(directory.path(), &["join", "grace h", "-p", GRACE])
        .success()
        .stdout(predicate::str::contains("sopsy approve \"grace h\"\n"));
}

#[test]
fn approve_says_how_old_a_request_is() {
    let directory = repository(&format!(
        "{ALICE}  - name: grace\n    public_key: {GRACE}\n    state: pending\n    \
         requested_at: 2020-01-01T00:00:00Z\njoin_request_ttl: 72h\n"
    ));
    let run = sopsy(directory.path(), &["approve", "grace"]).failure();
    let run = run.stderr(predicate::str::contains("the allowed window (3 days);"));
    // `join` refuses a name that is still on file.
    let run = run.stderr(predicate::str::contains(
        "drop the request with `sopsy recipient remove \"grace\"` and ask them to run \
         `sopsy join` again, or pass --allow-expired",
    ));
    run.stdout(predicate::str::is_match(r"`grace` requested \d+ years ").unwrap());
}

#[test]
fn rotate_says_how_a_pending_member_gets_another_key() {
    let directory = repository(&format!(
        "{ALICE}  - name: grace h\n    public_key: {GRACE}\n    state: pending\n"
    ));
    sopsy(directory.path(), &["recipient", "rotate", "grace h"])
        .failure()
        .stderr(predicate::str::contains(
            "drop the request with `sopsy recipient remove \"grace h\"` and ask them to run \
             `sopsy join` again",
        ));
}

#[test]
fn rotate_quotes_the_name_of_a_break_glass_key() {
    let directory = repository(&format!(
        "{ALICE}  - name: break glass\n    public_key: {GRACE}\n    break_glass: true\n"
    ));
    sopsy(directory.path(), &["recipient", "rotate", "break glass"])
        .failure()
        .stderr(predicate::str::contains(
            "`sopsy recipient remove \"break glass\"`",
        ));
}
