//! A member's name comes from `.sopsy.yml`, which a pull request can change.
//! Printed as it is, it could clear the terminal or forge a line of output, so
//! sopsy writes its control characters as escapes.

mod support;

use std::path::Path;
use std::process::Command;

use assert_fs::TempDir;

/// Clears the screen, then starts a line of its own.
const BAD: &str = "gra\u{1b}[2J\nce";
const SHOWN: &str = r"gra\u{1b}[2J\nce";
const ADMIN_KEY: &str = "age1wyh5790wf5qqw8m92s9r29gyfhmzq7txz2phu3rvshvr2cqshsdspde6jf";
const OTHER_KEY: &str = "age1t759lw9d8v0amt5gsk7c9gg4rv3ctgmnlrzj4d476lq2tvkpcyqqqll0dg";

struct Repository(TempDir);

impl Repository {
    /// A repository whose `.sopsy.yml` lists the admin, then `members`: each a
    /// name, a key and further settings.
    fn new(members: &[(&str, &str, &str)]) -> Self {
        let directory = TempDir::new().unwrap();
        let git = Command::new("git")
            .args(["init", "-q"])
            .current_dir(directory.path())
            .status();
        assert!(git.unwrap().success());
        let mut config = format!(
            "recipients:\n  - name: admin\n    public_key: {ADMIN_KEY}\n    username: admin\n"
        );
        for (name, key, settings) in members {
            let name = quoted(name);
            config.push_str(&format!(
                "  - name: {name}\n    public_key: {key}\n{settings}"
            ));
        }
        std::fs::write(directory.path().join(".sopsy.yml"), config).unwrap();
        let repository = Self(directory);
        repository.encrypts_to(ADMIN_KEY);
        repository
    }

    fn encrypts_to(&self, key: &str) {
        std::fs::write(
            self.path().join(".sops.yaml"),
            format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {key}\n"),
        )
        .unwrap();
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    /// Everything `sopsy` prints, which must show [`BAD`] only escaped.
    fn sopsy(&self, arguments: &[&str]) -> String {
        let output = support::sopsy()
            .current_dir(self.path())
            .env("SOPSY_ASSUME_YES", "1")
            .env("USER", "admin")
            .env("NO_COLOR", "1")
            .args(arguments)
            .output()
            .unwrap();
        let mut text = String::from_utf8(output.stdout).unwrap();
        text.push_str(std::str::from_utf8(&output.stderr).unwrap());
        assert!(!text.contains('\u{1b}'), "{arguments:?}: {text:?}");
        assert!(!text.contains("J\nce"), "{arguments:?}: {text:?}");
        text
    }

    /// [`Self::sopsy`], which must name the member.
    fn names(&self, arguments: &[&str]) -> String {
        let text = self.sopsy(arguments);
        assert!(text.contains(SHOWN), "{arguments:?}: {text}");
        text
    }
}

/// YAML reads a JSON string.
fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap()
}

#[test]
fn recipient_add_and_remove_escape_the_name() {
    let repository = Repository::new(&[]);
    let add = |name, key| {
        [
            "recipient",
            "add",
            "--name",
            name,
            "--public-key",
            key,
            "--no-updatekeys",
            "--break-glass",
        ]
    };
    let added = repository.names(&add(BAD, OTHER_KEY));
    assert!(added.contains(&format!("recipient `{SHOWN}` added")));
    repository.names(&add(BAD, OTHER_KEY));
    repository.names(&add("grace", OTHER_KEY));
    // The only break-glass key stays, so it gets company first.
    let spare = "age1w4zkynwhc2ylzrxf82f8kj4vql0jx2pnewc3tq29456x2rhpvaxsgr2p73";
    repository.sopsy(&add("spare", spare));
    let removed = repository.names(&["recipient", "remove", "--name", BAD, "--no-updatekeys"]);
    assert!(removed.contains(&format!("recipient `{SHOWN}` removed")));
    repository.names(&["recipient", "remove", "--name", BAD, "--no-updatekeys"]);
}

#[test]
fn the_recipient_list_escapes_every_name() {
    let settings = format!(
        "    username: {0}\n    approved_by: {0}\n",
        quoted("x\u{1b}[2J")
    );
    let repository = Repository::new(&[(BAD, OTHER_KEY, &settings)]);
    let list = repository.names(&["recipient", "list"]);
    assert_eq!(list.matches(r"x\u{1b}[2J").count(), 2, "{list}");
}

#[test]
fn join_approve_and_new_portable_keys_escape_a_name_that_is_taken() {
    let repository = Repository::new(&[(BAD, OTHER_KEY, "")]);
    repository.names(&["join", BAD, "--public-key", OTHER_KEY]);
    repository.names(&["join", "grace", "--public-key", OTHER_KEY]);
    repository.names(&["approve", BAD]);
    repository.names(&["recipient", "break-glass", "--name", BAD, "-o", "key"]);

    let pending = Repository::new(&[(BAD, OTHER_KEY, "    state: pending\n")]);
    pending.names(&["join", BAD, "--public-key", OTHER_KEY]);
    Repository::new(&[]).names(&["approve", BAD]);
}

#[cfg(unix)]
#[test]
fn a_new_ci_key_escapes_its_name() {
    let added = Repository::new(&[]).names(&[
        "recipient",
        "ci",
        "--name",
        BAD,
        "--pipe-to",
        "cat >/dev/null",
        "--no-updatekeys",
    ]);
    assert!(
        added.contains(&format!("recipient `{SHOWN}` added")),
        "{added}"
    );
}

#[test]
fn rotate_escapes_the_name_and_its_owner() {
    let rotate = ["recipient", "rotate", BAD];
    let owned = format!("    username: {}\n", quoted("x\u{1b}[2J"));
    let text = Repository::new(&[(BAD, OTHER_KEY, &owned)]).names(&rotate);
    assert!(text.contains(r"x\u{1b}[2J"), "{text}");
    Repository::new(&[(BAD, OTHER_KEY, "")]).names(&rotate);
    Repository::new(&[]).names(&rotate);
}

#[test]
fn init_in_a_repository_with_members_escapes_their_names() {
    let repository = Repository::new(&[(BAD, OTHER_KEY, "    username: other\n")]);
    // `.sops.yaml` leaves the member out.
    repository.names(&["init", "--public-key", ADMIN_KEY]);
    repository.names(&["init", "--recipient-name", BAD, "--username", "admin"]);
    let stranger = "x\u{1b}[2J";
    let text = repository.sopsy(&["init", "--recipient-name", stranger, "--username", "x"]);
    assert!(text.contains(r"`x\u{1b}[2J` is not in"), "{text}");
    repository.names(&["init", "--public-key", ADMIN_KEY, "--recipient-name", BAD]);
    std::fs::remove_file(repository.path().join(".sops.yaml")).unwrap();
    repository.names(&["init"]);
}

#[test]
fn a_new_repository_escapes_the_name_of_its_admin() {
    let directory = TempDir::new().unwrap();
    let git = Command::new("git")
        .args(["init", "-q"])
        .current_dir(directory.path())
        .status();
    assert!(git.unwrap().success());
    let repository = Repository(directory);
    let init = [
        "init",
        "--allow-stores",
        "any",
        "--public-key",
        ADMIN_KEY,
        "--recipient-name",
        BAD,
        "--username",
        BAD,
    ];
    let made = repository.names(&init);
    assert!(made.contains(&format!("owner: {SHOWN}")), "{made}");
    let again = repository.names(&[
        "init",
        "--overwrite",
        "--allow-stores",
        "any",
        "--public-key",
        ADMIN_KEY,
    ]);
    assert!(again.contains(SHOWN), "{again}");

    let pending = Repository::new(&[]);
    std::fs::write(
        pending.path().join(".sopsy.yml"),
        format!(
            "recipients:\n  - name: {}\n    public_key: {OTHER_KEY}\n    state: pending\n",
            quoted(BAD)
        ),
    )
    .unwrap();
    pending.names(&["init", "--allow-stores", "any", "--public-key", OTHER_KEY]);
}
