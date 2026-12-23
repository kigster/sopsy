//! `sopsy deps` and the 1Password CLI: `op` is wanted only while the desktop
//! app runs, and an outdated one is upgraded only with consent.
//!
//! `brew`, `op` and the list of running programs are fakes.

#![cfg(unix)]

mod support;

use assert_cmd::Command;
use assert_fs::TempDir;
use predicates::prelude::*;
use predicates::str::contains;
use support::fake_op::FakeOp;

const APP_ON_LINUX: &str = "bash\n1password\n";

/// A machine with every other tool, and Homebrew. `op` is installed from the
/// cask unless a test removes it.
struct Machine {
    dir: TempDir,
    op: FakeOp,
}

impl Machine {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        for directory in ["bin", "repo", "home", "homebrew", "homebrew/bin"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        for tool in [
            "sops",
            "age",
            "age-keygen",
            "age-plugin-se",
            "age-plugin-yubikey",
            "age-plugin-tag",
            "age-plugin-tagpq",
            "ykman",
        ] {
            support::write_executable(
                root.join("bin").join(tool),
                format!("#!/bin/sh\necho '{tool} 9.9.9'\n"),
            );
        }
        // Homebrew knows `op` as a cask only: no `list --versions`, no prefix.
        let caskroom = root.join("Caskroom/1password-cli");
        support::write_executable(
            root.join("brew"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{root}/brew.log'\ncase \"$*\" in\n\
                 '--caskroom 1password-cli') echo '{caskroom}';;\n\
                 'upgrade 1password-cli') echo 9.0.0 > '{caskroom}/version';;\n\
                 --prefix) echo '{root}/homebrew';;\n\
                 'install 1password-cli') printf '#!/bin/sh\\necho 2.45.0\\n' > '{root}/homebrew/bin/op'\n\
                 chmod 755 '{root}/homebrew/bin/op';;\n*) exit 1;;\nesac\n",
                root = root.display(),
                caskroom = caskroom.display(),
            ),
        );
        let op = FakeOp::install(&caskroom);
        Self { dir, op }
    }

    fn sopsy(&self, arguments: &[&str]) -> Command {
        let root = self.dir.path();
        let mut command = support::sopsy();
        self.op.attach(&mut command);
        command
            .current_dir(root.join("repo"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", root.join("bin").display()),
            )
            .env("HOME", root.join("home"))
            .env("SOPSY_CONFIG_DIR", root.join("home"))
            .env("SOPSY_BREW_BIN", root.join("brew"))
            .env("SOPSY_CARGO_BIN", root.join("no-cargo"))
            .env_remove("SOPSY_ASSUME_YES")
            .args(arguments);
        command
    }

    fn without_op(&self, arguments: &[&str]) -> Command {
        let mut command = self.sopsy(arguments);
        command.env("SOPSY_OP_BIN", "/nonexistent/op");
        command
    }

    /// What Homebrew was told to change.
    fn changes(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("brew.log"))
            .unwrap_or_default()
            .lines()
            .filter(|line| line.starts_with("install") || line.starts_with("upgrade"))
            .map(String::from)
            .collect()
    }

    /// Record that the user keeps a key in 1Password.
    fn use_the_store(&self) {
        std::fs::write(
            self.dir.path().join("home/vaults.txt"),
            "1password age1qada op://vault/item/password\n",
        )
        .unwrap();
    }

    fn sopsy_with_key(&self, arguments: &[&str]) -> Command {
        self.use_the_store();
        self.sopsy(arguments)
    }
}

#[test]
fn a_missing_op_is_installed_while_the_app_runs() {
    for programs in [None, Some(APP_ON_LINUX)] {
        let machine = Machine::new();
        if let Some(programs) = programs {
            machine.op.set("running", programs);
        }
        machine
            .without_op(&["deps", "--dry-run"])
            .assert()
            .success()
            .stdout(contains("would run: brew install 1password-cli"));
        machine
            .without_op(&["deps", "--check"])
            .assert()
            .failure()
            .stderr(contains("1password-cli"));
        assert!(machine.changes().is_empty());
        machine.without_op(&["deps"]).assert().success();
        assert_eq!(machine.changes(), ["install 1password-cli"]);
    }
}

#[test]
fn a_missing_op_does_not_matter_without_the_app() {
    let machine = Machine::new();
    machine.op.stop_app();
    for arguments in [&["deps"][..], &["deps", "--check"], &["deps", "--dry-run"]] {
        machine
            .without_op(arguments)
            .assert()
            .success()
            .stdout(contains("1password").not());
    }
    // An `op` that is there is not even asked who it is.
    machine.op.set("version", "1.0.0\n");
    machine.sopsy(&["deps"]).assert().success();
    assert!(machine.op.take_calls().is_empty());
    assert!(machine.changes().is_empty());
}

#[test]
fn a_missing_op_needs_homebrew_to_install() {
    let machine = Machine::new();
    machine
        .without_op(&["deps"])
        .env("SOPSY_BREW_BIN", "/nonexistent/brew")
        .assert()
        .failure()
        .stderr(contains("Homebrew"));
}

#[test]
fn a_current_op_is_reported_with_its_minimum() {
    let machine = Machine::new();
    machine
        .sopsy(&["deps"])
        .assert()
        .success()
        .stdout(contains("1password-cli 2.44.0 found at"))
        .stdout(contains("(minimum 2.44.0)"))
        .stdout(contains("nothing to do"));
    assert!(machine.changes().is_empty());
}

#[test]
fn an_outdated_op_is_upgraded_only_with_consent() {
    let machine = Machine::new();
    machine.op.set("version", "2.30.0\n");
    machine
        .sopsy(&["deps"])
        .assert()
        .success()
        .stdout(contains("1password-cli 2.30.0 is older than 2.44.0"))
        .stdout(contains("Skipped"));
    machine
        .sopsy(&["deps", "--dry-run"])
        .assert()
        .success()
        .stdout(contains("would run: brew upgrade 1password-cli"));
    assert!(machine.changes().is_empty());
    machine
        .sopsy(&["deps", "--yes"])
        .assert()
        .success()
        .stdout(contains("upgraded 1password-cli to 9.0.0"));
    assert_eq!(machine.changes(), ["upgrade 1password-cli"]);
}

#[test]
fn an_outdated_op_fails_the_check_only_for_someone_who_uses_it() {
    let machine = Machine::new();
    machine.op.set("version", "2.30.0\n");
    machine.sopsy(&["deps", "--check"]).assert().success();
    machine
        .sopsy_with_key(&["deps", "--check"])
        .assert()
        .failure()
        .stderr(contains("1password-cli 2.30.0 is older than 2.44.0"));
    // It matters to them whether or not the app is running.
    machine.op.stop_app();
    machine
        .sopsy_with_key(&["deps", "--check"])
        .assert()
        .failure();
}

#[test]
fn a_foreign_op_is_reported_and_left_alone() {
    let machine = Machine::new();
    machine.op.set("help", "op: an opcode browser\n");
    machine.op.set("version", "0.1.0\n");
    for arguments in [&["deps", "--yes"][..], &["deps", "--check"]] {
        machine
            .sopsy(arguments)
            .assert()
            .success()
            .stdout(contains("another program called `op`"))
            .stdout(contains("leaves it alone"));
    }
    assert!(machine.changes().is_empty());
}

/// `--upgrade` is the consent, for an `op` that is new enough as well. The other
/// fakes belong to no package manager, so only `op` is upgraded.
#[test]
fn upgrade_brings_op_to_its_latest_release_once() {
    for version in ["2.30.0", "2.44.0"] {
        let machine = Machine::new();
        machine.op.set("version", &format!("{version}\n"));
        machine
            .sopsy(&["deps", "--upgrade", "--dry-run"])
            .assert()
            .stdout(contains("would run: brew upgrade 1password-cli"));
        assert!(machine.changes().is_empty());
        machine
            .sopsy(&["deps", "--upgrade"])
            .assert()
            .success()
            .stdout(contains(format!(
                "upgraded 1password-cli: {version} → 9.0.0"
            )));
        assert_eq!(machine.changes(), ["upgrade 1password-cli"]);
    }
}

#[test]
fn upgrade_leaves_an_unwanted_or_foreign_op_alone() {
    let machine = Machine::new();
    machine.op.stop_app();
    machine
        .sopsy(&["deps", "--upgrade"])
        .assert()
        .success()
        .stdout(contains("1password").not());
    machine.op.start_app();
    machine.op.set("help", "op: an opcode browser\n");
    machine
        .sopsy(&["deps", "--upgrade"])
        .assert()
        .success()
        .stdout(contains("leaves it alone"));
    assert!(machine.changes().is_empty());
}

/// The binary is `op`, the package `1password-cli`.
#[test]
fn the_manifest_records_op_by_its_package() {
    let only_row = |machine: &Machine| -> String {
        let manifest = machine.dir.path().join("home/deps-manifest.csv");
        let text = std::fs::read_to_string(manifest).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        let row = text.lines().last().unwrap();
        row.split_once(',').unwrap().1.to_string()
    };
    let machine = Machine::new();
    machine.without_op(&["deps"]).assert().success();
    let row = only_row(&machine);
    let expected = "install,1password-cli,2.45.0,,homebrew,1password-cli";
    let copy = machine.dir.path().join("homebrew/bin/op");
    assert!(
        row.starts_with(&format!("{expected},{}", copy.display())),
        "{row}"
    );

    let machine = Machine::new();
    machine.op.set("version", "2.30.0\n");
    machine.sopsy(&["deps", "--yes"]).assert().success();
    let row = only_row(&machine);
    let expected = "upgrade,1password-cli,9.0.0,2.30.0,homebrew,1password-cli,";
    assert!(row.starts_with(expected), "{row}");
}
