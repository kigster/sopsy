//! sopsy adds the project it is used in to `projects.csv`, without changing
//! anything about the command. The rules for each row are unit tests in
//! `src/projects/list/tests.rs`.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Output};
use std::time::Duration;

use assert_cmd::Command;
use assert_fs::TempDir;

/// A project with an encrypted `FOO=bar`, and a config directory of its own.
struct Project {
    dir: TempDir,
    config: TempDir,
}

impl Project {
    /// A repository that is not a project yet: it has no `.sopsy.yml`.
    fn before_init() -> Self {
        let dir = support::encrypted_dotenv("FOO=bar\n");
        git(dir.path(), &["init", "-q"]);
        let config = TempDir::new().unwrap();
        Self { dir, config }
    }

    fn new() -> Self {
        let project = Self::before_init();
        std::fs::write(project.dir.path().join(".sopsy.yml"), "recipients: []\n").unwrap();
        project
    }

    /// The path sopsy records: the root without symlinks.
    fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    fn list(&self) -> PathBuf {
        self.config.path().join("projects.csv")
    }

    /// sopsy in `directory`, with this project's key and config directory.
    /// `CI` is removed, since it turns the list off.
    fn sopsy_in(&self, directory: &Path) -> Command {
        let mut command = support::sopsy_in(self.dir.path());
        command
            .current_dir(directory)
            .env("SOPSY_CONFIG_DIR", self.config.path())
            .env_remove("SOPSY_REMEMBER_PROJECTS")
            .env_remove("CI")
            .timeout(Duration::from_secs(30));
        command
    }

    fn sopsy(&self) -> Command {
        self.sopsy_in(self.dir.path())
    }

    /// Assert that the list holds this project and no other.
    #[track_caller]
    fn assert_listed(&self) {
        let contents = std::fs::read_to_string(self.list()).expect("the list should exist");
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 2, "{contents}");
        assert_eq!(lines[0], "first_used,location,mount_point,path");
        let path = format!(",{}", self.root().display());
        assert!(lines[1].ends_with(&path), "{contents}");
    }
}

fn git(directory: &Path, args: &[&str]) {
    let status = StdCommand::new("git")
        .arg("-C")
        .arg(directory)
        .args(["-c", "user.name=Ada", "-c", "user.email=ada@example.com"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

fn make_fifo(path: &Path) {
    let status = StdCommand::new("mkfifo").arg(path).status();
    assert!(status.unwrap().success());
}

/// Assert that `output` is what `sopsy decrypt` gives without the list.
#[track_caller]
fn assert_plain_decrypt(output: &Output) {
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"FOO=bar\n", "{output:?}");
    assert_eq!(output.stderr, b"", "{output:?}");
}

#[test]
fn decrypt_lists_the_project_once_and_says_nothing() {
    let project = Project::new();
    for _ in 0..2 {
        let output = project.sopsy().args(["decrypt", ".env.encrypted"]).output();
        assert_plain_decrypt(&output.unwrap());
        project.assert_listed();
    }
}

#[test]
fn a_subdirectory_and_a_linked_worktree_add_nothing_new() {
    let project = Project::new();
    let subdirectory = project.dir.path().join("sub");
    std::fs::create_dir(&subdirectory).unwrap();
    git(project.dir.path(), &["add", ".sopsy.yml", ".env.encrypted"]);
    git(project.dir.path(), &["commit", "-qm", "First"]);
    let worktrees = TempDir::new().unwrap();
    let linked = worktrees.path().join("linked");
    let linked_name = linked.to_str().unwrap();
    git(
        project.dir.path(),
        &["worktree", "add", "-q", "--detach", linked_name],
    );

    for (directory, file) in [
        (&subdirectory, "../.env.encrypted"),
        (&linked, ".env.encrypted"),
    ] {
        project
            .sopsy_in(directory)
            .args(["decrypt", file])
            .assert()
            .success();
        project.assert_listed();
    }
}

#[test]
fn init_lists_the_new_project() {
    let project = Project::before_init();
    let key = std::fs::read_to_string(project.dir.path().join("key.txt")).unwrap();
    let public_key = key
        .lines()
        .find_map(|line| line.strip_prefix("# public key: "))
        .unwrap();
    project
        .sopsy()
        .args(["init", "--allow-stores", "any", "--skip-deps"])
        .args(["--no-emergency-keys", "--recipient-name", "ada"])
        .args(["--public-key", public_key])
        .assert()
        .success();
    project.assert_listed();
}

/// These replace sopsy with the command, so nothing runs after them.
#[test]
fn run_and_dotenv_run_list_the_project() {
    for line in [
        &["run", "sh", "-c", "echo $FOO; exit 7"][..],
        &["dotenv", "run", "--", "echo $FOO; exit 7"],
    ] {
        let project = Project::new();
        let output = project.sopsy().args(line).output().unwrap();
        assert_eq!(output.status.code(), Some(7), "{output:?}");
        assert_eq!(output.stdout, b"bar\n", "{output:?}");
        project.assert_listed();
    }
}

#[test]
fn only_a_command_that_succeeds_in_a_project_counts() {
    let project = Project::new();
    project
        .sopsy()
        .args(["decrypt", "missing.encrypted"])
        .assert()
        .failure();
    project.sopsy().arg("types").assert().success();
    assert!(!project.list().exists());

    // A repository without `.sopsy.yml` is not a project.
    let repository = Project::before_init();
    let output = repository
        .sopsy()
        .args(["decrypt", ".env.encrypted"])
        .output();
    assert_plain_decrypt(&output.unwrap());
    assert!(!repository.list().exists());
}

#[test]
fn ci_and_the_off_switch_leave_no_file() {
    let project = Project::new();
    for (name, value) in [("CI", "true"), ("SOPSY_REMEMBER_PROJECTS", "0")] {
        project
            .sopsy()
            .env(name, value)
            .args(["decrypt", ".env.encrypted"])
            .assert()
            .success();
        assert!(!project.list().exists(), "{name}");
    }
}

#[test]
fn a_list_that_cannot_be_kept_changes_nothing() {
    let project = Project::new();
    let decrypt = |change: &dyn Fn(&mut Command)| {
        let mut command = project.sopsy();
        change(&mut command);
        assert_plain_decrypt(
            &command
                .args(["decrypt", ".env.encrypted"])
                .output()
                .unwrap(),
        );
    };

    // No config directory can be named.
    decrypt(&|command| {
        for name in ["SOPSY_CONFIG_DIR", "XDG_CONFIG_HOME", "HOME"] {
            command.env_remove(name);
        }
    });
    // Its parent is a file.
    decrypt(&|command| {
        command.env("SOPSY_CONFIG_DIR", "/dev/null/sopsy");
    });
    // The list is a directory, a pipe nobody writes to, or not CSV.
    std::fs::create_dir(project.list()).unwrap();
    decrypt(&|_| {});
    std::fs::remove_dir(project.list()).unwrap();
    make_fifo(&project.list());
    decrypt(&|_| {});
    std::fs::remove_file(project.list()).unwrap();
    std::fs::write(project.list(), b"\"\xff\0,\n\"").unwrap();
    decrypt(&|_| {});
    // The directory cannot be written to.
    std::fs::remove_file(project.list()).unwrap();
    let directory = project.config.path();
    let set_mode = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(directory, mode).unwrap();
    };
    set_mode(0o500);
    decrypt(&|_| {});
    set_mode(0o700);
}

/// A command that did its work must not wait for a pipe afterwards.
#[test]
fn a_pipe_in_place_of_a_git_file_does_not_hang_the_command() {
    let decrypt = |project: &Project| {
        let mut command = project.sopsy();
        assert_plain_decrypt(
            &command
                .args(["decrypt", ".env.encrypted"])
                .output()
                .unwrap(),
        );
        assert!(!project.list().exists());
    };
    let git_entry = |project: &Project| project.dir.path().join(".git");

    let project = Project::new();
    std::fs::remove_dir_all(git_entry(&project)).unwrap();
    make_fifo(&git_entry(&project));
    decrypt(&project);

    let project = Project::new();
    std::fs::rename(git_entry(&project), project.dir.path().join("moved")).unwrap();
    std::fs::write(git_entry(&project), "gitdir: moved\n").unwrap();
    make_fifo(&project.dir.path().join("moved/commondir"));
    decrypt(&project);
}

/// `XDG_CONFIG_HOME` is used, and `HOME` when it is unset, on macOS too.
#[test]
fn the_list_is_in_the_users_config_directory_by_default() {
    let project = Project::new();
    let home = TempDir::new().unwrap();
    let xdg_config_home = TempDir::new().unwrap();
    let sopsy = || {
        let mut command = project.sopsy();
        command
            .env_remove("SOPSY_CONFIG_DIR")
            .env_remove("XDG_CONFIG_HOME")
            .env("HOME", home.path())
            .args(["decrypt", ".env.encrypted"]);
        command
    };
    let in_home = home.path().join(".config/sopsy/projects.csv");
    sopsy()
        .env("XDG_CONFIG_HOME", xdg_config_home.path())
        .assert()
        .success();
    assert!(xdg_config_home.path().join("sopsy/projects.csv").exists());
    assert!(!in_home.exists());
    sopsy().assert().success();
    assert!(in_home.exists());
}

/// `SOPSY_CONFIG_DIR` moves the list alone. If it moved the keys file too, a
/// new private key could end up in a directory meant for tests.
#[test]
fn sopsys_own_directory_does_not_move_the_keys_file() {
    let project = Project::new();
    let home = TempDir::new().unwrap();
    // Where sops looks by default: under `XDG_CONFIG_HOME` except on macOS.
    let keys = if cfg!(target_os = "macos") {
        home.path().join("Library/Application Support/sops/age")
    } else {
        home.path().join(".config/sops/age")
    };
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::rename(project.dir.path().join("key.txt"), keys.join("keys.txt")).unwrap();
    let output = project
        .sopsy()
        .env_remove("SOPSY_KEYS_FILE")
        .env_remove("XDG_CONFIG_HOME")
        .env("HOME", home.path())
        .args(["decrypt", ".env.encrypted"])
        .output()
        .unwrap();
    assert_plain_decrypt(&output);
    project.assert_listed();
}

/// A test that starts sopsy without choosing a directory uses the private home
/// of `support::sopsy()`, never the developer's own.
#[test]
fn tests_never_write_to_the_real_config_directory() {
    let project = Project::new();
    support::sopsy_in(project.dir.path())
        .env_remove("CI")
        .args(["decrypt", ".env.encrypted"])
        .assert()
        .success();
    let private = support::private_home::path().join(".config/sopsy/projects.csv");
    let list = std::fs::read_to_string(private).unwrap();
    assert!(list.contains(project.root().to_str().unwrap()), "{list}");
}
