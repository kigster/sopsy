//! Issue #95: sopsy works on real files only. A symlink is refused, with an
//! error naming the link and its target, wherever sopsy would read or write a
//! file: a command's input, an `-o`/`-w` destination, the repository's own
//! config files, and every encrypted file discovery meets. Hard links stay
//! real files. Files outside the repository that only the user controls may
//! be symlinks: the per-user age keys file, and a `.sops.yaml` outside every
//! repository (#99).
//!
//! Drives the compiled binary against real `sops`, `age` and `git`.
#![cfg(unix)]

mod support;

use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use assert_fs::TempDir;

/// The refusal for `link`, which points at `target`.
fn refusal(link: &str, target: &str) -> String {
    format!("`{link}` is a symlink to `{target}`")
}

/// A git repository holding an age key (`key.txt`), a `.sops.yaml`, a
/// `.sopsy.yml`, a plaintext `.env` and a committed `.env.encrypted`
/// holding `FOO=bar`.
fn fixture() -> TempDir {
    let dir = TempDir::new().unwrap();
    build_repo(dir.path());
    dir
}

/// [`fixture`]'s repository, built in the existing directory `repo`.
fn build_repo(repo: &Path) {
    git(repo, &["init", "-q"]);
    let out = StdCommand::new("age-keygen")
        .arg("-o")
        .arg(repo.join("key.txt"))
        .output()
        .expect("age-keygen should be installed");
    let public = String::from_utf8_lossy(&out.stderr)
        .lines()
        .find_map(|l| l.split("Public key:").nth(1).map(|s| s.trim().to_string()))
        .unwrap();
    std::fs::write(
        repo.join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {public}\n"),
    )
    .unwrap();
    std::fs::write(
        repo.join(".sopsy.yml"),
        format!(
            "recipients:\n  - name: admin\n    public_key: {public}\n  \
             - name: vault\n    public_key: {public}\n    break_glass: true\n\
             encrypted_globs:\n  - \"*.encrypted\"\n  - \".env.encrypted\"\n"
        ),
    )
    .unwrap();
    std::fs::write(repo.join(".gitignore"), ".env\nkey.txt\n").unwrap();
    std::fs::write(repo.join(".env"), "FOO=bar\n").unwrap();
    let enc = StdCommand::new("sops")
        .current_dir(repo)
        .args([
            "--encrypt",
            "--input-type",
            "dotenv",
            "--output-type",
            "dotenv",
        ])
        .args(["--filename-override", ".env.encrypted", ".env"])
        .output()
        .expect("sops should be installed");
    assert!(
        enc.status.success(),
        "{}",
        String::from_utf8_lossy(&enc.stderr)
    );
    std::fs::write(repo.join(".env.encrypted"), enc.stdout).unwrap();
    git(
        repo,
        &[
            "add",
            ".sops.yaml",
            ".sopsy.yml",
            ".gitignore",
            ".env.encrypted",
        ],
    );
}

fn git(repo: &Path, args: &[&str]) {
    let status = StdCommand::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn sopsy(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sopsy").unwrap();
    cmd.current_dir(dir)
        .env("SOPSY_KEYS_FILE", dir.join("key.txt"))
        .env("SOPSY_BREW_BIN", "/nonexistent/sopsy-test-brew")
        .env("EDITOR", "true")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_KEY_FILE")
        .env_remove("SOPSY_ASSUME_YES")
        .arg("--non-interactive");
    cmd
}

/// Run `args` in `dir`, assert it failed, and return stdout and stderr.
fn fails(dir: &Path, args: &[&str]) -> String {
    let out = sopsy(dir).args(args).output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "`sopsy {args:?}` succeeded:\n{text}");
    text
}

/// Run `args` in `dir`, assert it failed naming `link` and `target`.
fn refuses(dir: &Path, args: &[&str], link: &str, target: &str) {
    let text = fails(dir, args);
    assert!(
        text.contains(&refusal(link, target)),
        "`sopsy {args:?}` did not name the link and its target:\n{text}"
    );
}

fn read(path: impl AsRef<Path>) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

#[test]
fn encrypt_refuses_a_symlinked_input() {
    let dir = fixture();
    symlink(".env", dir.path().join("alias.env")).unwrap();
    refuses(dir.path(), &["encrypt", "alias.env"], "alias.env", ".env");
    refuses(
        dir.path(),
        &["encrypt", "alias.env", "-o", "out.encrypted"],
        "alias.env",
        ".env",
    );
    assert!(!dir.path().join("out.encrypted").exists());
}

#[test]
fn encrypt_refuses_a_symlinked_destination() {
    let dir = fixture();
    std::fs::write(dir.path().join("real.encrypted"), "untouched\n").unwrap();
    symlink("real.encrypted", dir.path().join("out.encrypted")).unwrap();
    refuses(
        dir.path(),
        &["encrypt", ".env", "-o", "out.encrypted", "--overwrite"],
        "out.encrypted",
        "real.encrypted",
    );
    assert_eq!(read(dir.path().join("real.encrypted")), b"untouched\n");

    // `-w` names `.env.encrypted`; make that a link.
    let before = read(dir.path().join(".env.encrypted"));
    std::fs::rename(
        dir.path().join(".env.encrypted"),
        dir.path().join("kept.encrypted"),
    )
    .unwrap();
    symlink("kept.encrypted", dir.path().join(".env.encrypted")).unwrap();
    refuses(
        dir.path(),
        &["encrypt", ".env", "-w", "--overwrite"],
        ".env.encrypted",
        "kept.encrypted",
    );
    assert_eq!(read(dir.path().join("kept.encrypted")), before);
}

#[test]
fn decrypt_refuses_a_symlinked_input() {
    let dir = fixture();
    symlink(".env.encrypted", dir.path().join("alias.encrypted")).unwrap();
    refuses(
        dir.path(),
        &["decrypt", "alias.encrypted"],
        "alias.encrypted",
        ".env.encrypted",
    );
}

#[test]
fn decrypt_refuses_a_symlinked_destination() {
    let dir = fixture();
    std::fs::write(dir.path().join("elsewhere.env"), "KEEP=1\n").unwrap();
    symlink("elsewhere.env", dir.path().join("out.env")).unwrap();
    refuses(
        dir.path(),
        &["decrypt", ".env.encrypted", "-o", "out.env", "--overwrite"],
        "out.env",
        "elsewhere.env",
    );
    assert_eq!(read(dir.path().join("elsewhere.env")), b"KEEP=1\n");

    // `-w` names `.env`; make that a link.
    std::fs::remove_file(dir.path().join(".env")).unwrap();
    symlink("elsewhere.env", dir.path().join(".env")).unwrap();
    refuses(
        dir.path(),
        &["decrypt", ".env.encrypted", "-w", "--overwrite"],
        ".env",
        "elsewhere.env",
    );
    assert_eq!(read(dir.path().join("elsewhere.env")), b"KEEP=1\n");
}

#[test]
fn edit_set_unset_and_run_refuse_a_symlinked_file() {
    let dir = fixture();
    symlink(".env.encrypted", dir.path().join("alias.encrypted")).unwrap();
    let before = read(dir.path().join(".env.encrypted"));
    let (link, target) = ("alias.encrypted", ".env.encrypted");
    refuses(dir.path(), &["edit", link], link, target);
    refuses(
        dir.path(),
        &["set", "NEW", "1", "-f", link, "--type", "dotenv"],
        link,
        target,
    );
    refuses(
        dir.path(),
        &["unset", "FOO", "-f", link, "--type", "dotenv"],
        link,
        target,
    );
    refuses(
        dir.path(),
        &["run", "-f", link, "--type", "dotenv", "--", "true"],
        link,
        target,
    );
    refuses(dir.path(), &["rotate-data-key", link], link, target);
    assert_eq!(read(dir.path().join(".env.encrypted")), before);
}

/// A link that leads through a chain of links names the real file at its end.
#[test]
fn a_chain_of_links_names_the_real_file() {
    let dir = fixture();
    symlink(".env.encrypted", dir.path().join("one.encrypted")).unwrap();
    symlink("one.encrypted", dir.path().join("two.encrypted")).unwrap();
    refuses(
        dir.path(),
        &["decrypt", "two.encrypted"],
        "two.encrypted",
        ".env.encrypted",
    );
}

#[test]
fn a_hard_link_is_a_real_file() {
    let dir = fixture();
    std::fs::hard_link(
        dir.path().join(".env.encrypted"),
        dir.path().join("twin.encrypted"),
    )
    .unwrap();
    let out = sopsy(dir.path())
        .args(["decrypt", "twin.encrypted", "--type", "dotenv"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "FOO=bar\n");
}

/// The per-user keys file lives outside the repository and holds only
/// non-secret hardware handles, and dotfile managers link it: it may be a
/// symlink.
#[test]
fn a_symlinked_keys_file_still_decrypts() {
    let dir = fixture();
    let home = TempDir::new().unwrap();
    std::fs::rename(dir.path().join("key.txt"), home.path().join("keys.txt")).unwrap();
    let linked = home.path().join("linked-keys.txt");
    symlink(home.path().join("keys.txt"), &linked).unwrap();
    let out = sopsy(dir.path())
        .env("SOPSY_KEYS_FILE", &linked)
        .args(["decrypt", ".env.encrypted"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "FOO=bar\n");
}

#[test]
fn a_symlinked_sopsy_yml_is_refused() {
    let dir = fixture();
    std::fs::rename(
        dir.path().join(".sopsy.yml"),
        dir.path().join("shared.sopsy.yml"),
    )
    .unwrap();
    symlink("shared.sopsy.yml", dir.path().join(".sopsy.yml")).unwrap();
    refuses(dir.path(), &["check"], ".sopsy.yml", "shared.sopsy.yml");
    refuses(
        dir.path(),
        &["recipient", "list"],
        ".sopsy.yml",
        "shared.sopsy.yml",
    );
}

#[test]
fn a_symlinked_sops_yaml_is_refused() {
    let dir = fixture();
    std::fs::rename(
        dir.path().join(".sops.yaml"),
        dir.path().join("shared.sops.yaml"),
    )
    .unwrap();
    symlink("shared.sops.yaml", dir.path().join(".sops.yaml")).unwrap();
    let before = read(dir.path().join("shared.sops.yaml"));
    refuses(dir.path(), &["check"], ".sops.yaml", "shared.sops.yaml");
    refuses(
        dir.path(),
        &[
            "recipient",
            "add",
            "--name",
            "extra",
            "--age-public-key",
            "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        ],
        ".sops.yaml",
        "shared.sops.yaml",
    );
    assert_eq!(read(dir.path().join("shared.sops.yaml")), before);
}

/// Discovery meets a tracked symlinked encrypted file: `check` fails it and
/// `rotate-data-key` refuses before rotating anything.
#[test]
fn discovery_refuses_a_tracked_symlinked_encrypted_file() {
    let dir = fixture();
    symlink(".env.encrypted", dir.path().join("alias.env.encrypted")).unwrap();
    git(dir.path(), &["add", "alias.env.encrypted"]);
    let before = read(dir.path().join(".env.encrypted"));

    refuses(
        dir.path(),
        &["check"],
        "alias.env.encrypted",
        ".env.encrypted",
    );
    refuses(
        dir.path(),
        &["rotate-data-key"],
        "alias.env.encrypted",
        ".env.encrypted",
    );
    assert_eq!(read(dir.path().join(".env.encrypted")), before);
}

/// A symlink is refused even when no rule covers its name and git does not
/// list it: an `encrypted_globs` match is enough.
#[test]
fn discovery_refuses_an_untracked_symlink_a_glob_selects() {
    let dir = fixture();
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("victim.encrypted"), "K=ENC[x]\n").unwrap();
    symlink(
        outside.path().join("victim.encrypted"),
        dir.path().join("planted.encrypted"),
    )
    .unwrap();
    let text = fails(dir.path(), &["rotate-data-key"]);
    assert!(
        text.contains("`planted.encrypted` is a symlink to"),
        "{text}"
    );
    assert_eq!(read(outside.path().join("victim.encrypted")), b"K=ENC[x]\n");
}

/// Review of #98: `encrypt` reads `.sops.yaml` to pick the recipients, so a
/// symlinked one is refused before anything is written, to stdout or a file.
#[test]
fn encrypt_refuses_a_symlinked_sops_yaml() {
    let dir = fixture();
    std::fs::rename(
        dir.path().join(".sops.yaml"),
        dir.path().join("shared.sops.yaml"),
    )
    .unwrap();
    symlink("shared.sops.yaml", dir.path().join(".sops.yaml")).unwrap();
    refuses(
        dir.path(),
        &["encrypt", ".env", "-o", "new.encrypted"],
        ".sops.yaml",
        "shared.sops.yaml",
    );
    assert!(!dir.path().join("new.encrypted").exists());
    refuses(
        dir.path(),
        &["encrypt", ".env"],
        ".sops.yaml",
        "shared.sops.yaml",
    );
}

/// Review of #98: `decrypt` over an existing file makes a plaintext backup and
/// may add a rule to `.gitignore`, so a symlinked `.gitignore` is refused
/// before the backup or the write.
#[test]
fn decrypt_over_a_file_refuses_a_symlinked_gitignore() {
    let dir = fixture();
    std::fs::rename(
        dir.path().join(".gitignore"),
        dir.path().join("shared.gitignore"),
    )
    .unwrap();
    symlink("shared.gitignore", dir.path().join(".gitignore")).unwrap();
    let ignore_before = read(dir.path().join("shared.gitignore"));
    std::fs::write(dir.path().join(".env"), "LOCAL=1\n").unwrap();
    refuses(
        dir.path(),
        &["decrypt", ".env.encrypted", "-w", "--overwrite"],
        ".gitignore",
        "shared.gitignore",
    );
    assert_eq!(read(dir.path().join(".env")), b"LOCAL=1\n");
    assert_eq!(read(dir.path().join("shared.gitignore")), ignore_before);
    let backups: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".bak"))
        .collect();
    assert!(backups.is_empty(), "a backup was written: {backups:?}");
}

/// Review of #98: `rotate-data-key` follows the creation rules, so a
/// symlinked `.sops.yaml` is refused, even under `--non-interactive` (`-y`),
/// which accepts a discovery warning.
#[test]
fn rotate_data_key_refuses_a_symlinked_sops_yaml() {
    let dir = fixture();
    std::fs::rename(
        dir.path().join(".sops.yaml"),
        dir.path().join("shared.sops.yaml"),
    )
    .unwrap();
    symlink("shared.sops.yaml", dir.path().join(".sops.yaml")).unwrap();
    let before = read(dir.path().join(".env.encrypted"));
    refuses(
        dir.path(),
        &["rotate-data-key"],
        ".sops.yaml",
        "shared.sops.yaml",
    );
    assert_eq!(read(dir.path().join(".env.encrypted")), before);
}

/// Review of #98: `check` fails what re-keying refuses, so a symlinked
/// directory a glob names fails it too.
#[test]
fn check_fails_a_symlinked_directory_a_glob_names() {
    let dir = fixture();
    std::fs::write(
        dir.path().join(".sopsy.yml"),
        std::fs::read_to_string(dir.path().join(".sopsy.yml"))
            .unwrap()
            .replace(
                "  - \".env.encrypted\"\n",
                "  - \".env.encrypted\"\n  - \"config/*.encrypted\"\n",
            ),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("shared")).unwrap();
    std::fs::copy(
        dir.path().join(".env.encrypted"),
        dir.path().join("shared/app.env.encrypted"),
    )
    .unwrap();
    symlink("shared", dir.path().join("config")).unwrap();
    refuses(dir.path(), &["check"], "config", "shared");
    refuses(dir.path(), &["rotate-data-key"], "config", "shared");
    // Issue #100: a linked directory is named as a directory.
    let text = fails(dir.path(), &["rotate-data-key"]);
    assert!(
        text.contains("replace the link with the directory it points at"),
        "{text}"
    );
    assert!(!text.contains("the file it points at"), "{text}");
}

/// Review of #98: a wildcard directory segment ignores an unrelated
/// symlinked directory that holds nothing the glob selects.
#[test]
fn a_wildcard_ignores_an_unrelated_symlinked_directory() {
    let dir = fixture();
    std::fs::write(
        dir.path().join(".sopsy.yml"),
        std::fs::read_to_string(dir.path().join(".sopsy.yml"))
            .unwrap()
            .replace(
                "  - \".env.encrypted\"\n",
                "  - \".env.encrypted\"\n  - \"*/app.encrypted\"\n",
            ),
    )
    .unwrap();
    let vendor = TempDir::new().unwrap();
    std::fs::write(vendor.path().join("index.js"), "x\n").unwrap();
    symlink(vendor.path(), dir.path().join("node_modules")).unwrap();
    let out = sopsy(dir.path())
        .args(["rotate-data-key"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Review of #98: a dangling link names its missing target without telling
/// the user to use it.
#[test]
fn a_dangling_link_is_not_offered_as_the_file_to_use() {
    let dir = fixture();
    symlink("nowhere.encrypted", dir.path().join("gone.encrypted")).unwrap();
    let text = fails(dir.path(), &["decrypt", "gone.encrypted"]);
    assert!(
        text.contains("`gone.encrypted` is a symlink to `nowhere.encrypted`, which does not exist"),
        "{text}"
    );
    assert!(!text.contains("itself"), "{text}");
}

/// Review of #98: inside the repository the fix is to replace the link, and
/// several links read one per line, never as a generic validation failure.
#[test]
fn repository_links_are_listed_one_per_line() {
    let dir = fixture();
    symlink(".env.encrypted", dir.path().join("one.encrypted")).unwrap();
    symlink(".env.encrypted", dir.path().join("two.encrypted")).unwrap();
    let text = fails(dir.path(), &["rotate-data-key"]);
    for link in ["one.encrypted", "two.encrypted"] {
        assert!(
            text.lines()
                .any(|line| line.contains(&refusal(link, ".env.encrypted"))
                    && line.contains("replace the link")),
            "{text}"
        );
    }
    assert!(!text.contains("validation failed"), "{text}");
    let check = fails(dir.path(), &["check"]);
    assert!(check.contains("replace the link"), "{check}");
}

/// Review of #98: `encrypt -o` reads `.sopsy.yml` to tell whether re-keying
/// will reach the destination, so a symlinked one is refused before the
/// write, never downgraded to a warning.
#[test]
fn encrypt_into_a_repository_with_a_symlinked_sopsy_yml_is_refused() {
    let dir = fixture();
    std::fs::rename(
        dir.path().join(".sopsy.yml"),
        dir.path().join("shared.sopsy.yml"),
    )
    .unwrap();
    symlink("shared.sopsy.yml", dir.path().join(".sopsy.yml")).unwrap();
    refuses(
        dir.path(),
        &["encrypt", ".env", "-o", "new.encrypted"],
        ".sopsy.yml",
        "shared.sopsy.yml",
    );
    assert!(!dir.path().join("new.encrypted").exists());
}

/// Re-review of #98: sops reads `.sops.yaml` (its `stores:` settings) on
/// every run, decrypting included, so every command that runs sops refuses a
/// symlinked one before it runs sops, prompts for a key, or writes anything.
/// The `.sops.yaml` is the one sops would find walking up from the working
/// directory, so a run from a subdirectory is refused too.
#[test]
fn every_sops_command_refuses_a_symlinked_sops_yaml() {
    let dir = fixture();
    std::fs::rename(
        dir.path().join(".sops.yaml"),
        dir.path().join("shared.sops.yaml"),
    )
    .unwrap();
    symlink("shared.sops.yaml", dir.path().join(".sops.yaml")).unwrap();
    std::fs::remove_file(dir.path().join(".env")).unwrap();
    let before = read(dir.path().join(".env.encrypted"));
    let (link, target) = (".sops.yaml", "shared.sops.yaml");
    for args in [
        &["decrypt", ".env.encrypted"][..],
        &["decrypt", ".env.encrypted", "-o", "out.env"][..],
        &["decrypt", ".env.encrypted", "-w"][..],
        &["edit", ".env.encrypted"][..],
        &["set", "NEW", "1", "-f", ".env.encrypted"][..],
        &["unset", "FOO", "-f", ".env.encrypted"][..],
        &["run", "-f", ".env.encrypted", "--", "true"][..],
        &["rotate-data-key", ".env.encrypted"][..],
    ] {
        refuses(dir.path(), args, link, target);
    }
    assert!(!dir.path().join("out.env").exists());
    assert!(!dir.path().join(".env").exists());
    assert_eq!(read(dir.path().join(".env.encrypted")), before);

    let nested = dir.path().join("sub");
    std::fs::create_dir(&nested).unwrap();
    let out = sopsy(&nested)
        .args(["decrypt", "../.env.encrypted"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("is a symlink to"), "{text}");
    assert!(out.stdout.is_empty(), "plaintext was printed");
}

/// Run `sopsy decrypt <file>` in `dir` with the key at `key`, and assert it
/// printed the fixture's plaintext.
fn decrypts(dir: &Path, key: &Path, file: &str) {
    let out = sopsy(dir)
        .env("SOPSY_KEYS_FILE", key)
        .args(["decrypt", file])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "`sopsy decrypt {file}` in {} failed:\n{}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "FOO=bar\n");
}

/// Issue #99: the real-files rule covers the repository. A `.sops.yaml`
/// above it, like the `~/.sops.yaml` a dotfile manager links, is the user's
/// own file and may be a symlink, from the repository or from above it.
#[test]
fn a_symlinked_sops_yaml_above_the_repository_is_allowed() {
    let home = TempDir::new().unwrap();
    let repo = home.path().join("project");
    std::fs::create_dir(&repo).unwrap();
    build_repo(&repo);
    std::fs::rename(
        repo.join(".sops.yaml"),
        home.path().join("dotfiles.sops.yaml"),
    )
    .unwrap();
    symlink("dotfiles.sops.yaml", home.path().join(".sops.yaml")).unwrap();
    let key = repo.join("key.txt");
    decrypts(&repo, &key, ".env.encrypted");
    std::fs::create_dir(repo.join("sub")).unwrap();
    decrypts(&repo.join("sub"), &key, "../.env.encrypted");
    decrypts(home.path(), &key, "project/.env.encrypted");
}

/// Issue #99: with no repository at all, a symlinked `.sops.yaml` is allowed.
#[test]
fn a_symlinked_sops_yaml_outside_any_repository_is_allowed() {
    let dir = fixture();
    std::fs::remove_dir_all(dir.path().join(".git")).unwrap();
    std::fs::rename(
        dir.path().join(".sops.yaml"),
        dir.path().join("shared.sops.yaml"),
    )
    .unwrap();
    symlink("shared.sops.yaml", dir.path().join(".sops.yaml")).unwrap();
    decrypts(dir.path(), &dir.path().join("key.txt"), ".env.encrypted");
}

/// Issue #99: inside the repository a symlinked `.sops.yaml` is refused below
/// the root too, and so is one in the repository you work from when the file
/// you name lives in another.
#[test]
fn a_symlinked_sops_yaml_inside_a_repository_is_still_refused() {
    let dir = fixture();
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    symlink("../.sops.yaml", sub.join(".sops.yaml")).unwrap();
    let out = sopsy(&sub)
        .env("SOPSY_KEYS_FILE", dir.path().join("key.txt"))
        .args(["decrypt", "../.env.encrypted"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("`.sops.yaml` is a symlink to"), "{text}");
    assert!(out.stdout.is_empty(), "plaintext was printed");

    let other = fixture();
    std::fs::rename(
        dir.path().join(".sops.yaml"),
        dir.path().join("shared.sops.yaml"),
    )
    .unwrap();
    symlink("shared.sops.yaml", dir.path().join(".sops.yaml")).unwrap();
    let elsewhere = other.path().join(".env.encrypted");
    refuses(
        dir.path(),
        &["decrypt", &elsewhere.to_string_lossy()],
        ".sops.yaml",
        "shared.sops.yaml",
    );
}

/// Move `dir`'s `.sops.yaml` to `shared.sops.yaml` and link it back.
fn link_sops_yaml(dir: &Path) {
    std::fs::rename(dir.join(".sops.yaml"), dir.join("shared.sops.yaml")).unwrap();
    symlink("shared.sops.yaml", dir.join(".sops.yaml")).unwrap();
}

/// Run `sopsy decrypt <file>` in `dir` with the key at `key`, and assert it
/// refused a symlinked `.sops.yaml` without printing any plaintext.
fn refuses_linked_config(dir: &Path, key: &Path, file: &str) {
    let out = sopsy(dir)
        .env("SOPSY_KEYS_FILE", key)
        .args(["decrypt", file])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains(".sops.yaml` is a symlink to"), "{text}");
    assert!(out.stdout.is_empty(), "plaintext was printed");
}

/// Review of #101: a symlinked `.sops.yaml` committed in an outer repository
/// is refused from a repository cloned inside it, which has none of its own.
#[test]
fn a_linked_sops_yaml_in_an_outer_repository_is_refused_from_a_nested_one() {
    let dir = fixture();
    link_sops_yaml(dir.path());
    let inner = dir.path().join("inner");
    std::fs::create_dir(&inner).unwrap();
    git(&inner, &["init", "-q"]);
    std::fs::copy(
        dir.path().join(".env.encrypted"),
        inner.join("x.env.encrypted"),
    )
    .unwrap();
    let key = dir.path().join("key.txt");
    refuses_linked_config(&inner, &key, "x.env.encrypted");
    refuses_linked_config(dir.path(), &key, "inner/x.env.encrypted");
}

/// Review of #101: the same from a real submodule of that outer repository.
#[test]
fn a_linked_sops_yaml_in_a_superproject_is_refused_from_a_submodule() {
    let dir = fixture();
    link_sops_yaml(dir.path());
    let library = TempDir::new().unwrap();
    git(library.path(), &["init", "-q"]);
    std::fs::copy(
        dir.path().join(".env.encrypted"),
        library.path().join("x.env.encrypted"),
    )
    .unwrap();
    git(library.path(), &["add", "x.env.encrypted"]);
    git(
        library.path(),
        &[
            "-c",
            "user.name=Sopsy Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "library",
        ],
    );
    let source = library.path().to_string_lossy().into_owned();
    git(
        dir.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            &source,
            "vendor/lib",
        ],
    );
    let submodule = dir.path().join("vendor/lib");
    assert!(submodule.join(".git").is_file(), "not a submodule checkout");
    refuses_linked_config(&submodule, &dir.path().join("key.txt"), "x.env.encrypted");
}

/// Review of #101: a repository git cannot read is a repository. A `.git`
/// file pointing nowhere makes git say "not a git repository", and the link
/// beside it is still refused.
#[test]
fn a_linked_sops_yaml_in_a_broken_repository_is_refused() {
    let dir = fixture();
    link_sops_yaml(dir.path());
    std::fs::remove_dir_all(dir.path().join(".git")).unwrap();
    std::fs::write(dir.path().join(".git"), "gitdir: /nonexistent\n").unwrap();
    refuses_linked_config(dir.path(), &dir.path().join("key.txt"), ".env.encrypted");
}

/// Review of #101: when git fails for another reason than "not a git
/// repository", sopsy cannot tell where the link lies, so it refuses it.
#[test]
fn a_linked_sops_yaml_is_refused_when_git_fails() {
    let dir = fixture();
    link_sops_yaml(dir.path());
    let fakes = TempDir::new().unwrap();
    let fake = support::fake_git(
        fakes.path(),
        "fatal: detected dubious ownership in repository at '/elsewhere'",
    );
    let out = sopsy(dir.path())
        .env("SOPSY_GIT_BIN", &fake)
        .args(["decrypt", ".env.encrypted"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains(&refusal(".sops.yaml", "shared.sops.yaml")),
        "{text}"
    );
    assert!(out.stdout.is_empty(), "plaintext was printed");
}
