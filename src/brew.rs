//! Homebrew, the package manager sopsy installs and upgrades its tools with
//! (on macOS and Linux alike).
//!
//! The `brew` binary can be overridden via the `SOPSY_BREW_BIN` environment
//! variable (defaulting to `brew`), so tests inject a fake and never run a
//! real Homebrew.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::tool_version::parse_version;

/// The default Homebrew binary name.
pub const BREW_BIN: &str = "brew";

/// Environment variable that overrides the `brew` binary path (for testing).
pub const BREW_BIN_ENV: &str = "SOPSY_BREW_BIN";

/// Homebrew's own setting that turns off its "Do you want to proceed?" question.
const NO_ASK_ENV: &str = "HOMEBREW_NO_ASK";

/// Resolve the `brew` binary to invoke, honoring [`BREW_BIN_ENV`].
fn brew_bin() -> OsString {
    crate::installer_guard::installer_binary(BREW_BIN_ENV, BREW_BIN)
}

/// Whether Homebrew is on `PATH` (or at [`BREW_BIN_ENV`]).
pub fn is_available() -> bool {
    which::which(brew_bin()).is_ok()
}

/// Whether Homebrew installed `package` and `binary` (the copy on `PATH`) is
/// Homebrew's, so `brew upgrade <package>` would replace it. A copy installed
/// some other way (a downloaded release, a distribution package) is not, even
/// one in Homebrew's `bin` directory (`/usr/local/bin` on Intel Macs): the
/// binary must resolve into the package's own directory, which is a formula's
/// prefix (its `Cellar` keg) or a cask's `Caskroom`.
///
/// No Homebrew, or a package it does not know, is `Ok(false)`; a `brew` that
/// cannot run or cannot name a listed formula's prefix is an error.
pub fn manages(package: &str, binary: &Path) -> Result<bool> {
    if !is_available() {
        return Ok(false);
    }
    // `brew list --versions` and `brew --prefix` know formulas only.
    let directory = if lists(package)? {
        Some(formula_prefix(package)?)
    } else {
        caskroom(package)?
    };
    let binary = binary
        .canonicalize()
        .unwrap_or_else(|_| binary.to_path_buf());
    Ok(directory
        .is_some_and(|directory| binary.starts_with(directory.canonicalize().unwrap_or(directory))))
}

/// `brew --caskroom <package>`: where Homebrew keeps the cask
/// (`/opt/homebrew/Caskroom/1password-cli`), whether or not it is installed.
/// `None` when there is no such cask.
fn caskroom(package: &str) -> Result<Option<PathBuf>> {
    let output = Command::new(brew_bin())
        .args(["--caskroom", package])
        .stderr(Stdio::null())
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok((output.status.success() && !text.is_empty()).then(|| PathBuf::from(text)))
}

/// Whether `brew list --versions <formula>` reports it installed. Homebrew
/// exits non-zero for a formula it did not install.
fn lists(formula: &str) -> Result<bool> {
    Ok(!listed_versions(formula)?.is_empty())
}

/// The newest version of `formula` Homebrew has installed; `None` when it has
/// none, or lists no version sopsy can read.
pub fn installed_version(formula: &str) -> Result<Option<(u32, u32, u32)>> {
    Ok(listed_versions(formula)?
        .split_whitespace()
        .skip(1)
        .filter_map(parse_version)
        .max())
}

/// The `sops 3.11.0 3.12.0` line of `brew list --versions <formula>`, empty for
/// a formula Homebrew did not install.
fn listed_versions(formula: &str) -> Result<String> {
    let output = Command::new(brew_bin())
        .args(["list", "--versions", formula])
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Ok(String::new());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// `brew --prefix <formula>`: where Homebrew keeps it
/// (`/opt/homebrew/opt/sops`, a link into the `Cellar`).
pub fn formula_prefix(formula: &str) -> Result<PathBuf> {
    let output = Command::new(brew_bin())
        .args(["--prefix", formula])
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() && !text.is_empty() {
        return Ok(PathBuf::from(text));
    }
    Err(Error::ProcessFailed {
        tool: BREW_BIN.to_string(),
        code: output.status.code().unwrap_or(-1),
        message: format!(
            "`brew --prefix {formula}` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    })
}

/// Where Homebrew links executables: `/opt/homebrew/bin`, `/usr/local/bin` or
/// `/home/linuxbrew/.linuxbrew/bin`. Asks `brew --prefix`, and falls back to
/// the directory `brew` is in.
pub fn bin_directory() -> Option<PathBuf> {
    let printed = Command::new(brew_bin())
        .arg("--prefix")
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|prefix| !prefix.is_empty());
    match printed {
        Some(prefix) => Some(PathBuf::from(prefix).join("bin")),
        None => Some(which::which(brew_bin()).ok()?.parent()?.to_path_buf()),
    }
}

/// A `brew` command the user already agreed to, so Homebrew must not ask
/// again: it has no terminal to read an answer from, and is told not to.
fn without_questions() -> Command {
    let mut command = Command::new(brew_bin());
    command.stdin(Stdio::null()).env(NO_ASK_ENV, "1");
    command
}

/// Run `brew install <tools…>`, streaming Homebrew's output to the terminal.
pub fn install(tools: &[&str]) -> Result<()> {
    let status = without_questions().arg("install").args(tools).status()?;
    finished(
        status,
        &format!("`brew install {}` failed", tools.join(" ")),
    )
}

/// Run `brew upgrade <formula>`. Homebrew's output goes to stderr, so a
/// command whose stdout is data (`sopsy decrypt`) stays clean.
pub fn upgrade(formula: &str) -> Result<()> {
    let status = without_questions()
        .args(["upgrade", formula])
        .stdout(std::io::stderr())
        .status()?;
    finished(status, &format!("`brew upgrade {formula}` failed"))
}

fn finished(status: std::process::ExitStatus, message: &str) -> Result<()> {
    if status.success() {
        return Ok(());
    }
    Err(Error::ProcessFailed {
        tool: BREW_BIN.to_string(),
        code: status.code().unwrap_or(-1),
        message: message.to_string(),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;

    /// Point [`BREW_BIN_ENV`] at a fake `brew` whose prefix is `prefix`, which
    /// lists `sops` when `lists_sops`, and logs its arguments to `brew.log`.
    fn fake_brew(dir: &Path, prefix: &Path, lists_sops: bool, upgrade_exit: i32) -> EnvGuard {
        let script = crate::test_support::write_sh_script(
            dir,
            "brew",
            &format!(
                "echo \"$*\" >> '{log}'\n\
                 case \"$1\" in\n\
                 --prefix) echo '{prefix}';;\n\
                 list) {list};;\n\
                 upgrade) echo 'upgrading on stdout'; exit {upgrade_exit};;\n\
                 esac\n",
                log = dir.join("brew.log").display(),
                prefix = prefix.display(),
                list = if lists_sops {
                    "echo 'sops 3.11.0'"
                } else {
                    "exit 1"
                },
            ),
        );
        EnvGuard::new().set(BREW_BIN_ENV, script)
    }

    #[test]
    #[serial_test::serial]
    fn manages_a_listed_formula_under_its_prefix() {
        let dir = assert_fs::TempDir::new().unwrap();
        let prefix = dir.path().join("homebrew");
        std::fs::create_dir_all(prefix.join("bin")).unwrap();
        let sops = prefix.join("bin/sops");
        std::fs::write(&sops, "").unwrap();
        let elsewhere = dir.path().join("sops");
        std::fs::write(&elsewhere, "").unwrap();

        let _env = fake_brew(dir.path(), &prefix, true, 0);
        assert!(manages("sops", &sops).unwrap());
        assert!(
            !manages("sops", &elsewhere).unwrap(),
            "a sops outside the prefix"
        );
        let log = std::fs::read_to_string(dir.path().join("brew.log")).unwrap();
        assert!(log.contains("--prefix sops"), "the formula's prefix: {log}");

        let _env = fake_brew(dir.path(), &prefix, false, 0);
        assert!(!manages("sops", &sops).unwrap(), "not installed with brew");
    }

    /// A cask is not in `brew list --versions` and has no `brew --prefix`.
    #[test]
    #[serial_test::serial]
    fn manages_a_cask_whose_binary_is_in_its_caskroom() {
        let dir = assert_fs::TempDir::new().unwrap();
        let caskroom = dir.path().join("Caskroom/1password-cli");
        std::fs::create_dir_all(caskroom.join("2.44.0")).unwrap();
        std::fs::create_dir_all(dir.path().join("bin")).unwrap();
        let real = caskroom.join("2.44.0/op");
        std::fs::write(&real, "").unwrap();
        let on_path = dir.path().join("bin/op");
        std::os::unix::fs::symlink(&real, &on_path).unwrap();
        let by_hand = dir.path().join("op");
        std::fs::write(&by_hand, "").unwrap();
        let script = crate::test_support::write_sh_script(
            dir.path(),
            "brew",
            &format!(
                "[ \"$*\" = '--caskroom 1password-cli' ] && echo '{}' && exit 0\nexit 1\n",
                caskroom.display()
            ),
        );
        let _env = EnvGuard::new().set(BREW_BIN_ENV, script);
        assert!(manages("1password-cli", &on_path).unwrap());
        // Homebrew names a cask's directory even when it installed none.
        assert!(!manages("1password-cli", &by_hand).unwrap());
        assert!(!manages("unknown", &on_path).unwrap());
    }

    #[test]
    #[serial_test::serial]
    fn the_bin_directory_comes_from_the_prefix_or_from_brew_itself() {
        let dir = assert_fs::TempDir::new().unwrap();
        for (body, expected) in [
            ("echo /opt/homebrew", PathBuf::from("/opt/homebrew/bin")),
            ("exit 1", dir.path().to_path_buf()),
        ] {
            let script = crate::test_support::write_sh_script(dir.path(), "brew", body);
            let _env = EnvGuard::new().set(BREW_BIN_ENV, script);
            assert_eq!(bin_directory(), Some(expected), "{body}");
        }
        let _env = EnvGuard::new().set(BREW_BIN_ENV, "/nonexistent/sopsy-test-brew");
        assert_eq!(bin_directory(), None);
    }

    #[test]
    #[serial_test::serial]
    fn the_newest_installed_version_is_reported() {
        let dir = assert_fs::TempDir::new().unwrap();
        for (listing, expected) in [
            ("echo 'age 1.4.0_1 1.3.2'", Some((1, 4, 0))),
            ("echo 'age HEAD-abcdef'", None),
            ("exit 1", None),
        ] {
            let script = crate::test_support::write_sh_script(dir.path(), "brew", listing);
            let _env = EnvGuard::new().set(BREW_BIN_ENV, script);
            assert_eq!(installed_version("age").unwrap(), expected, "{listing}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn a_brew_that_cannot_name_the_prefix_is_an_error() {
        let dir = assert_fs::TempDir::new().unwrap();
        let script = crate::test_support::write_sh_script(
            dir.path(),
            "brew",
            "case \"$1\" in\n list) echo 'sops 3.11.0';;\n --prefix) echo 'brew broke' >&2; exit 1;;\n esac\n",
        );
        let _env = EnvGuard::new().set(BREW_BIN_ENV, script);
        let err = manages("sops", Path::new("/opt/homebrew/bin/sops")).unwrap_err();
        assert!(err.to_string().contains("brew broke"), "{err}");
    }

    #[test]
    #[serial_test::serial]
    fn nothing_is_managed_without_brew() {
        let _env = EnvGuard::new().set(BREW_BIN_ENV, "/nonexistent/sopsy-test-brew");
        assert!(!is_available());
        assert!(!manages("sops", Path::new("/opt/homebrew/bin/sops")).unwrap());
    }

    #[test]
    #[serial_test::serial]
    fn upgrade_runs_brew_upgrade_and_reports_failure() {
        let dir = assert_fs::TempDir::new().unwrap();
        let _env = fake_brew(dir.path(), dir.path(), true, 0);
        upgrade("sops").unwrap();
        let log = std::fs::read_to_string(dir.path().join("brew.log")).unwrap();
        assert!(log.contains("upgrade sops"), "{log}");

        let _env = fake_brew(dir.path(), dir.path(), true, 3);
        assert!(matches!(
            upgrade("sops"),
            Err(Error::ProcessFailed { code: 3, .. })
        ));
    }
}
