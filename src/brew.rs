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

/// Whether Homebrew installed `formula` and `binary` (the copy on `PATH`) is
/// Homebrew's, so `brew upgrade <formula>` would replace it. A copy installed
/// some other way (a downloaded release, a distribution package) is not, even
/// one in Homebrew's `bin` directory (`/usr/local/bin` on Intel Macs): the
/// binary must resolve into the formula's own prefix (its `Cellar` keg).
///
/// No Homebrew, or a formula it does not list, is `Ok(false)`; a `brew` that
/// cannot run or cannot name the formula's prefix is an error.
pub fn manages(formula: &str, binary: &Path) -> Result<bool> {
    if !is_available() || !lists(formula)? {
        return Ok(false);
    }
    let prefix = formula_prefix(formula)?;
    let binary = binary
        .canonicalize()
        .unwrap_or_else(|_| binary.to_path_buf());
    let prefix = prefix.canonicalize().unwrap_or(prefix);
    Ok(binary.starts_with(prefix))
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

    /// Point [`BREW_BIN_ENV`] at a fake `brew` whose prefix is `prefix`, which
    /// lists `sops` when `lists_sops`, and logs its arguments to `brew.log`.
    fn fake_brew(dir: &Path, prefix: &Path, lists_sops: bool, upgrade_exit: i32) {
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
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::set_var(BREW_BIN_ENV, script) };
    }

    fn clear() {
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::remove_var(BREW_BIN_ENV) };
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

        fake_brew(dir.path(), &prefix, true, 0);
        assert!(manages("sops", &sops).unwrap());
        assert!(
            !manages("sops", &elsewhere).unwrap(),
            "a sops outside the prefix"
        );
        let log = std::fs::read_to_string(dir.path().join("brew.log")).unwrap();
        assert!(log.contains("--prefix sops"), "the formula's prefix: {log}");

        fake_brew(dir.path(), &prefix, false, 0);
        assert!(!manages("sops", &sops).unwrap(), "not installed with brew");
        clear();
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
            // SAFETY: serialized via `#[serial]`.
            unsafe { std::env::set_var(BREW_BIN_ENV, script) };
            assert_eq!(bin_directory(), Some(expected), "{body}");
        }
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::set_var(BREW_BIN_ENV, "/nonexistent/sopsy-test-brew") };
        assert_eq!(bin_directory(), None);
        clear();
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
            // SAFETY: serialized via `#[serial]`.
            unsafe { std::env::set_var(BREW_BIN_ENV, script) };
            assert_eq!(installed_version("age").unwrap(), expected, "{listing}");
        }
        clear();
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
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::set_var(BREW_BIN_ENV, script) };
        let err = manages("sops", Path::new("/opt/homebrew/bin/sops")).unwrap_err();
        assert!(err.to_string().contains("brew broke"), "{err}");
        clear();
    }

    #[test]
    #[serial_test::serial]
    fn nothing_is_managed_without_brew() {
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::set_var(BREW_BIN_ENV, "/nonexistent/sopsy-test-brew") };
        assert!(!is_available());
        assert!(!manages("sops", Path::new("/opt/homebrew/bin/sops")).unwrap());
        clear();
    }

    #[test]
    #[serial_test::serial]
    fn upgrade_runs_brew_upgrade_and_reports_failure() {
        let dir = assert_fs::TempDir::new().unwrap();
        fake_brew(dir.path(), dir.path(), true, 0);
        upgrade("sops").unwrap();
        let log = std::fs::read_to_string(dir.path().join("brew.log")).unwrap();
        assert!(log.contains("upgrade sops"), "{log}");

        fake_brew(dir.path(), dir.path(), true, 3);
        assert!(matches!(
            upgrade("sops"),
            Err(Error::ProcessFailed { code: 3, .. })
        ));
        clear();
    }
}
