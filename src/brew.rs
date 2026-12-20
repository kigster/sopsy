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

/// The default Homebrew binary name.
pub const BREW_BIN: &str = "brew";

/// Environment variable that overrides the `brew` binary path (for testing).
pub const BREW_BIN_ENV: &str = "SOPSY_BREW_BIN";

/// Resolve the `brew` binary to invoke, honoring [`BREW_BIN_ENV`].
fn brew_bin() -> OsString {
    std::env::var_os(BREW_BIN_ENV).unwrap_or_else(|| OsString::from(BREW_BIN))
}

/// Whether Homebrew is on `PATH` (or at [`BREW_BIN_ENV`]).
pub fn is_available() -> bool {
    which::which(brew_bin()).is_ok()
}

/// Verify Homebrew is available, with an actionable error otherwise.
pub fn ensure_available() -> Result<()> {
    if is_available() {
        return Ok(());
    }
    Err(Error::Validation(
        "Homebrew (`brew`) is required to install dependencies but was not found on PATH. \
         Install it from https://brew.sh and re-run `sopsy deps`."
            .to_string(),
    ))
}

/// Whether Homebrew installed `formula` and `binary` (the copy on `PATH`) is
/// Homebrew's, so `brew upgrade <formula>` would replace it. A copy installed
/// some other way (a downloaded release, a distribution package) is not.
pub fn manages(formula: &str, binary: &Path) -> bool {
    if !is_available() || !lists(formula) {
        return false;
    }
    let Some(prefix) = prefix() else {
        return false;
    };
    let binary = binary
        .canonicalize()
        .unwrap_or_else(|_| binary.to_path_buf());
    let prefix = prefix.canonicalize().unwrap_or(prefix);
    binary.starts_with(prefix)
}

/// Whether `brew list --versions <formula>` reports it installed.
fn lists(formula: &str) -> bool {
    Command::new(brew_bin())
        .args(["list", "--versions", formula])
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|out| out.status.success() && !out.stdout.trim_ascii().is_empty())
}

/// `brew --prefix`: where Homebrew installs (`/opt/homebrew`, say).
fn prefix() -> Option<PathBuf> {
    let output = Command::new(brew_bin())
        .arg("--prefix")
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (output.status.success() && !text.is_empty()).then(|| PathBuf::from(text))
}

/// Run `brew install <tools…>`, streaming Homebrew's output to the terminal.
pub fn install(tools: &[&str]) -> Result<()> {
    let status = Command::new(brew_bin())
        .arg("install")
        .args(tools)
        .status()?;
    finished(
        status,
        &format!("`brew install {}` failed", tools.join(" ")),
    )
}

/// Run `brew upgrade <formula>`. Homebrew's output goes to stderr, so a
/// command whose stdout is data (`sopsy decrypt`) stays clean.
pub fn upgrade(formula: &str) -> Result<()> {
    let status = Command::new(brew_bin())
        .args(["upgrade", formula])
        .stdin(Stdio::null())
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
        assert!(manages("sops", &sops));
        assert!(!manages("sops", &elsewhere), "a sops outside the prefix");

        fake_brew(dir.path(), &prefix, false, 0);
        assert!(!manages("sops", &sops), "not installed with brew");
        clear();
    }

    #[test]
    #[serial_test::serial]
    fn nothing_is_managed_without_brew() {
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::set_var(BREW_BIN_ENV, "/nonexistent/sopsy-test-brew") };
        assert!(!is_available());
        assert!(ensure_available().is_err());
        assert!(!manages("sops", Path::new("/opt/homebrew/bin/sops")));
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
