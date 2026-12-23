//! Cargo, which sopsy upgrades a tool with when `cargo install` put the copy
//! on `PATH` there. The counterpart of [`crate::brew`].
//!
//! The `cargo` binary can be overridden via the `SOPSY_CARGO_BIN` environment
//! variable (defaulting to `cargo`), so tests inject a fake and never build
//! anything.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};

/// The default Cargo binary name.
pub const CARGO_BIN: &str = "cargo";

/// Environment variable that overrides the `cargo` binary path (for testing).
pub const CARGO_BIN_ENV: &str = "SOPSY_CARGO_BIN";

/// Resolve the `cargo` binary to invoke, honoring [`CARGO_BIN_ENV`].
fn cargo_bin() -> OsString {
    crate::installer_guard::installer_binary(CARGO_BIN_ENV, CARGO_BIN)
}

/// Whether Cargo is on `PATH` (or at [`CARGO_BIN_ENV`]).
pub fn is_available() -> bool {
    which::which(cargo_bin()).is_ok()
}

/// A crates.io crate, installed or to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crate {
    /// Its name on crates.io.
    pub name: String,
    /// The installed version, as Cargo lists it; `None` before it is installed.
    installed: Option<String>,
}

impl Crate {
    /// The crate `name`, not installed yet.
    pub fn named(name: &str) -> Self {
        Self {
            name: name.to_string(),
            installed: None,
        }
    }

    /// The installed version when it is a pre-release (`6.0.0-beta.0`).
    pub fn pre_release(&self) -> Option<&str> {
        // Build metadata comes after a `+` and may contain a hyphen.
        self.installed
            .as_deref()
            .filter(|version| version.split('+').next().is_some_and(|v| v.contains('-')))
    }
}

/// The directory `cargo install` puts executables in.
pub fn bin_directory() -> Option<PathBuf> {
    install_root().map(|root| root.join("bin"))
}

/// Where `cargo install` puts its `bin` directory: `CARGO_INSTALL_ROOT`, else
/// `CARGO_HOME`, else `~/.cargo`.
fn install_root() -> Option<PathBuf> {
    install_root_below(crate::keystore::home_dir())
}

/// [`install_root`] for the user whose home directory is `home`.
fn install_root_below(home: Option<PathBuf>) -> Option<PathBuf> {
    ["CARGO_INSTALL_ROOT", "CARGO_HOME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.map(|home| home.join(".cargo")))
}

/// The crates.io crate whose `cargo install` put `binary` (the copy on `PATH`)
/// in Cargo's `bin` directory, so `cargo install <crate>` would replace it.
///
/// The crate and the binary can differ in name, so the answer comes from
/// `cargo install --list`. `Ok(None)` when there is no Cargo, the binary is
/// elsewhere, no crate lists it, or the crate was built from a local path or a
/// git repository, which a crates.io build must not replace.
pub fn crate_providing(binary: &Path) -> Result<Option<Crate>> {
    Ok(listed_with(binary)?
        .filter(|listed| listed.source.is_none())
        .map(|listed| listed.package))
}

/// The local path or git repository Cargo built `binary` from; `None` when it
/// came from crates.io, or Cargo did not install it.
pub fn other_source_of(binary: &Path) -> Result<Option<String>> {
    Ok(listed_with(binary)?.and_then(|listed| listed.source))
}

/// What `cargo install --list` says about the crate that put `binary` in
/// Cargo's `bin`.
fn listed_with(binary: &Path) -> Result<Option<Listed>> {
    let Some(bin_dir) = bin_directory().and_then(|bin| bin.canonicalize().ok()) else {
        return Ok(None);
    };
    let Ok(binary) = binary.canonicalize() else {
        return Ok(None);
    };
    if binary.parent() != Some(bin_dir.as_path()) || !is_available() {
        return Ok(None);
    }
    let Some(name) = binary.file_name().map(|name| name.to_string_lossy()) else {
        return Ok(None);
    };
    let output = command().args(["install", "--list"]).output()?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: CARGO_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: format!(
                "`cargo install --list` failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    let listing = String::from_utf8_lossy(&output.stdout);
    Ok(crate_with(&listing, &name))
}

/// Run `cargo install --locked <crate_name>`, which builds the newest release
/// and replaces the installed one. Cargo's output goes to stderr, so a command
/// whose stdout is data (`sopsy decrypt`) stays clean.
pub fn install(crate_name: &str) -> Result<()> {
    let status = command()
        .args(["install", "--locked", crate_name])
        .stdin(Stdio::null())
        .stdout(std::io::stderr())
        .status()?;
    if status.success() {
        return Ok(());
    }
    Err(Error::ProcessFailed {
        tool: CARGO_BIN.to_string(),
        code: status.code().unwrap_or(-1),
        message: format!("`cargo install --locked {crate_name}` failed"),
    })
}

/// A `cargo` command that runs in Cargo's own directory, not the user's
/// repository: a `rust-toolchain.toml` there would pick the compiler.
fn command() -> Command {
    let mut command = Command::new(cargo_bin());
    if let Some(root) = install_root().filter(|root| root.is_absolute() && root.is_dir()) {
        command.current_dir(root);
    }
    command
}

/// The crate that lists `binary` in `cargo install --list` output:
///
/// ```text
/// ykman-cli v0.9.0:
///     ykman
/// my-tool v0.1.0 (/home/me/my-tool):
///     my-tool
/// ```
///
/// A crate with a source in parentheses did not come from crates.io.
fn crate_with(listing: &str, binary: &str) -> Option<Listed> {
    let mut current = None;
    for line in listing.lines() {
        if line.starts_with(char::is_whitespace) {
            if line.trim() == binary {
                return current;
            }
        } else {
            current = listed_crate(line);
        }
    }
    None
}

/// A crate in `cargo install --list`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    package: Crate,
    /// Where it was built from, when that is not crates.io.
    source: Option<String>,
}

/// The crate of a `ykman-cli v0.9.0:` or `my-tool v0.1.0 (/home/me/my-tool):`
/// line.
fn listed_crate(line: &str) -> Option<Listed> {
    let (name, rest) = line.trim_end_matches(':').split_once(' ')?;
    let (version, source) = match rest.split_once(" (") {
        Some((version, source)) => (version, Some(source.trim_end_matches(')').to_string())),
        None => (rest, None),
    };
    Some(Listed {
        package: Crate {
            name: name.to_string(),
            installed: Some(version.trim_start_matches('v').to_string()),
        },
        source,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::{EnvGuard, write_sh_script};

    const LISTING: &str = "\
age-plugin-yubikey v0.5.1:
    age-plugin-yubikey
my-tool v0.1.0 (/home/me/my-tool):
    my-tool
ykman-cli v0.9.0:
    helper
    ykman
";

    /// A Cargo home holding `binary`, and a fake `cargo` printing [`LISTING`].
    struct FakeCargo {
        home: tempfile::TempDir,
        _env: EnvGuard,
    }

    impl FakeCargo {
        fn new(list_exit: i32, install_exit: i32) -> Self {
            let home = tempfile::tempdir().unwrap();
            std::fs::create_dir(home.path().join("bin")).unwrap();
            for name in ["age-plugin-yubikey", "my-tool", "ykman", "unlisted"] {
                std::fs::write(home.path().join("bin").join(name), "").unwrap();
            }
            let script = write_sh_script(
                home.path(),
                "fake-cargo",
                &format!(
                    "echo \"$PWD: $*\" >> '{log}'\n\
                     if [ \"$2\" = --list ]; then\ncat <<'EOF'\n{LISTING}EOF\n\
                     echo 'cargo broke' >&2; exit {list_exit}\nfi\nexit {install_exit}\n",
                    log = home.path().join("cargo.log").display(),
                ),
            );
            let env = EnvGuard::new()
                .set(CARGO_BIN_ENV, &script)
                .set("CARGO_HOME", home.path())
                .remove("CARGO_INSTALL_ROOT");
            Self { home, _env: env }
        }

        fn bin(&self, name: &str) -> PathBuf {
            self.home.path().join("bin").join(name)
        }

        fn log(&self) -> String {
            std::fs::read_to_string(self.home.path().join("cargo.log")).unwrap_or_default()
        }
    }

    #[test]
    #[serial_test::serial]
    fn the_crate_is_looked_up_from_the_binary() {
        let cargo = FakeCargo::new(0, 0);
        let provider = |name| {
            crate_providing(&cargo.bin(name))
                .unwrap()
                .map(|provider| provider.name)
        };
        assert_eq!(
            provider("age-plugin-yubikey").as_deref(),
            Some("age-plugin-yubikey")
        );
        assert_eq!(provider("ykman").as_deref(), Some("ykman-cli"));
        assert_eq!(provider("unlisted"), None);
        assert_eq!(provider("my-tool"), None, "built from a local path");
        assert_eq!(provider("no-such-file"), None);
    }

    #[test]
    fn a_pre_release_is_told_by_its_version() {
        let installed = |version: &str| {
            listed_crate(&format!("ykman-cli v{version}:"))
                .unwrap()
                .package
        };
        assert_eq!(
            installed("6.0.0-beta.0").pre_release(),
            Some("6.0.0-beta.0")
        );
        for stable in ["6.0.0", "6.0.0+build-7"] {
            assert_eq!(installed(stable).pre_release(), None, "{stable}");
        }
        assert_eq!(Crate::named("ykman-cli").pre_release(), None);
    }

    #[test]
    #[serial_test::serial]
    fn a_binary_outside_cargos_bin_is_not_its_own() {
        let cargo = FakeCargo::new(0, 0);
        let elsewhere = cargo.home.path().join("ykman");
        std::fs::write(&elsewhere, "").unwrap();
        assert_eq!(crate_providing(&elsewhere).unwrap(), None);
        assert_eq!(cargo.log(), "", "cargo need not run");
    }

    #[test]
    #[serial_test::serial]
    fn the_install_root_wins_over_cargo_home() {
        let cargo = FakeCargo::new(0, 0);
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir(other.path().join("bin")).unwrap();
        std::fs::write(other.path().join("bin/ykman"), "").unwrap();
        let _root = EnvGuard::new().set("CARGO_INSTALL_ROOT", other.path());
        assert_eq!(crate_providing(&cargo.bin("ykman")).unwrap(), None);
        assert_eq!(
            crate_providing(&other.path().join("bin/ykman"))
                .unwrap()
                .map(|provider| provider.name)
                .as_deref(),
            Some("ykman-cli")
        );
    }

    #[test]
    #[serial_test::serial]
    fn without_a_root_variable_the_home_directory_decides() {
        let _env = EnvGuard::new()
            .remove("CARGO_HOME")
            .remove("CARGO_INSTALL_ROOT");
        assert_eq!(
            install_root_below(Some("/home/someone".into())),
            Some(PathBuf::from("/home/someone/.cargo"))
        );
    }

    #[test]
    #[serial_test::serial]
    fn no_cargo_provides_nothing_and_a_broken_one_is_an_error() {
        let cargo = FakeCargo::new(7, 0);
        let err = crate_providing(&cargo.bin("ykman")).unwrap_err();
        assert!(err.to_string().contains("cargo broke"), "{err}");
        let _missing = EnvGuard::new().set(CARGO_BIN_ENV, "/nonexistent/sopsy-test-cargo");
        assert!(!is_available());
        assert_eq!(crate_providing(&cargo.bin("ykman")).unwrap(), None);
    }

    #[test]
    #[serial_test::serial]
    fn install_builds_the_locked_crate_in_cargos_directory() {
        let cargo = FakeCargo::new(0, 0);
        install("ykman-cli").unwrap();
        let home = cargo.home.path().canonicalize().unwrap();
        assert_eq!(
            cargo.log().trim(),
            format!("{}: install --locked ykman-cli", home.display())
        );
        let failing = FakeCargo::new(0, 101);
        let err = install("ykman-cli").unwrap_err();
        assert!(
            err.to_string()
                .contains("`cargo install --locked ykman-cli` failed"),
            "{err}"
        );
        drop(failing);
    }
}
