//! The machine sopsy runs on, as a plain value, so rules that depend on the
//! platform are testable on any other one.

use std::process::Command;
use std::sync::OnceLock;

/// Absolute, so a stripped `PATH` cannot hide the macOS version.
const SW_VERS: &str = "/usr/bin/sw_vers";

/// An operating system, architecture and macOS release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Platform {
    /// As in [`std::env::consts::OS`].
    pub os: &'static str,
    /// As in [`std::env::consts::ARCH`].
    pub arch: &'static str,
    /// The major macOS version; `None` off macOS, or when it cannot be read.
    pub macos_major: Option<u32>,
}

impl Platform {
    /// This machine. The macOS version is read once per process.
    pub fn current() -> Self {
        static CURRENT: OnceLock<Platform> = OnceLock::new();
        *CURRENT.get_or_init(|| Platform {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            macos_major: cfg!(target_os = "macos")
                .then(|| product_version(SW_VERS))
                .flatten()
                .and_then(|version| major_version(&version)),
        })
    }
}

/// What `<sw_vers> -productVersion` prints, or `None` if it cannot be run.
fn product_version(sw_vers: &str) -> Option<String> {
    let output = Command::new(sw_vers).arg("-productVersion").output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The `26` of `26.1`.
fn major_version(version: &str) -> Option<u32> {
    version.trim().split('.').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_platform_is_this_machine() {
        let current = Platform::current();
        assert_eq!(current.os, std::env::consts::OS);
        assert_eq!(current.arch, std::env::consts::ARCH);
        assert_eq!(current.macos_major.is_some(), cfg!(target_os = "macos"));
    }

    #[test]
    fn reads_the_major_version() {
        assert_eq!(major_version("26.1\n"), Some(26));
        assert_eq!(major_version("15"), Some(15));
        assert_eq!(major_version(""), None);
        assert_eq!(major_version("beta"), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_product_version_comes_from_sw_vers() {
        let dir = tempfile::tempdir().unwrap();
        let fake = crate::test_support::write_sh_script(
            dir.path(),
            "sw_vers",
            "[ \"$1\" = -productVersion ] && echo 15.7.1",
        );
        let version = product_version(fake.to_str().unwrap());
        assert_eq!(version.as_deref(), Some("15.7.1\n"));
        assert_eq!(product_version("/nonexistent/sw_vers"), None);
    }
}
