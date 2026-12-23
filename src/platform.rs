//! The machine sopsy runs on, as a plain value, so rules that depend on the
//! platform are testable on any other one.

use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use crate::time_limit;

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

/// Absolute, for the same reason as [`SW_VERS`].
const SYSCTL: &str = "/usr/sbin/sysctl";
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";

/// How long either may take to answer. Both take a second at most.
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// Whether this Mac has Apple Silicon, asked of the hardware: an Intel build of
/// sopsy also runs there, under Rosetta. Read once per process.
pub(crate) fn is_apple_silicon() -> bool {
    static ANSWER: OnceLock<bool> = OnceLock::new();
    *ANSWER.get_or_init(|| is_one(&printed_by(SYSCTL, &["-n", "hw.optional.arm64"])))
}

/// Whether this Mac has a Secure Enclave, asked of the hardware; `None` when it
/// does not say. Read once per process.
pub(crate) fn mac_has_secure_enclave() -> Option<bool> {
    static ANSWER: OnceLock<Option<bool>> = OnceLock::new();
    *ANSWER.get_or_init(|| {
        if is_apple_silicon() {
            return Some(true);
        }
        has_a_t2_chip(&printed_by(SYSTEM_PROFILER, &["SPiBridgeDataType"]))
    })
}

/// Whether this Mac is a virtual machine, whose Secure Enclave may be missing
/// or unusable. Read once per process.
pub(crate) fn is_virtual_mac() -> bool {
    static ANSWER: OnceLock<bool> = OnceLock::new();
    *ANSWER.get_or_init(|| {
        cfg!(target_os = "macos") && is_one(&printed_by(SYSCTL, &["-n", "kern.hv_vmm_present"]))
    })
}

/// The standard output of `tool`, empty when it cannot be run or does not end.
fn printed_by(tool: &str, args: &[&str]) -> String {
    let limit = time_limit::unless_a_test_shortens(ANSWER_LIMIT);
    time_limit::output(Command::new(tool).args(args), limit)
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default()
}

/// Reads a yes from `sysctl -n`. An Intel Mac does not know `hw.optional.arm64`,
/// which is 1 on Apple Silicon, under Rosetta too.
fn is_one(sysctl: &str) -> bool {
    sysctl.trim() == "1"
}

/// Reads the "Controller" section of System Information. An empty one says
/// nothing about the chip.
fn has_a_t2_chip(profile: &str) -> Option<bool> {
    (!profile.trim().is_empty()).then(|| profile.contains("Apple T2 Security Chip"))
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
    fn a_t2_chip_or_apple_silicon_means_an_enclave() {
        let controller = |name| format!("Controller:\n\n      Model Name: {name}\n");
        assert_eq!(
            has_a_t2_chip(&controller("Apple T2 Security Chip")),
            Some(true)
        );
        assert_eq!(
            has_a_t2_chip(&controller("Apple T1 Security Chip")),
            Some(false)
        );
        assert_eq!(has_a_t2_chip("\n"), None);
        assert!(is_one("1\n"));
        assert!(!is_one("0\n") && !is_one(""));
        assert_eq!(printed_by("/nonexistent/sysctl", &[]), "");
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            assert_eq!(mac_has_secure_enclave(), Some(true));
        }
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

    /// `system_profiler` can stick, and nothing else would end it.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_tool_that_never_ends_says_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let stuck = crate::test_support::write_sh_script(
            dir.path(),
            "system_profiler",
            "echo partial\nexec sleep 30",
        );
        let _env = crate::test_support::EnvGuard::new().set("SOPSY_TOOL_ANSWER_SECONDS", "1");
        let started = std::time::Instant::now();
        assert_eq!(printed_by(stuck.to_str().unwrap(), &[]), "");
        assert!(started.elapsed() < Duration::from_secs(20));
    }
}
