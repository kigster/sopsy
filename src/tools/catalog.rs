//! The external tools sopsy installs, and where each package manager has them.
//!
//! To add a tool, add its entry to [`PACKAGES`].

use std::path::PathBuf;

use super::tool::{Tool, Version, version_at};
use crate::hardware::enclave;
use crate::hardware::vaults::one_password;
use crate::platform::Platform;

/// One tool and its packages.
#[derive(Debug, Clone, Copy)]
pub struct Package {
    /// The tool's name in `sopsy deps`.
    pub name: &'static str,
    /// Its executable on `PATH`.
    pub executable: &'static str,
    /// Its Homebrew formula or cask.
    pub formula: &'static str,
    /// The crates.io crate `cargo install` builds a missing copy from; `None`
    /// when Homebrew is the only choice.
    pub crate_name: Option<&'static str>,
    /// Where to download a release by hand.
    pub releases: &'static str,
    /// Whether sopsy always installs it on this platform.
    installs_on: fn(&Platform) -> bool,
}

/// Every tool, in the order sopsy checks and installs them. age comes before
/// the YubiKey plugin, whose newer keys need age's helpers.
const PACKAGES: [Package; 6] = [
    Package {
        name: "sops",
        executable: "sops",
        formula: "sops",
        crate_name: None,
        releases: "https://github.com/getsops/sops/releases",
        installs_on: |_| true,
    },
    Package {
        name: "age",
        executable: "age",
        formula: "age",
        crate_name: None,
        releases: "https://github.com/FiloSottile/age/releases",
        installs_on: |_| true,
    },
    // Linux has no Secure Enclave, but `sops` needs the plugin there to encrypt
    // to a teammate's Enclave key.
    Package {
        name: "age-plugin-se",
        executable: "age-plugin-se",
        formula: "age-plugin-se",
        crate_name: None,
        releases: "https://github.com/remko/age-plugin-se/releases",
        installs_on: enclave::homebrew_has_plugin,
    },
    Package {
        name: "age-plugin-yubikey",
        executable: "age-plugin-yubikey",
        formula: "age-plugin-yubikey",
        crate_name: Some("age-plugin-yubikey"),
        releases: "https://github.com/str4d/age-plugin-yubikey/releases",
        installs_on: |_| true,
    },
    // `ykman` is a Rust program too, but its crate, `ykman-cli`, has only
    // pre-releases on crates.io, while Homebrew has a stable version. Set
    // `crate_name` to `Some("ykman-cli")` once a stable crate is out.
    Package {
        name: "ykman",
        executable: "ykman",
        formula: "ykman",
        crate_name: None,
        releases: "https://github.com/Yubico/yubikey-manager/releases",
        installs_on: |_| true,
    },
    // Nobody needs it by default: `deps` asks for it while the 1Password
    // app runs. Homebrew has it as a cask.
    Package {
        name: one_password::PACKAGE,
        executable: one_password::EXECUTABLE,
        formula: one_password::PACKAGE,
        crate_name: None,
        releases: "https://www.1password.dev/cli/get-started/",
        installs_on: |_| false,
    },
];

impl Package {
    /// The tools sopsy always installs on `platform`.
    pub(crate) fn all_for(platform: &Platform) -> Vec<&'static Package> {
        PACKAGES
            .iter()
            .filter(|package| (package.installs_on)(platform))
            .collect()
    }

    /// Where the copy that sopsy or sops runs is.
    pub fn path(&self) -> Option<PathBuf> {
        match Tool::named(self.name) {
            Some(tool) => tool.path(),
            None => crate::hardware_guard::find_on_path(self.executable),
        }
    }

    /// Where its executable is on `PATH`. For age that is `age` itself, while
    /// [`Self::path`] is its `age-keygen`. Only `op` is never looked up there by
    /// a debug build (see [`crate::installer_guard`]).
    pub(super) fn on_path(&self) -> Option<PathBuf> {
        match Tool::named(self.name) {
            Some(Tool::OnePasswordCli) => self.path(),
            _ => crate::hardware_guard::find_on_path(self.executable),
        }
    }

    /// The version of that copy; `None` when it tells none.
    pub fn version(&self) -> Option<Version> {
        version_at(self.name, &self.path()?).ok()
    }

    /// The tool called `name`.
    pub fn named(name: &str) -> Option<&'static Package> {
        PACKAGES.iter().find(|package| package.name == name)
    }
}
