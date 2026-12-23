//! The external tools whose version sopsy checks.

use std::path::{Path, PathBuf};

use super::catalog::Package;
use crate::error::Result;
use crate::hardware::vaults::one_password;
use crate::hardware::yubikey;
use crate::{age, sops};

/// A tool's version: major, minor, patch.
pub type Version = (u32, u32, u32);

/// An external tool sopsy needs at some minimum version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// SOPS itself.
    Sops,
    /// age. sopsy runs its `age-keygen`, so that is the copy checked.
    Age,
    /// `age-plugin-yubikey`.
    YubikeyPlugin,
    /// `op`, the 1Password CLI.
    OnePasswordCli,
}

impl Tool {
    /// Every checked tool.
    pub const ALL: [Tool; 4] = [
        Tool::Sops,
        Tool::Age,
        Tool::YubikeyPlugin,
        Tool::OnePasswordCli,
    ];

    /// The tool's name, as in `sopsy deps` and the catalog. Its binary may be
    /// called something else (`op`).
    pub fn name(self) -> &'static str {
        match self {
            Tool::Sops => sops::SOPS_BIN,
            Tool::Age => "age",
            Tool::YubikeyPlugin => yubikey::PLUGIN_BIN,
            Tool::OnePasswordCli => one_password::PACKAGE,
        }
    }

    /// The tool called `name` in `sopsy deps`, when its version is checked.
    pub fn named(name: &str) -> Option<Self> {
        Tool::ALL.into_iter().find(|tool| tool.name() == name)
    }

    /// The copy sopsy runs, resolved on `PATH`; `None` when not installed.
    pub fn path(self) -> Option<PathBuf> {
        match self {
            Tool::Sops => sops::resolved_path(),
            Tool::Age => age::resolved_path(),
            Tool::YubikeyPlugin => yubikey::resolved_path(),
            Tool::OnePasswordCli => one_password::resolved_path(),
        }
    }

    /// The version that copy reports.
    pub fn version(self) -> Result<Version> {
        match self {
            Tool::Sops => sops::version(),
            Tool::Age => age::version(),
            Tool::YubikeyPlugin => yubikey::version(),
            Tool::OnePasswordCli => one_password::version(),
        }
    }

    /// Its entry in the catalog of tools sopsy installs.
    pub fn package(self) -> &'static Package {
        Package::named(self.name()).expect("the catalog lists every checked tool")
    }
}

/// The version of the copy of the tool `name` at `path`.
pub fn version_at(name: &str, path: &Path) -> Result<Version> {
    match Tool::named(name) {
        Some(tool) => tool.version(),
        None => version_of(path),
    }
}

/// The version `<binary> --version` prints, for a tool sopsy sets no minimum
/// for.
pub fn version_of(binary: &Path) -> Result<Version> {
    crate::tool_version::version_of(&binary.to_string_lossy(), binary.as_os_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalog_lists_every_checked_tool() {
        for tool in Tool::ALL {
            assert_eq!(tool.package().name, tool.name());
        }
    }
}
