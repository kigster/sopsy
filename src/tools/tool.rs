//! The external tools whose version sopsy checks.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::catalog::Package;
use crate::error::{Error, Result};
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
}

impl Tool {
    /// Every checked tool.
    pub const ALL: [Tool; 3] = [Tool::Sops, Tool::Age, Tool::YubikeyPlugin];

    /// The tool's name, as in `sopsy deps` and the catalog.
    pub fn name(self) -> &'static str {
        match self {
            Tool::Sops => sops::SOPS_BIN,
            Tool::Age => "age",
            Tool::YubikeyPlugin => yubikey::PLUGIN_BIN,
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
        }
    }

    /// The version that copy reports.
    pub fn version(self) -> Result<Version> {
        match self {
            Tool::Sops => sops::version(),
            Tool::Age => age::version(),
            Tool::YubikeyPlugin => yubikey::version(),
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
    let output = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .output()?;
    parse_output(&binary.to_string_lossy(), &output)
}

/// The version in a finished `--version` run of `tool`.
pub fn parse_output(tool: &str, output: &std::process::Output) -> Result<Version> {
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: tool.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    crate::tool_version::parse_version(&text).ok_or_else(|| {
        Error::Validation(format!(
            "could not read the {tool} version from `{}`",
            text.lines().next().unwrap_or("").trim()
        ))
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn the_catalog_lists_every_checked_tool() {
        for tool in Tool::ALL {
            assert_eq!(tool.package().name, tool.name());
        }
    }

    #[test]
    fn a_version_is_read_or_the_reason_is_given() {
        let dir = tempfile::tempdir().unwrap();
        let read = |body: &str| {
            version_of(&crate::test_support::write_sh_script(
                dir.path(),
                "tool",
                body,
            ))
        };
        assert_eq!(read("echo 'tool v1.2.3'").unwrap(), (1, 2, 3));
        let failed = read("echo broken >&2; exit 3").unwrap_err();
        assert!(
            matches!(&failed, Error::ProcessFailed { code: 3, message, .. } if message == "broken")
        );
        let garbled = read("echo nothing useful").unwrap_err();
        assert!(
            garbled.to_string().contains("`nothing useful`"),
            "{garbled}"
        );
    }
}
