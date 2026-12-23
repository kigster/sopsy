//! How a tool was installed, and so how to upgrade it.

use std::path::Path;

use super::tool::Tool;
use crate::error::Result;
use crate::{brew, cargo};

/// The package manager that owns the copy of a tool on `PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installer {
    /// The copy is in the formula's Homebrew prefix.
    Homebrew,
    /// `cargo install` built the copy from this crates.io crate.
    Cargo(String),
}

impl Installer {
    /// Who installed `tool`'s copy at `path`; `None` when sopsy cannot tell (a
    /// distribution package, a downloaded release).
    pub fn of(tool: Tool, path: &Path) -> Result<Option<Self>> {
        let homebrew = brew::manages(tool.name(), path);
        if matches!(homebrew, Ok(true)) {
            return Ok(Some(Self::Homebrew));
        }
        // A broken Homebrew does not matter when the copy is Cargo's.
        if let Some(crate_name) = cargo::crate_providing(path)? {
            return Ok(Some(Self::Cargo(crate_name)));
        }
        homebrew.map(|_| None)
    }

    /// The exact command that upgrades `tool`.
    pub fn upgrade_command(&self, tool: Tool) -> String {
        match self {
            Self::Homebrew => format!("brew upgrade {}", tool.name()),
            Self::Cargo(crate_name) => format!("cargo install --locked {crate_name}"),
        }
    }

    /// What the user should know before agreeing to it.
    pub fn caveat(&self) -> Option<&'static str> {
        match self {
            Self::Homebrew => None,
            Self::Cargo(_) => Some("Cargo compiles it from source, which can take minutes."),
        }
    }

    /// Run [`Self::upgrade_command`]; its output goes to stderr.
    pub fn upgrade(&self, tool: Tool) -> Result<()> {
        match self {
            Self::Homebrew => brew::upgrade(tool.name()),
            Self::Cargo(crate_name) => cargo::install(crate_name),
        }
    }
}
