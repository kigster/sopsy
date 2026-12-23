//! How a tool was installed, and so how to upgrade it.

use std::path::{Path, PathBuf};

use super::catalog::Package;
use crate::cargo::Crate;
use crate::error::Result;
use crate::{brew, cargo};

/// The package manager for one tool, and what it calls the tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installer {
    /// Homebrew, with this formula.
    Homebrew(String),
    /// `cargo install`, with this crates.io crate.
    Cargo(Crate),
}

impl Installer {
    /// Who installed the copy of `package` at `path`: Homebrew when it is in the
    /// formula's prefix, Cargo when it is in Cargo's `bin` from a crates.io
    /// crate. `None` when sopsy cannot tell (a distribution package, a
    /// downloaded release).
    pub fn of(package: &Package, path: &Path) -> Result<Option<Self>> {
        let homebrew = brew::manages(package.formula, path);
        if matches!(homebrew, Ok(true)) {
            return Ok(Some(Self::Homebrew(package.formula.to_string())));
        }
        // A broken Homebrew does not matter when the copy is Cargo's.
        if let Some(provider) = cargo::crate_providing(path)? {
            return Ok(Some(Self::Cargo(provider)));
        }
        homebrew.map(|_| None)
    }

    /// The exact command that installs the tool.
    pub fn install_command(&self) -> String {
        match self {
            Self::Homebrew(formula) => format!("brew install {formula}"),
            Self::Cargo(provider) => format!("cargo install --locked {}", provider.name),
        }
    }

    /// The exact command that upgrades it.
    pub fn upgrade_command(&self) -> String {
        match self {
            Self::Homebrew(formula) => format!("brew upgrade {formula}"),
            // `cargo install` replaces an older copy.
            Self::Cargo(_) => self.install_command(),
        }
    }

    /// What the user should know before agreeing to it.
    pub fn caveat(&self) -> Option<&'static str> {
        match self {
            Self::Homebrew(_) => None,
            Self::Cargo(_) => Some("Cargo compiles it from source, which can take minutes."),
        }
    }

    /// The installed version, when it is a pre-release from crates.io. Cargo
    /// picks stable versions only, so upgrading could fail or go backwards.
    pub fn pre_release(&self) -> Option<&str> {
        match self {
            Self::Homebrew(_) => None,
            Self::Cargo(provider) => provider.pre_release(),
        }
    }

    /// Run [`Self::upgrade_command`]; its output goes to stderr.
    pub fn upgrade(&self) -> Result<()> {
        match self {
            Self::Homebrew(formula) => brew::upgrade(formula),
            Self::Cargo(provider) => cargo::install(&provider.name),
        }
    }

    /// The directory it puts executables in.
    pub fn bin_directory(&self) -> Option<PathBuf> {
        match self {
            Self::Homebrew(_) => brew::bin_directory(),
            Self::Cargo(_) => cargo::bin_directory(),
        }
    }
}
