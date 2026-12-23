//! Which package manager installs a missing tool.
//!
//! The one whose `bin` directory comes first on `PATH`, so the copy just
//! installed is the one that runs. Homebrew has every tool, Cargo only those
//! with a crate in the [catalog](super::catalog).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::catalog::Package;
use super::installer::Installer;
use crate::{brew, cargo};

/// The package managers on this machine, as far as installing goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installers {
    has_homebrew: bool,
    has_cargo: bool,
    cargo_comes_first: bool,
}

impl Installers {
    /// This machine's. `brew` runs (`brew --prefix`) only when Cargo is there
    /// too, since there is nothing to compare otherwise.
    pub fn detect() -> Self {
        let has_homebrew = brew::is_available();
        let has_cargo = cargo::is_available();
        let search_path = std::env::var_os("PATH").unwrap_or_default();
        Self {
            has_homebrew,
            has_cargo,
            cargo_comes_first: has_homebrew
                && has_cargo
                && comes_first(
                    &search_path,
                    cargo::bin_directory().as_deref(),
                    brew::bin_directory().as_deref(),
                ),
        }
    }

    /// How to install `package`; `None` when nothing here can.
    pub fn choose(&self, package: &Package) -> Option<Installer> {
        let homebrew = self
            .has_homebrew
            .then(|| Installer::Homebrew(package.formula.to_string()));
        let cargo = package
            .crate_name
            .filter(|_| self.has_cargo)
            .map(|name| Installer::Cargo(cargo::Crate::named(name)));
        if self.cargo_comes_first {
            cargo.or(homebrew)
        } else {
            homebrew.or(cargo)
        }
    }
}

/// Whether `first` is on `search_path` ahead of `second`, or without it.
/// Directories are compared resolved, so a symlinked entry counts; an empty or
/// relative entry never does.
fn comes_first(search_path: &OsStr, first: Option<&Path>, second: Option<&Path>) -> bool {
    let entries: Vec<PathBuf> = std::env::split_paths(search_path)
        .filter(|entry| entry.is_absolute())
        .map(|entry| resolved(&entry))
        .collect();
    let position = |directory: Option<&Path>| {
        let directory = resolved(directory?);
        entries.iter().position(|entry| *entry == directory)
    };
    match (position(first), position(second)) {
        (Some(first), Some(second)) => first < second,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// `directory` without symlinks; as it is when it does not exist yet, like
/// `~/.cargo/bin` before the first `cargo install`.
pub(super) fn resolved(directory: &Path) -> PathBuf {
    directory
        .canonicalize()
        .unwrap_or_else(|_| directory.components().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARGO: &str = "/home/ada/.cargo/bin";

    fn cargo_first(search_path: &str, homebrew: &str) -> bool {
        comes_first(
            OsStr::new(search_path),
            Some(Path::new(CARGO)),
            Some(Path::new(homebrew)),
        )
    }

    #[test]
    fn the_first_directory_on_path_wins_under_every_homebrew_prefix() {
        for homebrew in [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/home/linuxbrew/.linuxbrew/bin",
        ] {
            assert!(cargo_first(&format!("{CARGO}:{homebrew}:/bin"), homebrew));
            assert!(!cargo_first(&format!("{homebrew}:{CARGO}:/bin"), homebrew));
            // Duplicates: the first occurrence is the one that counts.
            assert!(!cargo_first(
                &format!("{homebrew}:{CARGO}:{homebrew}"),
                homebrew
            ));
            assert!(cargo_first(
                &format!("::{CARGO}/:{homebrew}:{CARGO}:"),
                homebrew
            ));
            // One of them, or neither.
            assert!(cargo_first(&format!("/bin:{CARGO}"), homebrew));
            assert!(!cargo_first(&format!("/bin:{homebrew}"), homebrew));
            assert!(!cargo_first("/bin", homebrew));
            assert!(!cargo_first("", homebrew));
        }
        assert!(!comes_first(OsStr::new(CARGO), None, None));
    }

    #[cfg(unix)]
    #[test]
    fn directories_are_compared_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("link"));
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let search_path = format!("{}:/opt/homebrew/bin", link.display());
        assert!(comes_first(
            OsStr::new(&search_path),
            Some(&real),
            Some(Path::new("/opt/homebrew/bin"))
        ));
    }

    #[test]
    fn each_tool_gets_an_installer_that_has_it() {
        let choose = |has_homebrew, has_cargo, cargo_comes_first, name| {
            Installers {
                has_homebrew,
                has_cargo,
                cargo_comes_first,
            }
            .choose(Package::named(name).unwrap())
            .map(|installer| installer.install_command())
        };
        let cargo_plugin = Some("cargo install --locked age-plugin-yubikey".to_string());
        let brew = |name: &str| Some(format!("brew install {name}"));
        assert_eq!(choose(true, true, true, "age-plugin-yubikey"), cargo_plugin);
        assert_eq!(
            choose(true, true, false, "age-plugin-yubikey"),
            brew("age-plugin-yubikey")
        );
        assert_eq!(
            choose(false, true, false, "age-plugin-yubikey"),
            cargo_plugin
        );
        for name in ["sops", "age", "age-plugin-se", "ykman"] {
            assert_eq!(choose(true, true, true, name), brew(name), "{name}");
            assert_eq!(choose(false, true, true, name), None, "{name}");
        }
        assert_eq!(choose(false, false, false, "age-plugin-yubikey"), None);
    }
}
