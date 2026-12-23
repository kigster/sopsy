//! A copy of a tool on `PATH` that hides a newer one from Homebrew.
//!
//! `~/.cargo/bin` often comes before Homebrew's `bin`, so an old `cargo
//! install` can win over a current formula without anyone noticing.

use std::path::{Component, Path, PathBuf};

use super::catalog::Package;
use super::tool::Version;
use crate::brew;
use crate::error::Result;
use crate::sops::display_version;

/// An old copy on `PATH`, and the newer Homebrew one it hides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenCopy {
    name: String,
    on_path: (PathBuf, Version),
    homebrew: (PathBuf, Version),
}

/// Look for a Homebrew copy of `package` newer than the one at `path`,
/// which is at `version`. `None` without Homebrew. A copy that is Homebrew's
/// own is recognized by its path, without running `brew`.
pub fn newer_homebrew_copy(
    package: &Package,
    path: &Path,
    version: Version,
) -> Result<Option<HiddenCopy>> {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if is_homebrews(&resolved, package.formula) || !brew::is_available() {
        return Ok(None);
    }
    let Some(newer) =
        brew::installed_version(package.formula)?.filter(|installed| *installed > version)
    else {
        return Ok(None);
    };
    let prefix = brew::formula_prefix(package.formula)?;
    let real_prefix = prefix.canonicalize().unwrap_or_else(|_| prefix.clone());
    let Some(executable) = path
        .file_name()
        .filter(|_| !resolved.starts_with(real_prefix))
    else {
        return Ok(None);
    };
    Ok(Some(HiddenCopy {
        name: package.name.to_string(),
        on_path: (path.to_path_buf(), version),
        homebrew: (prefix.join("bin").join(executable), newer),
    }))
}

/// Whether `path` is inside `Cellar/<package>` or `Caskroom/<package>`, where
/// Homebrew keeps a formula or a cask.
fn is_homebrews(path: &Path, package: &str) -> bool {
    let components: Vec<Component> = path.components().collect();
    components.windows(2).any(|pair| {
        ["Cellar", "Caskroom"]
            .iter()
            .any(|kept| pair[0].as_os_str() == *kept)
            && pair[1].as_os_str() == package
    })
}

impl HiddenCopy {
    /// The warning, naming both paths.
    pub fn message(&self) -> String {
        let (path, version) = &self.on_path;
        let (homebrew_path, homebrew_version) = &self.homebrew;
        format!(
            "{} {} at {} comes first on PATH and hides Homebrew's newer {} at {}; upgrade the \
             first copy, or remove it to use Homebrew's",
            self.name,
            display_version(*version),
            path.display(),
            display_version(*homebrew_version),
            homebrew_path.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cellar_path_is_homebrews_own() {
        let keg = Path::new("/opt/homebrew/Cellar/age/1.4.0/bin/age");
        assert!(is_homebrews(keg, "age"));
        assert!(!is_homebrews(keg, "sops"));
        assert!(!is_homebrews(Path::new("/home/me/.cargo/bin/age"), "age"));
        let cask = Path::new("/opt/homebrew/Caskroom/1password-cli/2.44.0/op");
        assert!(is_homebrews(cask, "1password-cli"));
    }
}
