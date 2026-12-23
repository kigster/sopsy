//! `deps-manifest.csv`: a record of every tool sopsy installed or upgraded, in
//! sopsy's config directory ([`crate::user_files`]).
//!
//! It is written and never read: users change their tools behind sopsy's back,
//! so only the copy on `PATH` says what is installed. A failure to write it is
//! a warning, since the tool itself is in place.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use super::catalog::Package;
use super::installer::Installer;
use super::tool::{Version, version_of};
use crate::real_home_guard;
use crate::sops::display_version;
use crate::ui::stderr;
use crate::user_files;

/// The file's name in sopsy's config directory.
const FILE_NAME: &str = "deps-manifest.csv";

const HEADER: &[&str] = &[
    "timestamp",
    "action",
    "tool",
    "version",
    "previous_version",
    "installer",
    "package",
    "path",
    "sopsy_version",
];

/// Whether this process added a row.
static HAS_ROWS: AtomicBool = AtomicBool::new(false);

/// Whether this process already warned that it cannot.
static HAS_WARNED: AtomicBool = AtomicBool::new(false);

/// The manifest, when this run of sopsy added a row to it.
pub fn written_path() -> Option<PathBuf> {
    HAS_ROWS
        .load(Ordering::Relaxed)
        .then(|| user_files::path(FILE_NAME))
        .flatten()
}

/// An installation about to run. It remembers which tools have no copy yet, so
/// one the user already had is never recorded as sopsy's.
pub struct PendingInstallation<'a> {
    installer: &'a Installer,
    directory: Option<PathBuf>,
    absent: Vec<&'static Package>,
}

impl<'a> PendingInstallation<'a> {
    /// Look at `packages` before `installer` installs them.
    pub fn new(installer: &'a Installer, packages: &[&'static Package]) -> Self {
        let directory = installer.bin_directory();
        let absent = packages
            .iter()
            .copied()
            .filter(|package| copy_of(package, directory.as_deref()).is_none())
            .collect();
        Self {
            installer,
            directory,
            absent,
        }
    }

    /// Record each tool that has a copy now. Call it after a failure as well:
    /// one `brew install` can install some of its tools before it fails.
    pub fn record(self) {
        for package in self.absent {
            if let Some(copy) = copy_of(package, self.directory.as_deref()) {
                let version = version_of(&copy).ok();
                record("install", self.installer, package, version, None, &copy);
            }
        }
    }
}

/// The copy of `package` in the installer's `directory`, else the one on `PATH`.
/// An older copy may come first on `PATH`, and is not the one just installed.
fn copy_of(package: &Package, directory: Option<&Path>) -> Option<PathBuf> {
    directory
        .map(|directory| directory.join(package.name))
        .filter(|copy| copy.is_file())
        .or_else(|| which::which(package.name).ok())
}

/// Record that `installer` upgraded `package` from version `previous`. A tool
/// that was already the latest has not changed, so it gets no row.
pub fn record_upgrade(installer: &Installer, package: &Package, previous: Option<Version>) {
    let Some(path) = package.path() else {
        return;
    };
    let version = package.version();
    if version.is_some() && version == previous {
        return;
    }
    // sopsy looks age up by its `age-keygen`; name the tool itself.
    let named = path.with_file_name(package.name);
    let path = if named.is_file() { named } else { path };
    record("upgrade", installer, package, version, previous, &path);
}

/// Add one row. Every install and upgrade ends here.
fn record(
    action: &str,
    installer: &Installer,
    package: &Package,
    version: Option<Version>,
    previous: Option<Version>,
    path: &Path,
) {
    let shown = |version: Option<Version>| version.map(display_version).unwrap_or_default();
    let (installer, package_name) = match installer {
        Installer::Homebrew(_) => ("homebrew", package.formula),
        Installer::Cargo(provider) => ("cargo", provider.name.as_str()),
    };
    let row = [
        humantime::format_rfc3339_seconds(SystemTime::now())
            .to_string()
            .into_bytes(),
        action.into(),
        package.name.into(),
        shown(version).into_bytes(),
        shown(previous).into_bytes(),
        installer.into(),
        package_name.into(),
        path.as_os_str().as_encoded_bytes().to_vec(),
        env!("CARGO_PKG_VERSION").into(),
    ];
    match append(&row) {
        Ok(true) => HAS_ROWS.store(true, Ordering::Relaxed),
        Ok(false) => {}
        Err(err) if HAS_WARNED.swap(true, Ordering::Relaxed) => drop(err),
        Err(err) => stderr::warn(format!(
            "{} was changed, but could not be recorded in {FILE_NAME}: {err}",
            package.name
        )),
    }
}

/// Append `row`, and return whether it was written: a debug build leaves the
/// developer's own manifest alone.
fn append(row: &[Vec<u8>]) -> io::Result<bool> {
    let file = user_files::path(FILE_NAME)
        .ok_or_else(|| io::Error::other("sopsy's config directory is not known"))?;
    append_to(&file, row)
}

fn append_to(file: &Path, row: &[Vec<u8>]) -> io::Result<bool> {
    if real_home_guard::refuse_write(file).is_err() {
        return Ok(false);
    }
    let fields: Vec<&[u8]> = row.iter().map(Vec::as_slice).collect();
    user_files::append_row(file, HEADER, &fields)?;
    Ok(true)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;

    #[test]
    #[serial_test::serial]
    fn a_missing_directory_is_an_error() {
        let _env = EnvGuard::new().set("SOPSY_CONFIG_DIR", "relative");
        let error = append(&[]).unwrap_err();
        assert!(error.to_string().contains("not known"), "{error}");
    }

    /// The NUL makes the path impossible to create, should the guard fail.
    #[test]
    fn a_debug_build_skips_the_developers_own_manifest() {
        let own = real_home_guard::developers_config_directory().join("a\0b/deps-manifest.csv");
        assert!(!append_to(&own, &[]).unwrap());
    }
}
