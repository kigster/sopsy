//! `deps-manifest.csv`: a record of every tool sopsy installed or upgraded, in
//! sopsy's config directory ([`crate::user_files`]).
//!
//! It is written and never read: users change their tools behind sopsy's back,
//! so only the copy on `PATH` says what is installed. A failure to write it is
//! a warning, since the tool itself is in place.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use super::catalog::Package;
use super::installer::Installer;
use super::tool::{Version, version_of};
use crate::brew;
use crate::error::Result;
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

/// Run `command`, with which `installer` installs `packages`, and record them.
pub fn record_install(
    installer: &Installer,
    packages: &[&Package],
    command: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let directory = installer.bin_directory();
    let tools = packages
        .iter()
        .map(|package| Watched {
            installer,
            package,
            place: Place::Installed(directory.as_deref()),
        })
        .collect();
    record_changes(tools, command)
}

/// Run `command`, with which `installer` upgrades `package`, and record it.
pub fn record_upgrade(
    installer: &Installer,
    package: &Package,
    command: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let tools = package.path().map(|path| Watched {
        installer,
        package,
        place: Place::OnPath(path),
    });
    record_changes(tools.into_iter().collect(), command)
}

/// Run `command`, and add a row for each of `tools` that changed between just
/// before and just after it. Every install and upgrade goes through here.
///
/// The result of `command` is returned but proves nothing: Homebrew can upgrade
/// a tool and then fail to link it, or succeed because the user upgraded the
/// tool in another terminal.
fn record_changes(tools: Vec<Watched>, command: impl FnOnce() -> Result<()>) -> Result<()> {
    let before: Vec<Option<Copy>> = tools.iter().map(Watched::copy).collect();
    let result = command();
    for (tool, before) in tools.iter().zip(before) {
        let after = tool.copy();
        if let Some(action) = change(before.as_ref(), after.as_ref()) {
            record(action, tool, before.as_ref(), after.as_ref());
        }
    }
    result
}

/// What happened to a tool: `install` when it had no copy before, `upgrade` when
/// its copy changed, and `None` when nothing shows that it did. An unreadable
/// version shows nothing, so then only the file counts.
fn change(before: Option<&Copy>, after: Option<&Copy>) -> Option<&'static str> {
    let after = after?;
    let Some(before) = before else {
        return Some("install");
    };
    let versions_differ = matches!(
        (before.version, after.version),
        (Some(before), Some(after)) if before != after
    );
    (versions_differ || before.file != after.file).then_some("upgrade")
}

/// A tool a command may change.
struct Watched<'a> {
    installer: &'a Installer,
    package: &'a Package,
    place: Place<'a>,
}

/// Where to look for a tool's copy.
enum Place<'a> {
    /// In the installer's directory, else on `PATH`. An older copy may come
    /// first on `PATH`, and is not the one the command installs.
    Installed(Option<&'a Path>),
    /// Where the copy on `PATH` was before the command.
    OnPath(PathBuf),
}

/// One copy of a tool, as it is now.
#[derive(Debug, Clone, PartialEq)]
struct Copy {
    path: PathBuf,
    version: Option<Version>,
    file: FileState,
}

/// Enough to tell whether an executable was replaced: Homebrew keeps each version
/// at a path of its own, and Cargo writes a new file.
#[derive(Debug, Clone, PartialEq)]
struct FileState {
    resolved: PathBuf,
    length: u64,
    modified: Option<SystemTime>,
}

impl Watched<'_> {
    fn copy(&self) -> Option<Copy> {
        let executable = self.package.executable;
        let path = match &self.place {
            Place::Installed(directory) => directory
                .map(|directory| directory.join(executable))
                .filter(|path| path.is_file())
                .or_else(|| self.package.on_path())
                .or_else(|| self.unlinked_copy(executable.as_ref())),
            Place::OnPath(path) => Some(path.clone())
                .filter(|path| path.is_file())
                .or_else(|| self.unlinked_copy(path.file_name()?)),
        }?;
        let metadata = path.metadata().ok()?;
        Some(Copy {
            version: version_of(&path).ok(),
            file: FileState {
                resolved: path.canonicalize().ok()?,
                length: metadata.len(),
                modified: metadata.modified().ok(),
            },
            path,
        })
    }

    /// Homebrew's `executable` when it is in no `bin` directory, as after a
    /// failed link.
    fn unlinked_copy(&self, executable: &OsStr) -> Option<PathBuf> {
        match self.installer {
            Installer::Homebrew(_) => brew::formula_prefix(self.package.formula)
                .ok()
                .map(|prefix| prefix.join("bin").join(executable))
                .filter(|path| path.is_file()),
            Installer::Cargo(_) => None,
        }
    }
}

/// Add the row for one change.
fn record(action: &str, tool: &Watched, before: Option<&Copy>, after: Option<&Copy>) {
    let version_of = |copy: Option<&Copy>| {
        copy.and_then(|copy| copy.version)
            .map(display_version)
            .unwrap_or_default()
    };
    let package = tool.package;
    // sopsy looks age up by its `age-keygen`; name the tool itself.
    let found = after.map_or(Path::new(""), |copy| &copy.path);
    let named = found.with_file_name(package.name);
    let path = if named.is_file() { &named } else { found };
    let (installer, package_name) = match tool.installer {
        Installer::Homebrew(_) => ("homebrew", package.formula),
        Installer::Cargo(provider) => ("cargo", provider.name.as_str()),
    };
    let row = [
        humantime::format_rfc3339_seconds(SystemTime::now())
            .to_string()
            .into_bytes(),
        action.into(),
        package.name.into(),
        version_of(after).into_bytes(),
        version_of(before).into_bytes(),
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
    fn a_row_needs_proof_that_the_tool_changed() {
        const OLD: Option<Version> = Some((5, 9, 2));
        const NEW: Option<Version> = Some((6, 0, 0));
        let copy = |version, keg: &str| Copy {
            path: "/opt/homebrew/bin/ykman".into(),
            version,
            file: FileState {
                resolved: keg.into(),
                length: 1,
                modified: None,
            },
        };
        let cases = [
            ("installed", None, Some(copy(NEW, "a")), Some("install")),
            (
                "installed, no version",
                None,
                Some(copy(None, "a")),
                Some("install"),
            ),
            ("nothing arrived", None, None, None),
            ("gone", Some(copy(OLD, "a")), None, None),
            (
                "new version",
                Some(copy(OLD, "a")),
                Some(copy(NEW, "b")),
                Some("upgrade"),
            ),
            (
                "new version, same file",
                Some(copy(OLD, "a")),
                Some(copy(NEW, "a")),
                Some("upgrade"),
            ),
            (
                "already the latest",
                Some(copy(NEW, "a")),
                Some(copy(NEW, "a")),
                None,
            ),
            (
                "rebuilt",
                Some(copy(NEW, "a")),
                Some(copy(NEW, "b")),
                Some("upgrade"),
            ),
            (
                "unreadable, unchanged",
                Some(copy(None, "a")),
                Some(copy(None, "a")),
                None,
            ),
            (
                "unreadable, replaced",
                Some(copy(None, "a")),
                Some(copy(None, "b")),
                Some("upgrade"),
            ),
            (
                "unreadable once",
                Some(copy(OLD, "a")),
                Some(copy(None, "a")),
                None,
            ),
        ];
        for (name, before, after, expected) in cases {
            assert_eq!(change(before.as_ref(), after.as_ref()), expected, "{name}");
        }
    }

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
