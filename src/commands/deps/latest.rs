//! `sopsy deps --upgrade`: every installed tool to its latest release.

use super::report::{path_of, version_at};
use crate::error::{Error, Result};
use crate::sops::display_version;
use crate::tools::{Installer, Package, Version};
use crate::ui::Ui;

/// How to upgrade the copy of `package` on `PATH`; `None`, after saying why,
/// when sopsy leaves it alone.
fn installer_for(ui: &Ui, package: &Package) -> Result<Option<Installer>> {
    let Some(path) = path_of(package) else {
        return Ok(None);
    };
    let Some(installer) = Installer::of(package, &path)? else {
        ui.warn(format!(
            "skipped {} at {}: neither Homebrew nor Cargo installed it; get a new one from {}",
            package.name,
            path.display(),
            package.releases
        ));
        return Ok(None);
    };
    if let Some(version) = installer.pre_release() {
        ui.info(format!(
            "left {} alone: {version} is a pre-release, which Cargo does not upgrade",
            package.name
        ));
        return Ok(None);
    }
    Ok(Some(installer))
}

/// Print the commands [`upgrade`] would run.
pub(super) fn preview(ui: &Ui, installed: &[&Package]) -> Result<()> {
    for package in installed {
        if let Some(installer) = installer_for(ui, package)? {
            ui.info(format!(
                "dry run — would run: {}",
                installer.upgrade_command()
            ));
        }
    }
    Ok(())
}

/// Upgrade each tool the way its copy on `PATH` was installed. One failure does
/// not stop the others; all are returned.
pub(super) fn upgrade(ui: &Ui, installed: &[&Package]) -> Vec<Error> {
    installed
        .iter()
        .filter_map(|package| {
            upgrade_one(ui, package)
                .err()
                .map(|err| Error::Validation(format!("could not upgrade {}: {err}", package.name)))
        })
        .collect()
}

fn upgrade_one(ui: &Ui, package: &Package) -> Result<()> {
    let version = || path_of(package).and_then(|path| version_at(package.name, &path));
    let Some(installer) = installer_for(ui, package)? else {
        return Ok(());
    };
    let before = version();
    ui.info(format!("running: {}", installer.upgrade_command()));
    if let Some(caveat) = installer.caveat() {
        ui.info(caveat);
    }
    installer.upgrade()?;
    ui.success(outcome(package.name, before, version()));
    Ok(())
}

/// `age 1.3.2 → 1.4.0`, or that it was already the latest.
fn outcome(name: &str, before: Option<Version>, after: Option<Version>) -> String {
    let shown = |version: Option<Version>| {
        version.map_or_else(|| "unknown version".to_string(), display_version)
    };
    match (before, after) {
        (Some(before), Some(after)) if before == after => {
            format!("{name} {} is already the latest", display_version(after))
        }
        _ => format!("upgraded {name}: {} → {}", shown(before), shown(after)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_outcome_names_both_versions() {
        let (old, new) = (Some((1, 3, 2)), Some((1, 4, 0)));
        assert_eq!(outcome("age", old, new), "upgraded age: 1.3.2 → 1.4.0");
        assert_eq!(outcome("age", new, new), "age 1.4.0 is already the latest");
        assert_eq!(
            outcome("age", None, new),
            "upgraded age: unknown version → 1.4.0"
        );
        assert_eq!(
            outcome("age", None, None),
            "upgraded age: unknown version → unknown version"
        );
    }
}
