//! Whether this machine should have `op`, the 1Password CLI.
//!
//! Only someone who uses 1Password needs it, and the sign of that is its
//! desktop app: sopsy looks for it in the list of the user's own running
//! processes, once. A missing `op` is reported and installed only while the app
//! runs.

use std::path::PathBuf;

use super::report::{Outdated, report_installed, report_unmet};
use crate::commands::recipient::current_repo_root;
use crate::config::Config;
use crate::hardware::Store;
use crate::hardware::vaults::VaultKind;
use crate::hardware::vaults::one_password;
use crate::tools::{ONE_PASSWORD_STORE, Package, Tool};
use crate::ui::Ui;

/// What `sopsy deps` has to do about `op`.
#[derive(Debug, PartialEq, Eq)]
enum OpState {
    /// Nothing: no `op`, or no use for it here.
    NotNeeded,
    /// Install it.
    Missing,
    /// Leave it alone, for this reason: it is another program of that name.
    Foreign(String),
    /// 1Password's own, here. It may be outdated.
    Installed(PathBuf),
}

/// Look at `op` and the desktop app.
fn check() -> OpState {
    let app_is_running = one_password::is_app_running();
    match one_password::resolved_path() {
        None if app_is_running => OpState::Missing,
        None => OpState::NotNeeded,
        Some(_) if !app_is_running && !is_in_use() => OpState::NotNeeded,
        Some(path) => match one_password::foreign_op() {
            Some(problem) => OpState::Foreign(problem),
            None => OpState::Installed(path),
        },
    }
}

/// The package to install, when `op` is wanted here and not installed.
pub(super) fn missing() -> Option<&'static Package> {
    (check() == OpState::Missing).then(package)
}

/// Print what [`check`] found, adding `op` to `missing` or `outdated`. Returns
/// its package when it is installed, for `--upgrade`.
pub(super) fn report(
    ui: &Ui,
    missing: &mut Vec<&'static Package>,
    outdated: &mut Vec<Outdated>,
) -> Option<&'static Package> {
    match check() {
        OpState::NotNeeded => None,
        OpState::Missing => {
            ui.warn(format!(
                "{} (`op`) is not installed, and the 1Password app is running",
                package().name
            ));
            missing.push(package());
            None
        }
        OpState::Foreign(problem) => {
            ui.warn(format!("{problem}; sopsy leaves it alone"));
            None
        }
        OpState::Installed(path) => {
            report_installed(ui, package().name, &path);
            outdated.extend(report_unmet(
                ui,
                ONE_PASSWORD_STORE,
                &ONE_PASSWORD_STORE.status(),
            ));
            Some(package())
        }
    }
}

fn package() -> &'static Package {
    Tool::OnePasswordCli.package()
}

/// Whether the user keeps a key in 1Password, or the repository records one.
pub(super) fn is_in_use() -> bool {
    VaultKind::OnePassword.holds_a_key()
        || current_repo_root()
            .ok()
            .and_then(|root| Config::load_from_dir(root).ok())
            .is_some_and(|config| {
                config.recipients.iter().any(|member| {
                    member.store.and_then(|store| store.usable()) == Some(Store::ONE_PASSWORD)
                })
            })
}
