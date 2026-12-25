//! The doctor's report on projects nobody could open without this machine: the
//! current one, then every other one sopsy has seen here.
//!
//! People paste this report. The current project is "this project", and the
//! others are only counted, unless `--all` asks for their paths. Everything
//! that comes from a project is printed through [`printable`].

mod others;
mod project_report;

use crate::access::ThisMachine;
use crate::config::CONFIG_FILE_NAME;
use crate::projects;
use crate::ui::{Ui, printable};

/// How to get another way in.
const FIX: &str = "run `sopsy recipient break-glass`, or add a YubiKey: `sopsy recipient \
                   keygen --store yubikey`, then `sopsy recipient add`";

/// Report on the current project and the others, which are named only when
/// `lists_others`.
pub(super) fn check(ui: &Ui, lists_others: bool) {
    let current = std::env::current_dir()
        .ok()
        .and_then(|directory| crate::git::repo_root(&directory).ok())
        .filter(|root| root.join(CONFIG_FILE_NAME).symlink_metadata().is_ok());
    let others = projects::others();
    if current.is_none() && others.as_ref().is_ok_and(Vec::is_empty) {
        return;
    }
    ui.header("If this machine were lost");
    let machine = ThisMachine::current();
    for doubt in &machine.doubts {
        ui.warn(printable(doubt));
    }
    if let Some(root) = current {
        project_report::inspect(ui, &machine, &root, "this project");
    }
    match others {
        Ok(others) if others.is_empty() => {}
        Ok(others) => others::check(ui, &machine, &others, lists_others),
        Err(err) => ui.warn(format!("cannot read the list of your projects: {err}")),
    }
}

/// What sopsy does not check about a key in a password manager, and says after a
/// ✓ that rests on one.
const WHILE_THE_ITEM_IS_THERE: &str = "as long as the item is still in 1Password";

/// `1 file`, or `3 files`.
fn files(count: usize) -> String {
    super::keys_file::counted(count, "file")
}
