//! Everything about one project.

use std::path::{Path, PathBuf};

use super::{FIX, WHILE_THE_ITEM_IS_THERE, files};
use crate::access::{EncryptedFile, Project, ThisMachine, Usage, WaysIn};
use crate::ui::{Ui, printable};

/// Look at the project at `root` and report on it as `name`. Its path is not
/// printed otherwise.
pub(super) fn inspect(ui: &Ui, machine: &ThisMachine, root: &Path, name: &str) {
    match Project::inspect(root) {
        Ok(project) => report(ui, machine, &project, name),
        Err(err) => {
            let folder = format!("{}/", root.display());
            let problem = err.to_string().replace(&folder, "");
            ui.warn(format!("{name}: cannot be checked: {}", printable(problem)));
        }
    }
}

fn report(ui: &Ui, machine: &ThisMachine, project: &Project, name: &str) {
    match project.ways_in(machine) {
        None => ui.info(format!("{name}: no encrypted files yet")),
        Some(WaysIn::Elsewhere) => {
            let condition = if project.relies_on_an_account(machine) {
                format!(", {WHILE_THE_ITEM_IS_THERE}")
            } else {
                String::new()
            };
            ui.success(format!(
                "{name}: a key outside this machine opens every encrypted file sopsy \
                 manages{condition}"
            ));
        }
        Some(WaysIn::OnlyThisMachine) => report_lost(ui, machine, project, name),
        Some(WaysIn::CannotTell) => {}
    }
    report_unknown(ui, machine, project, name);
    if !project.mismatched.is_empty() {
        let count = project.mismatched.len();
        ui.warn(format!(
            "{name}: {} {} encrypted for other keys than .sops.yaml lists. `sopsy approve` and \
             `sopsy recipient add` or `remove` re-key every file; for one file, run `sops \
             updatekeys FILE`",
            files(count),
            if count == 1 { "is" } else { "are" }
        ));
        list_files(ui, project.mismatched.iter());
    }
}

fn report_lost(ui: &Ui, machine: &ThisMachine, project: &Project, name: &str) {
    let lost = project.files_with(WaysIn::OnlyThisMachine, machine);
    let what = if lost.len() == project.files.len() {
        "nobody could open it".to_string()
    } else {
        format!(
            "nobody could open {} of its {}",
            lost.len(),
            files(project.files.len())
        )
    };
    match project.usage() {
        Usage::Real => ui.failure(format!(
            "{name}: {what} again. Every key for it is on this machine: {FIX}"
        )),
        Usage::Trial => ui.info(format!(
            "{name}: {what} again, but it looks like a trial. Before you keep real secrets in it, \
             {FIX}"
        )),
    }
    list_files(ui, lost.iter().map(|(path, _)| path));
    let variables = project.variables();
    if !variables.is_empty() {
        let names = printable(variables.join(", "));
        ui.debug(format!("    variables: {names}"));
    }
}

/// Everything that kept sopsy from an answer.
fn report_unknown(ui: &Ui, machine: &ThisMachine, project: &Project, name: &str) {
    let unknown = project.files_with(WaysIn::CannotTell, machine);
    let (grouped, single): (Vec<_>, Vec<_>) = unknown
        .into_iter()
        .partition(|(_, file)| file.has_key_groups);
    let (known, foreign): (Vec<_>, Vec<_>) = single
        .into_iter()
        .partition(|(_, file)| !machine.doubts.is_empty() || machine.has_key_for(file));
    let warn = |found: &[&(PathBuf, EncryptedFile)], message: String| {
        if !found.is_empty() {
            ui.warn(format!("{name}: {message}"));
            list_files(ui, found.iter().map(|(path, _)| path));
        }
    };
    // A break-glass key only settles it once sopsy can see all keys here.
    let remedy = if machine.doubts.is_empty() {
        "That may be fine. `sopsy recipient break-glass` adds one that does"
    } else {
        "First settle the warning above"
    };
    warn(
        &known,
        format!(
            "sopsy cannot tell whether a key outside this machine opens {}. {remedy}",
            files(known.len())
        ),
    );
    warn(
        &foreign,
        format!(
            "sopsy cannot tell who can open {}: it finds none of the keys on this machine",
            files(foreign.len())
        ),
    );
    warn(
        &grouped,
        format!(
            "sopsy cannot tell who can open {}: keys from several key groups are needed",
            files(grouped.len())
        ),
    );
    if !project.unreadable.is_empty() {
        ui.warn(format!(
            "{name}: cannot read who can open {}",
            files(project.unreadable.len())
        ));
        list_files(ui, project.unreadable.iter());
    }
    for problem in &project.unseen {
        ui.warn(format!(
            "{name}: sopsy did not look at every file: {}",
            printable(problem)
        ));
    }
}

fn list_files<'a>(ui: &Ui, files: impl Iterator<Item = &'a PathBuf>) {
    for file in files {
        ui.debug(format!("    {}", printable(file.display())));
    }
}
