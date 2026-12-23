//! The doctor's report on projects nobody could open without this machine: the
//! current one, then every other one sopsy has seen here. It prints folders and
//! counts, and the names of files and variables only with `--verbose`.

use std::path::Path;

use crate::access::{Project, ThisMachine, Usage};
use crate::config::CONFIG_FILE_NAME;
use crate::projects::{self, Listed, OutOfReach};
use crate::ui::Ui;

/// How to get another way in.
const FIX: &str = "run `sopsy recipient break-glass` there, or add a YubiKey: `sopsy recipient \
                   keygen --store yubikey`, then `sopsy recipient add`";

/// Report on the current project and the others.
pub(super) fn check(ui: &Ui) {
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
    if let Some(doubt) = &machine.doubt {
        ui.warn(doubt);
    }
    if let Some(root) = current {
        inspect(ui, &machine, &root, "this project");
    }
    match others {
        Ok(others) if others.is_empty() => {}
        Ok(others) => check_others(ui, &machine, &others),
        Err(err) => ui.warn(format!("cannot read the list of your projects: {err}")),
    }
}

fn check_others(ui: &Ui, machine: &ThisMachine, others: &[Listed]) {
    for other in others {
        let shown = other.path.display();
        match other.out_of_reach {
            None => inspect(ui, machine, &other.path, &shown.to_string()),
            Some(reason) => ui.info(format!("{shown}: skipped, {}", describe(reason))),
        }
    }
    ui.info(
        "This covers only the projects sopsy has seen on this machine. A project it has not been \
         used in, or a branch that is not checked out, is not here.",
    );
}

fn describe(reason: OutOfReach) -> &'static str {
    match reason {
        OutOfReach::Network => "it is on a network drive",
        OutOfReach::NotMounted => "its volume is not mounted",
        OutOfReach::Unknown => "sopsy cannot tell what drive it is on",
    }
}

fn inspect(ui: &Ui, machine: &ThisMachine, root: &Path, name: &str) {
    let project = match Project::inspect(root) {
        Ok(project) => project,
        Err(err) => {
            ui.warn(format!("{name}: cannot be checked: {err}"));
            return;
        }
    };
    report_access(ui, machine, &project, name);
    if !project.mismatched.is_empty() {
        ui.warn(format!(
            "{name}: {} for other keys than .sops.yaml lists. `sopsy approve` and `sopsy \
             recipient add` or `remove` re-key every file; for one file, run `sops updatekeys FILE`",
            encrypted(project.mismatched.len())
        ));
        list_files(ui, project.mismatched.iter().map(|file| file.as_path()));
    }
    if !project.unreadable.is_empty() {
        ui.warn(format!(
            "{name}: sopsy cannot read who can open {}",
            files(project.unreadable.len())
        ));
        list_files(ui, project.unreadable.iter().map(|file| file.as_path()));
    }
}

fn report_access(ui: &Ui, machine: &ThisMachine, project: &Project, name: &str) {
    if project.files.is_empty() {
        if project.unreadable.is_empty() {
            ui.info(format!("{name}: no encrypted files yet"));
        }
        return;
    }
    let grouped = project.with_key_groups();
    if !grouped.is_empty() {
        ui.warn(format!(
            "{name}: sopsy cannot judge {}, which need{} keys from several key groups",
            files(grouped.len()),
            if grouped.len() == 1 { "s" } else { "" }
        ));
        list_files(ui, grouped.iter().copied());
        if grouped.len() == project.files.len() {
            return;
        }
    }
    let lost = project.lost_with(machine);
    if lost.is_empty() && !grouped.is_empty() {
        ui.info(format!("{name}: another key can open its other files"));
        return;
    }
    if lost.is_empty() {
        ui.success(format!("{name}: another key can open it"));
        return;
    }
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
    list_files(ui, lost.into_iter());
    if ui.is_verbose() {
        let variables = project.variables();
        if !variables.is_empty() {
            ui.debug(format!("    variables: {}", variables.join(", ")));
        }
    }
}

fn list_files<'a>(ui: &Ui, files: impl Iterator<Item = &'a Path>) {
    for file in files {
        ui.debug(format!("    {}", file.display()));
    }
}

/// `1 file is encrypted`, or `3 files are encrypted`.
fn encrypted(count: usize) -> String {
    let verb = if count == 1 { "is" } else { "are" };
    format!("{} {verb} encrypted", files(count))
}

fn files(count: usize) -> String {
    super::keys_file::counted(count, "file")
}
