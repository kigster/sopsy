//! The projects the user is not in: counted, or with `--all` one by one.

use super::{FIX, WHILE_THE_ITEM_IS_THERE, project_report};
use crate::access::{Project, ThisMachine, Usage, WaysIn};
use crate::projects::{Listed, OutOfReach};
use crate::ui::{Ui, printable};

/// How many other projects there are of each kind.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    lost: usize,
    lost_trials: usize,
    cannot_tell: usize,
    safe: usize,
    /// Those of `safe` that rely on an item in a password manager.
    safe_with_an_item: usize,
    empty: usize,
    mismatched: usize,
}

/// Report on `others`, by path if `lists_them`.
pub(super) fn check(ui: &Ui, machine: &ThisMachine, others: &[Listed], lists_them: bool) {
    if lists_them {
        name_each(ui, machine, others);
    } else {
        // On stderr, and only at a terminal, so it is never in a pasted report.
        let progress = ui.spinner(format!("Looking at {}", projects(others.len())));
        let counts = Counts::of(machine, others);
        progress.finish_and_clear();
        counts.report(ui);
        report_skipped(ui, others);
    }
    ui.info(
        "This covers only the projects sopsy has seen on this machine. A project it has not been \
         used in, or a branch that is not checked out, is not here.",
    );
}

fn name_each(ui: &Ui, machine: &ThisMachine, others: &[Listed]) {
    ui.info("This names your other projects: keep it out of a public bug report.");
    for other in others {
        let shown = printable(other.path.display());
        match other.out_of_reach {
            None => project_report::inspect(ui, machine, &other.path, &shown),
            Some(reason) => ui.info(format!("{shown}: skipped, {}", describe(reason))),
        }
    }
}

fn report_skipped(ui: &Ui, others: &[Listed]) {
    for reason in [
        OutOfReach::Network,
        OutOfReach::NotMounted,
        OutOfReach::Unknown,
    ] {
        let count = others
            .iter()
            .filter(|other| other.out_of_reach == Some(reason))
            .count();
        if count > 0 {
            ui.info(format!("{} skipped: {}", projects(count), describe(reason)));
        }
    }
}

fn describe(reason: OutOfReach) -> &'static str {
    match reason {
        OutOfReach::Network => "on a network drive",
        OutOfReach::NotMounted => "on a volume that is not mounted",
        OutOfReach::Unknown => "sopsy cannot tell what drive it is on",
    }
}

impl Counts {
    fn of(machine: &ThisMachine, others: &[Listed]) -> Self {
        let mut counts = Self::default();
        for other in others.iter().filter(|other| other.out_of_reach.is_none()) {
            match Project::inspect(&other.path) {
                Ok(project) => counts.add(machine, &project),
                Err(_) => counts.cannot_tell += 1,
            }
        }
        counts
    }

    fn add(&mut self, machine: &ThisMachine, project: &Project) {
        let kind = match (project.ways_in(machine), project.usage()) {
            (None, _) => &mut self.empty,
            (Some(WaysIn::Elsewhere), _) => &mut self.safe,
            (Some(WaysIn::CannotTell), _) => &mut self.cannot_tell,
            (Some(WaysIn::OnlyThisMachine), Usage::Real) => &mut self.lost,
            (Some(WaysIn::OnlyThisMachine), Usage::Trial) => &mut self.lost_trials,
        };
        *kind += 1;
        if project.ways_in(machine) == Some(WaysIn::Elsewhere) {
            self.safe_with_an_item += usize::from(project.relies_on_an_account(machine));
        }
        self.mismatched += usize::from(!project.mismatched.is_empty());
    }

    fn report(&self, ui: &Ui) {
        const LIST: &str = "run `sopsy doctor --all` to list them";
        if self.lost > 0 {
            ui.failure(format!(
                "{} can be opened in full only by this machine: {LIST}. In each, {FIX}",
                projects(self.lost)
            ));
        }
        if self.lost_trials > 0 {
            ui.info(format!(
                "{} can be opened in full only by this machine, but may be trials: {LIST}",
                projects(self.lost_trials)
            ));
        }
        if self.cannot_tell > 0 {
            ui.warn(format!(
                "{}: cannot tell whether they can be opened without this machine: {LIST}",
                projects(self.cannot_tell)
            ));
        }
        if self.safe > 0 {
            let condition = match self.safe_with_an_item {
                0 => String::new(),
                all if all == self.safe => format!(", {WHILE_THE_ITEM_IS_THERE}"),
                some => format!(", {some} of them only {WHILE_THE_ITEM_IS_THERE}"),
            };
            ui.success(format!(
                "{} can be opened with a key outside this machine{condition}",
                projects(self.safe)
            ));
        }
        if self.empty > 0 {
            ui.info(format!("{} without encrypted files", projects(self.empty)));
        }
        if self.mismatched > 0 {
            ui.warn(format!(
                "{} with files encrypted for other keys than .sops.yaml lists: {LIST}",
                projects(self.mismatched)
            ));
        }
    }
}

/// `1 other project`, or `3 other projects`.
fn projects(count: usize) -> String {
    super::super::keys_file::counted(count, "other project")
}
