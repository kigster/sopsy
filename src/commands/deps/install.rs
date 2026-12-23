//! Installing the tools that are missing.

use super::packages;
use crate::error::{Error, Result};
use crate::tools::{Installer, Installers, Package, PendingInstallation, Tool};
use crate::ui::Ui;
use crate::{brew, cargo};

/// How to install each missing tool.
pub(super) struct Plan {
    steps: Vec<Step>,
    /// Tools neither Homebrew nor Cargo can install here.
    impossible: Vec<&'static Package>,
}

/// One command, and the tools it installs.
struct Step {
    command: String,
    tools: Vec<&'static Package>,
    installer: Installer,
}

/// `sops, age`.
pub(super) fn names(packages: &[&Package]) -> String {
    packages
        .iter()
        .map(|package| package.name)
        .collect::<Vec<_>>()
        .join(", ")
}

impl Plan {
    /// Plan the installation of `missing`: one `brew install` for all of
    /// Homebrew's tools, then one `cargo install` for each of Cargo's.
    pub(super) fn new(missing: &[&'static Package]) -> Self {
        let mut plan = Self {
            steps: Vec::new(),
            impossible: Vec::new(),
        };
        if missing.is_empty() {
            return plan;
        }
        let installers = Installers::detect();
        let mut from_homebrew: Vec<&'static Package> = Vec::new();
        let mut from_cargo = Vec::new();
        for package in missing {
            match installers.choose(package) {
                Some(Installer::Homebrew(_)) => from_homebrew.push(package),
                Some(installer) => from_cargo.push(Step {
                    command: installer.install_command(),
                    tools: vec![package],
                    installer,
                }),
                None => plan.impossible.push(package),
            }
        }
        if !from_homebrew.is_empty() {
            let formulas: Vec<&str> = from_homebrew.iter().map(|tool| tool.formula).collect();
            let installer = Installer::Homebrew(formulas.join(" "));
            plan.steps.push(Step {
                command: installer.install_command(),
                tools: from_homebrew,
                installer,
            });
        }
        plan.steps.extend(from_cargo);
        plan
    }

    /// Whether the plan installs `tool`.
    pub(super) fn installs(&self, tool: Tool) -> bool {
        self.steps
            .iter()
            .flat_map(|step| &step.tools)
            .any(|package| package.name == tool.name())
    }

    /// Every command, in order.
    fn commands(&self) -> String {
        self.steps
            .iter()
            .map(|step| step.command.as_str())
            .collect::<Vec<_>>()
            .join(" && ")
    }

    /// Why some tools cannot be installed; `None` when all can. Homebrew has
    /// every tool, so there is none when it is here.
    fn problem(&self) -> Option<String> {
        (!self.impossible.is_empty()).then(|| {
            format!(
                "cannot install {}: Homebrew was not found; install it from https://brew.sh and \
                 re-run `sopsy deps`",
                names(&self.impossible)
            )
        })
    }

    /// Print what [`Self::run`] would do, and return what it could not.
    pub(super) fn preview(&self, ui: &Ui) -> Vec<Error> {
        for step in &self.steps {
            ui.info(format!("dry run — would run: {}", step.command));
        }
        self.problem().map(Error::Validation).into_iter().collect()
    }

    /// Run every command, even after one failed, and return the failures.
    pub(super) fn run(&self, ui: &Ui) -> Vec<Error> {
        let mut failures = Vec::new();
        for step in &self.steps {
            ui.info(format!("running: {}", step.command));
            if let Some(caveat) = step.installer.caveat() {
                ui.info(caveat);
            }
            match step.install() {
                Ok(()) => {
                    ui.success(format!("installed: {}", names(&step.tools)));
                    step.warn_if_not_the_one_that_runs(ui);
                }
                Err(err) => failures.push(err),
            }
        }
        failures.extend(self.problem().map(Error::Validation));
        failures
    }
}

impl Step {
    fn install(&self) -> Result<()> {
        let pending = PendingInstallation::new(&self.installer, &self.tools);
        let result = self.run_installer();
        pending.record();
        result
    }

    fn run_installer(&self) -> Result<()> {
        match &self.installer {
            Installer::Homebrew(_) => {
                let formulas: Vec<&str> = self.tools.iter().map(|tool| tool.formula).collect();
                brew::install(&formulas)
            }
            Installer::Cargo(provider) => cargo::install(&provider.name),
        }
    }

    /// Warn when a tool just installed is not on `PATH`, or another copy is
    /// found there first.
    fn warn_if_not_the_one_that_runs(&self, ui: &Ui) {
        let Some(directory) = self.installer.bin_directory() else {
            return;
        };
        let expected = directory.canonicalize().unwrap_or(directory.clone());
        for tool in &self.tools {
            match tool.path() {
                None => ui.warn(format!(
                    "{} is installed but not on PATH; add {} to it",
                    tool.name,
                    directory.display()
                )),
                Some(found) => {
                    let runs_from = found.parent().and_then(|dir| dir.canonicalize().ok());
                    if runs_from.as_deref() != Some(expected.as_path()) {
                        ui.warn(format!(
                            "{} hides the {} just installed in {}; remove it, or put that \
                             directory first on PATH",
                            found.display(),
                            tool.name,
                            directory.display()
                        ));
                    }
                }
            }
        }
    }
}

/// Make sure the supporting tools are installed before `sopsy init` uses them.
///
/// Interactive runs ask first, showing the commands; non-interactive runs
/// (`-y`) install without asking. What cannot be installed, or fails to, is only
/// a warning, so `init` carries on with whatever is already there; it checks
/// for the tools it cannot do without itself.
pub fn offer_install(ui: &Ui) -> Result<()> {
    let missing: Vec<&'static Package> = packages()
        .into_iter()
        .filter(|tool| which::which(tool.name).is_err())
        .collect();
    if missing.is_empty() {
        ui.success("All supporting tools are installed.");
        return Ok(());
    }
    let plan = Plan::new(&missing);
    if let Some(problem) = plan.problem() {
        ui.warn(problem);
    }
    if plan.steps.is_empty() {
        return Ok(());
    }
    let caveat = plan
        .steps
        .iter()
        .find_map(|step| step.installer.caveat())
        .map(|caveat| format!(" {caveat}"))
        .unwrap_or_default();
    let install = !ui.is_interactive()
        || ui.confirm(
            &format!(
                "Install the missing tools now? ({}){caveat}",
                plan.commands()
            ),
            "--non-interactive",
            true,
        )?;
    if !install {
        ui.warn("Skipped; run `sopsy deps` to install them later.");
        return Ok(());
    }
    let installable = Plan {
        impossible: Vec::new(),
        ..plan
    };
    for failure in installable.run(ui) {
        ui.warn(format!("{failure}; carrying on without it"));
    }
    Ok(())
}
