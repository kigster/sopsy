//! Installing the tools that are missing.

use super::{one_password_cli, packages};
use crate::error::{Error, Result};
use crate::tools::{self, Installer, Installers, Package, Tool};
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

    /// Ask `question`, showing the commands and what to expect from them.
    fn confirm(&self, ui: &Ui, question: &str) -> Result<bool> {
        let caveat = self
            .steps
            .iter()
            .find_map(|step| step.installer.caveat())
            .map(|caveat| format!(" {caveat}"))
            .unwrap_or_default();
        ui.confirm(
            &format!("{question} ({}){caveat}", self.commands()),
            "--non-interactive",
            true,
        )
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
        tools::record_install(&self.installer, &self.tools, || self.run_installer())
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

/// Offer to install the missing tool `name` alone, for a command that needs it
/// now. Returns whether it was installed: `false` is a no. Unlike
/// [`offer_install`], not being able to install it is an error, and so is
/// having no terminal to ask at.
pub(crate) fn offer_install_of(ui: &Ui, name: &str) -> Result<bool> {
    let plan = Plan::new(&Package::named(name).into_iter().collect::<Vec<_>>());
    if let Some(problem) = plan.problem() {
        return Err(Error::Validation(problem));
    }
    if !plan.confirm(ui, &format!("Install {name} now?"))? {
        return Ok(false);
    }
    match plan.run(ui).into_iter().next() {
        Some(failure) => Err(failure),
        None => Ok(true),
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
        .filter(|tool| crate::hardware_guard::find_on_path(tool.name).is_none())
        .chain(one_password_cli::missing())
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
    let install = !ui.is_interactive() || plan.confirm(ui, "Install the missing tools now?")?;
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::{EnvGuard, FakeTools, write_sh_script};
    use crate::ui::Answer;

    fn offered(answer: Answer) -> Result<bool> {
        offer_install_of(&Ui::scripted(vec![answer]), "age-plugin-se")
    }

    #[test]
    #[serial_test::serial]
    fn one_tool_is_installed_only_after_a_yes() {
        let _tools = FakeTools::new();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("brew.log");
        let brew = |exit: u8| {
            let body = format!("echo \"$*\" >> '{}'\nexit {exit}", log.display());
            write_sh_script(dir.path(), "brew", &body)
        };
        let _env = EnvGuard::new().set(brew::BREW_BIN_ENV, brew(0));
        let ran = || std::fs::read_to_string(&log).unwrap_or_default();

        assert!(!offered(Answer::Yes(false)).unwrap());
        assert!(matches!(offered(Answer::Cancel), Err(Error::Canceled)));
        assert!(!ran().contains("install"), "{}", ran());

        assert!(offered(Answer::Yes(true)).unwrap());
        assert!(ran().contains("install age-plugin-se"), "{}", ran());

        brew(1);
        let err = offered(Answer::Yes(true)).unwrap_err().to_string();
        assert!(err.contains("brew install age-plugin-se"), "{err}");
    }

    #[test]
    #[serial_test::serial]
    fn without_homebrew_or_a_terminal_one_tool_is_not_offered() {
        let _tools = FakeTools::new();
        let err = offer_install_of(&Ui::new(false, false, false), "age-plugin-se").unwrap_err();
        assert!(matches!(err, Error::NonInteractive { .. }), "{err}");
        let _env = EnvGuard::new().set(brew::BREW_BIN_ENV, "/nonexistent/brew");
        let err = offer_install_of(&Ui::scripted(vec![]), "age-plugin-se").unwrap_err();
        assert!(err.to_string().contains("https://brew.sh"), "{err}");
    }
}
