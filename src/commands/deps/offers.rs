//! Offering to upgrade the tools that are too old for a kind of key.

use super::report::Outdated;
use super::repository_requirements;
use crate::error::{Error, Result};
use crate::sops::display_version;
use crate::tools::{self, AGE_TAG_HELPERS, Installer, Tool, Upgrade, YUBIKEY_TAG};
use crate::ui::Ui;

/// Print the command that would upgrade each tool, or why there is none, and
/// return the failures [`upgrade_all`] would. `installs_age` says that a missing
/// age is installed first.
pub(super) fn preview_all(ui: &Ui, outdated: &[Outdated], installs_age: bool) -> Vec<Error> {
    // A newer age brings the helpers the YubiKey plugin waits for.
    let mut brings_helpers = installs_age;
    let mut failures = Vec::new();
    for tool in outdated {
        let previewed = match stays_old(ui, tool, brings_helpers) {
            Ok(true) => continue,
            Ok(false) => preview_upgrade(ui, tool),
            Err(err) => Err(err),
        };
        match previewed {
            Ok(runs) => brings_helpers |= runs && tool.requirement.tool == Tool::Age,
            Err(err) => failures.push(err),
        }
    }
    failures
}

/// Print the command that would upgrade the tool, or why there is none, and
/// return whether there is one.
fn preview_upgrade(ui: &Ui, Outdated { requirement, found }: &Outdated) -> Result<bool> {
    let tool = requirement.tool;
    let installer = match tool.path().map(|path| Installer::of(tool.package(), &path)) {
        Some(Ok(installer)) => installer,
        None => None,
        Some(Err(err)) => {
            return Err(Error::Validation(
                Upgrade::Failed(err)
                    .problem(requirement, *found)
                    .unwrap_or_default(),
            ));
        }
    };
    match &installer {
        Some(installer) => ui.info(format!(
            "dry run — would run: {}",
            installer.upgrade_command()
        )),
        None => ui.warn(
            Upgrade::NotManaged
                .problem(requirement, *found)
                .unwrap_or_default(),
        ),
    }
    Ok(installer.is_some())
}

/// Offer every upgrade and add the ones that went wrong to `failures`.
/// Declining, or a tool sopsy cannot tell how to upgrade, only warns. Fails
/// with [`Error::Canceled`] as soon as the user cancels a prompt.
pub(super) fn upgrade_all(ui: &Ui, outdated: &[Outdated], failures: &mut Vec<Error>) -> Result<()> {
    for tool in outdated {
        // An age upgraded just before has its helpers on `PATH` by now.
        let upgraded = match stays_old(ui, tool, false) {
            Ok(true) => continue,
            Ok(false) => upgrade(ui, tool),
            Err(err) => Err(err),
        };
        match upgraded {
            Ok(()) => {}
            Err(Error::Canceled) => return Err(Error::Canceled),
            Err(err) => failures.push(err),
        }
    }
    Ok(())
}

/// Whether the tool is better left old, after saying why. That is the YubiKey
/// plugin without age's helpers: the `age1yubikey1…` keys the old one makes are
/// then the only ones that work. Not when `helpers_are_coming`, or when the
/// user's own key here already needs the newer plugin.
fn stays_old(ui: &Ui, tool: &Outdated, helpers_are_coming: bool) -> Result<bool> {
    let Outdated { requirement, found } = tool;
    if requirement.tool != Tool::YubikeyPlugin
        || helpers_are_coming
        || AGE_TAG_HELPERS.helpers_on_path()
        || repository_requirements()?.contains(&YUBIKEY_TAG)
    {
        return Ok(false);
    }
    ui.warn(format!(
        "{} stays at {}: newer ones make only `age1tag1…` and `age1tagpq1…` keys, which need the \
         helper plugins of age {} on PATH first",
        requirement.tool.name(),
        display_version(*found),
        display_version(AGE_TAG_HELPERS.minimum)
    ));
    Ok(true)
}

/// Offer to upgrade one tool.
fn upgrade(ui: &Ui, Outdated { requirement, found }: &Outdated) -> Result<()> {
    let name = requirement.tool.name();
    let outcome = tools::upgrade_outdated(ui, requirement, *found)?;
    match &outcome {
        Upgrade::Upgraded(now) => {
            ui.success(format!("upgraded {name} to {}", display_version(*now)));
            Ok(())
        }
        Upgrade::Declined(command) => {
            ui.warn(format!(
                "Skipped; run `sopsy deps --yes`, or `{command}`, to upgrade {name} later."
            ));
            Ok(())
        }
        Upgrade::NotManaged => {
            ui.warn(outcome.problem(requirement, *found).unwrap_or_default());
            Ok(())
        }
        Upgrade::StillUnmet { .. } | Upgrade::Failed(_) => Err(Error::Validation(
            outcome.problem(requirement, *found).unwrap_or_default(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::deps::BREW_BIN_ENV;
    use crate::sops;
    use crate::tools::SOPS_POST_QUANTUM;
    use crate::ui::Answer;

    /// `sopsy deps` at a terminal, declining the sops upgrade: brew never
    /// upgrades, and the command still succeeds.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn declining_the_sops_upgrade_leaves_sops_alone() {
        use crate::test_support::write_sh_script;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("homebrew/bin")).unwrap();
        let sops = write_sh_script(
            &root.join("homebrew/bin"),
            "sops",
            "[ \"$1\" = --version ] && echo 'sops 3.11.0'\nexit 0\n",
        );
        let log = root.join("brew.log");
        let brew = write_sh_script(
            root,
            "brew",
            &format!(
                "echo \"$*\" >> '{}'\ncase \"$1\" in\n--prefix) echo '{}';;\n\
                 list) echo 'sops 3.11.0';;\nesac\nexit 0\n",
                log.display(),
                root.join("homebrew").display()
            ),
        );
        // SAFETY: serialized via `#[serial]`.
        unsafe {
            std::env::set_var(sops::SOPS_BIN_ENV, &sops);
            std::env::set_var(BREW_BIN_ENV, &brew);
        }

        // The upgrade asks first at a terminal, and the answer is no.
        let ui = Ui::scripted(vec![Answer::Yes(false)]);
        let mut failures = Vec::new();
        let result = upgrade_all(
            &ui,
            &[Outdated {
                requirement: SOPS_POST_QUANTUM,
                found: (3, 11, 0),
            }],
            &mut failures,
        );

        // SAFETY: serialized via `#[serial]`.
        unsafe {
            std::env::remove_var(sops::SOPS_BIN_ENV);
            std::env::remove_var(BREW_BIN_ENV);
        }
        assert!(result.is_ok() && failures.is_empty(), "{failures:?}");
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(!calls.contains("upgrade"), "{calls}");
    }

    /// Canceling stops at once: the next tool is not asked about.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn canceling_an_upgrade_ends_deps() {
        let tools = crate::test_support::FakeTools::new();
        tools.version("sops", "3.11.0");
        tools.version("age-plugin-yubikey", "0.5.1");
        let outdated: Vec<Outdated> = [(SOPS_POST_QUANTUM, (3, 11, 0)), (YUBIKEY_TAG, (0, 5, 1))]
            .into_iter()
            .map(|(requirement, found)| Outdated { requirement, found })
            .collect();
        let before = tools.state();
        // The first prompt cannot be shown; the second is canceled.
        for (answers, failed) in [
            (vec![Answer::Cancel], 0),
            (vec![Answer::NotShown, Answer::Cancel], 1),
        ] {
            let mut failures = Vec::new();
            let err = upgrade_all(&Ui::scripted(answers), &outdated, &mut failures).unwrap_err();
            assert!(matches!(err, Error::Canceled), "{err}");
            assert_eq!(failures.len(), failed, "{failures:?}");
            assert_eq!(tools.state(), before);
        }
    }
}
