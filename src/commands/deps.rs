//! `sopsy deps` — install sopsy's external tool dependencies via Homebrew.
//!
//! sopsy orchestrates external tools: `sops`, `age`, `age-plugin-se` (Secure
//! Enclave), `age-plugin-yubikey` (YubiKey) and `ykman` (YubiKey Manager, which
//! sets a PUK separate from the PIN).
//! This command probes for each, then `brew install`s the ones that are missing
//! — the remedy that pairs with [`crate::commands::doctor`]'s diagnosis.
//!
//! `git` is intentionally **not** installed here: it ships with macOS / the
//! Xcode Command Line Tools and is not a Homebrew formula sopsy should manage.
//!
//! It also shows each tool's version and offers to upgrade a tool that is too
//! old for a kind of key sopsy makes, the way it was installed: with Homebrew
//! or Cargo (see [`crate::tools`]). An outdated tool is a warning, not a
//! failure, since it still works with other keys. `--check` fails on it only
//! in a repository that lists a recipient needing the newer one.
//!
//! Homebrew itself is driven through [`crate::brew`].

use std::path::Path;

use crate::brew;
use crate::cli::DepsArgs;
use crate::error::{Error, Result};
use crate::hardware::enclave;
use crate::platform::Platform;
use crate::sops::{self, display_version};
use crate::tools::{
    self, AGE_POST_QUANTUM, AGE_TAG_HELPERS, Installer, Requirement, SOPS_POST_QUANTUM, Status,
    Tool, Upgrade, Version, YUBIKEY_TAG,
};
use crate::ui::Ui;

/// External tools sopsy installs via Homebrew on this platform, in probe order.
///
/// `age-plugin-se` is installed wherever Homebrew has a build of it: Apple
/// Silicon from macOS 26 on, and Linux. Linux has no Secure Enclave, but `sops`
/// needs the plugin there to encrypt to a teammate's Enclave key. The YubiKey
/// tooling (`age-plugin-yubikey`, `ykman`) is installed everywhere.
pub fn dependencies() -> Vec<&'static str> {
    dependencies_for(&Platform::current())
}

fn dependencies_for(platform: &Platform) -> Vec<&'static str> {
    let mut tools = vec!["sops", "age"];
    if enclave::homebrew_has_plugin(platform) {
        tools.push("age-plugin-se");
    }
    tools.extend(["age-plugin-yubikey", "ykman"]);
    tools
}

pub use crate::brew::{BREW_BIN, BREW_BIN_ENV};

/// What every kind of key sopsy makes needs, strictest first for each tool, and
/// age before the YubiKey plugin whose keys depend on it.
const KEY_REQUIREMENTS: [Requirement; 4] = [
    SOPS_POST_QUANTUM,
    AGE_TAG_HELPERS,
    AGE_POST_QUANTUM,
    YUBIKEY_TAG,
];

/// A tool too old for `requirement`, at version `found`.
struct Outdated {
    requirement: Requirement,
    found: Version,
}

/// Run `sopsy deps`.
///
/// Probes each dependency and, depending on the flags, reports status
/// (`--check`), prints what it would do (`--dry-run`), or installs the missing
/// tools with Homebrew and upgrades the outdated ones.
pub fn run(ui: &Ui, args: &DepsArgs) -> Result<()> {
    ui.header("sopsy deps");

    let missing = report_and_collect_missing(ui);
    let outdated = report_outdated(ui);

    // `--check`: report only; exit non-zero if anything is missing, or too old
    // for a recipient the repository already lists.
    if args.check {
        return check_result(ui, &missing);
    }

    if missing.is_empty() && outdated.is_empty() {
        ui.success("all dependencies are already installed — nothing to do");
        return Ok(());
    }

    let install_command = format!("{BREW_BIN} install {}", missing.join(" "));

    // `--dry-run`: show the commands without touching the system.
    if args.dry_run {
        if !missing.is_empty() {
            ui.info(format!("dry run — would run: {install_command}"));
        }
        for tool in &outdated {
            preview_upgrade(ui, tool)?;
        }
        return Ok(());
    }

    // `deps` is an explicit install command, and `--dry-run` / `--check` already
    // cover previewing, so missing tools are installed without a prompt. An
    // outdated tool is one the user already has, so changing it needs
    // consent (see `tools::confirm`).
    if !missing.is_empty() {
        brew::ensure_available()?;
        ui.info(format!("running: {install_command}"));
        brew::install(&missing)?;
        ui.success(format!("installed: {}", missing.join(", ")));
    }
    upgrade_all(ui, &outdated)
}

/// The `--check` verdict: fail naming what is missing, and each installed tool
/// that cannot serve a recipient this repository lists. An outdated tool
/// elsewhere was already reported as a warning.
fn check_result(ui: &Ui, missing: &[&str]) -> Result<()> {
    let mut problems = Vec::new();
    if !missing.is_empty() {
        problems.push(format!(
            "{} missing dependency(ies): {}",
            missing.len(),
            missing.join(", ")
        ));
    }
    for requirement in repository_requirements()? {
        let status = requirement.status();
        // A missing tool is counted above, and an unreadable version proves
        // nothing: it was reported as a warning.
        if let (Status::Outdated(_) | Status::HelperMissing(..), Some(problem)) =
            (&status, requirement.problem(&status))
        {
            problems.push(format!(
                "{problem}, and this repository's {} lists one",
                sops::SOPS_CONFIG_FILE
            ));
        }
    }
    if problems.is_empty() {
        ui.success("all dependencies are installed");
        return Ok(());
    }
    Err(Error::Validation(problems.join("; ")))
}

/// What the current repository's recipients need; nothing outside one.
fn repository_requirements() -> Result<Vec<Requirement>> {
    match crate::commands::recipient::current_repo_root() {
        Ok(root) => tools::requirements(&root),
        Err(_) => Ok(Vec::new()),
    }
}

/// Print the command that would upgrade `tool`, or why there is none.
fn preview_upgrade(ui: &Ui, Outdated { requirement, found }: &Outdated) -> Result<()> {
    let tool = requirement.tool;
    let installer = match tool.path() {
        Some(path) => Installer::of(tool, &path)?,
        None => None,
    };
    match installer {
        Some(installer) => ui.info(format!(
            "dry run — would run: {}",
            installer.upgrade_command(tool)
        )),
        None => ui.warn(
            Upgrade::NotManaged
                .problem(requirement, *found)
                .unwrap_or_default(),
        ),
    }
    Ok(())
}

/// Offer every upgrade, then fail with the ones that went wrong. Declining, or
/// a tool sopsy cannot tell how to upgrade, only warns. Canceling ends the
/// command.
fn upgrade_all(ui: &Ui, outdated: &[Outdated]) -> Result<()> {
    let mut failures: Vec<Error> = Vec::new();
    for tool in outdated {
        if keeps_older_plugin(&tool.requirement)? {
            ui.warn(format!(
                "{} stays at {}: newer ones make only `age1tag1…` and `age1tagpq1…` keys, which \
                 need the helper plugins of age {} on PATH first",
                tool.requirement.tool.name(),
                display_version(tool.found),
                display_version(AGE_TAG_HELPERS.minimum)
            ));
            continue;
        }
        match upgrade(ui, tool) {
            Ok(()) => {}
            Err(Error::Canceled) => {
                // The upgrades already tried are not undone, so report them.
                for failure in failures {
                    ui.warn(failure.to_string());
                }
                return Err(Error::Canceled);
            }
            Err(err) => failures.push(err),
        }
    }
    match failures.len() {
        0 => Ok(()),
        1 => Err(failures.remove(0)),
        _ => Err(Error::Validation(
            failures
                .iter()
                .map(Error::to_string)
                .collect::<Vec<_>>()
                .join("; "),
        )),
    }
}

/// Whether the YubiKey plugin is better left old: without age's helpers, the
/// `age1yubikey1…` keys it makes are the only ones that work. Not when the
/// user's own key here already needs the newer plugin.
fn keeps_older_plugin(requirement: &Requirement) -> Result<bool> {
    Ok(requirement.tool == Tool::YubikeyPlugin
        && !AGE_TAG_HELPERS.helpers_on_path()
        && !repository_requirements()?.contains(&YUBIKEY_TAG))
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

/// Print a ⚠ line for each tool too old for some kind of key, or whose version
/// cannot be read, and return the outdated ones.
fn report_outdated(ui: &Ui) -> Vec<Outdated> {
    let mut outdated: Vec<Outdated> = Vec::new();
    let mut reported: Vec<Tool> = Vec::new();
    for requirement in KEY_REQUIREMENTS {
        if reported.contains(&requirement.tool) {
            continue;
        }
        let status = requirement.status();
        // A missing tool was reported by name.
        if matches!(status, Status::Missing | Status::Met) {
            continue;
        }
        if let Some(problem) = requirement.problem(&status) {
            ui.warn(problem);
            reported.push(requirement.tool);
        }
        if let Status::Outdated(found) = status {
            outdated.push(Outdated { requirement, found });
        }
    }
    outdated
}

/// The least version of `tool` that serves every kind of key. A requirement
/// that a helper on `PATH` decides sets none.
fn minimum_version(tool: Tool) -> Option<Version> {
    KEY_REQUIREMENTS
        .iter()
        .filter(|requirement| requirement.tool == tool && !requirement.is_decided_by_helpers())
        .map(|requirement| requirement.minimum)
        .max()
}

/// `sops 3.13.3 found at /opt/homebrew/bin/sops (minimum 3.12.0)`, and a
/// warning for a copy that hides a newer Homebrew one. `path` is where `name`
/// is on `PATH`; a checked tool shows the copy sopsy runs. Shared with
/// `sopsy doctor`.
pub(crate) fn report_installed(ui: &Ui, name: &str, path: &Path) {
    let tool = Tool::named(name);
    let path = tool
        .and_then(Tool::path)
        .unwrap_or_else(|| path.to_path_buf());
    let version = match tool {
        Some(tool) => tool.version(),
        None => tools::version_of(&path),
    }
    .ok();
    let minimum = tool
        .and_then(minimum_version)
        .map(|minimum| format!(" (minimum {})", display_version(minimum)))
        .unwrap_or_default();
    let shown = version.map_or_else(|| "(version unknown)".to_string(), display_version);
    ui.success(format!(
        "{name} {shown} found at {}{minimum}",
        path.display()
    ));
    let Some(version) = version else {
        return;
    };
    match tools::newer_homebrew_copy(name, &path, version) {
        Ok(Some(hidden)) => ui.warn(hidden.message()),
        Ok(None) => {}
        Err(err) => ui.warn(format!("could not ask Homebrew about {name}: {err}")),
    }
}

/// Make sure the supporting tools are installed before `sopsy init` uses them.
///
/// Missing tools are installed with Homebrew: interactive runs ask first,
/// non-interactive runs (`-y`) install without asking. Without Homebrew this
/// only warns, so `init` can still carry on with whatever is already there.
pub fn offer_install(ui: &Ui) -> Result<()> {
    let missing: Vec<&str> = dependencies()
        .into_iter()
        .filter(|tool| which::which(tool).is_err())
        .collect();
    if missing.is_empty() {
        ui.success("All supporting tools are installed.");
        return Ok(());
    }
    let command = format!("{BREW_BIN} install {}", missing.join(" "));
    if brew::ensure_available().is_err() {
        ui.warn(format!(
            "Missing: {}. Homebrew was not found; install them yourself (`{command}`).",
            missing.join(", ")
        ));
        return Ok(());
    }
    let install = !ui.is_interactive()
        || ui.confirm(
            &format!("Install the missing tools now? ({command})"),
            "--non-interactive",
            true,
        )?;
    if !install {
        ui.warn("Skipped; run `sopsy deps` to install them later.");
        return Ok(());
    }
    ui.info(format!("running: {command}"));
    brew::install(&missing)?;
    ui.success(format!("installed: {}", missing.join(", ")));
    Ok(())
}

/// Probe each dependency, print a ✔/⚠ line, and return the ones not on `PATH`.
fn report_and_collect_missing(ui: &Ui) -> Vec<&'static str> {
    let mut missing = Vec::new();
    for tool in dependencies() {
        match which::which(tool) {
            Ok(path) => report_installed(ui, tool, &path),
            Err(_) => {
                ui.warn(format!("{tool} is not installed"));
                missing.push(tool);
            }
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let result = upgrade_all(
            &ui,
            &[Outdated {
                requirement: SOPS_POST_QUANTUM,
                found: (3, 11, 0),
            }],
        );

        // SAFETY: serialized via `#[serial]`.
        unsafe {
            std::env::remove_var(sops::SOPS_BIN_ENV);
            std::env::remove_var(BREW_BIN_ENV);
        }
        result.unwrap();
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(!calls.contains("upgrade"), "{calls}");
    }

    #[test]
    fn dependencies_per_platform() {
        let with_plugin = [
            "sops",
            "age",
            "age-plugin-se",
            "age-plugin-yubikey",
            "ykman",
        ];
        let without_plugin = ["sops", "age", "age-plugin-yubikey", "ykman"];
        let on = |os, arch, macos_major| {
            dependencies_for(&Platform {
                os,
                arch,
                macos_major,
            })
        };
        assert_eq!(on("macos", "aarch64", Some(26)), with_plugin);
        assert_eq!(on("linux", "x86_64", None), with_plugin);
        assert_eq!(on("linux", "aarch64", None), with_plugin);
        // Homebrew has no build for these, and one failing formula would stop
        // the whole `brew install`.
        assert_eq!(on("macos", "aarch64", Some(15)), without_plugin);
        assert_eq!(on("macos", "x86_64", Some(26)), without_plugin);
        assert_eq!(on("linux", "riscv64", None), without_plugin);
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
        let err = upgrade_all(&Ui::scripted(vec![Answer::Cancel]), &outdated).unwrap_err();
        assert!(matches!(err, Error::Canceled), "{err}");
        assert_eq!(tools.state(), before);

        // What failed before the cancel is still reported.
        let answers = vec![Answer::NotShown, Answer::Cancel];
        let err = upgrade_all(&Ui::scripted(answers), &outdated).unwrap_err();
        assert!(matches!(err, Error::Canceled), "{err}");
    }
}
