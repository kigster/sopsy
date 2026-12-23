//! `sopsy deps` — install sopsy's external tools, and upgrade them.
//!
//! sopsy orchestrates external tools: `sops`, `age`, `age-plugin-se` (Secure
//! Enclave), `age-plugin-yubikey` (YubiKey) and `ykman` (YubiKey Manager, which
//! sets a PUK separate from the PIN). The list is [`crate::tools::Package`].
//!
//! - [`report`]: a line per tool. An outdated tool is a warning, since it still
//!   works with other keys. `--check` fails on it only in a repository that
//!   lists a recipient needing the newer one.
//! - [`one_password_cli`]: `op`, which only a machine that runs the 1Password app
//!   needs.
//! - [`install`]: missing tools, with Homebrew or Cargo, whichever comes first
//!   on `PATH`. `sopsy init` offers the same.
//! - [`offers`]: upgrades for a tool too old for a kind of key sopsy makes.
//! - [`latest`]: `--upgrade`, every installed tool to its latest release.
//!
//! `git` is intentionally **not** installed here: it ships with macOS / the
//! Xcode Command Line Tools and is not a tool sopsy should manage.

mod install;
mod latest;
mod offers;
mod one_password_cli;
mod report;

use crate::cli::DepsArgs;
use crate::error::{Error, Result};
use crate::platform::Platform;
use crate::sops;
use crate::tools::{self, ONE_PASSWORD_STORE, Package, Requirement, Status, Tool};
use crate::ui::Ui;

pub use crate::brew::{BREW_BIN, BREW_BIN_ENV};
pub use install::offer_install;
pub(crate) use install::offer_install_of;
use report::Outdated;
pub(crate) use report::report_installed;

/// The external tools sopsy installs on this platform, in probe order (see
/// [`Package`]).
pub fn dependencies() -> Vec<&'static str> {
    dependencies_for(&Platform::current())
}

fn dependencies_for(platform: &Platform) -> Vec<&'static str> {
    Package::all_for(platform)
        .iter()
        .map(|package| package.name)
        .collect()
}

/// The same tools with their packages.
fn packages() -> Vec<&'static Package> {
    Package::all_for(&Platform::current())
}

/// Run `sopsy deps`.
///
/// Probes each dependency and, depending on the flags, reports status
/// (`--check`), prints what it would do (`--dry-run`), or installs the missing
/// tools and upgrades the outdated ones (every one with `--upgrade`).
pub fn run(ui: &Ui, args: &DepsArgs) -> Result<()> {
    ui.header("sopsy deps");

    let mut missing = report::report_and_collect_missing(ui);
    let mut outdated = report::report_outdated(ui);
    let op = one_password_cli::report(ui, &mut missing, &mut outdated);

    // `--check`: report only; exit non-zero if anything is missing, or too old
    // for a recipient the repository already lists.
    if args.check {
        return check_result(ui, &missing, &outdated);
    }

    if missing.is_empty() && outdated.is_empty() && !args.upgrade {
        ui.success("all dependencies are already installed — nothing to do");
        return Ok(());
    }

    let plan = install::Plan::new(&missing);
    let installed: Vec<&Package> = packages()
        .into_iter()
        .filter(|package| !missing.iter().any(|absent| absent.name == package.name))
        .chain(op)
        .collect();

    // `--dry-run`: show the commands without touching the system, and fail
    // where the real run would.
    if args.dry_run {
        let mut failures = plan.preview(ui);
        failures.extend(if args.upgrade {
            latest::preview(ui, &installed)
        } else {
            offers::preview_all(ui, &outdated, plan.installs(Tool::Age))
        });
        return failures_as_one(failures);
    }

    // `deps` is an explicit install command, and `--dry-run` / `--check` already
    // cover previewing, so missing tools are installed without a prompt. An
    // outdated tool is one the user already has, so changing it needs consent
    // (see `tools::confirm`); `--upgrade` is that consent.
    let mut failures = plan.run(ui);
    let offered = if args.upgrade {
        failures.extend(latest::upgrade(ui, &installed));
        Ok(())
    } else {
        offers::upgrade_all(ui, &outdated, &mut failures)
    };
    if let Some(manifest) = tools::manifest_written() {
        ui.info(format!("recorded in {}", manifest.display()));
    }
    if let Err(canceled) = offered {
        // What ran before the cancel is not undone, so its failures are told.
        for failure in failures {
            ui.warn(failure.to_string());
        }
        return Err(canceled);
    }
    failures_as_one(failures)
}

/// `Ok` without failures, the only one as it is, or all of them in one error.
fn failures_as_one(mut failures: Vec<Error>) -> Result<()> {
    match failures.len() {
        0 => Ok(()),
        1 => Err(failures.remove(0)),
        count => Err(Error::Validation(format!(
            "{count} failures: {}",
            failures
                .iter()
                .map(Error::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        ))),
    }
}

/// The `--check` verdict: fail naming what is missing, and each installed tool
/// that cannot serve a recipient this repository lists. An outdated tool
/// elsewhere was already reported as a warning. An outdated `op` counts once the
/// user or the repository keeps a key in 1Password.
fn check_result(ui: &Ui, missing: &[&Package], outdated: &[Outdated]) -> Result<()> {
    let mut problems = Vec::new();
    if !missing.is_empty() {
        problems.push(format!(
            "{} missing dependency(ies): {}",
            missing.len(),
            install::names(missing)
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
    for Outdated { requirement, found } in outdated {
        if *requirement == ONE_PASSWORD_STORE && one_password_cli::is_in_use() {
            problems.push(requirement.outdated_message(*found));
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
