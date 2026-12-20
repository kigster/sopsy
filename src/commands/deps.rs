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
//! A sops older than 3.12.0 counts as outdated: it cannot read the
//! post-quantum age keys `age-keygen` makes by default since age 1.4.0, so
//! `deps` upgrades it with `brew upgrade sops`.
//!
//! Homebrew itself is driven through [`crate::brew`].

use crate::brew;
use crate::cli::DepsArgs;
use crate::error::{Error, Result};
use crate::sops;
use crate::ui::Ui;

/// External tools sopsy installs via Homebrew on this platform, in probe order.
///
/// `age-plugin-se` is installed on Apple Silicon only: Homebrew has no Intel
/// build, and Linux has no Secure Enclave. The YubiKey tooling
/// (`age-plugin-yubikey`, `ykman`) is installed everywhere.
pub fn dependencies() -> Vec<&'static str> {
    dependencies_for(std::env::consts::OS, std::env::consts::ARCH)
}

fn dependencies_for(os: &str, arch: &str) -> Vec<&'static str> {
    let mut tools = vec!["sops", "age"];
    if (os, arch) == ("macos", "aarch64") {
        tools.push("age-plugin-se");
    }
    tools.extend(["age-plugin-yubikey", "ykman"]);
    tools
}

pub use crate::brew::{BREW_BIN, BREW_BIN_ENV};

/// Run `sopsy deps`.
///
/// Probes each dependency and, depending on the flags, reports status
/// (`--check`), prints what it would do (`--dry-run`), or installs the missing
/// tools and upgrades an outdated sops with Homebrew.
pub fn run(ui: &Ui, args: &DepsArgs) -> Result<()> {
    ui.header("sopsy deps");

    let missing = report_and_collect_missing(ui);
    let outdated_sops = report_outdated_sops(ui);

    // `--check`: report only; exit non-zero if anything is missing or outdated.
    if args.check {
        return check_result(ui, &missing, outdated_sops);
    }

    if missing.is_empty() && outdated_sops.is_none() {
        ui.success("all dependencies are already installed — nothing to do");
        return Ok(());
    }

    let install_command = format!("{BREW_BIN} install {}", missing.join(" "));
    let upgrade_command = format!("{BREW_BIN} upgrade sops");

    // `--dry-run`: show the commands without touching the system.
    if args.dry_run {
        if !missing.is_empty() {
            ui.info(format!("dry run — would run: {install_command}"));
        }
        if outdated_sops.is_some() {
            ui.info(format!("dry run — would run: {upgrade_command}"));
        }
        return Ok(());
    }

    brew::ensure_available()?;

    // `deps` is an explicit install command, and `--dry-run` / `--check` already
    // cover previewing, so we install directly rather than prompting again.
    if !missing.is_empty() {
        ui.info(format!("running: {install_command}"));
        brew::install(&missing)?;
        ui.success(format!("installed: {}", missing.join(", ")));
    }
    if let Some(found) = outdated_sops {
        upgrade_sops(ui, found, &upgrade_command)?;
    }
    Ok(())
}

/// The `--check` verdict: fail naming what is missing or outdated.
fn check_result(ui: &Ui, missing: &[&str], outdated_sops: Option<(u32, u32, u32)>) -> Result<()> {
    let mut problems = Vec::new();
    if !missing.is_empty() {
        problems.push(format!(
            "{} missing dependency(ies): {}",
            missing.len(),
            missing.join(", ")
        ));
    }
    if let Some(found) = outdated_sops {
        problems.push(outdated_sops_message(found));
    }
    if problems.is_empty() {
        ui.success("all dependencies are installed");
        return Ok(());
    }
    Err(Error::Validation(problems.join("; ")))
}

/// Upgrade an outdated sops with Homebrew, refusing when Homebrew did not
/// install the sops on `PATH` (upgrading its copy would change nothing).
fn upgrade_sops(ui: &Ui, found: (u32, u32, u32), command: &str) -> Result<()> {
    let managed = sops::resolved_path().is_some_and(|path| brew::manages("sops", &path));
    if !managed {
        return Err(Error::Validation(format!(
            "{}; Homebrew did not install the sops on PATH, so upgrade it yourself \
             (a release from https://github.com/getsops/sops/releases)",
            outdated_sops_message(found)
        )));
    }
    ui.info(format!("running: {command}"));
    brew::upgrade("sops")?;
    match sops::version() {
        Ok(now) if sops::version_supports_post_quantum(now) => {
            ui.success(format!("upgraded sops to {}", sops::display_version(now)));
            Ok(())
        }
        _ => Err(Error::Validation(format!(
            "`{command}` ran, but {}",
            outdated_sops_message(found)
        ))),
    }
}

/// Print a ⚠ line when sops is too old for post-quantum keys, returning its
/// version then.
fn report_outdated_sops(ui: &Ui) -> Option<(u32, u32, u32)> {
    let found = sops::outdated_for_post_quantum()?;
    ui.warn(outdated_sops_message(found));
    Some(found)
}

/// `sops 3.11.0 is older than 3.12.0, …`.
pub(crate) fn outdated_sops_message(found: (u32, u32, u32)) -> String {
    format!(
        "sops {} is older than {}, which post-quantum age keys need",
        sops::display_version(found),
        sops::display_version(sops::POST_QUANTUM_SINCE)
    )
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
            Ok(path) => ui.success(format!("{tool} found at {}", path.display())),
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

    #[test]
    fn dependencies_per_platform() {
        assert!(dependencies_for("macos", "aarch64").contains(&"age-plugin-se"));
        assert!(!dependencies_for("macos", "x86_64").contains(&"age-plugin-se"));
        assert_eq!(
            dependencies_for("linux", "x86_64"),
            ["sops", "age", "age-plugin-yubikey", "ykman"]
        );
        assert_eq!(
            dependencies_for("macos", "aarch64"),
            [
                "sops",
                "age",
                "age-plugin-se",
                "age-plugin-yubikey",
                "ykman"
            ]
        );
    }
}
