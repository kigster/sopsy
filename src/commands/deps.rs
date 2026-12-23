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
//! `deps` offers `brew upgrade sops` (see [`crate::sops::upgrade`]). An
//! outdated sops is a warning, not a failure: it still reads classic keys.
//! `--check` fails on it only in a repository whose `.sops.yaml` lists a
//! post-quantum recipient.
//!
//! Homebrew itself is driven through [`crate::brew`].

use crate::brew;
use crate::cli::DepsArgs;
use crate::error::{Error, Result};
use crate::hardware::enclave;
use crate::platform::Platform;
use crate::sops::{self, Support, upgrade};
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

/// Run `sopsy deps`.
///
/// Probes each dependency and, depending on the flags, reports status
/// (`--check`), prints what it would do (`--dry-run`), or installs the missing
/// tools and upgrades an outdated sops with Homebrew.
pub fn run(ui: &Ui, args: &DepsArgs) -> Result<()> {
    ui.header("sopsy deps");

    let missing = report_and_collect_missing(ui);
    let outdated_sops = report_sops_support(ui);

    // `--check`: report only; exit non-zero if anything is missing, or sops is
    // too old for a repository that already lists post-quantum keys.
    if args.check {
        return check_result(ui, &missing, outdated_sops);
    }

    if missing.is_empty() && outdated_sops.is_none() {
        ui.success("all dependencies are already installed — nothing to do");
        return Ok(());
    }

    let install_command = format!("{BREW_BIN} install {}", missing.join(" "));

    // `--dry-run`: show the commands without touching the system.
    if args.dry_run {
        if !missing.is_empty() {
            ui.info(format!("dry run — would run: {install_command}"));
        }
        if outdated_sops.is_some() {
            ui.info(format!("dry run — would run: {}", upgrade::UPGRADE_COMMAND));
        }
        return Ok(());
    }

    // `deps` is an explicit install command, and `--dry-run` / `--check` already
    // cover previewing, so missing tools are installed without a prompt. An
    // outdated sops is a change to a tool the user already has, so its
    // upgrade needs consent (see `sops::upgrade::confirm`).
    if !missing.is_empty() {
        brew::ensure_available()?;
        ui.info(format!("running: {install_command}"));
        brew::install(&missing)?;
        ui.success(format!("installed: {}", missing.join(", ")));
    }
    if let Some(found) = outdated_sops {
        upgrade_sops(ui, found)?;
    }
    Ok(())
}

/// The `--check` verdict: fail naming what is missing, or an outdated sops
/// in a repository that lists post-quantum recipients. An outdated sops
/// elsewhere was already reported as a warning: it still reads classic keys.
fn check_result(ui: &Ui, missing: &[&str], outdated_sops: Option<(u32, u32, u32)>) -> Result<()> {
    let mut problems = Vec::new();
    if !missing.is_empty() {
        problems.push(format!(
            "{} missing dependency(ies): {}",
            missing.len(),
            missing.join(", ")
        ));
    }
    if let Some(found) = outdated_sops
        && repository_lists_post_quantum()?
    {
        problems.push(format!(
            "{}, and this repository's {} lists one",
            upgrade::outdated_message(found),
            sops::SOPS_CONFIG_FILE
        ));
    }
    if problems.is_empty() {
        ui.success("all dependencies are installed");
        return Ok(());
    }
    Err(Error::Validation(problems.join("; ")))
}

/// Whether the current repository's `.sops.yaml` lists a post-quantum
/// recipient; `false` outside a repository.
fn repository_lists_post_quantum() -> Result<bool> {
    match crate::commands::recipient::current_repo_root() {
        Ok(root) => sops::lists_post_quantum_recipient(&root),
        Err(_) => Ok(false),
    }
}

/// Offer `brew upgrade sops` for an outdated sops. Declining, or a sops
/// Homebrew did not install, only warns; a failed upgrade is an error.
fn upgrade_sops(ui: &Ui, found: (u32, u32, u32)) -> Result<()> {
    match upgrade::upgrade_outdated(ui, found) {
        upgrade::Upgrade::Upgraded(now) => {
            ui.success(format!("upgraded sops to {}", sops::display_version(now)));
            Ok(())
        }
        upgrade::Upgrade::Declined => {
            ui.warn(format!(
                "Skipped; run `sopsy deps --yes`, or `{}`, to upgrade it later.",
                upgrade::UPGRADE_COMMAND
            ));
            Ok(())
        }
        upgrade::Upgrade::NotManaged => {
            ui.warn(
                "Homebrew did not install the sops on PATH, so upgrade it yourself \
                 (a release from https://github.com/getsops/sops/releases); until then \
                 new keys are classic X25519",
            );
            Ok(())
        }
        upgrade::Upgrade::StillOutdated(now) => Err(Error::Validation(format!(
            "`{}` ran, but {}",
            upgrade::UPGRADE_COMMAND,
            upgrade::outdated_message(now)
        ))),
        upgrade::Upgrade::Failed(err) => Err(err),
    }
}

/// Print a ⚠ line when sops is too old for post-quantum keys or its version
/// cannot be read, returning the outdated version.
fn report_sops_support(ui: &Ui) -> Option<(u32, u32, u32)> {
    match sops::post_quantum_support() {
        Support::Outdated(found) => {
            ui.warn(upgrade::outdated_message(found));
            Some(found)
        }
        Support::Unreadable(reason) => {
            ui.warn(format!("could not read the sops version: {reason}"));
            None
        }
        Support::PostQuantum(_) | Support::Missing => None,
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
    use crate::ui::Answer;

    #[test]
    fn no_terminal_and_no_yes_never_upgrades_sops() {
        let ui = Ui::new(false, false, false);
        assert!(!upgrade::confirm(&ui, (3, 11, 0)).unwrap());
        let ui = Ui::new(false, false, false).with_yes_flag(true);
        assert!(upgrade::confirm(&ui, (3, 11, 0)).unwrap());
    }

    #[test]
    fn an_interactive_run_asks_before_upgrading_sops() {
        let ui = Ui::scripted(vec![Answer::Yes(false)]);
        assert!(!upgrade::confirm(&ui, (3, 11, 0)).unwrap());
        let ui = Ui::scripted(vec![Answer::Yes(true)]);
        assert!(upgrade::confirm(&ui, (3, 11, 0)).unwrap());
    }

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
        let result = upgrade_sops(&ui, (3, 11, 0));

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
}
