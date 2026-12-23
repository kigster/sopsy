//! `sopsy doctor` — health checks for the local setup and repository.
//!
//! The doctor is purely **informational**: it prints a colorful, grouped report
//! of the environment and the current repository and always returns `Ok(())`,
//! even when optional pieces are missing. This keeps its output safe to paste
//! into a bug report or GitHub issue. Hard failures are shown as `✗` lines
//! rather than propagated as errors.
//!
//! Report groups:
//!
//! - **System** — macOS version, processor, Secure Enclave and Touch ID.
//!   These are macOS-only and are `cfg`-gated; on other platforms (e.g. the
//!   Linux CI runner) a neutral "n/a (macOS only)" line is printed instead.
//! - **Tools** — `sops`, `age`, `git` and the installed key-store plugins: where
//!   each is on `PATH`, its version, and the version sopsy's keys need.
//! - **Keys file** — malformed lines, duplicates, permissions and backups of
//!   the per-user keys file.
//! - **Repository** — whether the current directory is inside a git repo and
//!   whether `.sops.yaml` / `.sopsy.yml` are present and parse.
//! - **Ways in** — projects nobody could open without this machine.
//! - **Recipients** — a break-glass emergency key reminder when `.sopsy.yml`
//!   is present but no break-glass recipient is configured.

use std::path::Path;

use crate::cli::DoctorArgs;
use crate::commands::deps::{dependencies, report_installed};
use crate::commands::file_key;
use crate::config::{CHECKSUM_FILE_NAME, CONFIG_FILE_NAME, Config};
use crate::error::{Error, Result};
use crate::git;
#[cfg(any(target_os = "macos", test))]
use crate::hardware::enclave::Presence;
use crate::hardware::vaults::{Finding, VaultKind};
use crate::key_command;
use crate::tools::{self, AGE_POST_QUANTUM, Requirement, SOPS_POST_QUANTUM, Status, Tool};
use crate::ui::{Ui, printable};

mod keys_file;
mod ways_in;

/// External tools sopsy depends on, in the order they are probed.
const REQUIRED_TOOLS: &[&str] = &["sops", "age", "git"];

/// Run the doctor checks.
///
/// Always returns `Ok(())`; problems are reported as `✗`/`⚠` lines so the
/// output is always pasteable and the command is never fatal.
pub fn run(ui: &Ui, args: &DoctorArgs) -> Result<()> {
    ui.header("sopsy doctor");

    system_checks(ui);
    tool_checks(ui);
    store_checks(ui);
    keys_file::check(ui);
    repo_checks(ui);
    ways_in::check(ui, args.all);

    Ok(())
}

// ----- System -------------------------------------------------------------

/// macOS-only system probes (version, processor, Secure Enclave, Touch ID).
///
/// On non-macOS platforms this degrades to a neutral informational line so the
/// command stays cross-platform for CI without ever failing.
fn system_checks(ui: &Ui) {
    ui.header("System");

    #[cfg(target_os = "macos")]
    macos_system_checks(ui);

    #[cfg(not(target_os = "macos"))]
    ui.info("System checks: n/a (macOS only)");
}

/// Severity of a single rendered diagnostic line, decoupling the *decision*
/// (which is pure and unit-testable) from the *rendering* (which writes to the
/// terminal via [`Ui`]).
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Severity {
    /// Rendered as a green success line.
    Success,
    /// Rendered as a yellow warning line.
    Warn,
}

/// Probe macOS-specific properties, tolerating missing/changed tools.
///
/// The actual probes ([`capture_stdout`] / [`capture_combined`]) are the only
/// impure part; the interpretation of their results lives in the pure
/// `*_line` helpers so every branch is exercisable without Apple hardware.
#[cfg(target_os = "macos")]
fn macos_system_checks(ui: &Ui) {
    emit(
        ui,
        macos_version_line(capture_stdout("sw_vers", &["-productVersion"])),
    );
    emit(
        ui,
        arch_line(
            crate::platform::is_apple_silicon(),
            capture_stdout("uname", &["-m"]).as_deref(),
        ),
    );
    emit(ui, enclave_line(Presence::here()));
    // Touch ID detection is best-effort: `bioutil -r` is undocumented and its
    // output format varies, so we never fail on it.
    emit(
        ui,
        touch_id_line(capture_combined("bioutil", &["-r"]).as_deref()),
    );
}

/// Render a `(Severity, message)` decision to the terminal.
#[cfg(target_os = "macos")]
fn emit(ui: &Ui, (severity, message): (Severity, String)) {
    match severity {
        Severity::Success => ui.success(message),
        Severity::Warn => ui.warn(message),
    }
}

/// Interpret the `sw_vers -productVersion` result.
#[cfg(target_os = "macos")]
fn macos_version_line(version: Option<String>) -> (Severity, String) {
    match version {
        Some(version) => (Severity::Success, format!("macOS {version}")),
        None => (
            Severity::Warn,
            "could not determine macOS version (sw_vers unavailable)".to_string(),
        ),
    }
}

/// The processor. `arch` is what `uname -m` says, which is `x86_64` on Apple
/// Silicon too, for an Intel build of sopsy under Rosetta.
#[cfg(any(target_os = "macos", test))]
fn arch_line(is_apple_silicon: bool, arch: Option<&str>) -> (Severity, String) {
    if is_apple_silicon {
        (Severity::Success, "Apple Silicon (arm64)".to_string())
    } else {
        (
            Severity::Warn,
            format!("not Apple Silicon (arch: {})", arch.unwrap_or("unknown")),
        )
    }
}

/// The Secure Enclave, by the same facts as the key store
/// ([`crate::hardware::enclave::probe`]).
#[cfg(any(target_os = "macos", test))]
fn enclave_line(presence: Presence) -> (Severity, String) {
    match presence {
        Presence::Present => (Severity::Success, "Secure Enclave available".to_string()),
        other => (Severity::Warn, other.text().to_string()),
    }
}

/// Interpret the combined `bioutil -r` output for Touch ID status.
#[cfg(target_os = "macos")]
fn touch_id_line(report: Option<&str>) -> (Severity, String) {
    match report {
        Some(out) if out.contains('1') => {
            (Severity::Success, "Touch ID appears configured".to_string())
        }
        Some(_) => (
            Severity::Warn,
            "Touch ID present but may not be enrolled".to_string(),
        ),
        None => (
            Severity::Warn,
            "Touch ID status unknown (bioutil unavailable)".to_string(),
        ),
    }
}

/// Run `bin args...` and return trimmed stdout, or `None` if the tool is
/// missing, fails, or prints nothing.
#[cfg(target_os = "macos")]
fn capture_stdout(bin: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(bin).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

/// Run `bin args...` and return trimmed stdout+stderr combined, ignoring the
/// exit status (some diagnostic tools report via stderr / non-zero status).
/// Returns `None` only when the binary cannot be launched.
#[cfg(target_os = "macos")]
fn capture_combined(bin: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(bin).args(args).output().ok()?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Some(text)
}

// ----- Tools --------------------------------------------------------------

/// Probe the external binaries sopsy orchestrates, reporting their resolved
/// `PATH` location or a not-found `✗` line.
fn tool_checks(ui: &Ui) {
    ui.header("Tools");
    for tool in REQUIRED_TOOLS {
        match crate::hardware_guard::find_on_path(tool) {
            Some(path) => report_installed(ui, tool, &path),
            None => ui.failure(format!("{tool} not found on PATH")),
        }
    }
    // The key-store plugins are optional: which one a member needs depends on
    // where their key lives, and "Key stores" below says what is missing.
    for tool in dependencies() {
        if !REQUIRED_TOOLS.contains(&tool)
            && let Some(path) = crate::hardware_guard::find_on_path(tool)
        {
            report_installed(ui, tool, &path);
        }
    }
    sops_version_check(ui);
    for requirement in tools::key_requirements() {
        // sops has its own line, and age's helpers are the stricter need.
        if ![SOPS_POST_QUANTUM, AGE_POST_QUANTUM].contains(&requirement) {
            tool_version_check(ui, &requirement);
        }
    }
}

/// Warn about a tool too old for a kind of key, or whose version cannot be
/// read. It is a warning here: the repository checks fail when it matters.
fn tool_version_check(ui: &Ui, requirement: &Requirement) {
    let status = requirement.status();
    if status == Status::Missing {
        return;
    }
    if let Some(problem) = requirement.problem(&status) {
        ui.warn(with_remedy(&problem, &status));
    }
}

/// `problem`, pointing at `sopsy deps` when an upgrade solves it.
fn with_remedy(problem: &str, status: &Status) -> String {
    match status {
        Status::Outdated(_) => format!("{problem}: run `sopsy deps`"),
        _ => problem.to_string(),
    }
}

/// Fail for each age or YubiKey plugin that cannot serve a recipient `repo`
/// lists. sops has its own line (see [`post_quantum_recipients_line`]).
fn recipient_tools_check(ui: &Ui, repo: &Path) {
    let needed = match tools::requirements(repo) {
        Ok(needed) => needed,
        Err(err) => {
            ui.warn(format!(
                "could not check which tools the recipients need: {}",
                printable(err)
            ));
            return;
        }
    };
    for requirement in needed.iter().filter(|needed| needed.tool != Tool::Sops) {
        let status = requirement.status();
        if let Some(problem) = requirement.problem(&status) {
            ui.failure(format!(
                ".sops.yaml lists a recipient this machine cannot serve: {}",
                printable(with_remedy(&problem, &status))
            ));
        }
    }
}

/// Report whether sops reads post-quantum age keys (3.12.0+). A sops that is
/// missing was reported above; one whose version cannot be read is a warning.
fn sops_version_check(ui: &Ui) {
    if crate::sops::resolved_path().is_none() {
        return;
    }
    match crate::sops::version() {
        Ok(found) => match sops_version_line(found) {
            Ok(line) => ui.success(line),
            Err(line) => ui.failure(line),
        },
        Err(err) => ui.warn(format!("could not read the sops version: {err}")),
    }
}

/// The sops version line: `Ok` for a success line, `Err` for a failure.
fn sops_version_line(found: (u32, u32, u32)) -> std::result::Result<String, String> {
    if crate::sops::version_supports_post_quantum(found) {
        Ok(format!(
            "sops {} reads post-quantum age keys",
            crate::sops::display_version(found)
        ))
    } else {
        Err(format!(
            "{}: run `sopsy deps`, or upgrade it ({})",
            SOPS_POST_QUANTUM.outdated_message(found),
            crate::sops::UPGRADE_HINT
        ))
    }
}

/// Report on a `.sops.yaml` that lists post-quantum recipients. A sops whose
/// version is unreadable may well read them, so that is only a warning.
fn post_quantum_recipients_check(ui: &Ui) {
    use crate::sops::Support;

    let support = crate::sops::post_quantum_support();
    if matches!(support, Support::Unreadable(_)) {
        ui.warn(format!(
            ".sops.yaml lists post-quantum recipients, and the version of sops is not known: \
             encrypting, editing and re-keying need sops {} or newer",
            crate::sops::display_version(crate::sops::POST_QUANTUM_SINCE)
        ));
        return;
    }
    match post_quantum_recipients_line(support.allows_post_quantum()) {
        Ok(line) => ui.info(line),
        Err(line) => ui.failure(line),
    }
}

/// The line for a `.sops.yaml` that lists post-quantum recipients: `Ok` (an
/// info line) when the installed sops reads them, `Err` (a failure) otherwise.
fn post_quantum_recipients_line(sops_reads_them: bool) -> std::result::Result<String, String> {
    if sops_reads_them {
        Ok(
            ".sops.yaml lists post-quantum recipients: every member needs sops 3.12.0 or newer"
                .to_string(),
        )
    } else {
        Err(format!(
            ".sops.yaml lists post-quantum recipients, which this sops cannot read: \
             encrypting, editing and re-keying fail until you upgrade it (`sopsy deps`, {})",
            crate::sops::UPGRADE_HINT
        ))
    }
}

// ----- Key stores ---------------------------------------------------------

/// Probe every private-key store and show the `auto` order, so a member can
/// see where `sopsy join` would put their key and why.
fn store_checks(ui: &Ui) {
    use crate::hardware::{self, Availability, Store, yubikey};

    ui.header("Key stores");
    for store in Store::ALL {
        if let Store::Vault(vault) = store
            && !vault.picked_by_auto()
        {
            vault_checks(ui, vault);
            continue;
        }
        let label = format!(
            "{store} ({}, {})",
            store.display_name(),
            store.kind().as_str()
        );
        match store.probe() {
            Availability::Ready => match (store == Store::YubiKey).then(yubikey::doubt).flatten() {
                Some(doubt) => ui.warn(format!("{label}: {doubt}")),
                None => ui.success(format!("{label}: available")),
            },
            Availability::MissingTool { install } => ui.failure(format!(
                "{label}: its tool is not installed, run `{install}`"
            )),
            Availability::NeedsManualInstall { how } => {
                ui.failure(format!("{label}: its tool is not installed. {how}"))
            }
            Availability::Unavailable { reason } => ui.info(format!("{label}: {reason}")),
        }
    }
    file_key::warn_about_keys_file(ui);
    // Inside a sopsy repository, its allow list shapes (and filters) `auto`.
    // A config that fails to load is reported by the repository checks; an
    // invalid `key_policy` is reported here, where it changes the outcome.
    let config = crate::commands::recipient::current_repo_root()
        .ok()
        .and_then(|repo| Config::load_from_dir(&repo).ok());
    if config.as_ref().is_some_and(Config::allows_only_file_store) {
        ui.failure("auto: the repository allows no store sopsy has; see its key policy below");
        return;
    }
    let allowed = match config.map(|config| config.allowed_stores()) {
        Some(Ok(allowed)) => allowed,
        Some(Err(err)) => {
            ui.failure(format!("key policy: {err}"));
            return;
        }
        None => None,
    };
    match hardware::priority(allowed.as_deref()) {
        Ok((order, source)) => {
            ui.info(format!(
                "auto order ({}): {}",
                source.as_str(),
                hardware::names(&order)
            ));
            match hardware::candidates(None, allowed.as_deref(), &order, Store::probe) {
                Ok(ready) => ui.success(format!("auto would use: {}", ready[0])),
                Err(err) => ui.failure(format!("auto: {err}")),
            }
        }
        Err(err) => ui.failure(err.to_string()),
    }
}

/// Report each requirement of a vault that only `--store` picks. One that is
/// not met is a warning to a member who keeps a key there, and plain
/// information to everyone else.
fn vault_checks(ui: &Ui, vault: VaultKind) {
    let in_use = vault.holds_a_key();
    ui.info(format!(
        "{} ({}, software): {}",
        vault.id(),
        vault.display_name(),
        if in_use {
            "holds a key of yours"
        } else {
            "used only with --store"
        }
    ));
    for finding in vault.diagnose() {
        match finding {
            Finding::Met(line) => ui.success(format!("  {line}")),
            Finding::Unmet(line) if in_use => ui.warn(format!("  {line}")),
            Finding::Unmet(line) | Finding::Note(line) => ui.info(format!("  {line}")),
        }
    }
    if in_use && key_command::is_users_own() {
        ui.warn(format!(
            "  {} is set, so sops gets its key from that command and not from here",
            key_command::KEY_COMMAND_ENV
        ));
    }
}

// ----- Repository ---------------------------------------------------------

/// Inspect the repository containing the current directory: git presence,
/// `.sops.yaml`, `.sopsy.yml`, and (transitively) the break-glass recipient.
fn repo_checks(ui: &Ui) {
    ui.header("Repository");

    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            ui.failure(format!("could not determine current directory: {err}"));
            return;
        }
    };

    let root = match git::repo_root(&cwd) {
        Ok(root) => {
            ui.success("inside a git repository");
            root
        }
        Err(Error::NotAGitRepo) => {
            ui.failure("not inside a git repository");
            return;
        }
        Err(err) => {
            ui.failure(format!(
                "git cannot read the repository: {}",
                printable(err)
            ));
            return;
        }
    };

    // `.sops.yaml` — consumed by sops itself; we only verify it parses as YAML.
    let sops_yaml = root.join(".sops.yaml");
    if let Err(err) = crate::fs_guard::require_real_repo_file(&sops_yaml) {
        ui.failure(err.to_string());
    } else if sops_yaml.exists() {
        match parse_yaml(&sops_yaml) {
            Ok(()) => {
                ui.success(".sops.yaml present and parses");
                if matches!(crate::sops::lists_post_quantum_recipient(&root), Ok(true)) {
                    post_quantum_recipients_check(ui);
                }
                recipient_tools_check(ui, &root);
            }
            Err(err) => ui.failure(format!(
                ".sops.yaml present but failed to parse: {}",
                printable(err)
            )),
        }
    } else {
        ui.failure(".sops.yaml missing (run `sopsy init`)");
    }

    // `.sopsy.yml` — sopsy's own metadata; parse it into the typed `Config`.
    // Loaded *unverified*: the doctor is the one place allowed to read a file
    // whose checksum is stale, because its job is to repair the checksum.
    let sopsy_yml = root.join(CONFIG_FILE_NAME);
    if let Err(err) = crate::fs_guard::require_real_repo_file(&sopsy_yml) {
        ui.failure(err.to_string());
    } else if sopsy_yml.exists() {
        match Config::load_unverified(&sopsy_yml) {
            Ok((config, raw)) => {
                ui.success(format!("{CONFIG_FILE_NAME} present and parses"));
                checksum_check(ui, &sopsy_yml, &config, &raw);
                file_key::warn_about_config(ui, &config);
                empty_policy_check(ui, &config);
                unknown_settings_check(ui, &config);
                recipient_checks(ui, &config);
            }
            Err(err) => {
                let folder = format!("{}/", root.display());
                ui.failure(format!(
                    "{CONFIG_FILE_NAME} present but failed to parse: {}",
                    printable(err.to_string().replace(&folder, ""))
                ));
            }
        }
    } else {
        ui.warn(format!("{CONFIG_FILE_NAME} missing (run `sopsy init`)"));
    }
}

/// Warn about a `key_policy` with an empty list. sopsy never writes one: it
/// leaves `key_policy` out of an unrestricted repository.
fn empty_policy_check(ui: &Ui, config: &Config) {
    if config.has_empty_key_policy() {
        ui.warn(format!(
            "key_policy.allowed in {CONFIG_FILE_NAME} is empty, which allows every key store. List \
             the stores members may use, or remove key_policy if every store is meant."
        ));
    }
}

/// Name the settings this version of sopsy does not know. sopsy keeps them, so
/// nothing else would ever tell a misspelt one from a newer sopsy's.
fn unknown_settings_check(ui: &Ui, config: &Config) {
    let names = config.unknown_setting_names();
    if !names.is_empty() {
        ui.info(format!(
            "{CONFIG_FILE_NAME} has settings this version of sopsy does not know: {}. It keeps \
             them, but they do nothing here. Check the spelling, or upgrade sopsy if a newer \
             version added them.",
            names.join(", ")
        ));
    }
}

/// Verify the `.sopsy.sha` integrity sidecar against the current bytes of
/// `.sopsy.yml`, writing a fresh checksum when it is missing or stale.
///
/// This is the doctor's only mutation, and deliberately so: `Config::load`
/// refuses a mismatched checksum, so running the doctor is how an operator
/// blesses a legitimate manual edit.
fn checksum_check(ui: &Ui, config_path: &Path, config: &Config, raw: &str) {
    let expected = config.compute_checksum(raw);
    let sha_path = Config::checksum_path(config_path);
    if let Err(err) = crate::fs_guard::require_real_repo_file(&sha_path) {
        ui.failure(err.to_string());
        return;
    }
    let stored = match crate::regular_file::read_text(&sha_path) {
        Ok(stored) => Some(stored),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            ui.failure(format!(
                "cannot read {CHECKSUM_FILE_NAME}, so it was left alone: {err}"
            ));
            return;
        }
    };
    if stored.as_deref().map(str::trim) == Some(expected.as_str()) {
        ui.success(format!("{CHECKSUM_FILE_NAME} integrity checksum verified"));
        return;
    }
    let reason = if stored.is_none() {
        "missing"
    } else {
        "stale (file was edited outside sopsy)"
    };
    match crate::fs_guard::write_real_repo_file(&sha_path, format!("{expected}\n")) {
        Ok(()) => ui.warn(format!(
            "{CHECKSUM_FILE_NAME} was {reason} — repaired; review `git diff \
             {CONFIG_FILE_NAME}` and commit both files together"
        )),
        Err(err) => ui.failure(format!(
            "{CHECKSUM_FILE_NAME} was {reason} and could not be repaired: {err}"
        )),
    }
}

/// Verify that the file at `path` is syntactically valid YAML.
fn parse_yaml(path: &Path) -> Result<()> {
    let raw = crate::regular_file::read_text(path)?;
    let _: serde_yaml_ng::Value = serde_yaml_ng::from_str(&raw)?;
    Ok(())
}

// ----- Recipients ---------------------------------------------------------

/// Report on the configured recipients, warning loudly when no break-glass
/// emergency key exists.
fn recipient_checks(ui: &Ui, config: &Config) {
    ui.header("Recipients");

    if config.recipients.is_empty() {
        ui.warn("no recipients configured");
    } else {
        ui.success(format!(
            "{} recipient(s) configured",
            config.recipients.len()
        ));
    }

    match config.break_glass_recipient() {
        Some(recipient) => {
            ui.success(format!(
                "break-glass recipient configured: {}",
                printable(&recipient.name)
            ));
        }
        None => {
            ui.warn("no break-glass emergency recipient configured");
            ui.warn(
                "> [!CAUTION] Create a break-glass key pair and store it offline in a \
                 vault (e.g. 1Password) that only a few admins can access.",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sops_version_line_names_the_post_quantum_floor() {
        assert_eq!(
            sops_version_line((3, 13, 3)).unwrap(),
            "sops 3.13.3 reads post-quantum age keys"
        );
        let line = sops_version_line((3, 11, 0)).unwrap_err();
        assert!(line.contains("sops 3.11.0 is older than 3.12.0"), "{line}");
        assert!(line.contains("brew upgrade sops"), "{line}");
    }

    #[test]
    fn post_quantum_recipients_fail_only_on_an_old_sops() {
        assert!(post_quantum_recipients_line(true).is_ok());
        let line = post_quantum_recipients_line(false).unwrap_err();
        assert!(line.contains("brew upgrade sops"), "{line}");
    }
    use crate::config::Recipient;
    use crate::ui::Ui;

    /// A quiet, non-interactive `Ui` suitable for exercising the print paths.
    fn ui() -> Ui {
        Ui::new(false, false, false)
    }

    #[test]
    #[serial_test::serial]
    fn run_is_always_ok() {
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_support::EnvGuard::with_user_files_in(dir.path());
        // The doctor is informational and must never fail, regardless of the
        // surrounding environment.
        run(&ui(), &DoctorArgs::default()).unwrap();
    }

    #[test]
    fn parse_yaml_accepts_valid_and_rejects_invalid() {
        let dir = assert_fs::TempDir::new().unwrap();
        let good = dir.path().join("good.yaml");
        std::fs::write(&good, "a: 1\nb: [1, 2, 3]\n").unwrap();
        assert!(parse_yaml(&good).is_ok());

        let bad = dir.path().join("bad.yaml");
        // Unbalanced flow mapping is a YAML syntax error.
        std::fs::write(&bad, "a: [1, 2\n").unwrap();
        assert!(parse_yaml(&bad).is_err());

        // A missing file surfaces an I/O error rather than panicking.
        assert!(parse_yaml(&dir.path().join("missing.yaml")).is_err());
    }

    #[test]
    fn checksum_check_verifies_and_repairs() {
        let dir = assert_fs::TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("admin", "age1admin"));
        let path = cfg.save_to_dir(dir.path()).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let sha_path = Config::checksum_path(&path);

        // Fresh save → verified, sidecar untouched.
        checksum_check(&ui(), &path, &cfg, &raw);
        let good = std::fs::read_to_string(&sha_path).unwrap();

        // Missing sidecar → repaired (rewritten identically).
        std::fs::remove_file(&sha_path).unwrap();
        checksum_check(&ui(), &path, &cfg, &raw);
        assert_eq!(std::fs::read_to_string(&sha_path).unwrap(), good);

        // Stale sidecar (hand edit happened) → repaired to match current bytes.
        std::fs::write(&sha_path, "0000\n").unwrap();
        checksum_check(&ui(), &path, &cfg, &raw);
        assert_eq!(std::fs::read_to_string(&sha_path).unwrap(), good);
        assert!(
            Config::load(&path).is_ok(),
            "a repaired checksum must satisfy the strict loader"
        );
    }

    /// Issue #100: the repaired `.sopsy.sha` keeps its mode, and a symlinked
    /// one is reported, never written through.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn checksum_repair_keeps_the_mode_and_refuses_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = assert_fs::TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        let path = cfg.save_to_dir(dir.path()).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let sha_path = Config::checksum_path(&path);
        let good = std::fs::read_to_string(&sha_path).unwrap();

        std::fs::write(&sha_path, "0000\n").unwrap();
        std::fs::set_permissions(&sha_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        checksum_check(&ui(), &path, &cfg, &raw);
        assert_eq!(std::fs::read_to_string(&sha_path).unwrap(), good);
        let mode = std::fs::metadata(&sha_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        let shared = dir.path().join("shared.sha");
        std::fs::remove_file(&sha_path).unwrap();
        std::fs::write(&shared, "0000\n").unwrap();
        std::os::unix::fs::symlink("shared.sha", &sha_path).unwrap();
        checksum_check(&ui(), &path, &cfg, &raw);
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), "0000\n");
    }

    /// Review of #102: the `.sopsy.sha` repair is opened without following a
    /// link swapped in after the doctor's own check.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn checksum_repair_refuses_a_link_swapped_in_before_the_open() {
        use crate::fs_guard::race::swap_in_link;
        let dir = assert_fs::TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        let path = cfg.save_to_dir(dir.path()).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let sha_path = Config::checksum_path(&path);
        std::fs::write(&sha_path, "0000\n").unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "KEEP").unwrap();
        let ((), swapped) = swap_in_link(&sha_path, &victim, || {
            checksum_check(&ui(), &path, &cfg, &raw)
        });
        assert!(swapped, "the repair did not go through fs_guard");
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");
    }

    #[test]
    fn recipient_checks_cover_all_branches() {
        // Empty recipients + no break-glass.
        recipient_checks(&ui(), &Config::default());

        // Recipients present, but still no break-glass key.
        let mut cfg = Config::default();
        cfg.recipients.push(Recipient::new("alice", "age1alice"));
        recipient_checks(&ui(), &cfg);

        // A break-glass recipient is configured.
        cfg.recipients.push(Recipient {
            break_glass: true,
            ..Recipient::new("break-glass", "age1emergency")
        });
        recipient_checks(&ui(), &cfg);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_version_line_branches() {
        assert_eq!(
            macos_version_line(Some("15.0".to_string())),
            (Severity::Success, "macOS 15.0".to_string())
        );
        assert_eq!(macos_version_line(None).0, Severity::Warn);
    }

    #[test]
    fn an_intel_mac_is_not_told_that_only_apple_silicon_has_an_enclave() {
        let (severity, text) = arch_line(true, Some("x86_64"));
        assert_eq!(severity, Severity::Success);
        assert!(text.contains("Apple Silicon"), "{text}");
        for (arch, named) in [(Some("x86_64"), "x86_64"), (None, "unknown")] {
            let (severity, text) = arch_line(false, arch);
            assert_eq!(severity, Severity::Warn);
            assert!(text.contains(named), "{text}");
        }

        // An Intel Mac with a T2 chip has one like any other.
        assert_eq!(
            enclave_line(Presence::Present),
            (Severity::Success, "Secure Enclave available".to_string())
        );
        for presence in [Presence::Virtual, Presence::Absent, Presence::Unknown] {
            let (severity, text) = enclave_line(presence);
            assert_eq!(severity, Severity::Warn);
            assert!(!text.contains("available"), "{text}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn touch_id_line_branches() {
        assert_eq!(touch_id_line(Some("Biometrics: 1")).0, Severity::Success);
        assert_eq!(touch_id_line(Some("no digits here")).0, Severity::Warn);
        assert_eq!(touch_id_line(None).0, Severity::Warn);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn emit_renders_both_severities() {
        emit(&ui(), (Severity::Success, "ok".to_string()));
        emit(&ui(), (Severity::Warn, "careful".to_string()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[serial_test::serial]
    fn capture_helpers_handle_success_failure_and_missing() {
        // Success with output.
        assert_eq!(capture_stdout("echo", &["hi"]).as_deref(), Some("hi"));
        // Success but empty output → None.
        assert!(capture_stdout("true", &[]).is_none());
        // Non-zero exit → None.
        assert!(capture_stdout("false", &[]).is_none());
        // Missing binary → None.
        assert!(capture_stdout("sopsy-no-such-bin-xyz", &[]).is_none());

        // capture_combined returns Some even on failure, None only when the
        // binary cannot be launched.
        assert!(capture_combined("false", &[]).is_some());
        assert!(capture_combined("sopsy-no-such-bin-xyz", &[]).is_none());
    }
}
