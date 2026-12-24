//! `sopsy recipient` — manage repository recipients.
//!
//! These subcommands keep two files in sync:
//!
//! - `.sopsy.yml` — sopsy's own metadata (human-readable names + the
//!   break-glass marker), modelled by [`crate::config::Config`].
//! - `.sops.yaml` — consumed by `sops` itself; each `creation_rules` entry's
//!   `age:` list must contain every recipient's public key so they can decrypt.
//!
//! After mutating both files, sopsy re-wraps the existing encrypted files for
//! the new recipient set (unless `--no-updatekeys`). `sops updatekeys` (3.x)
//! operates on one file at a time and has no recursive mode, so sopsy
//! discovers the managed files and runs `sops updatekeys -y` on each.

use std::path::{Path, PathBuf};

use owo_colors::OwoColorize;
use serde_yaml_ng::Value;

use crate::cli::{RecipientAddArgs, RecipientCommand, RecipientKeygenArgs, RecipientRemoveArgs};
use crate::commands::key_tools::require_rekeying_tools;
use crate::commands::{file_key, keys};
use crate::config::{CONFIG_FILE_NAME, Config, MemberState, Recipient};
use crate::error::{Error, Result};
use crate::hardware::{StoreKind, retired};
use crate::shell_words;
use crate::signals::Interrupts;
use crate::sops::parse_age_keys;
use crate::ui::{Ui, printable};
use crate::{age, git, sops};

/// Conventional name of the `sops` configuration file.
mod ceremony;
mod ci_key;
mod ci_preflight;
mod discovery;
mod key_files;
mod key_pipe;
mod portable_key;
mod rotate;

pub(crate) use ceremony::break_glass_in_init;
pub(crate) use discovery::{
    Fallback, Limits, collect_encrypted_files, discover_and_warn, discover_encrypted_files,
    globs_select, is_hard_linked, preflight_rekey, preflight_rekey_with_own_key,
    survey_encrypted_files, verify_before_rewrite,
};

pub(crate) use crate::sops::SOPS_CONFIG_FILE as SOPS_CONFIG_FILE_NAME;

/// When set, interactive confirmations (`break-glass`'s press-ENTER, `approve`'s
/// vouch prompt) are assumed. Intended for automation and tests; in real use the
/// operator should confirm interactively.
pub(crate) use crate::ui::ASSUME_YES_ENV;

/// Best-effort current system username from `$USER` / `$LOGNAME`.
///
/// Shared by `init` (default key owner), `join` (recorded as the requester's
/// `username`), and `approve` (identifies the approver for provenance).
pub(crate) fn system_username() -> Option<String> {
    for var in ["USER", "LOGNAME"] {
        if let Ok(value) = std::env::var(var) {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

/// Dispatch a `recipient` subcommand.
pub fn run(ui: &Ui, command: &RecipientCommand) -> Result<()> {
    match command {
        RecipientCommand::Add(args) => add(ui, args),
        RecipientCommand::Remove(args) => remove(ui, args),
        RecipientCommand::List => list(ui),
        RecipientCommand::Keygen(args) => keygen(ui, args),
        RecipientCommand::Rotate(args) => rotate::rotate(ui, args),
        RecipientCommand::BreakGlass(args) => ceremony::break_glass(ui, args),
        RecipientCommand::Ci(args) => ci_key::ci(ui, args),
    }
}

/// Locate the repository root containing the current directory.
pub(crate) fn current_repo_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    git::repo_root(&cwd)
}

/// Load `.sopsy.yml`, turning a missing file into a friendly hint.
pub(crate) fn load_config(repo: &Path) -> Result<Config> {
    match Config::load_from_dir(repo) {
        Ok(config) => Ok(config),
        Err(Error::FileNotFound(_)) => Err(Error::Validation(format!(
            "{CONFIG_FILE_NAME} not found in {} — run `sopsy init` first",
            repo.display()
        ))),
        Err(other) => Err(other),
    }
}

/// The `.sopsy.yml` in `repo`, or `None` when there is none. One that is there
/// but cannot be loaded is an error: its rules exist and nobody knows them, so
/// it never counts as a repository without rules.
fn find_config(repo: &Path) -> Result<Option<Config>> {
    match Config::load_from_dir(repo) {
        Ok(config) => Ok(Some(config)),
        Err(Error::FileNotFound(_)) => Ok(None),
        Err(other) => Err(other),
    }
}

/// [`find_config`] for the repository holding the current directory; `None`
/// outside a repository. A repository git cannot read is an error too.
fn current_config() -> Result<Option<Config>> {
    match current_repo_root() {
        Ok(repo) => find_config(&repo),
        Err(Error::NotAGitRepo) => Ok(None),
        Err(other) => Err(other),
    }
}

/// The `encrypted_globs` of `repo`'s `.sopsy.yml`, or the built-in defaults
/// when there is none. One that cannot be loaded is an error: re-keying by the
/// defaults would miss files.
pub(crate) fn configured_globs(repo: &Path) -> Result<Vec<String>> {
    let config = find_config(repo)?.unwrap_or_default();
    Ok(config.encrypted_globs)
}

/// Resolve and validate the path to `.sops.yaml` inside `repo`.
/// Every committable file a membership change touches: the three config files
/// (`.sops.yaml`, `.sopsy.yml`, `.sopsy.sha`) plus every managed encrypted file
/// (which `sops updatekeys` re-wraps). Handed to [`crate::git::stage_and_advise`]
/// for the `--git` flow; absent entries are skipped there.
pub(crate) fn membership_paths(repo: &Path) -> Result<Vec<PathBuf>> {
    let sopsy = repo.join(CONFIG_FILE_NAME);
    let mut paths = vec![
        repo.join(SOPS_CONFIG_FILE_NAME),
        sopsy.clone(),
        Config::checksum_path(&sopsy),
    ];
    paths.extend(collect_encrypted_files(repo, &configured_globs(repo)?)?);
    Ok(paths)
}

/// How to remove the entry called `name`, after "drop the request" or "remove
/// this one". The name can be someone else's, from a pull request.
pub(crate) fn how_to_remove(name: &str) -> String {
    match shell_words::argument(name) {
        Some(name) => format!("with `sopsy recipient remove {name}`"),
        None => format!(
            "by hand (its name {}, so take the entry out of {CONFIG_FILE_NAME} and run \
             `sopsy doctor` to accept the edit)",
            shell_words::NOT_SHOWN
        ),
    }
}

/// When `--git` was passed, `git add` the membership file set and print
/// commit/PR instructions. A no-op otherwise. Errors propagate: staging is the
/// user's explicit request, so a failure to stage should be surfaced.
pub(crate) fn maybe_stage(ui: &Ui, repo: &Path, subject: &str) -> Result<()> {
    if ui.stage_requested() {
        let paths = membership_paths(repo)?;
        crate::git::stage_and_advise(ui, repo, &paths, subject)?;
    }
    Ok(())
}

pub(crate) fn sops_config_path(repo: &Path) -> Result<PathBuf> {
    let path = repo.join(SOPS_CONFIG_FILE_NAME);
    crate::fs_guard::require_real_repo_file(&path)?;
    if !path.exists() {
        return Err(Error::Validation(format!(
            "{SOPS_CONFIG_FILE_NAME} not found in {} — run `sopsy init` first",
            repo.display()
        )));
    }
    Ok(path)
}

/// [`Ui::select`] among member `names`, which are shown with their control
/// characters escaped; the name picked is returned as it is.
fn select_member(ui: &Ui, prompt: &str, flag: &str, mut names: Vec<String>) -> Result<String> {
    let shown: Vec<String> = names.iter().map(printable).collect();
    let picked = ui.select(prompt, flag, shown.clone())?;
    let mut matching = (0..shown.len()).filter(|&index| shown[index] == picked);
    match (matching.next(), matching.next()) {
        (Some(index), None) => Ok(names.swap_remove(index)),
        _ => Err(Error::Validation(format!(
            "several members are shown as `{picked}`, so sopsy cannot tell which you picked; \
             pass the name with {flag}"
        ))),
    }
}

/// Add a recipient to both configuration files and re-encrypt existing secrets.
fn add(ui: &Ui, args: &RecipientAddArgs) -> Result<()> {
    ui.header("sopsy recipient add");

    let repo = current_repo_root()?;
    let mut config = load_config(&repo)?;
    if args.break_glass {
        file_key::warn_about_config(ui, &config);
    } else {
        file_key::warn_before_policy_check(ui, &config);
    }
    let sops_config = sops_config_path(&repo)?;

    // Resolve the name and public key from flags, or prompt interactively.
    let name = match args.resolved_name() {
        Some(name) => name.to_string(),
        None => ui.text("Recipient name:", "--name")?,
    };
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err(Error::Validation("recipient name must not be empty".into()));
    }

    let public_key = match args.public_key.as_deref() {
        Some(key) => key.to_string(),
        None => ui.text("Recipient age public key (age1…):", "--public-key")?,
    };
    let public_key = public_key.trim().to_string();
    if public_key.is_empty() {
        return Err(Error::Validation(
            "recipient public key must not be empty".into(),
        ));
    }

    // Member keys must come from a store the repository allows; break-glass
    // keys are portable by design and exempt.
    let store = if args.break_glass {
        None
    } else {
        keys::check_allowed(
            config.allowed_stores()?.as_deref(),
            &public_key,
            args.store.and_then(|s| s.store()),
        )?
    };

    // Reject duplicates by name or by key.
    if config.recipient(&name).is_some() {
        return Err(Error::Validation(format!(
            "a recipient named `{}` already exists",
            printable(&name)
        )));
    }
    if let Some(existing) = config
        .recipients
        .iter()
        .find(|r| r.public_key == public_key)
    {
        return Err(Error::Validation(format!(
            "public key is already registered as `{}`",
            printable(&existing.name)
        )));
    }

    // Refuse a re-key through a symlink before changing anything.
    if !args.no_updatekeys {
        preflight_rekey_with_own_key(ui, &repo, &config.encrypted_globs, Fallback::Warn)?;
        require_rekeying_tools(ui, &repo, &[&public_key], None)?;
    }

    // Snapshot the config files so a failed re-encryption rolls back cleanly,
    // never leaving a recipient listed that the secrets were not re-wrapped for.
    let snapshot = ConfigSnapshot::capture(&repo, &sops_config)?;

    // Append to `.sopsy.yml`.
    let recipient = Recipient {
        break_glass: args.break_glass,
        ..Recipient::new(&name, &public_key).with_store(store)
    };
    config.recipients.push(recipient);
    config.save_to_dir(&repo)?;
    let shown = printable(&name);
    ui.success(format!("recorded `{shown}` in {CONFIG_FILE_NAME}"));

    // Append to every age-based creation rule in `.sops.yaml`.
    let modified = add_key_to_sops_yaml(&sops_config, &public_key)?;
    if modified == 0 {
        ui.warn(format!(
            "no `age:` creation_rules matched in {SOPS_CONFIG_FILE_NAME}; left unchanged"
        ));
    } else {
        ui.success(format!(
            "added the key to {modified} creation rule(s) in {SOPS_CONFIG_FILE_NAME}"
        ));
    }

    if args.break_glass {
        ui.info(format!("`{shown}` is marked as the break-glass recipient"));
    }

    if let Err(err) = run_updatekeys(ui, &repo, args.no_updatekeys, Fallback::Warn) {
        return Err(snapshot.roll_back(ui, err, "no recipient was added"));
    }

    ui.success(format!("recipient `{shown}` added"));
    maybe_stage(ui, &repo, &format!("Add sopsy recipient {name}"))?;
    Ok(())
}

/// Remove a recipient from both configuration files and re-encrypt secrets.
fn remove(ui: &Ui, args: &RecipientRemoveArgs) -> Result<()> {
    ui.header("sopsy recipient remove");

    let repo = current_repo_root()?;
    let mut config = load_config(&repo)?;
    file_key::warn_about_config(ui, &config);
    let sops_config = sops_config_path(&repo)?;

    let name = match args.resolved_name() {
        Some(name) => name.to_string(),
        None => {
            let options: Vec<String> = config.recipients.iter().map(|r| r.name.clone()).collect();
            if options.is_empty() {
                return Err(Error::Validation(
                    "there are no recipients to remove".into(),
                ));
            }
            select_member(ui, "Recipient to remove:", "--name", options)?
        }
    };
    let name = name.trim().to_string();

    let recipient = config
        .recipient(&name)
        .cloned()
        .ok_or_else(|| Error::Validation(format!("no recipient named `{}`", printable(&name))))?;

    // Safety rails: never strand the repository.
    if config.recipients.len() == 1 {
        ui.warn("refusing to remove the last recipient — the repo would become undecryptable");
        return Err(Error::Validation(
            "cannot remove the only remaining recipient".into(),
        ));
    }
    if recipient.break_glass && config.recipients.iter().filter(|r| r.break_glass).count() == 1 {
        ui.warn("refusing to remove the sole break-glass recipient");
        return Err(Error::Validation(
            "cannot remove the only break-glass recipient".into(),
        ));
    }

    // Refuse a re-key through a symlink, or one that would miss files,
    // before changing anything.
    if !args.no_updatekeys {
        preflight_rekey_with_own_key(ui, &repo, &config.encrypted_globs, Fallback::RequireYes)?;
        require_rekeying_tools(ui, &repo, &[], Some(&recipient.public_key))?;
    }

    // Snapshot for rollback if re-encryption fails (see `add`).
    let snapshot = ConfigSnapshot::capture(&repo, &sops_config)?;

    config.recipients.retain(|r| r.name != name);
    config.save_to_dir(&repo)?;
    let shown = printable(&name);
    ui.success(format!("removed `{shown}` from {CONFIG_FILE_NAME}"));

    let modified = remove_key_from_sops_yaml(&sops_config, &recipient.public_key)?;
    if modified == 0 {
        ui.warn(format!(
            "key was not present in {SOPS_CONFIG_FILE_NAME}; left unchanged"
        ));
    } else {
        ui.success(format!(
            "removed the key from {modified} creation rule(s) in {SOPS_CONFIG_FILE_NAME}"
        ));
    }

    if let Err(err) = run_updatekeys(ui, &repo, args.no_updatekeys, Fallback::RequireYes) {
        return Err(snapshot.roll_back(ui, err, "no recipient was removed"));
    }

    ui.success(format!("recipient `{shown}` removed"));
    maybe_stage(ui, &repo, &format!("Remove sopsy recipient {name}"))?;
    Ok(())
}

/// A snapshot of everything a recipient mutation touches, used to roll a partial
/// mutation back. Updating recipients rewrites the config files (`.sopsy.yml`,
/// its `.sopsy.sha` sidecar, `.sops.yaml`) *and then* has `sops updatekeys`
/// re-wrap the encrypted secrets one file at a time. If that re-wrap fails
/// partway (most often because the operator's age key is not available to
/// decrypt), restoring this snapshot returns the repository to its exact
/// pre-command state — both the config files *and* every encrypted body that was
/// already re-wrapped — so it never lists a recipient the secrets were not
/// re-wrapped for, nor silently re-wraps a subset before claiming a rollback.
///
/// The captured encrypted set is the same one `run_updatekeys` re-wraps: these
/// commands never change `encrypted_globs`, so the file set is stable across the
/// mutation. Bodies are held in memory (secrets are small, matching the config
/// snapshots); capture is best-effort and infallible.
pub(crate) struct ConfigSnapshot {
    /// The three config files, `None` when absent at capture time.
    files: [(PathBuf, Option<Vec<u8>>); 3],
    /// Every managed encrypted file and its pre-command bytes. Only files that
    /// existed and were readable at capture are recorded, so bytes are always
    /// present (no `Option`).
    encrypted: Vec<(PathBuf, Vec<u8>)>,
}

/// The outcome of [`ConfigSnapshot::undo`].
struct Undone {
    /// The error to report.
    error: Error,
    /// Whether every file is as it was.
    restored: bool,
}

impl ConfigSnapshot {
    /// Capture the current bytes of the config files (`None` if absent) —
    /// `.sopsy.yml`, its `.sopsy.sha` integrity sidecar, and `.sops.yaml` — plus
    /// the bytes of every managed encrypted file that `run_updatekeys` will touch.
    ///
    /// A symlinked `.sopsy.yml` is an error: the callers have normally
    /// refused it already, and a snapshot read through a link could restore
    /// the wrong file.
    pub(crate) fn capture(repo: &Path, sops_config: &Path) -> Result<Self> {
        let sopsy = repo.join(CONFIG_FILE_NAME);
        let sha = Config::checksum_path(&sopsy);
        // Resolve globs the same way `run_updatekeys` does (falling back to the
        // defaults when `.sopsy.yml` is absent/unreadable, e.g. mid-init), then
        // snapshot each encrypted body so a failed re-wrap can be undone.
        let globs = configured_globs(repo)?;
        let encrypted = collect_encrypted_files(repo, &globs)?
            .into_iter()
            .filter_map(|path| std::fs::read(&path).ok().map(|bytes| (path, bytes)))
            .collect();
        Ok(ConfigSnapshot {
            files: [
                (sopsy.clone(), std::fs::read(&sopsy).ok()),
                (sha.clone(), std::fs::read(&sha).ok()),
                (sops_config.to_path_buf(), std::fs::read(sops_config).ok()),
            ],
            encrypted,
        })
    }

    /// Undo a failed re-key and return the error to report. When the restore
    /// fails too, the error carries both causes, so neither is lost.
    pub(crate) fn roll_back(&self, ui: &Ui, cause: Error, what_was_undone: &str) -> Error {
        self.undo(ui, rewrap_error(cause), what_was_undone).error
    }

    /// [`Self::roll_back`] for any failure, saying whether it restored the files.
    fn undo(&self, ui: &Ui, cause: Error, what_was_undone: &str) -> Undone {
        let restored = self.restore();
        let unchanged = restored.is_ok();
        let error = match restored {
            Ok(()) => {
                ui.warn(format!(
                    "rolled back configuration changes — {what_was_undone}"
                ));
                cause
            }
            Err(restore) => Error::Validation(format!(
                "{cause}\n\nRolling back also failed ({restore}), so {CONFIG_FILE_NAME}, \
                 {SOPS_CONFIG_FILE_NAME} or the encrypted files may be half-updated. \
                 Inspect them with `git status` and restore them with `git checkout`."
            )),
        };
        Undone {
            error,
            restored: unchanged,
        }
    }

    /// Restore everything to its captured contents. Encrypted bodies are written
    /// first (the security-critical data), then the config files (removing any
    /// that did not exist when captured). The first write error propagates.
    pub(crate) fn restore(&self) -> Result<()> {
        for (path, bytes) in &self.encrypted {
            crate::fs_guard::write_real_repo_file(path, bytes)?;
        }
        for (path, contents) in &self.files {
            match contents {
                Some(bytes) => crate::fs_guard::write_real_repo_file(path, bytes)?,
                None => {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        Ok(())
    }
}

/// Wrap a `sops updatekeys` failure with actionable guidance. Updating
/// recipients requires decrypting the existing secrets, so the operator must be
/// an existing recipient with their key available.
pub(crate) fn rewrap_error(source: Error) -> Error {
    Error::Validation(format!(
        "could not re-encrypt secrets for the updated recipient set, so the change \
         was rolled back. Updating recipients requires decrypting the existing \
         secrets — make your age key available (unlock your Secure Enclave \
         identity, or set SOPS_AGE_KEY_FILE to a key that is already a recipient), \
         or pass --no-updatekeys to update configuration only. Underlying error: {source}"
    ))
}

/// Print all configured recipients as a colorful aligned table.
fn list(ui: &Ui) -> Result<()> {
    ui.header("sopsy recipient list");

    let repo = current_repo_root()?;
    let config = match Config::load_from_dir(&repo) {
        Ok(config) => config,
        Err(Error::FileNotFound(_)) => {
            ui.info(format!(
                "no {CONFIG_FILE_NAME} found — run `sopsy init` to get started"
            ));
            return Ok(());
        }
        Err(other) => return Err(other),
    };

    file_key::warn_about_config(ui, &config);
    if config.recipients.is_empty() {
        ui.info("no recipients are configured yet");
        return Ok(());
    }

    let headers = [
        "NAME",
        "USERNAME",
        "PUBLIC KEY",
        "STORE",
        "BREAK-GLASS",
        "APPROVED BY",
    ];
    let rows: Vec<[String; 6]> = config
        .recipients
        .iter()
        .map(|r| {
            [
                truncate(&printable(&r.name), NAME_COL_MAX),
                truncate(
                    &printable(r.username.as_deref().unwrap_or("")),
                    USERNAME_COL_MAX,
                ),
                truncate(&r.public_key, KEY_COL_MAX),
                match r.effective_store() {
                    Some(store) => format!("{store} ({})", store.kind().as_str()),
                    None if r.has_file_key() => format!("{} (plaintext)", retired::FILE),
                    None => String::new(),
                },
                if r.break_glass { "★ yes" } else { "" }.to_string(),
                printable(approved_cell(r)),
            ]
        })
        .collect();

    // Each column is as wide as its widest cell or header; cells and widths are
    // measured in characters, matching how `format!` pads strings.
    let mut widths = headers.map(str::len);
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row.iter()) {
            *width = (*width).max(cell.chars().count());
        }
    }
    // The last column never needs trailing padding.
    let pad = |cells: [&str; 6]| -> Vec<String> {
        let mut out: Vec<String> = cells
            .iter()
            .zip(widths.iter())
            .map(|(cell, w)| format!("{cell:<w$}"))
            .collect();
        out[5] = cells[5].to_string();
        out
    };

    let header_cells = pad(headers);
    if ui.color_enabled() {
        println!("{}", header_cells.join("  ").bold().cyan());
    } else {
        println!("{}", header_cells.join("  "));
    }

    for row in &rows {
        let cells = pad([&row[0], &row[1], &row[2], &row[3], &row[4], &row[5]]);
        if ui.color_enabled() {
            println!(
                "{}  {}  {}  {}  {}  {}",
                cells[0].green().bold(),
                cells[1].cyan(),
                cells[2].dimmed(),
                cells[3].magenta(),
                cells[4].yellow().bold(),
                cells[5]
            );
        } else {
            println!("{}", cells.join("  ").trim_end());
        }
    }

    Ok(())
}

/// Column caps (in characters) for `recipient list` cells; longer values are
/// truncated with an ellipsis.
const NAME_COL_MAX: usize = 21;
const USERNAME_COL_MAX: usize = 12;
const KEY_COL_MAX: usize = 24;

/// Render the `APPROVED BY` cell: `"Full Name (username) on YYYY-MM-DD"`,
/// degrading gracefully when either half of the provenance is missing. Pending
/// members show `(pending)` so the audit column reads complete.
fn approved_cell(recipient: &Recipient) -> String {
    if recipient.is_pending() {
        return "(pending)".to_string();
    }
    match (
        recipient.approved_by.as_deref(),
        recipient.approved_at.as_deref(),
    ) {
        (Some(by), Some(at)) => format!("{by} on {}", date_only(at)),
        (Some(by), None) => by.to_string(),
        (None, Some(at)) => format!("on {}", date_only(at)),
        (None, None) => String::new(),
    }
}

/// The `YYYY-MM-DD` prefix of an RFC3339 timestamp (the input unchanged when it
/// has no time component).
fn date_only(rfc3339: &str) -> &str {
    rfc3339.split('T').next().unwrap_or(rfc3339)
}

/// Generate a fresh identity and print it.
///
/// Stateless with respect to the repo: it does **not** touch `.sopsy.yml` or
/// `.sops.yaml`. Use the printed public key with `sopsy recipient add` to
/// register it. Hardware stores print their (non-secret) identity handle;
/// a vault key is only in its vault, since printing it would put a secret on
/// the terminal. When run inside a sopsy repository, its
/// allowed key stores apply. Trailing args after `--` go to the store's plugin.
fn keygen(ui: &Ui, args: &RecipientKeygenArgs) -> Result<()> {
    ui.header("sopsy recipient keygen");

    let allowed = match current_config()? {
        Some(config) => {
            file_key::warn_before_policy_check(ui, &config);
            config.allowed_stores()?
        }
        None => None,
    };
    let label = system_username().unwrap_or_else(|| "sopsy".to_string());
    let identity = keys::generate(
        ui,
        &args.key,
        &label,
        allowed.as_deref(),
        args.presence.without_touch_id,
        &args.age_args,
        keys::NextStep::Print,
    )?;

    ui.header("Public key (share this; register with `sopsy recipient add`)");
    ui.animated_line(&identity.public_key);

    if identity.store.kind() == StoreKind::Hardware {
        // The identity line is a non-secret handle to the device. A vault's is
        // the secret itself, which never goes to the terminal.
        ui.header("Identity reference (a handle to the device, not the key)");
        println!("{}", identity.identity);
    }

    Ok(())
}

/// Re-wrap every encrypted file in `repo` for the current recipient set, unless
/// skipping was requested.
///
/// This is the moral equivalent of `sops updatekeys -r .`, but performed
/// file-by-file: `sops updatekeys` (3.x) operates on a single file and has no
/// recursive mode, so sopsy discovers the managed files itself and runs
/// `sops updatekeys -y --input-type T <file>` for each.
pub(crate) fn run_updatekeys(ui: &Ui, repo: &Path, skip: bool, fallback: Fallback) -> Result<()> {
    if skip {
        ui.info("skipping re-encryption (`--no-updatekeys`)");
        return Ok(());
    }
    // Bound the scan to files git knows about (tracked + untracked-not-ignored),
    // filtered by the repo's encrypted globs. Falls back to the built-in default
    // globs when `.sopsy.yml` is absent or unreadable (e.g. during `init`,
    // before it is written).
    let globs = configured_globs(repo)?;
    let files = discover_and_warn(ui, repo, &globs, fallback)?;
    if !files.is_empty() {
        sops::refuse_linked_config()?;
        crate::commands::keys::prompt_for_yubikey_if_needed(ui)?;
    }
    if files.is_empty() {
        ui.info("no encrypted files found to re-encrypt");
        return Ok(());
    }
    ui.info("re-encrypting secrets for the updated recipient set (your key may ask for a touch or PIN)…");
    for file in &files {
        if Interrupts::seen() {
            return Err(Error::Canceled);
        }
        verify_before_rewrite(repo, file)?;
        updatekeys_file(file)?;
    }
    ui.success(format!(
        "re-encrypted {} file(s) for the updated recipient set",
        files.len()
    ));
    Ok(())
}

/// Run `sops updatekeys -y --input-type T <file>` for a single file.
fn updatekeys_file(file: &Path) -> Result<()> {
    let ty = sops::FileType::from_path(file).as_sops_type();
    let output = sops::decrypting_command(file)?
        .arg("updatekeys")
        .arg("-y")
        .args(["--input-type", ty])
        .arg(file)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(sops::failure_opening(
        file,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    ))
}

/// Truncate `text` to at most `max` characters for display, appending an
/// ellipsis when something was cut.
pub(crate) fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() > max {
        let head: String = text.chars().take(max).collect();
        format!("{head}…")
    } else {
        text.to_string()
    }
}

/// Add `key` to the `age:` list of every age-based creation rule in the
/// `.sops.yaml` at `path`, preserving all other YAML. Returns how many rules
/// were modified.
pub(crate) fn add_key_to_sops_yaml(path: &Path, key: &str) -> Result<usize> {
    mutate_sops_yaml(path, |keys| {
        if keys.iter().any(|k| k == key) {
            false
        } else {
            keys.push(key.to_string());
            true
        }
    })
}

/// Every age key listed by any creation rule in the `.sops.yaml` at `path`.
pub(crate) fn sops_yaml_age_keys(path: &Path) -> Result<Vec<String>> {
    crate::fs_guard::require_real_repo_file(path)?;
    let raw = std::fs::read_to_string(path)?;
    let doc: Value = serde_yaml_ng::from_str(&raw).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(doc
        .get("creation_rules")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|rule| rule.get("age"))
        .flat_map(parse_age_keys)
        .collect())
}

/// Remove `key` from the `age:` list of every creation rule in the `.sops.yaml`
/// at `path`. Returns how many rules were modified.
fn remove_key_from_sops_yaml(path: &Path, key: &str) -> Result<usize> {
    mutate_sops_yaml(path, |keys| {
        let before = keys.len();
        keys.retain(|k| k != key);
        keys.len() != before
    })
}

/// Parse `.sops.yaml`, apply `edit` to each creation rule's age-key list, and
/// write the result back. `edit` returns whether it changed the list.
fn mutate_sops_yaml<F>(path: &Path, mut edit: F) -> Result<usize>
where
    F: FnMut(&mut Vec<String>) -> bool,
{
    crate::fs_guard::require_real_repo_file(path)?;
    let raw = std::fs::read_to_string(path)?;
    let mut doc: Value = serde_yaml_ng::from_str(&raw).map_err(|source| Error::Parse {
        path: path.to_path_buf(),
        source,
    })?;

    let mut modified = 0usize;
    if let Some(rules) = doc
        .get_mut("creation_rules")
        .and_then(Value::as_sequence_mut)
    {
        for rule in rules.iter_mut() {
            let Some(map) = rule.as_mapping_mut() else {
                continue;
            };
            let Some(age_val) = map.get_mut("age") else {
                continue;
            };
            let mut keys = parse_age_keys(age_val);
            if edit(&mut keys) {
                modified += 1;
            }
            *age_val = age_keys_to_value(&keys);
        }
    }

    // Re-serializing drops comments, so leave an unchanged file alone.
    if modified > 0 {
        crate::fs_guard::write_real_repo_file(path, serde_yaml_ng::to_string(&doc)?)?;
    }
    Ok(modified)
}

/// Render a list of age keys as the canonical sops `age:` value: a single
/// comma-separated string. sops accepts both a string and a YAML sequence here,
/// but only the string form is portable across sops versions (older releases
/// reject a sequence with "cannot unmarshal !!seq into string"), so sopsy always
/// writes the string form — matching what `sopsy init` generates.
fn age_keys_to_value(keys: &[String]) -> Value {
    Value::String(keys.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::TempDir;

    #[test]
    fn a_picked_member_is_shown_escaped_and_returned_as_named() {
        use crate::ui::{Answer, Key};
        let pick = |names: &[&str], keys: Vec<Key>| {
            let ui = Ui::scripted(vec![Answer::Keys(keys)]);
            let names = names.iter().map(ToString::to_string).collect();
            select_member(&ui, "Which?", "--name", names)
        };
        let second = vec![Key::Down, Key::Submit];
        assert_eq!(pick(&["ada", "a\nb"], second).unwrap(), "a\nb");
        let err = pick(&["a\nb", r"a\nb"], vec![Key::Submit]).unwrap_err();
        assert!(err.to_string().contains("several members"), "{err}");
    }

    #[test]
    fn truncate_shortens_only_long_values() {
        // Short values pass through unchanged; long ones get an ellipsis.
        assert_eq!(truncate("age1short", KEY_COL_MAX), "age1short");
        let long = "age1".to_string() + &"x".repeat(60);
        let out = truncate(&long, KEY_COL_MAX);
        assert!(out.ends_with('…'));
        assert_eq!(out.chars().count(), KEY_COL_MAX + 1); // cap + ellipsis
        // The name/username caps requested for `recipient list`.
        assert_eq!(truncate("Konstantin Gredeskoul", NAME_COL_MAX).len(), 21);
        assert_eq!(
            truncate("a-very-long-username", USERNAME_COL_MAX)
                .chars()
                .count(),
            13
        );
    }

    #[test]
    fn approved_cell_renders_provenance_and_pending() {
        let mut r = Recipient::new("annie", "age1annie");
        assert_eq!(approved_cell(&r), "");

        r.approved_by = Some("Konstantin Gredeskoul (kig)".into());
        assert_eq!(approved_cell(&r), "Konstantin Gredeskoul (kig)");

        r.approved_at = Some("2026-07-01T12:34:56Z".into());
        assert_eq!(
            approved_cell(&r),
            "Konstantin Gredeskoul (kig) on 2026-07-01"
        );

        r.approved_by = None;
        assert_eq!(approved_cell(&r), "on 2026-07-01");

        // Pending members read as awaiting approval regardless of other fields.
        let pending = Recipient::pending("bob", "age1bob", "2026-07-01T00:00:00Z");
        assert_eq!(approved_cell(&pending), "(pending)");
    }

    #[test]
    #[serial_test::serial]
    fn system_username_falls_back_to_none_when_unset() {
        let env = crate::test_support::EnvGuard::new()
            .remove("USER")
            .remove("LOGNAME");
        assert_eq!(system_username(), None);
        // An empty value is also treated as absent.
        let _env = env.set("USER", "   ");
        assert_eq!(system_username(), None);
    }

    #[test]
    fn parse_age_keys_handles_each_yaml_shape() {
        // Sequence form.
        let seq: Value = serde_yaml_ng::from_str("- age1a\n- age1b\n").unwrap();
        assert_eq!(parse_age_keys(&seq), vec!["age1a", "age1b"]);
        // Comma/whitespace-delimited string form.
        let s: Value = serde_yaml_ng::from_str("\"age1a, age1b\\nage1c\"").unwrap();
        assert_eq!(parse_age_keys(&s), vec!["age1a", "age1b", "age1c"]);
        // Anything else (e.g. a mapping) yields no keys.
        let other: Value = serde_yaml_ng::from_str("{a: b}").unwrap();
        assert!(parse_age_keys(&other).is_empty());
    }

    #[test]
    fn age_keys_to_value_round_trips() {
        let keys = vec!["age1a".to_string(), "age1b".to_string()];
        let value = age_keys_to_value(&keys);
        assert_eq!(parse_age_keys(&value), keys);
    }

    /// Write `body` to a fresh `.sops.yaml` and return its path (kept alive by
    /// the returned `TempDir`).
    fn sops_yaml(body: &str) -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(".sops.yaml");
        std::fs::write(&path, body).unwrap();
        (dir, path)
    }

    #[test]
    fn add_key_preserves_unrelated_yaml_and_dedupes() {
        let (_dir, path) = sops_yaml(
            "creation_rules:\n  - path_regex: \\.enc$\n    age:\n      - age1a\nother: keep-me\n",
        );

        // First add appends the key to the one matching rule.
        assert_eq!(add_key_to_sops_yaml(&path, "age1b").unwrap(), 1);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("age1a") && raw.contains("age1b"));
        assert!(raw.contains("other: keep-me"), "unrelated keys preserved");
        assert!(raw.contains("path_regex"), "rule metadata preserved");

        // Re-adding an existing key changes nothing (the `already present` arm).
        assert_eq!(add_key_to_sops_yaml(&path, "age1b").unwrap(), 0);
    }

    #[test]
    fn remove_key_drops_only_the_named_key() {
        let (_dir, path) = sops_yaml(
            "creation_rules:\n  - path_regex: \\.enc$\n    age:\n      - age1a\n      - age1b\n",
        );
        assert_eq!(remove_key_from_sops_yaml(&path, "age1a").unwrap(), 1);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("age1a") && raw.contains("age1b"));
        // Removing an absent key reports no modification.
        assert_eq!(remove_key_from_sops_yaml(&path, "age1zzz").unwrap(), 0);
    }

    #[test]
    fn mutate_skips_non_mapping_and_age_less_rules() {
        // A scalar rule (not a mapping) and a rule without `age:` are skipped;
        // an `age:` given as a delimited string is parsed and rewritten.
        let (_dir, path) = sops_yaml(
            "creation_rules:\n  - just-a-scalar\n  - path_regex: \\.no-age$\n  \
             - path_regex: \\.enc$\n    age: \"age1a, age1b\"\n",
        );
        assert_eq!(add_key_to_sops_yaml(&path, "age1c").unwrap(), 1);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("age1a") && raw.contains("age1b") && raw.contains("age1c"));
    }

    /// Issue #100: `.sops.yaml` is committed, so editing it keeps its mode,
    /// and a symlinked one is refused with its target untouched.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn mutate_keeps_the_mode_and_refuses_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, path) = sops_yaml("creation_rules:\n  - path_regex: x\n    age: age1a\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(add_key_to_sops_yaml(&path, "age1b").unwrap(), 1);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        let shared = dir.path().join("shared.yaml");
        std::fs::rename(&path, &shared).unwrap();
        std::os::unix::fs::symlink("shared.yaml", &path).unwrap();
        let before = std::fs::read(&shared).unwrap();
        assert!(matches!(
            add_key_to_sops_yaml(&path, "age1c"),
            Err(Error::Symlink(_))
        ));
        assert_eq!(std::fs::read(&shared).unwrap(), before);
    }

    /// The file modes of `path`.
    #[cfg(unix)]
    fn file_mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A snapshot of `.sopsy.yml`, `.sopsy.sha`, `.sops.yaml` and one
    /// encrypted file (mode 0640) in `dir`, all holding `OLD`.
    #[cfg(unix)]
    fn old_snapshot(dir: &Path) -> ConfigSnapshot {
        use std::os::unix::fs::PermissionsExt;
        let paths =
            [".sopsy.yml", ".sopsy.sha", ".sops.yaml", ".env.encrypted"].map(|name| dir.join(name));
        for path in &paths {
            std::fs::write(path, "OLD").unwrap();
        }
        std::fs::set_permissions(&paths[3], std::fs::Permissions::from_mode(0o640)).unwrap();
        let [sopsy, sha, sops_config, encrypted] = paths;
        ConfigSnapshot {
            files: [
                (sopsy, Some(b"OLD".to_vec())),
                (sha, Some(b"OLD".to_vec())),
                (sops_config, Some(b"OLD".to_vec())),
            ],
            encrypted: vec![(encrypted, b"OLD".to_vec())],
        }
    }

    /// Review of #102: a rollback restores each file in place, keeping its
    /// mode, and refuses a link at a restored path with the target untouched.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn restore_keeps_modes_and_refuses_a_link() {
        let dir = TempDir::new().unwrap();
        let snapshot = old_snapshot(dir.path());
        let encrypted = dir.path().join(".env.encrypted");
        std::fs::write(&encrypted, "NEW").unwrap();
        snapshot.restore().unwrap();
        assert_eq!(std::fs::read(&encrypted).unwrap(), b"OLD");
        assert_eq!(file_mode(&encrypted), 0o640);

        let sha = dir.path().join(".sopsy.sha");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "KEEP").unwrap();
        std::fs::remove_file(&sha).unwrap();
        std::os::unix::fs::symlink(&victim, &sha).unwrap();
        assert!(matches!(snapshot.restore(), Err(Error::Symlink(_))));
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");
    }

    /// Review of #102: `.sops.yaml` edits and rollbacks open the file without
    /// following a link swapped in after their own checks.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn sops_yaml_writes_refuse_a_link_swapped_in_before_the_open() {
        use crate::fs_guard::race::swap_in_link;
        let (dir, path) = sops_yaml("creation_rules:\n  - path_regex: x\n    age: age1a\n");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "KEEP").unwrap();
        let (result, swapped) =
            swap_in_link(&path, &victim, || add_key_to_sops_yaml(&path, "age1b"));
        assert!(swapped, "the write did not go through fs_guard");
        assert!(matches!(result, Err(Error::Symlink(_))), "{result:?}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");

        let dir = TempDir::new().unwrap();
        let snapshot = old_snapshot(dir.path());
        let sha = dir.path().join(".sopsy.sha");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "KEEP").unwrap();
        let (result, swapped) = swap_in_link(&sha, &victim, || snapshot.restore());
        assert!(swapped, "the restore did not go through fs_guard");
        assert!(matches!(result, Err(Error::Symlink(_))), "{result:?}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"KEEP");
    }

    #[test]
    fn mutate_reports_parse_errors() {
        let (_dir, path) = sops_yaml("creation_rules: [unterminated\n");
        let err = add_key_to_sops_yaml(&path, "age1a").unwrap_err();
        assert!(matches!(err, Error::Parse { .. }));
    }

    #[test]
    fn sops_yaml_age_keys_reports_parse_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".sops.yaml");
        std::fs::write(&path, "creation_rules: [unclosed").unwrap();
        assert!(matches!(
            sops_yaml_age_keys(&path),
            Err(Error::Parse { .. })
        ));
    }
}
