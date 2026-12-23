//! `sopsy init` — bootstrap an encrypted repository.
//!
//! `init` is the command people paste into a fresh repo. It verifies the
//! toolchain, acquires an age recipient (an existing public key or a freshly
//! generated Secure Enclave identity), then writes the files that make a repo
//! SOPS-ready: `.sops.yaml` (creation rules), `.env.example`, an encrypted
//! `.env.encrypted`, `.gitignore` safety rules, and sopsy's own `.sopsy.yml`.
//!
//! Run again, it keeps everything that is there and puts back what is missing
//! ([`rerun`]). `--overwrite` starts over, after listing what that loses
//! ([`reset`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::age::KeyType;
use crate::cli::InitArgs;
use crate::commands::recipient::{self, system_username};
use crate::commands::{key_tools, keys};
use crate::config::KeyPolicy;
use crate::config::{CHECKSUM_FILE_NAME, CONFIG_FILE_NAME, Config, Recipient};
use crate::error::{Error, Result};
use crate::hardware::{self, Availability, Store, StoreKind};
use crate::sops::{self, CreationRules, FileType};
use crate::ui::{Ui, printable};
use crate::{git, keystore};

mod agreement;
mod existing;
mod rerun;
mod reset;
mod unreadable_files;

use existing::Existing;

/// Default recipient name when none is supplied. The init-time recipient is
/// the repository's *admin*: the first entry in `.sopsy.yml`, whose public key
/// also anchors the `.sopsy.sha` integrity checksum.
const DEFAULT_RECIPIENT_NAME: &str = "admin";

/// Placeholder contents for a freshly created `.env.example`.
const ENV_EXAMPLE_TEMPLATE: &str = "\
# Example environment variables for this project.
# Copy this file to `.env`, fill in real values, then encrypt with sopsy.
# `.env` itself is gitignored and must never be committed in plaintext.
DATABASE_URL=postgres://localhost:5432/myapp
API_KEY=replace-me
";

/// The names of the variables in [`ENV_EXAMPLE_TEMPLATE`]. A project with no
/// others still holds only what `init` put there.
pub(crate) fn example_variables() -> impl Iterator<Item = &'static str> {
    ENV_EXAMPLE_TEMPLATE
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| Some(line.split_once('=')?.0))
}

/// Run repository initialization.
pub fn run(ui: &Ui, args: &InitArgs) -> Result<()> {
    ui.header("sopsy init — bootstrapping your encrypted repository");

    // 1. Resolve the repository root from the current directory.
    let cwd = std::env::current_dir()?;
    let root = git::repo_root(&cwd).map_err(|err| match err {
        Error::NotAGitRepo => Error::Validation(
            "sopsy init must run inside a git repository (run `git init` first)".to_string(),
        ),
        other => other,
    })?;
    guard_repo_root(ui, &cwd, &root, args)?;
    refuse_linked_files(&root)?;
    ui.success(format!("Git repository: {}", root.display()));

    // 2. An earlier `init` left something: keep it, or agree to lose it.
    let existing = existing::find(&root, args.overwrite)?;
    if args.overwrite {
        reset::confirm(ui, args, &root, &existing)?;
    } else if let Existing::Config(config) = &existing
        && config.recipients.iter().any(|member| !member.is_pending())
    {
        return rerun::run(ui, args, &root, config);
    } else if matches!(existing, Existing::Nothing) {
        unreadable_files::report(ui, &root, args.public_key.as_deref())?;
    }

    // 3. Install missing supporting tools (`sopsy deps`), then preflight the
    //    ones we depend on, and an existing `.sops.yaml` (so a broken one
    //    fails before a key is generated for it).
    find_tools(ui, args)?;
    let sops_yaml = root.join(".sops.yaml");
    let keeps_sops_yaml = sops_yaml.exists() && !args.overwrite;
    if keeps_sops_yaml {
        check_existing_sops_yaml(&sops_yaml)?;
    }

    // 4. Decide which key stores members may use, then acquire the admin's
    //    recipient (an existing key, or one generated in an allowed store).
    let mut config = starting_config(ui, args, &existing)?;
    let allowed = config.allowed_stores()?;
    //    sops must be able to encrypt to it, and to whoever a kept `.sops.yaml`
    //    already lists, before any file is written.
    if keeps_sops_yaml {
        key_tools::require_rekeying_tools(ui, &root, &[], None)?;
    }
    //    The emergency key of step 11 may need a newer age: ask now, so that
    //    canceling the prompt leaves nothing behind.
    let emergency_key_type = emergency_key_type(ui, args)?;
    let mut recipient = acquire_recipient(ui, args, allowed.as_deref())?;
    key_tools::require_encrypting_tools(ui, &recipient.public_key)?;
    refuse_pending_member(&config, &recipient)?;
    if emergency_key_type.is_some() {
        require_key_to_register(&root, &config, keeps_sops_yaml, args.overwrite)?;
    }
    if let Existing::Config(previous) = &existing {
        recipient = with_unknown_settings_of(&recipient, previous);
    }

    // 5. Print the public recipient prominently.
    ui.header("Your repository recipient");
    ui.info(format!("name: {}", printable(&recipient.name)));
    if let Some(username) = &recipient.username {
        ui.info(format!("owner: {}", printable(username)));
    }
    ui.animated_line(&recipient.public_key);

    // 6. `.sops.yaml` creation rules. An existing one keeps its rules and
    //    recipients, and gains the admin's key so the admin can decrypt.
    if matches!(existing, Existing::Unreadable(_)) {
        reset::keep_copy(ui, &root)?;
    }
    if keeps_sops_yaml {
        if recipient::add_key_to_sops_yaml(&sops_yaml, &recipient.public_key)? > 0 {
            ui.success(
                "Added your key to the existing .sops.yaml (pass --overwrite to replace it).",
            );
        } else {
            ui.info(".sops.yaml already lists your key; keeping it.");
        }
    } else {
        crate::fs_guard::write_real_repo_file(&sops_yaml, render_sops_yaml(&recipient.public_key))?;
        ui.success("Wrote .sops.yaml creation rules.");
    }

    // 7. `.env.example` with placeholder variables.
    ensure_env_example(ui, &root)?;

    // 8. Keep plaintext secrets out of git *before* any ciphertext is created,
    //    so even a crash mid-encryption lands in an ignored-by-default state.
    ensure_gitignore(ui, &root)?;

    // 9. `.env.encrypted`, seeded from `.env` if present else `.env.example`.
    ensure_encrypted_env(ui, &root, args.overwrite)?;

    // 10. Record sopsy's own state in `.sopsy.yml`, the admin first.
    config.recipients.insert(0, recipient.clone());
    if config.sops_version.is_none() {
        config.sops_version = sops::version_text();
    }
    let config_path = config.save_to_dir(&root)?;
    ui.success(format!("Wrote {}.", config_path.display()));
    let kept = config.unknown_setting_names();
    if !kept.is_empty() {
        ui.info(format!(
            "Kept settings this version of sopsy does not know: {}.",
            kept.join(", ")
        ));
    }
    if let Existing::Config(previous) = &existing {
        warn_of_dropped_settings(ui, previous, &kept);
    }
    agreement::report(ui, &root, &config);

    // 11. Create the break-glass emergency key while we're here — this is the
    //     moment the owner is most likely to actually do it. Run with
    //     staging suppressed so init emits a single --git summary at the end
    //     rather than the ceremony advising separately (step 13).
    let has_break_glass = maybe_setup_break_glass(&ui.without_git(), &root, emergency_key_type)?;

    // 12. Final, colorful health summary.
    print_summary(ui, &recipient, has_break_glass);

    // 13. With --git, stage exactly the files init creates and print commit/PR
    //     steps. This is the whole set (the break-glass ceremony above ran with
    //     staging suppressed, so it lands here once, not twice).
    stage_files(ui, &root)
}

/// The `.sopsy.yml` to add the admin to: a new one, or a file that has no
/// active member yet, with all its settings.
fn starting_config(ui: &Ui, args: &InitArgs, existing: &Existing) -> Result<Config> {
    if let Existing::Config(existing) = existing
        && !args.overwrite
    {
        let mut config = Config::clone(existing);
        if let Some(allowed) = parse_allow_stores(&args.allow_stores)? {
            config.key_policy = (!allowed.is_empty()).then_some(KeyPolicy { allowed });
        }
        return Ok(config);
    }
    let allowed = resolve_allow_stores(ui, args)?;
    Ok(Config {
        key_policy: (!allowed.is_empty()).then_some(KeyPolicy { allowed }),
        // Kept even with --overwrite, and from a file edited by hand: a newer
        // sopsy may rely on them.
        unknown: match existing {
            Existing::Config(previous) => previous.unknown.clone(),
            _ => Default::default(),
        },
        ..Config::default()
    })
}

/// Name the unknown settings of `previous` that are not among those `kept`:
/// they belonged to members who are no longer listed.
fn warn_of_dropped_settings(ui: &Ui, previous: &Config, kept: &[String]) {
    let mut dropped = previous.unknown_setting_names();
    dropped.retain(|name| !kept.contains(name));
    if !dropped.is_empty() {
        ui.warn(format!(
            "Dropped settings this version of sopsy does not know, with the members they belong \
             to: {}.",
            dropped.join(", ")
        ));
    }
}

/// Refuse to list the admin twice, when `config` already has a pending request
/// with that name or key.
fn refuse_pending_member(config: &Config, admin: &Recipient) -> Result<()> {
    let is_listed =
        |member: &&Recipient| member.name == admin.name || member.public_key == admin.public_key;
    match config.recipients.iter().find(is_listed) {
        Some(member) => Err(Error::Validation(format!(
            "{CONFIG_FILE_NAME} already has a pending request of `{}` with that name or key. \
             Nothing was changed. Pass another --recipient-name, or take the request out of the \
             file and run `sopsy doctor` to accept the edit",
            printable(&member.name)
        ))),
        None => Ok(()),
    }
}

/// Install missing supporting tools unless `--skip-deps`, and check for `sops`.
fn find_tools(ui: &Ui, args: &InitArgs) -> Result<()> {
    if !args.skip_deps {
        crate::commands::deps::offer_install(ui)?;
    }
    sops::ensure_available()?;
    ui.success("Found `sops`.");
    Ok(())
}

/// The type of break-glass key to make, or `None` to make none. It may offer to
/// upgrade age. Refuses where nobody could say that the key is stored.
fn emergency_key_type(ui: &Ui, args: &InitArgs) -> Result<Option<KeyType>> {
    if !wants_break_glass(ui, args) {
        return Ok(None);
    }
    if !ui.assumes_yes() && !ui.can_wait_for_a_word() {
        return Err(Error::NonInteractive {
            prompt: "type `stored` once the emergency key is stored safely".into(),
            flag: "--no-emergency-keys (or run sopsy in the foreground, with a terminal for input)"
                .into(),
        });
    }
    key_tools::portable_key_type(ui, args.key.post_quantum.key_type()).map(Some)
}

/// The emergency key is registered by re-keying, which takes a private key. A
/// `SOPSY_KEYS_FILE` that supplies none stops `init` here, before it writes,
/// unless `sops` can open every file without a keys file.
fn require_key_to_register(
    root: &Path,
    config: &Config,
    keeps_rules: bool,
    overwrite: bool,
) -> Result<()> {
    let keeps_env = !overwrite && root.join(".env.encrypted").exists();
    if !keeps_env && !(keeps_rules && opens_new_env_without_a_keys_file(root)?) {
        return keystore::ensure_named_keys();
    }
    let files = recipient::discover_encrypted_files(root, &config.encrypted_globs).files;
    keystore::ensure_named_keys_open(files.iter().map(PathBuf::as_path))
}

/// Whether the kept rules encrypt `.env.encrypted`, which `init` is about to
/// make, to a key that no keys file holds.
fn opens_new_env_without_a_keys_file(root: &Path) -> Result<bool> {
    let rules = CreationRules::load(root)?;
    Ok(rules.is_some_and(|rules| rules.opens_without_a_keys_file(".env.encrypted")))
}

/// Create `.env.example` unless there is one.
fn ensure_env_example(ui: &Ui, root: &Path) -> Result<()> {
    let env_example = root.join(".env.example");
    if env_example.exists() {
        ui.info(".env.example already present; keeping it.");
    } else {
        crate::fs_guard::write_real_repo_file(&env_example, ENV_EXAMPLE_TEMPLATE)?;
        ui.success("Created .env.example.");
    }
    Ok(())
}

/// Add the missing rules that keep plaintext secrets out of git.
///
/// `.env.*` is broad, so explicitly un-ignore the plaintext template and *all*
/// encrypted artifacts — every `*.encrypted` file (e.g. `.env.encrypted`,
/// `.env.example.encrypted`, `config/foo.encrypted`) is meant to be committed
/// and must stay visible to git, or membership changes can't re-key it.
fn ensure_gitignore(ui: &Ui, root: &Path) -> Result<()> {
    let mut gitignore_changed = false;
    for pattern in [
        ".env",
        ".env.*",
        "!.env.example",
        "!*.encrypted",
        "*.key",
        "*.pem",
        // Break-glass halves are written transiently and deleted after storage,
        // but ignore them so an interrupted ceremony can never commit a key.
        "*.private",
        "*.public",
        // `decrypt -w` backs up a plaintext file it replaces as
        // `FILE.<stamp>.bak`, whatever the file is called.
        crate::commands::secrets::BACKUP_GITIGNORE_PATTERN,
    ] {
        gitignore_changed |= git::ensure_gitignored(root, pattern)?;
    }
    if gitignore_changed {
        ui.success("Updated .gitignore to keep plaintext secrets out of git.");
    } else {
        ui.info(".gitignore already protects plaintext secrets.");
    }
    Ok(())
}

/// Encrypt `.env.encrypted` unless there is one, or anew when `overwrite`.
///
/// The seed is encrypted from a private temp file straight to a string, so
/// plaintext is *never* written to the committable artifact path — a failed
/// `sops` run can no longer leave a plaintext `.env.encrypted` behind (and
/// `!*.encrypted` un-ignores that path, so a leak there would be committable).
/// The ciphertext is written only on success.
fn ensure_encrypted_env(ui: &Ui, root: &Path, overwrite: bool) -> Result<()> {
    let env_encrypted = root.join(".env.encrypted");
    if env_encrypted.exists() && !overwrite {
        ui.info(
            ".env.encrypted already present; leaving it untouched (pass --overwrite to recreate).",
        );
        return Ok(());
    }
    let seed = read_seed(root)?;
    // NamedTempFile is created 0600 in the system temp dir (outside the repo)
    // and removed when it drops, so the plaintext seed never lands anywhere
    // committable.
    let seed_file = tempfile::NamedTempFile::new()?;
    std::fs::write(seed_file.path(), &seed)?;
    let spinner = ui.spinner("Encrypting .env.encrypted with sops…");
    let ciphertext = sops::encrypt_to_bytes(seed_file.path(), FileType::Dotenv, &env_encrypted);
    spinner.finish_and_clear();
    crate::fs_guard::write_real_repo_file(&env_encrypted, ciphertext?)?;
    ui.success("Encrypted .env.encrypted.");
    Ok(())
}

/// With `--git`, stage every file `init` manages and print the next steps.
fn stage_files(ui: &Ui, root: &Path) -> Result<()> {
    if !ui.stage_requested() {
        return Ok(());
    }
    let sopsy_yml = root.join(CONFIG_FILE_NAME);
    let files = [
        root.join(".sops.yaml"),
        root.join(".env.example"),
        root.join(".env.encrypted"),
        root.join(".gitignore"),
        sopsy_yml.clone(),
        Config::checksum_path(&sopsy_yml),
    ];
    git::stage_and_advise(ui, root, &files, "Add sopsy-managed encrypted secrets")
}

/// Whether `init` creates the break-glass emergency key: always when a person
/// is at the terminal (they must store it offline), unless `--no-emergency-keys`.
/// Unattended runs (`-y`) cannot store it, so they skip it; `sopsy recipient
/// break-glass` creates it later.
fn wants_break_glass(ui: &Ui, args: &InitArgs) -> bool {
    !args.no_break_glass && ui.is_interactive()
}

/// Generate the break-glass emergency key during init, of `key_type`; `None`
/// when `init` creates none (see [`wants_break_glass`]).
///
/// Delegates to the code of `sopsy recipient break-glass` so the ceremony (write → copy to
/// 1Password → delete → register + re-key) is identical to the standalone path.
fn maybe_setup_break_glass(ui: &Ui, root: &Path, key_type: Option<KeyType>) -> Result<bool> {
    let Some(key_type) = key_type else {
        ui.warn("No break-glass key yet. Create one ASAP with:");
        ui.warn("    sopsy recipient break-glass -o break-glass");
        return Ok(false);
    };

    recipient::break_glass_in_init(ui, &root.join("break-glass"), key_type)?;
    Ok(true)
}

/// Refuse an existing `.sops.yaml` that lists anything but age public keys:
/// `sops` would reject it only after a key had been generated for it.
fn check_existing_sops_yaml(path: &Path) -> Result<()> {
    let keys = recipient::sops_yaml_age_keys(path)?;
    let bad: Vec<String> = keys
        .iter()
        .filter(|k| keys::validate_public_key(k).is_err())
        .map(|k| format!("`{k}`"))
        .collect();
    if bad.is_empty() {
        return Ok(());
    }
    Err(Error::Validation(format!(
        "{} lists {}, which {} not an age public key; fix the file, or pass --overwrite to replace it",
        path.display(),
        bad.join(", "),
        if bad.len() == 1 { "is" } else { "are" }
    )))
}

/// Refuse to silently adopt an *ancestor* git repository as the secrets repo.
///
/// If you run `sopsy init` in a directory you forgot to `git init`, git walks
/// upward and finds the nearest enclosing repo — which can be your entire `$HOME`.
/// sopsy would then write `.sops.yaml`/`.sopsy.yml` there and try to scan it.
/// When the resolved root is not the current directory, warn (loudly if it is
/// `$HOME`) and require confirmation (or `--allow-ancestor-repo`).
fn guard_repo_root(ui: &Ui, cwd: &Path, root: &Path, args: &InitArgs) -> Result<()> {
    let same = std::fs::canonicalize(cwd).ok() == std::fs::canonicalize(root).ok();
    if same {
        return Ok(());
    }

    ui.warn(format!(
        "{} is not a git repository; the nearest one is {}.",
        cwd.display(),
        root.display()
    ));
    if keystore::home_dir().and_then(|h| std::fs::canonicalize(h).ok())
        == std::fs::canonicalize(root).ok()
    {
        ui.warn("That is your HOME directory — sopsy would manage all of it as a secrets repo.");
    }
    ui.warn("If you meant to start a new repo here, run `git init` in this directory first.");

    let proceed = if args.allow_ancestor_repo {
        true
    } else if ui.is_interactive() {
        ui.confirm(
            &format!("Initialise sopsy in {} anyway?", root.display()),
            "--allow-ancestor-repo",
            false,
        )?
    } else {
        false
    };
    if !proceed {
        return Err(Error::Validation(format!(
            "aborted: {} is not a git repository; run `git init` here first, or pass \
             --allow-ancestor-repo to use the repository at {}",
            cwd.display(),
            root.display()
        )));
    }
    Ok(())
}

/// Groups recorded when init defaults to hardware-only.
const DEFAULT_REQUIRED: [&str; 2] = ["onchip", "exthardware"];

/// `--allow-stores` tokens that mean "no restriction" rather than a store or group.
fn is_unrestricted_token(token: &str) -> bool {
    matches!(token, "any" | "all")
}

/// Parse `--allow-stores` into a `key_policy.allowed` list.
///
/// `None` means the flag was omitted (the caller applies the default or prompt).
/// `Some(vec![])` is the explicit opt-out (`any` / `all`): unrestricted.
fn parse_allow_stores(entries: &[String]) -> Result<Option<Vec<String>>> {
    if entries.is_empty() {
        return Ok(None);
    }
    let tokens = hardware::normalize_selectors(entries);
    let unrestricted = tokens.iter().any(|t| is_unrestricted_token(t));
    let stores: Vec<String> = tokens
        .iter()
        .filter(|t| !is_unrestricted_token(t))
        .cloned()
        .collect();
    if unrestricted {
        if !stores.is_empty() {
            return Err(Error::Validation(
                "`--allow-stores any` (or `all`) cannot be combined with specific stores; \
                 pass `--allow-stores any` alone for no restriction, or list the stores you want"
                    .into(),
            ));
        }
        return Ok(Some(Vec::new()));
    }
    // Validate now so a typo fails before anything is written.
    hardware::expand_selectors(&tokens)?;
    Ok(Some(tokens))
}

/// Hardware-only policy (`onchip` + `exthardware`), or an error giving each
/// hardware store's reason and naming `--allow-stores` when none is usable.
///
/// `MissingTool` still counts as hardware present: the Secure Enclave or YubiKey
/// is there, its plugin just isn't installed, and `keys::generate` will say so.
/// Only every hardware store unusable as it is (Linux CI, no
/// YubiKey) is refused — never silently weakened to unrestricted.
fn hardware_only_default(probe: impl Fn(Store) -> Availability) -> Result<Vec<String>> {
    let mut reasons = Vec::new();
    for store in Store::ALL {
        if store.kind() != StoreKind::Hardware {
            continue;
        }
        match probe(store) {
            Availability::Unavailable { reason }
            | Availability::NeedsManualInstall { how: reason } => {
                reasons.push(format!("{store}: {reason}"));
            }
            Availability::Ready | Availability::MissingTool { .. } => {
                return Ok(DEFAULT_REQUIRED.iter().map(|s| (*s).to_string()).collect());
            }
        }
    }
    Err(Error::Validation(format!(
        "no hardware key store is usable on this machine ({}), \
         so sopsy will not record an unrestricted policy. \
         Make one of them work to use the hardware-only default, \
         pass `--allow-stores software` to allow keys in the keychain or 1Password, \
         or `--allow-stores any` (or `--allow-stores all`) for no restriction",
        reasons.join("; ")
    )))
}

/// The repository's allowed key stores: `--allow-stores`, else (interactively) a
/// multi-select over every store with hardware pre-selected, else hardware only.
/// Empty means unrestricted.
fn resolve_allow_stores(ui: &Ui, args: &InitArgs) -> Result<Vec<String>> {
    if let Some(required) = parse_allow_stores(&args.allow_stores)? {
        return Ok(required);
    }
    if ui.is_interactive() {
        return prompt_allow_stores(ui);
    }
    let required = hardware_only_default(Store::probe)?;
    ui.info(
        "No --allow-stores given; recording a hardware-only policy (Secure Enclave and YubiKey).",
    );
    ui.info(
        "Pass `--allow-stores software` to allow keys in the keychain or 1Password, or `--allow-stores any` for no restriction.",
    );
    Ok(required)
}

/// Interactive multi-select: hardware stores start checked, software does not.
fn prompt_allow_stores(ui: &Ui) -> Result<Vec<String>> {
    let options: Vec<(String, bool)> = Store::ALL
        .iter()
        .map(|s| {
            let needs = match s {
                Store::Enclave => "a Mac with Apple Silicon or a T2 chip",
                _ => s.kind().as_str(),
            };
            let label = format!("{s} — {} ({needs})", s.display_name());
            (label, s.probe() == Availability::Ready)
        })
        .collect();
    let hardware: Vec<usize> = Store::ALL
        .iter()
        .enumerate()
        .filter(|(_, s)| s.kind() == StoreKind::Hardware)
        .map(|(i, _)| i)
        .collect();
    let picked = ui.multi_select_marked(
        "Which key stores may members of this repository use?",
        "--allow-stores",
        options,
        &hardware,
    )?;
    let picked: Vec<String> = picked
        .iter()
        .filter_map(|p| p.split_whitespace().next().map(str::to_string))
        .collect();
    if picked.is_empty() {
        return Err(Error::Validation(
            "select at least one key store (or pass --allow-stores any)".into(),
        ));
    }
    // Everything selected is the same as no restriction; don't record it.
    Ok(if picked.len() == Store::ALL.len() {
        Vec::new()
    } else {
        picked
    })
}

/// Determine the age recipient for this repository.
///
/// Resolution order: an explicit `--public-key`, then `--no-generate`
/// (which errors, since no key is available), otherwise a generated Secure
/// Enclave identity. In interactive mode the user may opt to paste a key
/// instead of generating one.
fn acquire_recipient(ui: &Ui, args: &InitArgs, allowed: Option<&[Store]>) -> Result<Recipient> {
    let name = args
        .recipient_name
        .clone()
        .unwrap_or_else(|| DEFAULT_RECIPIENT_NAME.to_string());

    if let Some(public_key) = args.public_key.as_deref() {
        let public_key = keys::validate_public_key(public_key)?;
        let store = keys::check_allowed(allowed, &public_key, args.key.store.store())?;
        ui.success(format!(
            "Using supplied age public key for `{}`.",
            printable(&name)
        ));
        return Ok(
            recipient_with_optional_username(name, public_key, args.username.clone())
                .with_store(store),
        );
    }

    if args.no_generate {
        return Err(Error::Validation(
            "no recipient key available: pass --public-key <age1...>, \
             or drop --no-generate to create an identity"
                .to_string(),
        ));
    }

    // Interactive escape hatch: let the user paste an existing key.
    if ui.is_interactive() {
        let generate = ui.confirm(
            "Generate a new identity for this repository? (No = paste an existing public key)",
            "--public-key",
            true,
        )?;
        if !generate {
            let public_key = keys::validate_public_key(
                &ui.text("Paste your age public key (age1...):", "--public-key")?,
            )?;
            let store = keys::check_allowed(allowed, &public_key, args.key.store.store())?;
            return Ok(
                recipient_with_optional_username(name, public_key, args.username.clone())
                    .with_store(store),
            );
        }
    }

    // Generate the identity and persist its local half so `sops` can find it
    // to decrypt/re-key; without it `sops updatekeys` fails with "identity did
    // not match any of the recipients", which breaks the break-glass step below.
    let identity = keys::generate(
        ui,
        &args.key,
        &name,
        allowed,
        false,
        &[],
        keys::NextStep::EncryptHere,
    )?;

    // Make it obvious a key was generated: show the public key, then pause so
    // the user can take it in before the bootstrap output scrolls on.
    ui.header("Your public key");
    ui.animated_line(&identity.public_key);
    ui.pause(Duration::from_secs(2));

    // Record who generated this key (default to the system user at the prompt).
    let username = resolve_username(ui, args)?;
    Ok(make_recipient(name, identity.public_key, username).with_store(Some(identity.store)))
}

/// `recipient` with the unknown settings of the same person's entry in
/// `previous`: the one with their key or, when the key is new, with both their
/// name and their username. The name alone proves nothing, since `admin` is
/// everyone's default.
fn with_unknown_settings_of(recipient: &Recipient, previous: &Config) -> Recipient {
    let entry = previous
        .recipients
        .iter()
        .find(|entry| entry.public_key == recipient.public_key)
        .or_else(|| {
            previous
                .recipient(&recipient.name)
                .filter(|entry| entry.username.is_some() && entry.username == recipient.username)
        });
    Recipient {
        unknown: entry.map(|entry| entry.unknown.clone()).unwrap_or_default(),
        ..recipient.clone()
    }
}

/// Build a [`Recipient`], attaching `username` only when it is `Some`.
fn make_recipient(name: String, public_key: String, username: Option<String>) -> Recipient {
    match username {
        Some(username) => Recipient::with_username(name, public_key, username),
        None => Recipient::new(name, public_key),
    }
}

/// Build a recipient for a *supplied* key, recording `--username` if given.
fn recipient_with_optional_username(
    name: String,
    public_key: impl Into<String>,
    username: Option<String>,
) -> Recipient {
    let username = username.and_then(|u| {
        let u = u.trim().to_string();
        (!u.is_empty()).then_some(u)
    });
    make_recipient(name, public_key.into(), username)
}

/// Resolve the username to record for a freshly generated identity.
///
/// Interactively, the prompt defaults to `--username` (if given) or the system
/// user, so pressing ENTER records that. Non-interactively, the same default is
/// used without prompting.
fn resolve_username(ui: &Ui, args: &InitArgs) -> Result<Option<String>> {
    let default = args
        .username
        .clone()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .or_else(system_username);

    if ui.is_interactive() {
        let default_str = default.clone().unwrap_or_default();
        let entered = ui.text_with_default(
            "Your name (recorded as this key's owner):",
            "--username",
            &default_str,
        )?;
        let entered = entered.trim().to_string();
        Ok((!entered.is_empty()).then_some(entered))
    } else {
        Ok(default)
    }
}

/// Render a `.sops.yaml` whose creation rules encrypt the project's encrypted
/// files to `age_recipients` (a comma-separated list of age public keys).
fn render_sops_yaml(age_recipients: &str) -> String {
    format!(
        "# Managed by sopsy. Maps encrypted files to their age recipients.\n\
         creation_rules:\n\
         \x20\x20- path_regex: '\\.env\\.encrypted$'\n\
         \x20\x20\x20\x20age: '{age_recipients}'\n\
         \x20\x20- path_regex: '\\.encrypted$'\n\
         \x20\x20\x20\x20age: '{age_recipients}'\n"
    )
}

/// Every file `init` reads or writes in the repository, refused up front when
/// one is a symlink, so no key is generated for a run that would stop there.
fn refuse_linked_files(root: &Path) -> Result<()> {
    for name in [
        ".sops.yaml",
        CONFIG_FILE_NAME,
        CHECKSUM_FILE_NAME,
        ".gitignore",
        ".env",
        ".env.example",
        ".env.encrypted",
    ] {
        crate::fs_guard::require_real_repo_file(&root.join(name))?;
    }
    Ok(())
}

/// Read the plaintext to seed `.env.encrypted`: the existing `.env` if present,
/// otherwise the `.env.example` template.
fn read_seed(root: &Path) -> Result<String> {
    let dotenv = root.join(".env");
    if dotenv.exists() {
        return Ok(std::fs::read_to_string(dotenv)?);
    }
    let example = root.join(".env.example");
    if example.exists() {
        return Ok(std::fs::read_to_string(example)?);
    }
    Ok(ENV_EXAMPLE_TEMPLATE.to_string())
}

/// Print the closing health summary and the break-glass reminder.
fn print_summary(ui: &Ui, recipient: &Recipient, has_break_glass: bool) {
    ui.banner_success("All set — your repository is ready");
    ui.success("sops configured (.sops.yaml)");
    ui.success("plaintext .env ignored by git");
    ui.success("secrets encrypted (.env.encrypted)");
    ui.success(format!(
        "recipient `{}` recorded in .sopsy.yml",
        printable(&recipient.name)
    ));
    if has_break_glass {
        ui.blank();
    } else {
        print_break_glass_reminder(ui);
    }
    ui.animated_line("Happy encrypting!");
}

/// Say loudly that there is no break-glass key.
fn print_break_glass_reminder(ui: &Ui) {
    ui.banner_warn(
        "IMPORTANT — Break-glass: create a separate emergency age key and store it offline \
             (e.g. in 1Password), shared with only a few admins: `sopsy recipient break-glass \
             -o break-glass`. Without it, losing the device or keychain that holds your key \
             means losing access to every secret.",
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;
    use serial_test::serial;

    #[test]
    fn render_sops_yaml_embeds_recipients() {
        let yaml = render_sops_yaml("age1aaa,age1bbb");
        assert!(yaml.contains("creation_rules:"));
        assert!(yaml.contains("age1aaa,age1bbb"));
        assert!(yaml.contains(r"\.env\.encrypted$"));
    }

    #[test]
    fn read_seed_prefers_dotenv_then_example_then_template() {
        let dir = assert_fs::TempDir::new().unwrap();
        let root = dir.path();

        // Neither file present → the built-in template.
        assert_eq!(read_seed(root).unwrap(), ENV_EXAMPLE_TEMPLATE);

        // `.env.example` present (no `.env`) → its contents.
        std::fs::write(root.join(".env.example"), "EXAMPLE=1\n").unwrap();
        assert_eq!(read_seed(root).unwrap(), "EXAMPLE=1\n");

        // `.env` present → it wins over `.env.example`.
        std::fs::write(root.join(".env"), "REAL=2\n").unwrap();
        assert_eq!(read_seed(root).unwrap(), "REAL=2\n");
    }

    /// Write an executable fake `sops` script and return its path.
    fn write_fake_sops(dir: &Path, body: &str) -> std::path::PathBuf {
        crate::test_support::write_sh_script(dir, "fake-sops", body)
    }

    #[test]
    #[serial]
    fn the_recorded_sops_version_parses_real_output() {
        let dir = assert_fs::TempDir::new().unwrap();
        let fake = write_fake_sops(dir.path(), "echo 'sops 3.13.1 (latest)'\n");
        let _env = EnvGuard::new().set(sops::SOPS_BIN_ENV, &fake);
        assert_eq!(sops::version_text().as_deref(), Some("3.13.1"));
    }

    #[test]
    #[serial]
    fn the_recorded_sops_version_handles_failures() {
        let dir = assert_fs::TempDir::new().unwrap();

        // Non-zero exit → None.
        let failing = write_fake_sops(dir.path(), "exit 1\n");
        let _env = EnvGuard::new().set(sops::SOPS_BIN_ENV, &failing);
        assert!(sops::version_text().is_none());

        // Success but no version token → None.
        let blank = write_fake_sops(dir.path(), "echo ''\n");
        let _env = EnvGuard::new().set(sops::SOPS_BIN_ENV, &blank);
        assert!(sops::version_text().is_none());

        // Missing binary → None.
        let _env = EnvGuard::new().set(sops::SOPS_BIN_ENV, "/nonexistent/sops-xyz");
        assert!(sops::version_text().is_none());
    }

    // ----- Interactive branches, driven by a scripted Ui -------------------

    use crate::ui::{Answer, Key};

    fn init_args(extra: &[&str]) -> InitArgs {
        let argv = ["sopsy", "init"].iter().chain(extra).copied();
        use clap::Parser;
        match crate::cli::Cli::try_parse_from(argv).unwrap().command {
            crate::cli::Command::Init(args) => args,
            other => panic!("parsed {other:?}"),
        }
    }

    fn keys(keys: &[Key]) -> Answer {
        Answer::Keys(keys.to_vec())
    }

    #[test]
    fn parse_require_tokens() {
        assert_eq!(parse_allow_stores(&[]).unwrap(), None);
        assert_eq!(
            parse_allow_stores(&["any".into()]).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(
            parse_allow_stores(&["ALL".into()]).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(
            parse_allow_stores(&["any,all".into()]).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(
            parse_allow_stores(&[" onchip ".into(), "exthardware".into()]).unwrap(),
            Some(vec!["onchip".into(), "exthardware".into()])
        );
        assert_eq!(
            parse_allow_stores(&["yubikey,keychain".into()]).unwrap(),
            Some(vec!["yubikey".into(), "keychain".into()])
        );
        let mixed = parse_allow_stores(&["any".into(), "keychain".into()]).unwrap_err();
        assert!(mixed.to_string().contains("cannot be combined"));
        assert!(parse_allow_stores(&["tpm".into()]).is_err());
        let file = parse_allow_stores(&["keychain,file".into()]).unwrap_err();
        assert!(file.to_string().contains("was removed"), "{file}");
        assert!(parse_allow_stores(&[String::new(), "  ".into()]).is_err());
    }

    #[test]
    fn hardware_only_default_fails_when_every_hardware_store_is_unavailable() {
        let probe = |_| Availability::Unavailable {
            reason: "nope".into(),
        };
        let err = hardware_only_default(probe).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--allow-stores any"), "{msg}");
        assert!(msg.contains("--allow-stores software"), "{msg}");
        assert!(msg.contains("no hardware key store"), "{msg}");
    }

    /// Apple Silicon before macOS 26 has an Enclave, so the error must name the
    /// fix that keeps a hardware key rather than deny the hardware.
    #[test]
    fn hardware_only_default_says_why_each_hardware_store_is_unavailable() {
        let sequoia = crate::platform::Platform {
            os: "macos",
            arch: "aarch64",
            macos_major: Some(15),
        };
        let probe = |s| match s {
            Store::Enclave => crate::hardware::enclave::probe_on(&sequoia, false, false),
            _ => Availability::Unavailable {
                reason: "no YubiKey".into(),
            },
        };
        let msg = hardware_only_default(probe).unwrap_err().to_string();
        assert!(msg.contains("enclave: Homebrew cannot install"), "{msg}");
        assert!(msg.contains("by hand"), "{msg}");
        assert!(msg.contains("yubikey: no YubiKey"), "{msg}");
        assert!(!msg.contains("run on Apple Silicon"), "{msg}");
        assert!(!msg.contains("has no hardware"), "{msg}");
    }

    #[test]
    fn hardware_only_default_treats_a_missing_tool_as_hardware_present() {
        let probe = |s| match s {
            Store::Enclave => Availability::MissingTool {
                install: "brew install age-plugin-se".into(),
            },
            _ => Availability::Unavailable {
                reason: "nope".into(),
            },
        };
        assert_eq!(
            hardware_only_default(probe).unwrap(),
            ["onchip", "exthardware"]
        );
    }

    #[test]
    fn hardware_only_default_accepts_a_ready_yubikey() {
        let probe = |s| match s {
            Store::YubiKey => Availability::Ready,
            _ => Availability::Unavailable {
                reason: "nope".into(),
            },
        };
        assert_eq!(
            hardware_only_default(probe).unwrap(),
            ["onchip", "exthardware"]
        );
    }

    #[test]
    #[serial]
    fn allowed_stores_come_from_the_checklist() {
        let args = init_args(&[]);
        // Hardware stores start selected: Enter records enclave + yubikey.
        let ui = Ui::scripted(vec![keys(&[Key::Submit])]);
        assert_eq!(
            resolve_allow_stores(&ui, &args).unwrap(),
            ["enclave", "yubikey"]
        );
        // Select everything: no restriction is recorded.
        let ui = Ui::scripted(vec![keys(&[Key::All, Key::Submit])]);
        assert!(resolve_allow_stores(&ui, &args).unwrap().is_empty());
        // Deselect hardware, then select software.
        let ui = Ui::scripted(vec![keys(&[
            Key::Toggle,
            Key::Down,
            Key::Toggle,
            Key::Down,
            Key::Toggle,
            Key::Submit,
        ])]);
        assert_eq!(resolve_allow_stores(&ui, &args).unwrap(), ["keychain"]);
        // Clearing everything is refused.
        let ui = Ui::scripted(vec![keys(&[Key::None, Key::Submit])]);
        let err = resolve_allow_stores(&ui, &args).unwrap_err();
        assert!(err.to_string().contains("select at least one key store"));
        // Esc cancels the prompt.
        let ui = Ui::scripted(vec![keys(&[Key::Cancel])]);
        assert!(resolve_allow_stores(&ui, &args).is_err());
        // Explicit opt-out, non-interactive.
        assert!(
            resolve_allow_stores(
                &Ui::new(false, false, false),
                &init_args(&["--allow-stores", "any"])
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            resolve_allow_stores(
                &Ui::new(false, false, false),
                &init_args(&["--allow-stores", "all"])
            )
            .unwrap()
            .is_empty()
        );
        // Explicit hardware groups still parse.
        assert_eq!(
            resolve_allow_stores(
                &Ui::new(false, false, false),
                &init_args(&["--allow-stores", "onchip,exthardware"])
            )
            .unwrap(),
            ["onchip", "exthardware"]
        );
    }

    #[test]
    #[serial]
    fn non_interactive_default_records_hardware_only_when_a_store_is_ready() {
        let dir = assert_fs::TempDir::new().unwrap();
        let plugin = write_fake_sops(dir.path(), "exit 0\n");
        // A present plugin makes the Enclave store Ready, so the default policy
        // can be recorded.
        let _env = EnvGuard::new().set(crate::hardware::enclave::PLUGIN_BIN_ENV, &plugin);
        let required = resolve_allow_stores(&Ui::new(false, false, false), &init_args(&[]));
        assert_eq!(required.unwrap(), ["onchip", "exthardware"]);
    }

    #[test]
    fn a_pasted_key_replaces_generation() {
        let args = init_args(&[]);
        let ui = Ui::scripted(vec![Answer::Yes(false), Answer::Text("age1qpasted".into())]);
        let recipient = acquire_recipient(&ui, &args, None).unwrap();
        assert_eq!(recipient.public_key, "age1qpasted");

        let ui = Ui::scripted(vec![Answer::Yes(false), Answer::Text("n".into())]);
        assert!(acquire_recipient(&ui, &args, None).is_err());
    }

    #[test]
    fn the_owner_name_defaults_and_can_be_typed() {
        let args = init_args(&["--username", "alex"]);
        let ui = Ui::scripted(vec![Answer::Text(String::new())]);
        assert_eq!(
            resolve_username(&ui, &args).unwrap().as_deref(),
            Some("alex")
        );
        let ui = Ui::scripted(vec![Answer::Text("Alex Example".into())]);
        assert_eq!(
            resolve_username(&ui, &args).unwrap().as_deref(),
            Some("Alex Example")
        );
    }

    #[test]
    fn a_subdirectory_init_needs_confirmation() {
        let dir = assert_fs::TempDir::new().unwrap();
        let sub = dir.path().join("examples");
        std::fs::create_dir(&sub).unwrap();
        let args = init_args(&[]);

        let ui = Ui::scripted(vec![Answer::Yes(true)]);
        guard_repo_root(&ui, &sub, dir.path(), &args).unwrap();

        let ui = Ui::scripted(vec![Answer::Yes(false)]);
        let err = guard_repo_root(&ui, &sub, dir.path(), &args).unwrap_err();
        assert!(err.to_string().contains("run `git init` here first"));

        guard_repo_root(
            &Ui::new(false, false, false),
            &sub,
            dir.path(),
            &init_args(&["--allow-ancestor-repo"]),
        )
        .unwrap();
        assert!(guard_repo_root(&Ui::new(false, false, false), &sub, dir.path(), &args).is_err());
    }

    #[test]
    fn emergency_key_is_made_interactively_unless_opted_out() {
        let interactive = Ui::scripted(vec![]);
        let unattended = Ui::new(false, false, false);
        assert!(wants_break_glass(&interactive, &init_args(&[])));
        assert!(!wants_break_glass(
            &interactive,
            &init_args(&["--no-emergency-keys"])
        ));
        assert!(!wants_break_glass(&unattended, &init_args(&[])));
    }

    /// The emergency key is made last, but a prompt about its age version comes
    /// before the first file.
    #[cfg(unix)]
    #[test]
    #[serial]
    fn a_canceled_upgrade_prompt_leaves_nothing_behind() {
        let tools = crate::test_support::FakeTools::new();
        tools.version("age", "1.2.1");
        // Registering the emergency key takes a private key.
        tools.owns("age1qmine");
        let args = init_args(&[
            "--recipient-name=me",
            "--username=me",
            "--age-public-key=age1qmine",
            "--allow-stores=any",
            "--skip-deps",
        ]);
        let before = tools.state();
        let err = run(&Ui::scripted(vec![Answer::Cancel]), &args).unwrap_err();
        assert!(matches!(err, Error::Canceled), "{err}");
        assert_eq!(tools.state(), before);

        // A no is asked for once, and the emergency key is classic.
        run(
            &Ui::scripted(vec![Answer::Yes(false), Answer::Text("stored".into())]),
            &args,
        )
        .unwrap();
        assert!(tools.runs_of("age-keygen").contains("-pq=false"));
    }

    /// The emergency key and the member's own key both need age.
    #[cfg(unix)]
    #[test]
    #[serial]
    fn a_no_to_a_newer_age_counts_for_both_keys() {
        let tools = crate::test_support::FakeTools::new();
        tools.version("age", "1.2.1");
        let keyring = crate::test_support::write_sh_script(
            &tools.repo().join(".."),
            "fake-keyring",
            &format!(
                "secret='{}'\n\
                 case \"$1\" in\n\
                 -i) read -r line; echo \"${{line##* }}\" > \"$secret\";;\n\
                 store) cat > \"$secret\";;\n\
                 find-generic-password|lookup) cat \"$secret\";;\nesac",
                tools.repo().join("../secret").display()
            ),
        );
        let _env = crate::test_support::EnvGuard::new()
            .set(crate::hardware::vaults::keychain::BIN_ENV, keyring);
        let args = init_args(&[
            "--recipient-name=me",
            "--username=me",
            "--store=keychain",
            "--allow-stores=any",
            "--skip-deps",
        ]);
        // No to the upgrade, yes to a new identity, its owner, and `stored` once
        // the emergency key is stored.
        let ui = Ui::scripted(vec![
            Answer::Yes(false),
            Answer::Yes(true),
            Answer::Text("me".into()),
            Answer::Text("stored".into()),
        ]);
        run(&ui, &args).unwrap();
        assert_eq!(tools.runs_of("age-keygen"), "-pq=false\n-pq=false\n");
    }
}
