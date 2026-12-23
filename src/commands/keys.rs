//! Member key generation shared by `init`, `join` and `recipient keygen`:
//! pick a store (`--store`, the member's priority, the repo's allowed set),
//! generate the identity there, and persist it where `sops` will find it.

use crate::age;
use crate::cli::StoreArgs;
use crate::commands::enclave_offer::enclave_or_another;
use crate::commands::{deps, key_tools};
use crate::error::{Error, Result};
use crate::hardware::retired::RecordedStore;
use crate::hardware::vaults::{Placement, PlacementRequest};
use crate::hardware::yubikey::Absence;
use crate::hardware::{
    self, Availability, GeneratedIdentity, KeyOptions, Store, StoreKind, tag, yubikey,
};
use crate::key_command::KEY_COMMAND_SINCE;
use crate::ui::Ui;
use clap::ValueEnum;

/// Printed before `age-plugin-yubikey` takes the terminal: its own prompts
/// ask for a PUK without saying what one is.
const YUBIKEY_PROMPTS: [&str; 7] = [
    "Talking to your YubiKey: enter its PIN when asked.",
    "Nothing is shown while you type a PIN or PUK; the plugin prints [hidden] afterwards.",
    "On a YubiKey still at factory settings (PIN 123456), the plugin makes you choose a",
    "  new PIN: 6 to 8 characters (letters, digits or symbols). It also asks for the PUK",
    "  (PIN Unblock Key), which resets a PIN locked by 3 wrong tries. The factory PUK is",
    "  12345678; if your organization set up the key, ask them. The plugin then sets the",
    "  PUK to your new PIN. 3 wrong PUKs lock it for good (only a PIV reset recovers).",
];

/// After the PIN, the YubiKey waits for a touch with no further prompt, which
/// is easy to miss: say so before the plugin runs.
const YUBIKEY_TOUCH: &str = "After entering your PIN, you must touch the YubiKey (its light blinks); nothing happens until you do.";

/// How to avoid typing the PIN on every decryption.
const YUBIKEY_PIN_CACHE_NOTE: &str = "> [!NOTE] To be asked for the PIN only once per session, \
     generate your YubiKey key with `-c cached` (`--yubikey-pin-policy cached`, the default) \
     on `sopsy init`, `join` or `recipient keygen`. The policy is fixed in the key; to change it, \
     `sopsy recipient rotate -s yubikey -c cached` swaps in a new key.";

/// What happens to a new key right after [`generate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextStep {
    /// This machine encrypts to it (`init`, `recipient rotate`).
    EncryptHere,
    /// Another member's machine encrypts to it, after approving it (`join`).
    AwaitApproval,
    /// The caller prints it (`recipient keygen`).
    Print,
}

/// Choose a store, generate a key in it, and save the local identity. `label`
/// names the key (recipient name).
pub(crate) fn generate(
    ui: &Ui,
    key: &StoreArgs,
    label: &str,
    allowed: Option<&[Store]>,
    without_touch: bool,
    extra_args: &[String],
    next: NextStep,
) -> Result<GeneratedIdentity> {
    crate::keystore::check_label(label)?;
    let store = choose_store(ui, key, allowed)?;
    if store == Store::YubiKey
        && let Some(doubt) = yubikey::doubt()
    {
        ui.warn(format!("{doubt}; trying it anyway"));
    }
    if store == Store::YubiKey && key.post_quantum.key_type() == age::KeyType::PostQuantum {
        key_tools::offer_post_quantum_plugin(ui)?;
    }
    let key_type = key_type_for_store(ui, key, store)?;
    if without_touch && store.kind() != StoreKind::Hardware {
        return Err(Error::Validation(format!(
            "--without-touch-id applies to hardware stores only, not `{store}`"
        )));
    }
    if store == Store::YubiKey {
        yubikey::check_forwarded_key_type(key_type, extra_args)?;
    }
    warn_if_weak(ui, store, key.store.store().is_none(), allowed);
    // Before a key is made, or it would exist with nowhere to save its handle.
    crate::real_home_guard::refuse_write(&crate::keystore::keys_file())?;
    // For a hardware key `hardware::generate` checks, once it will make one.
    if let Store::Vault(vault) = store {
        vault.ensure_can_record()?;
    }
    let placement = place_in_vault(ui, key, store)?;

    let mut yubikey_opts = yubikey::GenerateOptions::new(format!("sopsy-{label}"));
    yubikey_opts.serial = key.yubikey_serial;
    yubikey_opts.slot = key.yubikey_slot;
    yubikey_opts.key_type = key_type;
    if let Some(pin) = key.pin_policy {
        yubikey_opts.pin_policy = pin;
    }
    if let Some(touch) = key.touch_policy {
        yubikey_opts.touch_policy = touch;
    }
    let mut new_slot = key.new_slot;
    let mut pin_changed = false;
    if store == Store::YubiKey {
        if yubikey_opts.serial.is_none() {
            yubikey_opts.serial = choose_yubikey(ui)?;
        }
        if yubikey_opts.slot.is_none() && !new_slot && ui.is_interactive() {
            match choose_slot(ui, &yubikey_opts)? {
                Some(slot) => yubikey_opts.slot = Some(slot),
                None => new_slot = true,
            }
        }
        // Before the PIN, the PUK or a slot is touched.
        let mut planned = yubikey_opts.clone();
        if without_touch {
            planned.touch_policy = yubikey::TouchPolicy::Never;
        }
        key_tools::check_yubikey_key(ui, &planned, new_slot, extra_args, next)?;
        if new_slot && ui.is_interactive() {
            crate::keystore::ensure_can_store()?;
            pin_changed = offer_separate_puk(ui, yubikey_opts.serial)?;
        }
    }
    let key_type = match store {
        Store::Vault(_) => key_tools::portable_key_type(ui, key_type)?,
        Store::Enclave => key_tools::enclave_key_type(
            ui,
            key_type,
            key.store.store().is_some(),
            extra_args,
            next,
        )?,
        Store::YubiKey => key_type,
    };
    let options = KeyOptions {
        label: label.to_string(),
        without_touch,
        yubikey: yubikey_opts,
        new_slot,
        key_type,
    };

    let (identity, reused) = match store {
        // The YubiKey plugin prompts for the PIN and a touch on the terminal,
        // so it must not run under a spinner.
        Store::YubiKey => {
            // Reusing a chosen slot only reads its stub: no PIN, no touch.
            // After sopsy changed the PIN and PUK, the factory-settings part is moot.
            if options.yubikey.slot.is_none() {
                let shown = if pin_changed {
                    2
                } else {
                    YUBIKEY_PROMPTS.len()
                };
                for line in &YUBIKEY_PROMPTS[..shown] {
                    ui.info(line);
                }
                // The plugin asks for a touch to sign a classic key's
                // certificate; a post-quantum key's is unsigned.
                if options.yubikey.touch_policy != yubikey::TouchPolicy::Never
                    && !yubikey::makes_post_quantum_key(key_type, extra_args)?
                {
                    ui.info(YUBIKEY_TOUCH);
                }
                ui.info(YUBIKEY_PIN_CACHE_NOTE);
            }
            hardware::generate(store, &options, extra_args)?
        }
        _ => {
            let spinner = ui.spinner(format!(
                "Generating a {} identity{}…",
                store.display_name(),
                if store == Store::Enclave && !without_touch {
                    " (Touch ID may prompt)"
                } else {
                    ""
                }
            ));
            let result = hardware::generate(store, &options, extra_args);
            spinner.finish_and_clear();
            result?
        }
    };
    if reused {
        ui.success(
            "Reusing the existing age key on your YubiKey (pass --always-new-slot for a new one).",
        );
        if !extra_args.is_empty() {
            ui.warn("The arguments after `--` apply to a new key only, so they were not used.");
        }
    } else {
        ui.success(format!(
            "Created a {}-backed identity.",
            store.display_name()
        ));
    }
    ui.info(match store.kind() {
        // A YubiKey holds the ML-KEM seed as data, not as a PIV key.
        _ if store == Store::YubiKey && tag::is_post_quantum(&identity.public_key) => {
            "The P-256 half of your private key never leaves the YubiKey. The seed of its \
             post-quantum half can be read off it: with the PIN, or without one if the key's PIN \
             policy is `never`."
                .into()
        }
        StoreKind::Hardware => format!(
            "The private key stays in the {} and never leaves it.",
            store.display_name()
        ),
        StoreKind::Software => format!(
            "The private key is encrypted at rest ({}); {}.",
            store.display_name(),
            match store {
                Store::Vault(vault) => vault.exposure(),
                Store::Enclave | Store::YubiKey => unreachable!("hardware stores"),
            }
        ),
    });

    if let Some(notice) =
        first_post_quantum_notice(&identity.public_key, repository_lists_post_quantum())
    {
        ui.warn(notice);
    }
    if store == Store::Enclave
        && let Some(notice) = first_tag_key_notice(&identity.public_key)
    {
        ui.warn(notice);
    }

    let repository = crate::commands::recipient::current_repo_root()
        .ok()
        .and_then(|root| Some(root.file_name()?.to_string_lossy().into_owned()));
    let location = hardware::persist(label, &identity, &placement, repository.as_deref())?;
    ui.success(format!("Stored your identity in {location}."));
    Ok(identity)
}

/// Before a key is made for a vault, settle where in the vault it goes, and
/// refuse what would leave the key unusable. Does nothing for hardware.
fn place_in_vault(ui: &Ui, key: &StoreArgs, store: Store) -> Result<Placement> {
    if store != Store::ONE_PASSWORD && (key.op_vault.is_some() || key.allow_shared_vault) {
        return Err(Error::Validation(format!(
            "--op-vault and --allow-shared-vault apply to `--store {}`, not `{store}`",
            Store::ONE_PASSWORD
        )));
    }
    let Store::Vault(vault) = store else {
        return Ok(Placement::default());
    };
    if vault.needs_a_key_command() {
        crate::sops::ensure_available()?;
        crate::sops::require_version(
            KEY_COMMAND_SINCE,
            &format!("a key in {}", vault.display_name()),
        )?;
    }
    let placement = vault.prepare(&PlacementRequest {
        vault: key.op_vault.clone(),
        allow_shared_vault: key.allow_shared_vault,
    })?;
    if let Some(warning) = &placement.warning {
        ui.banner_warn(warning);
    }
    if store == Store::ONE_PASSWORD {
        ui.warn(format!(
            "Once .sopsy.yml records a `{store}` key, every member needs sopsy 2.4.0 or newer: \
             older ones cannot read the file."
        ));
    }
    Ok(placement)
}

/// Whether the current repository's `.sops.yaml` lists a post-quantum
/// recipient; `None` outside a repository, without a `.sops.yaml`, or when
/// it cannot be read.
fn repository_lists_post_quantum() -> Option<bool> {
    let root = crate::commands::recipient::current_repo_root().ok()?;
    if !root.join(crate::sops::SOPS_CONFIG_FILE).exists() {
        return None;
    }
    crate::sops::lists_post_quantum_recipient(&root).ok()
}

/// The warning for the first post-quantum key in a repository whose
/// `.sops.yaml` lists only classic ones: once approved, it raises the sops
/// every member needs.
fn first_post_quantum_notice(
    public_key: &str,
    repo_lists_post_quantum: Option<bool>,
) -> Option<String> {
    (age::is_post_quantum_recipient(public_key) && repo_lists_post_quantum == Some(false)).then(
        || {
            format!(
                "This is a post-quantum key, and this repository has none yet: once it is \
             approved, every member needs sops {} or newer to encrypt, edit or re-key. \
             Pass --no-pq for a classic key.",
                crate::sops::display_version(crate::sops::POST_QUANTUM_SINCE)
            )
        },
    )
}

/// The warning for the first post-quantum Enclave key in a repository: once
/// approved, it changes the plugin every member needs to encrypt to it.
fn first_tag_key_notice(public_key: &str) -> Option<String> {
    let root = crate::commands::recipient::current_repo_root().ok()?;
    let listed = crate::sops::read_repo_file(&root, crate::sops::SOPS_CONFIG_FILE).ok()??;
    (tag::is_post_quantum(public_key) && !listed.contains(tag::POST_QUANTUM_PREFIX)).then(|| {
        "This repository has no `age1tagpq1…` key yet: once this one is approved, everyone who \
         encrypts or re-keys here needs `age-plugin-tagpq` on PATH, from age 1.4.0 (`sopsy deps`). \
         Decrypting does not. Pass --no-pq for an `age1se1…` key, which needs `age-plugin-se` \
         there instead."
            .to_string()
    })
}

/// Resolve the store: explicit `--store`, else the ready stores in priority
/// order (prompting when interactive and there is a real choice).
fn choose_store(ui: &Ui, key: &StoreArgs, allowed: Option<&[Store]>) -> Result<Store> {
    choose_store_on(ui, key, allowed, Store::probe, || {
        deps::offer_install_of(ui, hardware::enclave::PLUGIN_BIN)
    })
}

/// [`choose_store`] on a machine described by `probe`, where `install` offers to
/// install the Enclave plugin, so every machine's prompts are testable anywhere.
fn choose_store_on(
    ui: &Ui,
    key: &StoreArgs,
    allowed: Option<&[Store]>,
    probe: impl Fn(Store) -> Availability,
    install: impl FnOnce() -> Result<bool>,
) -> Result<Store> {
    if key.store.store() == Some(Store::YubiKey) && ui.is_interactive() {
        wait_for_yubikey(ui, yubikey::absence, "pick another store with --store")?;
    }
    let (priority, _) = hardware::priority(allowed)?;
    if key.store.store().is_none() && ui.is_interactive() {
        let order: Vec<Store> = priority
            .iter()
            .copied()
            .filter(|s| allowed.is_none_or(|a| a.contains(s)))
            .collect();
        if let Some(store) = enclave_or_another(ui, &order, &probe, install)? {
            if store == Store::YubiKey {
                wait_for_yubikey(ui, yubikey::absence, "pick another store with --store")?;
            }
            return Ok(hardware::candidates(Some(store), allowed, &priority, &probe)?[0]);
        }
        if let Some(fallback) = missing_yubikey_fallback(&order, &probe) {
            // Only the YubiKey can still work: say why before waiting for it.
            if fallback.is_none() {
                for reason in unused_reasons(|s| s != Store::YubiKey && order.contains(&s), &probe)
                {
                    ui.warn(reason);
                }
            }
            return insert_yubikey_or(ui, fallback, yubikey::absence);
        }
    }
    let ready = hardware::candidates(key.store.store(), allowed, &priority, &probe)?;
    if ready.len() == 1 || !ui.is_interactive() {
        return Ok(ready[0]);
    }
    let options: Vec<String> = ready
        .iter()
        .map(|s| format!("{s} — {} ({})", s.display_name(), s.kind().as_str()))
        .collect();
    let picked = ui.select("Where should your private key live?", "--store", options)?;
    let name = picked.split_whitespace().next().unwrap_or_default();
    name.parse()
}

/// When `auto` would pick a YubiKey that is not plugged in: `Some(fallback)`,
/// the first ready store after it (if any). `None` when the YubiKey would not
/// be the choice anyway (a store ahead of it is ready, or it is plugged in), or
/// when the fallback would be a software store reached by passing over one whose
/// tool must be installed by hand: [`hardware::candidates`] stops there.
fn missing_yubikey_fallback(
    order: &[Store],
    probe: impl Fn(Store) -> Availability,
) -> Option<Option<Store>> {
    let at = order.iter().position(|s| *s == Store::YubiKey)?;
    if order[..at].iter().any(|s| probe(*s) == Availability::Ready)
        || !matches!(probe(Store::YubiKey), Availability::Unavailable { .. })
    {
        return None;
    }
    let fallback = order[at + 1..]
        .iter()
        .copied()
        .find(|s| probe(*s) == Availability::Ready);
    let waits_for_a_manual_install = order
        .iter()
        .take_while(|s| Some(**s) != fallback)
        .any(|s| matches!(probe(*s), Availability::NeedsManualInstall { .. }));
    if fallback.is_some_and(|s| s.kind() == StoreKind::Software) && waits_for_a_manual_install {
        return None;
    }
    Some(fallback)
}

/// The preferred YubiKey is missing: wait for it, or let the user press a key
/// to use `fallback` instead, so someone without their YubiKey is not stuck.
fn insert_yubikey_or(
    ui: &Ui,
    fallback: Option<Store>,
    absence: impl Fn() -> Option<Absence>,
) -> Result<Store> {
    let Some(fallback) = fallback else {
        wait_for_yubikey(ui, absence, "pick another store with --store")?;
        return Ok(Store::YubiKey);
    };
    let (letter, label) = match fallback {
        Store::Enclave => ('e', "the Secure Enclave hardware chip".to_string()),
        Store::Vault(vault) => (
            vault.id().chars().next().unwrap_or('v'),
            format!("the {}", vault.display_name()),
        ),
        Store::YubiKey => unreachable!("the fallback comes after the YubiKey"),
    };
    let or_the_other = format!("and press ENTER, or press `{letter}` to use {label} instead:");
    let mut prompt = match absence() {
        None => return Ok(Store::YubiKey),
        Some(absence) => format!("{} {or_the_other}", insert_one(&absence)),
    };
    loop {
        if ui.key_choice(&prompt, "--store", &[letter])?.is_some() {
            return Ok(fallback);
        }
        match absence() {
            None => return Ok(Store::YubiKey),
            Some(Absence::NotPluggedIn) => ui.warn("Still no YubiKey detected."),
            Some(absence) => prompt = format!("{} {or_the_other}", insert_one(&absence)),
        }
    }
}

/// What is wrong, and to insert a YubiKey: the start of a prompt.
fn insert_one(absence: &Absence) -> String {
    match absence {
        Absence::NotPluggedIn => "No YubiKey detected. Insert it".to_string(),
        Absence::WithoutPiv(why) => {
            let mut letters = why.chars();
            let first = letters.next().map(|letter| letter.to_ascii_uppercase());
            format!(
                "{}{}. Insert one with PIV",
                first.map(String::from).unwrap_or_default(),
                letters.as_str()
            )
        }
    }
}

/// With no usable YubiKey plugged in, ask the user to insert one and check again
/// until it shows up or they give up. `hint` ends the error when they do.
fn wait_for_yubikey(ui: &Ui, absence: impl Fn() -> Option<Absence>, hint: &str) -> Result<()> {
    while let Some(absence) = absence() {
        let retry = ui.confirm(
            &format!(
                "{} (wait for it to blink), then continue?",
                insert_one(&absence)
            ),
            "--store",
            true,
        )?;
        if !retry {
            return Err(Error::Validation(match absence {
                Absence::NotPluggedIn => {
                    format!("no YubiKey plugged in; insert one, or {hint}")
                }
                Absence::WithoutPiv(why) => format!("{why}; insert another one, or {hint}"),
            }));
        }
    }
    Ok(())
}

/// Whether `user` can only decrypt this repository with a YubiKey: they have
/// at least one active key here, and every one of them lives on a YubiKey.
pub(crate) fn needs_yubikey(config: &crate::config::Config, user: &str) -> bool {
    let mut mine = config
        .recipients
        .iter()
        .filter(|r| r.username.as_deref() == Some(user))
        .filter(|r| r.state == crate::config::MemberState::Active)
        .peekable();
    mine.peek().is_some() && mine.all(|r| r.store == Some(Store::YubiKey.into()))
}

/// Before a command that needs the private key (decrypt, edit, re-keying),
/// ask the user to insert their YubiKey when it is their only key here and
/// none is plugged in. Does nothing outside a sopsy repository, without a
/// terminal, or when `SOPS_AGE_KEY` supplies a key directly.
pub(crate) fn prompt_for_yubikey_if_needed(ui: &Ui) -> Result<()> {
    if !ui.is_interactive() || std::env::var_os(crate::keystore::SOPS_AGE_KEY_ENV).is_some() {
        return Ok(());
    }
    let Some(user) = crate::commands::recipient::system_username() else {
        return Ok(());
    };
    // A symlinked `.sopsy.yml` is refused; any other trouble loading it just
    // means there is no YubiKey policy to apply.
    let config = match crate::commands::recipient::current_repo_root() {
        Ok(repo) => match crate::config::Config::load_from_dir(&repo) {
            Ok(config) => Some(config),
            Err(err @ (crate::error::Error::Symlink(_) | crate::error::Error::Symlinks(_))) => {
                return Err(err);
            }
            Err(_) => None,
        },
        Err(_) => None,
    };
    match config {
        Some(config) if needs_yubikey(&config, &user) => {
            wait_for_yubikey(
                ui,
                yubikey::absence_by_name,
                "set SOPS_AGE_KEY to another key",
            )?;
            ui.info("Decrypting with your YubiKey: enter its PIN if asked.");
            ui.info(YUBIKEY_TOUCH);
            ui.info(YUBIKEY_PIN_CACHE_NOTE);
            Ok(())
        }
        _ => Ok(()),
    }
}

/// With several YubiKeys plugged in, ask which one to use. `None` means
/// there is only one, so the plugin needs no `--serial`.
fn choose_yubikey(ui: &Ui) -> Result<Option<u32>> {
    let count = yubikey::device_count();
    if count <= 1 {
        return Ok(None);
    }
    if !ui.is_interactive() {
        return Err(Error::Validation(format!(
            "{count} YubiKeys are plugged in; unplug all but one, or pass --yubikey-serial"
        )));
    }
    let serials = yubikey::known_serials();
    let prompt = format!("{count} YubiKeys are plugged in. Which one should hold your key?");
    let typed = if serials.len() >= count {
        let options = serials.iter().map(u32::to_string).collect();
        ui.select(&prompt, "--yubikey-serial", options)?
    } else {
        // YubiKeys hide their serial from USB, so some may be unknown.
        ui.info(
            "The serial number is printed on each YubiKey (`ykman list --serials` shows it too).",
        );
        if !serials.is_empty() {
            ui.info(format!("Serials sopsy can see: {}", join(&serials)));
        }
        ui.text(&format!("{prompt} Serial number:"), "--yubikey-serial")?
    };
    typed.trim().parse().map(Some).map_err(|_| {
        Error::Validation(format!("`{}` is not a YubiKey serial number", typed.trim()))
    })
}

/// The plugin sets a factory-default PUK to the new PIN. Offer to give the
/// PUK its own value first, with `ykman`; the PIN must change too, or the
/// plugin would still see the factory PIN and overwrite the PUK again.
/// Returns whether the PIN and PUK were changed.
fn offer_separate_puk(ui: &Ui, serial: Option<u32>) -> Result<bool> {
    const SEPARATE: &str = "Yes, set PUK separately.";
    const SAME: &str = "No, it's ok to keep them the same, just not the factory value.";
    let picked = ui.select(
        "If your YubiKey has a default factory PUK (the 'forgot PIN' special recovery PIN), \
         would you like to set it to something different than your YubiKey PIN?",
        "--yubikey-serial",
        vec![SEPARATE.into(), SAME.into()],
    )?;
    if picked != SEPARATE {
        return Ok(false);
    }
    if !yubikey::ykman_available() {
        ui.warn("Setting the PUK separately needs ykman (YubiKey Manager): brew install ykman");
        if ui.confirm(
            "Continue with the PUK set to your PIN instead?",
            "--yubikey-serial",
            false,
        )? {
            return Ok(false);
        }
        return Err(Error::Validation(
            "install ykman (`brew install ykman`) and run this again".into(),
        ));
    }
    ui.info("First the PUK: ykman asks for the current one (factory: 12345678), then the new one twice.");
    ui.info("Use 6 to 8 characters, and keep it somewhere safe, apart from your PIN.");
    yubikey::ykman_change(serial, yubikey::Credential::Puk)?;
    ui.info("Now the PIN: the current one (factory: 123456), then the new one twice (6 to 8 characters).");
    yubikey::ykman_change(serial, yubikey::Credential::Pin)?;
    ui.success("PUK and PIN changed; the plugin will ask only for your new PIN.");
    Ok(true)
}

/// Offer the age keys already on the YubiKey, matching policies first and
/// leaving out those that `--pq` or `--no-pq` rules out.
/// `None` means generate a new key.
fn choose_slot(ui: &Ui, opts: &yubikey::GenerateOptions) -> Result<Option<u8>> {
    let mut existing: Vec<_> = yubikey::list(false)?
        .into_iter()
        .filter(|id| opts.serial.is_none_or(|s| s == id.serial))
        .collect();
    let found = existing.len();
    existing.retain(|id| id.matches_key_type(opts.key_type));
    if let Some(notice) = hidden_keys_notice(found - existing.len(), opts.key_type) {
        ui.info(notice);
    }
    if existing.is_empty() {
        return Ok(None);
    }
    existing.sort_by_key(|id| !id.matches_policies(opts.pin_policy, opts.touch_policy));
    const NEW: &str = "Generate a new key in the next free slot";
    let mut options: Vec<String> = existing
        .iter()
        .map(|id| {
            format!(
                "slot {} — {} (serial {}, PIN {}, touch {})",
                id.slot,
                id.name,
                id.serial,
                policy_name(id.pin_policy),
                policy_name(id.touch_policy)
            )
        })
        .collect();
    options.push(NEW.into());
    let picked = ui.select(
        "Your YubiKey already holds age keys. Reuse one?",
        "--always-new-slot",
        options,
    )?;
    Ok(picked
        .strip_prefix("slot ")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|slot| slot.parse().ok()))
}

/// Why `hidden` keys on the YubiKey are not offered.
fn hidden_keys_notice(hidden: usize, key_type: age::KeyType) -> Option<String> {
    let (held, flag) = match key_type {
        age::KeyType::Classic => ("post-quantum", "--no-pq"),
        _ => ("classic", "--pq"),
    };
    (hidden > 0)
        .then(|| format!("Not offering {hidden} {held} key(s) on this YubiKey, because of {flag}."))
}

fn policy_name<P: ValueEnum>(policy: Option<P>) -> String {
    policy
        .and_then(|p| p.to_possible_value())
        .map_or_else(|| "unknown".into(), |v| v.get_name().to_string())
}

fn join(serials: &[u32]) -> String {
    serials
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The key type to generate in `store`: what `--pq` / `--no-pq` ask for.
///
/// A YubiKey whose plugin is older than [`yubikey::TAG_RECIPIENTS_SINCE`] makes
/// its own key type. Naming it with `--store` along with `--pq` is a
/// contradiction and fails. One sopsy picked itself only gets a note: in
/// `init`, `--pq` still governs the break-glass key.
/// [`key_tools::enclave_key_type`] settles the Secure Enclave's the same way.
fn key_type_for_store(ui: &Ui, key: &StoreArgs, store: Store) -> Result<age::KeyType> {
    let asked = key.post_quantum.key_type();
    if asked != age::KeyType::PostQuantum
        || store != Store::YubiKey
        || yubikey::makes_tag_recipients()?
    {
        return Ok(asked);
    }
    let needs = format!(
        "--pq with the yubikey store needs {} {} or newer, and {} is {}; upgrade that one",
        yubikey::PLUGIN_BIN,
        crate::sops::display_version(yubikey::TAG_RECIPIENTS_SINCE),
        yubikey::plugin_path(),
        crate::sops::display_version(yubikey::version()?),
    );
    if key.store.store().is_some() {
        return Err(Error::Validation(format!(
            "{needs}; pick another store with --store, or drop --pq"
        )));
    }
    ui.info(format!("{needs}; this key will be classic"));
    Ok(age::KeyType::PreferPostQuantum)
}

/// Say so when the chosen store keeps the secret in software, and why `auto`
/// passed over the hardware stores the repository allows.
fn warn_if_weak(ui: &Ui, store: Store, auto: bool, allowed: Option<&[Store]>) {
    if store.kind() == StoreKind::Hardware {
        return;
    }
    ui.warn(format!(
        "Using {}: a software key, weaker than a Secure Enclave or YubiKey.",
        store.display_name()
    ));
    if !auto {
        return;
    }
    let hardware = |s: Store| s.kind() == StoreKind::Hardware;
    for reason in unused_reasons(
        |s| hardware(s) && allowed.is_none_or(|a| a.contains(&s)),
        Store::probe,
    ) {
        ui.warn(format!("  {reason}"));
    }
}

/// `<store> not used: <why>` for each `wanted` store this machine cannot use.
fn unused_reasons(
    wanted: impl Fn(Store) -> bool,
    probe: impl Fn(Store) -> Availability,
) -> Vec<String> {
    Store::ALL
        .into_iter()
        .filter(|s| wanted(*s))
        .filter_map(|s| match probe(s) {
            Availability::Ready => None,
            Availability::Unavailable { reason }
            | Availability::MissingTool { install: reason }
            | Availability::NeedsManualInstall { how: reason } => {
                Some(format!("{s} not used: {reason}"))
            }
        })
        .collect()
}

/// Check a supplied public key against the repo's allowed set, returning the
/// store to record.
///
/// The key's prefix wins over a declared store (`--store`, or `store:` in a
/// member's own `.sopsy.yml` entry): both are self-reported, so a declaration
/// that contradicts the key is rejected rather than trusted.
///
/// Both hardware stores make tag keys. Where the repository allows both, such a
/// key needs no declaration and is recorded without a store, with a hint. Where
/// it allows only one of them, or neither, the answer decides, so sopsy asks.
pub(crate) fn check_allowed(
    allowed: Option<&[Store]>,
    public_key: &str,
    declared: Option<Store>,
) -> Result<Option<Store>> {
    check_store(allowed, public_key, declared, |flag| {
        format!("pass {flag} to declare it")
    })
}

/// [`check_allowed`] for an entry already in `.sopsy.yml`, where a missing
/// store is declared in the file rather than with `--store`.
pub(crate) fn check_member(
    allowed: Option<&[Store]>,
    member: &crate::config::Recipient,
) -> Result<Option<Store>> {
    check_store(
        allowed,
        &member.public_key,
        member.store.and_then(RecordedStore::usable),
        |flag| {
            format!(
                "drop the request {} and ask them to run `sopsy join` again with {flag}, or set \
                 `store:` on their .sopsy.yml entry",
                crate::commands::recipient::how_to_remove(&member.name)
            )
        },
    )
}

/// The stores a tag key may come from, and how to say which.
const HARDWARE: [Store; 2] = [Store::Enclave, Store::YubiKey];
const TAG_KEY_FLAGS: &str = "--store enclave or --store yubikey";

/// The checks behind [`check_allowed`]; `how_to_declare` ends the error for a
/// key whose store is unknown, given the flag to pass.
fn check_store(
    allowed: Option<&[Store]>,
    public_key: &str,
    declared: Option<Store>,
    how_to_declare: impl Fn(&str) -> String,
) -> Result<Option<Store>> {
    if let Some(declared) = declared
        && !Store::admits(public_key, declared)
    {
        return Err(Error::Validation(match Store::from_recipient(public_key) {
            Some(implied) => {
                format!("this is a {implied} key (from its prefix), not a {declared} key")
            }
            None if tag::is_recipient(public_key) => format!(
                "an age1tag1… or age1tagpq1… key is a hardware key, not a {declared} key; \
                 declare the store that holds it (enclave or yubikey)"
            ),
            None => format!(
                "a plain age1… key cannot come from the {declared} store; \
                 hardware keys have their own prefix (age1se1…, age1yubikey1…, age1tag1…, age1tagpq1…)"
            ),
        }));
    }
    let store = Store::from_recipient(public_key).or(declared);
    let is_tag = tag::is_recipient(public_key);
    let Some(allowed) = allowed else {
        return Ok(store);
    };
    match store {
        Some(s) if allowed.contains(&s) => Ok(Some(s)),
        Some(s) => Err(Error::Validation(format!(
            "key store `{s}` is not allowed; this repository allows only: {}",
            hardware::names(allowed)
        ))),
        // Either store satisfies the policy, so the answer would decide nothing.
        None if is_tag && HARDWARE.iter().all(|store| allowed.contains(store)) => {
            crate::ui::stderr::info(format!(
                "this key is recorded without a store. To record where it lives, {}",
                how_to_declare(TAG_KEY_FLAGS)
            ));
            Ok(None)
        }
        None => {
            let (reason, flag) = if is_tag {
                (
                    " (the Secure Enclave and a YubiKey both make age1tag1… and age1tagpq1… keys)",
                    TAG_KEY_FLAGS,
                )
            } else {
                ("", "--store")
            };
            Err(Error::Validation(format!(
                "cannot tell where this key is stored{reason}; this repository allows only: {} \
                 ({})",
                hardware::names(allowed),
                how_to_declare(flag)
            )))
        }
    }
}

/// Reject anything that is not an age recipient.
pub(crate) fn validate_public_key(key: &str) -> Result<String> {
    let key = key.trim();
    if key.starts_with("age1") && key.len() > 4 && !key.contains(char::is_whitespace) {
        Ok(key.to_string())
    } else {
        Err(Error::Validation(format!(
            "`{key}` is not an age public key (expected age1…)"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn absent_unless(present: impl Fn() -> bool) -> impl Fn() -> Option<Absence> {
        move || (!present()).then_some(Absence::NotPluggedIn)
    }

    #[test]
    fn waits_for_the_yubikey_until_it_is_inserted() {
        let checks = std::cell::Cell::new(0);
        let present = || {
            checks.set(checks.get() + 1);
            checks.get() > 2 // missing twice, then plugged in
        };
        let ui = Ui::scripted(vec![Answer::Yes(true), Answer::Yes(true)]);
        wait_for_yubikey(&ui, absent_unless(present), "hint").unwrap();
        assert_eq!(checks.get(), 3);
    }

    #[test]
    fn needs_yubikey_only_when_every_active_key_of_mine_is_on_one() {
        use crate::config::{Config, MemberState, Recipient};
        let key = |user: &str, store: Option<Store>, state: MemberState| {
            let mut r = Recipient::new(user, format!("age1{user}"));
            r.username = Some(user.into());
            r.store = store.map(Into::into);
            r.state = state;
            r
        };
        let mut config = Config {
            recipients: vec![
                key("alan", Some(Store::YubiKey), MemberState::Active),
                key("grace", Some(Store::Enclave), MemberState::Active),
            ],
            ..Config::default()
        };
        assert!(needs_yubikey(&config, "alan"));
        assert!(!needs_yubikey(&config, "grace"));
        assert!(!needs_yubikey(&config, "nobody"));

        // A second, non-YubiKey key means the YubiKey is not needed.
        config
            .recipients
            .push(key("alan", Some(Store::Enclave), MemberState::Active));
        assert!(!needs_yubikey(&config, "alan"));

        // A pending key grants nothing, so it does not count.
        config.recipients = vec![key("alan", Some(Store::YubiKey), MemberState::Pending)];
        assert!(!needs_yubikey(&config, "alan"));
    }

    #[test]
    fn a_missing_preferred_yubikey_offers_the_next_ready_store() {
        let probe = |s: Store| match s {
            Store::YubiKey => Availability::Unavailable {
                reason: "unplugged".into(),
            },
            _ => Availability::Ready,
        };
        let order = [Store::YubiKey, Store::Enclave, Store::KEYCHAIN];
        assert_eq!(
            missing_yubikey_fallback(&order, probe),
            Some(Some(Store::Enclave))
        );
        // The Enclave comes first: it wins, nothing to ask.
        let order = [Store::Enclave, Store::YubiKey];
        assert_eq!(missing_yubikey_fallback(&order, probe), None);
        // Nothing else is ready: wait for the YubiKey.
        let only = |s: Store| match s {
            Store::YubiKey => probe(s),
            _ => Availability::Unavailable {
                reason: "no".into(),
            },
        };
        let order = [Store::YubiKey, Store::Enclave];
        assert_eq!(missing_yubikey_fallback(&order, only), Some(None));
        // The Enclave only needs its plugin installed by hand: a keypress must
        // not lead past it to the keychain, wherever it stands in the order.
        let by_hand = |s: Store| match s {
            Store::Enclave => Availability::NeedsManualInstall {
                how: "fetch it".into(),
            },
            _ => probe(s),
        };
        for order in [
            [Store::Enclave, Store::YubiKey, Store::KEYCHAIN],
            [Store::YubiKey, Store::Enclave, Store::KEYCHAIN],
        ] {
            assert_eq!(missing_yubikey_fallback(&order, by_hand), None);
            assert!(hardware::candidates(None, None, &order, by_hand).is_err());
        }
        // Without a software store to fall back to, wait for the YubiKey.
        let order = [Store::Enclave, Store::YubiKey];
        assert_eq!(missing_yubikey_fallback(&order, by_hand), Some(None));
        // The Enclave was left out, or ranked below the keychain.
        for order in [
            &[Store::YubiKey, Store::KEYCHAIN][..],
            &[Store::YubiKey, Store::KEYCHAIN, Store::Enclave],
        ] {
            assert_eq!(
                missing_yubikey_fallback(order, by_hand),
                Some(Some(Store::KEYCHAIN))
            );
        }
        // Plugged in: no question.
        assert_eq!(
            missing_yubikey_fallback(&order, |_| Availability::Ready),
            None
        );
    }

    #[test]
    fn pressing_e_uses_the_enclave_and_enter_waits_for_the_yubikey() {
        let ui = Ui::scripted(vec![Answer::Text("e".into())]);
        assert_eq!(
            insert_yubikey_or(&ui, Some(Store::Enclave), absent_unless(|| false)).unwrap(),
            Store::Enclave
        );

        let checks = std::cell::Cell::new(0);
        let ui = Ui::scripted(vec![
            Answer::Text(String::new()),
            Answer::Text(String::new()),
        ]);
        let present = || {
            checks.set(checks.get() + 1);
            checks.get() > 2 // missing at first and on the first ENTER
        };
        assert_eq!(
            insert_yubikey_or(&ui, Some(Store::Enclave), absent_unless(present)).unwrap(),
            Store::YubiKey
        );
    }

    #[test]
    fn giving_up_on_the_yubikey_is_an_error() {
        let ui = Ui::scripted(vec![Answer::Yes(false)]);
        let err = wait_for_yubikey(&ui, absent_unless(|| false), "hint").unwrap_err();
        assert!(err.to_string().contains("no YubiKey plugged in"), "{err}");
    }

    #[test]
    fn a_yubikey_without_piv_is_named_instead_of_not_detected() {
        let without_piv = || Some(Absence::WithoutPiv("this YubiKey has no PIV".into()));
        let ui = Ui::scripted(vec![Answer::Yes(false)]);
        let err = wait_for_yubikey(&ui, without_piv, "a hint").unwrap_err();
        assert!(
            err.to_string()
                .ends_with("this YubiKey has no PIV; insert another one, or a hint"),
            "{err}"
        );
        assert_eq!(
            insert_one(&without_piv().unwrap()),
            "This YubiKey has no PIV. Insert one with PIV"
        );
        // ENTER with the same YubiKey asks again.
        let ui = Ui::scripted(vec![Answer::Text(String::new()), Answer::Text("k".into())]);
        assert_eq!(
            insert_yubikey_or(&ui, Some(Store::KEYCHAIN), without_piv).unwrap(),
            Store::KEYCHAIN
        );
    }

    #[test]
    fn allowed_set_admits_known_stores_only() {
        let allowed = [Store::YubiKey, Store::KEYCHAIN];
        assert_eq!(
            check_allowed(Some(&allowed), "age1yubikey1qx", None).unwrap(),
            Some(Store::YubiKey)
        );
        assert_eq!(
            check_allowed(Some(&allowed), "age1qplain", Some(Store::KEYCHAIN)).unwrap(),
            Some(Store::KEYCHAIN)
        );
        assert!(check_allowed(Some(&allowed), "age1se1qx", None).is_err());
        assert!(check_allowed(Some(&allowed), "age1qplain", None).is_err());
        assert_eq!(check_allowed(None, "age1qplain", None).unwrap(), None);
        assert_eq!(
            check_allowed(None, "age1se1qx", None).unwrap(),
            Some(Store::Enclave)
        );
    }

    #[test]
    fn a_declared_store_cannot_contradict_the_key() {
        let hardware = [Store::Enclave, Store::YubiKey];
        // A plain key claiming to be hardware is refused, allowed set or not.
        for declared in hardware {
            let err = check_allowed(Some(&hardware), "age1qplain", Some(declared)).unwrap_err();
            assert!(err.to_string().contains("plain age1… key cannot come from"));
            assert!(check_allowed(None, "age1qplain", Some(declared)).is_err());
        }
        // A hardware prefix fixes the store.
        let err = check_allowed(None, "age1se1qx", Some(Store::YubiKey)).unwrap_err();
        assert!(
            err.to_string()
                .contains("enclave key (from its prefix), not a yubikey")
        );
        assert!(check_allowed(None, "age1yubikey1qx", Some(Store::KEYCHAIN)).is_err());
        // Consistent declarations still pass.
        assert_eq!(
            check_allowed(None, "age1qplain", Some(Store::KEYCHAIN)).unwrap(),
            Some(Store::KEYCHAIN)
        );
        assert_eq!(
            check_allowed(None, "age1yubikey1qx", Some(Store::YubiKey)).unwrap(),
            Some(Store::YubiKey)
        );
    }

    #[test]
    fn a_tag_key_belongs_to_a_hardware_store() {
        for key in ["age1tag1qx", "age1tagpq1qx"] {
            for declared in [Store::Enclave, Store::YubiKey] {
                assert_eq!(
                    check_allowed(Some(&[declared]), key, Some(declared)).unwrap(),
                    Some(declared)
                );
            }
            let err = check_allowed(None, key, Some(Store::KEYCHAIN)).unwrap_err();
            assert!(err.to_string().contains("is a hardware key"), "{err}");
            // Undeclared: refused where the answer decides.
            for allowed in [
                &[Store::Enclave][..],
                &[Store::YubiKey],
                &[Store::KEYCHAIN],
                &[Store::YubiKey, Store::KEYCHAIN],
            ] {
                let err = check_allowed(Some(allowed), key, None).unwrap_err();
                let how = "--store enclave or --store yubikey";
                assert!(err.to_string().contains(how), "{err}");
            }
            for allowed in [
                None,
                Some(&[Store::YubiKey, Store::Enclave][..]),
                Some(&Store::ALL),
            ] {
                assert_eq!(check_allowed(allowed, key, None).unwrap(), None);
            }
            // Allowing only one of the two still refuses the other.
            assert!(check_allowed(Some(&[Store::YubiKey]), key, Some(Store::Enclave)).is_err());
        }
    }

    #[test]
    fn public_keys_must_look_like_age_recipients() {
        assert!(validate_public_key(" age1qqqqqqqqqqqq ").is_ok());
        for bad in ["n", "", "age1", "AGE-SECRET-KEY-1X", "age1 qqqqqqqqqq"] {
            assert!(validate_public_key(bad).is_err(), "{bad:?}");
        }
    }

    // ----- Interactive YubiKey flows, driven by a scripted Ui -------------

    use crate::test_support::EnvGuard;
    use crate::ui::{Answer, Key};
    use serial_test::serial;
    use std::path::Path;

    /// Set every variable in `vars` until the guard drops.
    fn set_env(vars: &[(&'static str, &str)]) -> EnvGuard {
        vars.iter()
            .fold(EnvGuard::new(), |env, (name, value)| env.set(name, value))
    }

    fn script(dir: &Path, name: &str, body: &str) -> String {
        crate::test_support::write_sh_script(dir, name, body)
            .to_string_lossy()
            .into_owned()
    }

    const EXISTING: &str = "#       Serial: 12345678, Slot: 1
#         Name: sopsy-admin
#   PIN policy: Once   (x)
# Touch policy: Cached (x)
#    Recipient: age1tag1qexisting
# Legacy recipient: age1yubikey1qexistinglegacy";

    /// Fake YubiKey tooling in `dir`: `count` keys on USB, `serials` known to
    /// ykman (`ykman` absent when `None`), and an existing age key in slot 1
    /// when `existing`. ykman's PIN/PUK changes exit with `ykman_exit`. The
    /// plugin is 0.5.1 unless `dir/version` holds another `--version` output.
    fn fake_yubikeys(
        dir: &Path,
        count: usize,
        serials: Option<&str>,
        existing: bool,
        ykman_exit: u8,
    ) -> EnvGuard {
        let usb = script(
            dir,
            "usb",
            &"echo '  +-o YubiKey OTP+FIDO+CCID  <class IOUSBHostDevice>'\n".repeat(count),
        );
        let list = if existing { EXISTING } else { "" };
        let plugin = script(
            dir,
            "age-plugin-yubikey",
            &format!(
                "case \"$*\" in
  --version) cat '{version}' 2>/dev/null || echo 'age-plugin-yubikey 0.5.1';;
  *--list*) cat <<'B'
{list}
B
;;
  *--identity*) printf '%s\\n' '{EXISTING}' 'AGE-PLUGIN-YUBIKEY-1DAKXGUJ6T9F';;
  *--generate*) printf '%s\\n' '#       Serial: 12345678, Slot: 2' '#    Recipient: age1tag1qnew' \
'# Legacy recipient: age1yubikey1qnewlegacy' 'AGE-PLUGIN-YUBIKEY-1DEJHWHYHHU9';;
esac",
                version = dir.join("version").display()
            ),
        );
        let ykman = match serials {
            Some(serials) => script(
                dir,
                "ykman",
                &format!(
                    "case \"$*\" in
  'list --serials') for s in {serials}; do echo $s; done;;
  *change-pin*|*change-puk*) exit {ykman_exit};;
esac"
                ),
            ),
            None => dir.join("no-ykman").to_string_lossy().into_owned(),
        };
        let config = dir.to_string_lossy().into_owned();
        let keys_file = dir.join("keys.txt").to_string_lossy().into_owned();
        set_env(&[
            (crate::keystore::KEYS_FILE_ENV, &keys_file),
            (crate::user_files::CONFIG_DIR_ENV, &config),
            (yubikey::USB_LIST_BIN_ENV, &usb),
            ("SOPSY_AGE_PLUGIN_YUBIKEY_BIN", &plugin),
            (yubikey::YKMAN_BIN_ENV, &ykman),
        ])
    }

    fn yubikey_args() -> StoreArgs {
        StoreArgs {
            store: crate::cli::StoreChoice::Yubikey,
            ..StoreArgs::default()
        }
    }

    fn pick(down: usize) -> Answer {
        let mut keys = vec![Key::Down; down];
        keys.push(Key::Submit);
        Answer::Keys(keys)
    }

    fn generate_with(ui: &Ui, args: &StoreArgs) -> Result<GeneratedIdentity> {
        generate(ui, args, "admin", None, false, &[], NextStep::Print)
    }

    #[test]
    #[serial]
    fn two_yubikeys_pick_one_by_serial_and_reuse_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 2, Some("12345678 20202020"), true, 0);
        // Pick the first serial, then reuse the key already in slot 1.
        let ui = Ui::scripted(vec![pick(0), pick(0)]);
        let id = generate_with(&ui, &yubikey_args()).unwrap();
        assert_eq!(id.public_key, "age1yubikey1qexistinglegacy");
    }

    /// Each run saves the identity; the same key twice is one line.
    #[test]
    #[serial]
    fn a_reused_yubikey_key_is_saved_once() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 1, Some("12345678"), true, 0);
        for _ in 0..2 {
            // The key already in the slot.
            let ui = Ui::scripted(vec![pick(0)]);
            let id = generate_with(&ui, &yubikey_args()).unwrap();
            assert_eq!(id.public_key, "age1yubikey1qexistinglegacy");
        }
        let saved = std::fs::read_to_string(dir.path().join("keys.txt")).unwrap();
        assert_eq!(saved.matches("AGE-PLUGIN-YUBIKEY-").count(), 1, "{saved}");
        assert_eq!(saved.lines().count(), 3, "{saved}");
    }

    #[test]
    #[serial]
    fn unknown_serials_are_typed_and_checked() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 2, Some("12345678"), false, 0);
        // A typed serial, then "No" to a separate PUK.
        let ui = Ui::scripted(vec![Answer::Text("20202020".into()), pick(1)]);
        let id = generate_with(&ui, &yubikey_args()).unwrap();
        assert_eq!(id.public_key, "age1yubikey1qnewlegacy");

        let ui = Ui::scripted(vec![Answer::Text("not-a-serial".into())]);
        let err = generate_with(&ui, &yubikey_args()).unwrap_err();
        assert!(
            err.to_string()
                .contains("`not-a-serial` is not a YubiKey serial number")
        );
    }

    #[test]
    #[serial]
    fn several_yubikeys_need_a_terminal_or_a_serial() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 2, None, false, 0);
        let err = generate_with(&Ui::new(false, false, false), &yubikey_args()).unwrap_err();
        assert!(err.to_string().contains("2 YubiKeys are plugged in"));
    }

    #[test]
    #[serial]
    fn a_new_slot_can_get_a_separate_puk_through_ykman() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 1, Some("12345678"), true, 0);
        // "Generate a new key" (after the existing slot), then "Yes, set PUK separately".
        let ui = Ui::scripted(vec![pick(1), pick(0)]);
        let id = generate_with(&ui, &yubikey_args()).unwrap();
        assert_eq!(id.public_key, "age1yubikey1qnewlegacy");
    }

    #[test]
    #[serial]
    fn a_failed_ykman_change_stops_generation() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 1, Some("12345678"), false, 3);
        let ui = Ui::scripted(vec![pick(0)]);
        let err = generate_with(&ui, &yubikey_args()).unwrap_err();
        assert!(err.to_string().contains("ykman"), "{err}");
    }

    #[test]
    #[serial]
    fn a_separate_puk_without_ykman_asks_to_continue() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 1, None, false, 0);
        // Continue with PUK = PIN.
        let ui = Ui::scripted(vec![pick(0), Answer::Yes(true)]);
        assert!(generate_with(&ui, &yubikey_args()).is_ok());
        // Decline: install ykman first.
        let ui = Ui::scripted(vec![pick(0), Answer::Yes(false)]);
        let err = generate_with(&ui, &yubikey_args()).unwrap_err();
        assert!(err.to_string().contains("install ykman"));
    }

    #[test]
    #[serial]
    fn pq_needs_a_plugin_that_makes_post_quantum_keys() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 1, Some("12345678"), true, 0);
        let pq = StoreArgs {
            post_quantum: crate::cli::PostQuantumArgs {
                pq: true,
                no_pq: false,
            },
            ..yubikey_args()
        };
        let err = generate_with(&Ui::scripted(vec![]), &pq).unwrap_err();
        assert!(
            matches!(&err, Error::Validation(msg)
                if msg.contains("needs age-plugin-yubikey 0.6.0 or newer")),
            "{err}"
        );

        // A current plugin takes `--pq`, but not for the classic key in slot 1.
        std::fs::write(dir.path().join("version"), "age-plugin-yubikey 0.6.0\n").unwrap();
        let slot_1 = StoreArgs {
            yubikey_slot: Some(1),
            ..pq
        };
        let err = generate_with(&Ui::scripted(vec![]), &slot_1).unwrap_err();
        assert!(
            err.to_string().contains("slot 1 holds a classic key"),
            "{err}"
        );

        // The classic key is what `--no-pq` asks for.
        let no_pq = StoreArgs {
            post_quantum: crate::cli::PostQuantumArgs {
                pq: false,
                no_pq: true,
            },
            yubikey_slot: Some(1),
            ..yubikey_args()
        };
        assert!(generate_with(&Ui::scripted(vec![]), &no_pq).is_ok());
    }

    /// The classic key in slot 1 is not offered under `--pq`: the only
    /// question left is the PUK one, and a new key is made.
    #[test]
    #[serial]
    fn the_slot_menu_leaves_out_keys_of_the_other_type() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 1, Some("12345678"), true, 0);
        std::fs::write(dir.path().join("version"), "age-plugin-yubikey 0.6.0\n").unwrap();
        let opts = |key_type| yubikey::GenerateOptions {
            key_type,
            ..yubikey::GenerateOptions::new("x")
        };
        let no_answers = Ui::scripted(vec![]);
        assert_eq!(
            choose_slot(&no_answers, &opts(age::KeyType::PostQuantum)).unwrap(),
            None
        );
        for key_type in [age::KeyType::Classic, age::KeyType::PreferPostQuantum] {
            let picks_first = Ui::scripted(vec![pick(0)]);
            assert_eq!(choose_slot(&picks_first, &opts(key_type)).unwrap(), Some(1));
        }

        let notice = |hidden, key_type| hidden_keys_notice(hidden, key_type).unwrap_or_default();
        assert_eq!(
            notice(1, age::KeyType::PostQuantum),
            "Not offering 1 classic key(s) on this YubiKey, because of --pq."
        );
        assert!(notice(2, age::KeyType::Classic).contains("2 post-quantum key(s)"));
        assert_eq!(notice(0, age::KeyType::PostQuantum), "");
    }

    #[test]
    #[serial]
    fn always_new_slot_skips_the_reuse_question() {
        let dir = tempfile::tempdir().unwrap();
        let _env = fake_yubikeys(dir.path(), 1, Some("12345678"), true, 0);
        let args = StoreArgs {
            new_slot: true,
            ..yubikey_args()
        };
        // Only the PUK question is asked.
        let ui = Ui::scripted(vec![pick(1)]);
        let id = generate_with(&ui, &args).unwrap();
        assert_eq!(id.public_key, "age1yubikey1qnewlegacy");
    }

    /// Only a YubiKey could work here and it is not plugged in: sopsy waits for
    /// it, and giving up is an error rather than a weaker key.
    #[test]
    #[serial]
    fn with_no_other_store_sopsy_waits_for_the_yubikey() {
        let dir = tempfile::tempdir().unwrap();
        let no_usb = script(dir.path(), "usb", "exit 0");
        let _env = set_env(&[
            (hardware::PRIORITY_ENV, "yubikey,keychain"),
            (yubikey::USB_LIST_BIN_ENV, &no_usb),
            ("SOPSY_KEYCHAIN_BIN", "/nonexistent/keyring"),
        ]);
        let ui = Ui::scripted(vec![Answer::Yes(false)]);
        let err = choose_store(&ui, &StoreArgs::default(), None).unwrap_err();
        assert!(err.to_string().contains("no YubiKey plugged in"), "{err}");
    }

    /// The user's own order would change which store comes first.
    fn default_order() -> crate::test_support::EnvGuard {
        crate::test_support::EnvGuard::new().remove(hardware::PRIORITY_ENV)
    }

    /// `auto` at a terminal without a YubiKey, where the keychain works and the
    /// Enclave is in the state `enclave`.
    fn auto_with(
        ui: &Ui,
        enclave: impl Fn() -> Availability,
        install: impl FnOnce() -> Result<bool>,
    ) -> Result<Store> {
        let probe = |store| match store {
            Store::Enclave => enclave(),
            Store::YubiKey => Availability::Unavailable {
                reason: "unplugged".into(),
            },
            _ => Availability::Ready,
        };
        choose_store_on(ui, &StoreArgs::default(), None, probe, install)
    }

    fn plugin_missing() -> Availability {
        Availability::MissingTool {
            install: "brew install age-plugin-se".into(),
        }
    }

    #[test]
    #[serial]
    fn a_missing_enclave_plugin_is_offered_before_any_other_store() {
        let _env = default_order();
        // The scripted answers fit no other prompt: the one for a YubiKey or the
        // keychain would take the menu's keys for a wrong answer and panic.
        let installed = std::cell::Cell::new(false);
        let enclave = || {
            if installed.get() {
                Availability::Ready
            } else {
                plugin_missing()
            }
        };
        let install = || {
            installed.set(true);
            Ok(true)
        };
        let store = auto_with(&Ui::scripted(vec![]), enclave, install).unwrap();
        assert_eq!(store, Store::Enclave);

        let after_a_no = |down| {
            let ui = Ui::scripted(vec![pick(down)]);
            auto_with(&ui, plugin_missing, || Ok(false))
        };
        let err = after_a_no(0).unwrap_err().to_string();
        assert!(err.contains("no key was made"), "{err}");
        assert_eq!(after_a_no(2).unwrap(), Store::KEYCHAIN);
    }

    #[test]
    #[serial]
    fn a_plugin_to_install_by_hand_stops_a_terminal_run_too() {
        let _env = default_order();
        let by_hand = || Availability::NeedsManualInstall {
            how: "fetch it".into(),
        };
        let install = || panic!("offered an install that cannot work");
        let err = auto_with(&Ui::scripted(vec![]), by_hand, install)
            .unwrap_err()
            .to_string();
        assert!(err.contains("fetch it"), "{err}");
        assert!(err.contains("--store keychain"), "{err}");
    }

    #[test]
    #[serial]
    fn the_store_is_chosen_from_a_menu_when_several_are_ready() {
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "fake", "exit 0");
        let _env = set_env(&[
            (hardware::PRIORITY_ENV, "enclave,keychain"),
            (hardware::enclave::PLUGIN_BIN_ENV, &fake),
            ("SOPSY_KEYCHAIN_BIN", &fake),
        ]);
        let ui = Ui::scripted(vec![pick(1)]);
        let store = choose_store(&ui, &StoreArgs::default(), None).unwrap();
        assert_eq!(store, Store::KEYCHAIN);
    }

    #[test]
    fn unused_stores_are_listed_with_their_reason() {
        let lines = unused_reasons(
            |_| true,
            |s| match s {
                Store::Enclave => Availability::Unavailable {
                    reason: "needs macOS 26".into(),
                },
                Store::YubiKey => Availability::MissingTool {
                    install: "brew install age-plugin-yubikey".into(),
                },
                _ => Availability::Ready,
            },
        );
        assert_eq!(
            lines,
            [
                "enclave not used: needs macOS 26",
                "yubikey not used: brew install age-plugin-yubikey"
            ]
        );
    }

    #[test]
    fn the_first_post_quantum_key_in_a_classic_repository_is_announced() {
        let notice = first_post_quantum_notice("age1pq1hybrid", Some(false)).unwrap();
        assert!(notice.contains("sops 3.12.0 or newer"), "{notice}");
        assert!(notice.contains("--no-pq"), "{notice}");
        assert_eq!(first_post_quantum_notice("age1pq1hybrid", Some(true)), None);
        assert_eq!(first_post_quantum_notice("age1pq1hybrid", None), None);
        assert_eq!(first_post_quantum_notice("age1qclassic", Some(false)), None);
    }

    #[test]
    fn policy_names_cover_known_and_unknown() {
        assert_eq!(policy_name(Some(yubikey::PinPolicy::Once)), "cached");
        assert_eq!(policy_name::<yubikey::PinPolicy>(None), "unknown");
        assert_eq!(join(&[1, 2]), "1, 2");
    }
}
