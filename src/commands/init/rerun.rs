//! `sopsy init` in a repository that already has members: put back what is
//! missing, apply the flags, and lose nothing.
//!
//! It makes no key and admits nobody. Files are encrypted for the members they
//! have now, so a new key would read none of them, and letting its owner in is
//! for `sopsy approve` to decide.

use std::path::Path;

use super::{
    agreement, check_existing_sops_yaml, emergency_key_type, ensure_encrypted_env,
    ensure_env_example, ensure_gitignore, maybe_setup_break_glass, parse_allow_stores,
    render_sops_yaml, stage_files,
};
use crate::cli::InitArgs;
use crate::commands::{key_tools, keys};
use crate::config::{CONFIG_FILE_NAME, Config, KeyPolicy, Recipient};
use crate::error::{Error, Result};
use crate::ui::{Ui, printable};

/// Run `init` again in `root`, whose `.sopsy.yml` holds `existing`.
pub(super) fn run(ui: &Ui, args: &InitArgs, root: &Path, existing: &Config) -> Result<()> {
    let config = with_flags(existing, args)?;
    ui.info(format!(
        "{CONFIG_FILE_NAME} already has members, so no key is made. To ask for access, run \
         `sopsy join`; to replace your key, `sopsy recipient rotate`."
    ));
    super::find_tools(ui, args)?;

    let active: Vec<&Recipient> = config
        .recipients
        .iter()
        .filter(|m| !m.is_pending())
        .collect();
    let sops_yaml = root.join(".sops.yaml");
    let keeps_rules = sops_yaml.exists();
    if keeps_rules {
        check_existing_sops_yaml(&sops_yaml)?;
        key_tools::require_rekeying_tools(ui, root, &[], None)?;
    } else {
        for member in &active {
            key_tools::require_encrypting_tools(ui, &member.public_key)?;
        }
    }
    let has_break_glass = config.break_glass_recipient().is_some();
    let emergency_key_type = if has_break_glass {
        None
    } else {
        emergency_key_type(ui, args)?
    };
    if emergency_key_type.is_some() {
        super::require_key_to_register(root, &config, keeps_rules, false)?;
    }

    if keeps_rules {
        ui.info(".sops.yaml already present; keeping it.");
    } else {
        let keys: Vec<&str> = active.iter().map(|m| m.public_key.as_str()).collect();
        let names: Vec<&str> = active.iter().map(|m| m.name.as_str()).collect();
        crate::fs_guard::write_real_repo_file(&sops_yaml, render_sops_yaml(&keys.join(",")))?;
        ui.success(format!(
            "Wrote .sops.yaml creation rules for the active members: {}.",
            printable(names.join(", "))
        ));
    }
    ensure_env_example(ui, root)?;
    ensure_gitignore(ui, root)?;
    ensure_encrypted_env(ui, root, false)?;
    save(ui, root, existing, &config)?;
    agreement::report(ui, root, &config);

    let has_break_glass =
        has_break_glass || maybe_setup_break_glass(&ui.without_git(), root, emergency_key_type)?;
    ui.banner_success("Your repository is set up, and nothing in it was lost");
    if !has_break_glass {
        super::print_break_glass_reminder(ui);
    }
    stage_files(ui, root)
}

/// Save `config` when a flag changed something. Otherwise the file stays byte
/// for byte, comments included, and only a missing checksum is written.
fn save(ui: &Ui, root: &Path, existing: &Config, config: &Config) -> Result<()> {
    let path = root.join(CONFIG_FILE_NAME);
    if config != existing {
        config.save(&path)?;
        ui.success(format!("Updated {CONFIG_FILE_NAME}."));
        return Ok(());
    }
    if !Config::checksum_path(&path).exists() {
        config.save_checksum(&path, &std::fs::read_to_string(&path)?)?;
    }
    ui.info(format!("{CONFIG_FILE_NAME} already present; keeping it."));
    Ok(())
}

/// `existing` with the settings the command line gives, and no other change.
fn with_flags(existing: &Config, args: &InitArgs) -> Result<Config> {
    let mut config = existing.clone();
    if let Some(allowed) = parse_allow_stores(&args.allow_stores)? {
        config.key_policy = (!allowed.is_empty()).then_some(KeyPolicy { allowed });
    }
    if args.public_key.is_some() || args.recipient_name.is_some() || args.username.is_some() {
        rename_member(&mut config, args)?;
    }
    Ok(config)
}

/// Give the member the flags point at the name and username they carry.
///
/// The flags must point at someone who is listed. They describe the person
/// running `init`, who may be a newcomer mistaking it for `sopsy join`: taking
/// them for the admin would put the newcomer's name on the admin's key. For the
/// same reason a recorded username changes only when the key is given.
fn rename_member(config: &mut Config, args: &InitArgs) -> Result<()> {
    let name = given(&args.recipient_name);
    let username = given(&args.username);
    let index = match (&args.public_key, name) {
        (Some(key), _) => {
            let key = keys::validate_public_key(key)?;
            position(config, |member| member.public_key == key)
        }
        (None, Some(name)) => position(config, |member| member.name == name),
        (None, None) => position(config, |member| member.username.as_deref() == username),
    };
    let index = index.ok_or_else(|| not_a_member(args))?;
    if let Some(name) = name {
        if position(config, |member| member.name == name).is_some_and(|other| other != index) {
            return Err(Error::Validation(format!(
                "another member is already called `{}`; nothing was changed",
                printable(name)
            )));
        }
        config.recipients[index].name = name.to_string();
    }
    if let Some(username) = username {
        let recorded = config.recipients[index].username.as_deref();
        if args.public_key.is_none() && recorded.is_some_and(|recorded| recorded != username) {
            return Err(Error::Validation(format!(
                "`{}` is listed with another username, so this may be someone else of the same \
                 name. Nothing was changed. To change the username, pass the member's \
                 --age-public-key too; to ask for access, run `sopsy join`",
                printable(&config.recipients[index].name)
            )));
        }
        config.recipients[index].username = Some(username.to_string());
    }
    Ok(())
}

fn given(flag: &Option<String>) -> Option<&str> {
    flag.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

fn position(config: &Config, is_wanted: impl Fn(&Recipient) -> bool) -> Option<usize> {
    config.recipients.iter().position(is_wanted)
}

fn not_a_member(args: &InitArgs) -> Error {
    let who = if args.public_key.is_some() {
        "--age-public-key names a key that is".to_string()
    } else if let Some(name) = &args.recipient_name {
        format!("`{}` is", printable(name))
    } else {
        "--username names someone who is".to_string()
    };
    Error::Validation(format!(
        "{who} not in {CONFIG_FILE_NAME}, and this repository already has members. Nothing was \
         changed. To ask for access, run `sopsy join`. To replace a member's key, run `sopsy \
         recipient rotate`. To rename a member, pass their --age-public-key too"
    ))
}
