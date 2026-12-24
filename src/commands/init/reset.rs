//! `sopsy init --overwrite`: say what starting over loses, and ask first.

use std::path::Path;

use super::existing::Existing;
use super::parse_allow_stores;
use crate::cli::InitArgs;
use crate::commands::recipient::{collect_encrypted_files, sops_yaml_age_keys};
use crate::commands::secrets::back_up_ignored;
use crate::config::{CONFIG_FILE_NAME, Config, DotenvPolicy};
use crate::error::{Error, Result};
use crate::ui::{Ui, printable};

/// List what `--overwrite` loses in `root` and get consent: `-y`, or a yes at a
/// terminal. A repository with nothing to lose is not asked about.
pub(super) fn confirm(ui: &Ui, args: &InitArgs, root: &Path, existing: &Existing) -> Result<()> {
    let losses = losses(args, root, existing)?;
    if losses.is_empty() {
        return Ok(());
    }
    ui.warn("--overwrite starts this repository over. You lose:");
    for loss in &losses {
        ui.warn(format!("  - {loss}"));
    }
    if has_other_encrypted_files(root, existing) {
        ui.warn(
            "Other encrypted files are not re-keyed: they stay readable by the people they are \
             encrypted for now, and by nobody else.",
        );
    } else if matches!(existing, Existing::Unreadable(_)) {
        ui.warn(format!(
            "The `encrypted_globs` in {CONFIG_FILE_NAME} cannot be read, so there may be other \
             encrypted files that sopsy does not see. They are not re-keyed: only the people they \
             are encrypted for now can read them."
        ));
    }
    if ui.consents_to_starting_over() {
        return Ok(());
    }
    if ui.confirm("Start over and lose this?", "--yes", false)? {
        return Ok(());
    }
    Err(Error::Validation(
        "stopped before changing anything; without --overwrite, `sopsy init` keeps all of this"
            .into(),
    ))
}

/// Keep a copy of a `.sopsy.yml` that is about to be replaced unread. Nobody
/// knows what is in it, so the copy is made only where git ignores it.
pub(super) fn keep_copy(ui: &Ui, root: &Path) -> Result<()> {
    match back_up_ignored(root, &root.join(CONFIG_FILE_NAME))? {
        Some(copy) => ui.info(format!(
            "Kept a copy of the old {CONFIG_FILE_NAME}, ignored by git: {}",
            copy.display()
        )),
        None => ui.warn(format!(
            "No copy of the old {CONFIG_FILE_NAME} is kept: this repository's .gitignore lets git \
             track `*.bak` files."
        )),
    }
    Ok(())
}

fn losses(args: &InitArgs, root: &Path, existing: &Existing) -> Result<Vec<String>> {
    let mut losses = Vec::new();
    match existing {
        Existing::Nothing => {}
        Existing::Unreadable(error) => losses.push(format!(
            "everything in {CONFIG_FILE_NAME}, settings from a newer sopsy included. It cannot be \
             read: {error}"
        )),
        Existing::Config(config) => {
            if !config.recipients.is_empty() {
                losses.push(format!("the members' entries: {}", members(config)));
            }
            let settings = changed_settings(args, config)?;
            if !settings.is_empty() {
                losses.push(format!("your own values of: {}", settings.join(", ")));
            }
        }
    }
    let sops_yaml = root.join(".sops.yaml");
    if sops_yaml.exists() {
        // An unreadable one is lost all the same.
        let mut keys = sops_yaml_age_keys(&sops_yaml).unwrap_or_default();
        keys.sort();
        keys.dedup();
        losses.push(format!(
            "the creation rules in .sops.yaml, which list {} key(s)",
            keys.len()
        ));
    }
    if root.join(".env.encrypted").exists() {
        losses.push(if root.join(".env").exists() {
            "the secrets in .env.encrypted, replaced by those in .env".to_string()
        } else {
            "the secrets in .env.encrypted, replaced by placeholders: there is no .env here"
                .to_string()
        });
    }
    Ok(losses)
}

fn members(config: &Config) -> String {
    let names = config.recipients.iter().map(|member| {
        let pending = if member.is_pending() {
            " (pending)"
        } else {
            ""
        };
        format!("{}{pending}", printable(&member.name))
    });
    names.collect::<Vec<_>>().join(", ")
}

/// The settings whose value in `config` is not the one a new file gets.
fn changed_settings(args: &InitArgs, config: &Config) -> Result<Vec<&'static str>> {
    let fresh = Config::default();
    let allowed = config.key_policy.as_ref().map(|policy| &policy.allowed);
    let new_allowed = parse_allow_stores(&args.allow_stores)?;
    let lists = |dotenv: &Option<DotenvPolicy>| dotenv.clone().unwrap_or_default().environment;
    let (old, new) = (lists(&config.dotenv), lists(&fresh.dotenv));
    let changed = [
        (
            "key_policy.allowed",
            allowed.is_some_and(|allowed| Some(allowed) != new_allowed.as_ref()),
        ),
        (
            "encrypted_globs",
            config.encrypted_globs != fresh.encrypted_globs,
        ),
        (
            "join_request_ttl",
            config.join_request_ttl != fresh.join_request_ttl,
        ),
        (
            "dotenv.environment.allowlist",
            old.allowlist != new.allowlist,
        ),
        (
            "dotenv.environment.disallowlist",
            old.disallowlist != new.disallowlist,
        ),
    ];
    Ok(changed
        .into_iter()
        .filter_map(|(name, is_changed)| is_changed.then_some(name))
        .collect())
}

/// Whether the repository has encrypted files `init` does not recreate.
fn has_other_encrypted_files(root: &Path, existing: &Existing) -> bool {
    let globs = match existing {
        Existing::Config(config) => config.encrypted_globs.clone(),
        _ => Config::default().encrypted_globs,
    };
    collect_encrypted_files(root, &globs)
        .unwrap_or_default()
        .iter()
        .any(|file| file.strip_prefix(root).unwrap_or(file) != Path::new(".env.encrypted"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::Answer;
    use clap::Parser;

    fn args() -> InitArgs {
        match crate::cli::Cli::try_parse_from(["sopsy", "init", "--overwrite"])
            .unwrap()
            .command
        {
            crate::cli::Command::Init(args) => args,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_terminal_is_asked_and_a_no_stops_it() {
        let dir = assert_fs::TempDir::new().unwrap();
        std::fs::write(dir.path().join(".env.encrypted"), "").unwrap();
        std::fs::write(dir.path().join(".env"), "").unwrap();
        let confirm = |answers: Vec<Answer>| {
            let ui = Ui::scripted(answers);
            confirm(&ui, &args(), dir.path(), &Existing::Nothing)
        };
        assert!(confirm(vec![Answer::Yes(true)]).is_ok());
        let error = confirm(vec![Answer::Yes(false)]).unwrap_err();
        assert!(error.to_string().contains("before changing anything"));
        assert!(matches!(
            confirm(vec![Answer::Cancel]).unwrap_err(),
            Error::Canceled
        ));
    }

    #[test]
    fn default_settings_are_no_loss() {
        let config = Config::default();
        assert!(changed_settings(&args(), &config).unwrap().is_empty());
        let existing = Existing::Config(Box::new(config));
        let dir = assert_fs::TempDir::new().unwrap();
        assert!(losses(&args(), dir.path(), &existing).unwrap().is_empty());
    }
}
