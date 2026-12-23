//! `sopsy keys`: look after the keys file. (`keys.rs` makes and stores keys.)

use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::cli::{KeysCommand, KeysRestoreArgs};
use crate::error::{Error, Result};
use crate::keystore::{self, Backup, Entry, RestoreMode, RestorePlan};
use crate::ui::{Ui, printable};

/// Longer than every hardware public key but the post-quantum ones, which run to
/// thousands of characters.
const PUBLIC_KEY_WIDTH: usize = 75;

/// Dispatch a `sopsy keys` subcommand.
pub fn run(ui: &Ui, command: &KeysCommand) -> Result<()> {
    match command {
        KeysCommand::Restore(args) => match &args.backup {
            Some(name) => restore(ui, name, args),
            None => list(ui),
        },
    }
}

fn list(ui: &Ui) -> Result<()> {
    let backups = keystore::backups()?;
    let keys_file = keystore::keys_file();
    if backups.is_empty() {
        ui.info(format!(
            "no backups yet: sopsy saves one before each change to {}",
            keys_file.display()
        ));
        return Ok(());
    }
    ui.info(format!("Backups of {}, newest first:", keys_file.display()));
    for backup in &backups {
        ui.info(format!("  {}", describe_backup(backup)));
    }
    ui.info("See what one would change with:");
    ui.command(format!("sopsy keys restore {} -n", backups[0].name));
    Ok(())
}

fn describe_backup(backup: &Backup) -> String {
    let entries = backup.entries();
    let valid = entries.iter().filter(|entry| entry.flaw.is_none());
    let names: Vec<String> = valid
        .map(|entry| {
            entry
                .label
                .as_deref()
                .map_or_else(|| "no name".into(), printable)
        })
        .collect();
    let mut text = format!("{}  {}", backup.name, age(backup.taken));
    match names.len() {
        0 => text.push_str(", no keys"),
        1 => text.push_str(&format!(", 1 key: {}", names[0])),
        count => text.push_str(&format!(", {count} keys: {}", names.join(", "))),
    }
    if names.len() < entries.len() {
        text.push_str(&format!(", {} malformed", entries.len() - names.len()));
    }
    if !backup.is_of_current_file() {
        text.push_str(&format!(" (of {})", backup.source));
    }
    text
}

/// How long ago `time` was, in its two largest units: `3h 12m ago`.
pub(crate) fn age(time: SystemTime) -> String {
    let seconds = time.elapsed().unwrap_or_default().as_secs();
    if seconds < 60 {
        return "just now".into();
    }
    let duration = crate::ui::largest_units(Duration::from_secs(seconds), 2);
    format!("{duration} ago")
}

fn restore(ui: &Ui, name: &str, args: &KeysRestoreArgs) -> Result<()> {
    let backups = keystore::backups()?;
    let Some(backup) = backups.iter().find(|backup| backup.name == name) else {
        return Err(Error::Validation(format!(
            "there is no backup `{name}`: `sopsy keys restore` lists them"
        )));
    };
    let mode = if args.replace_existing {
        RestoreMode::Replace
    } else {
        RestoreMode::Merge
    };
    let keys_file = keystore::keys_file();
    if !backup.is_of_current_file() {
        ui.warn(format!("this is a backup of {}", backup.source));
    }
    let plan = keystore::plan_restore(backup, mode)?;
    describe_plan(ui, &plan);
    if plan.changes_nothing() {
        ui.success(format!(
            "nothing to restore: {} stays as it is",
            keys_file.display()
        ));
        return Ok(());
    }
    if args.dry_run {
        ui.info(format!("dry run: {} was not changed", keys_file.display()));
        return Ok(());
    }
    if !is_agreed(ui, &keys_file)? {
        ui.info("nothing was changed");
        return Ok(());
    }
    let saved = keystore::restore(&plan, backup)?;
    ui.success(format!("restored {} from {name}", keys_file.display()));
    if let Some(saved) = saved {
        ui.info(format!("the file as it was is in {}", saved.path.display()));
    }
    Ok(())
}

fn is_agreed(ui: &Ui, keys_file: &Path) -> Result<bool> {
    if ui.consents_to_overwrite() {
        return Ok(true);
    }
    ui.confirm(&format!("Change {}?", keys_file.display()), "--yes", false)
}

/// One line for each change, in the words of what really happens.
fn describe_plan(ui: &Ui, plan: &RestorePlan) {
    let merges = plan.mode == RestoreMode::Merge;
    for entry in &plan.added {
        ui.success(format!("add: {}", describe(entry)));
    }
    for entry in &plan.only_in_file {
        let entry = describe(entry);
        if merges {
            ui.info(format!("keep, not in the backup: {entry}"));
        } else {
            ui.warn(format!("remove, not in the backup: {entry}"));
        }
    }
    for entry in &plan.trimmed {
        ui.info(format!(
            "remove the spaces around line {}: {}",
            entry.line,
            describe(entry)
        ));
    }
    for malformed in &plan.malformed {
        let action = if merges { "comment out" } else { "remove" };
        let advice = match (malformed.has_good_copy, merges) {
            (true, _) => "The restored file has a good copy of this key.",
            (false, true) => {
                "The backup has no good copy of it. It stays as a comment, in case you can repair it."
            }
            (false, false) => "The backup has no good copy of it.",
        };
        ui.warn(format!(
            "{action} line {}. {advice}",
            describe_malformed(&malformed.entry)
        ));
    }
    if !plan.dropped_comments.is_empty() {
        ui.warn(format!(
            "remove the comments on {}",
            keystore::line_numbers(&plan.dropped_comments)
        ));
    }
    for entry in &plan.malformed_in_backup {
        let action = if merges {
            "do not restore"
        } else {
            "restore as a comment"
        };
        ui.warn(format!(
            "{action} line {} of the backup",
            describe_malformed(entry)
        ));
    }
    if merges && !plan.only_in_file.is_empty() {
        ui.info("To remove the keys the backup lacks, add --replace-existing.");
    }
    if plan.adds_enclave_key {
        ui.info(
            "A Secure Enclave key works only on the Mac that made it. On another Mac, get a new \
             key with `sopsy join`.",
        );
    }
}

/// `5 (not an age identity), noted as ada (age1…)`.
fn describe_malformed(entry: &Entry) -> String {
    let mut text = entry.line.to_string();
    if let Some(flaw) = entry.flaw {
        text.push_str(&format!(" ({flaw})"));
    }
    if entry.label.is_some() || entry.public_key.is_some() {
        text.push_str(&format!(", noted as {}", describe(entry)));
    }
    text
}

/// An entry by its name and public key, never by its identity.
fn describe(entry: &Entry) -> String {
    let public_key = entry
        .public_key
        .as_deref()
        .map(|key| super::recipient::truncate(key, PUBLIC_KEY_WIDTH));
    match (entry.label.as_ref().map(printable), public_key) {
        (Some(label), Some(key)) => format!("{label} ({key})"),
        (Some(label), None) => format!("{label} (public key not noted)"),
        (None, Some(key)) => key,
        (None, None) => format!("the key on line {}, with no name or public key", entry.line),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::Answer;

    #[test]
    fn an_entry_is_described_by_what_is_known() {
        for (label, public_key, text) in [
            (Some("ada"), Some("age1q"), "ada (age1q)"),
            (Some("ada"), None, "ada (public key not noted)"),
            (None, Some("age1q"), "age1q"),
            (None, None, "the key on line 3, with no name or public key"),
        ] {
            let entry = Entry {
                line: 3,
                label: label.map(String::from),
                public_key: public_key.map(String::from),
                flaw: None,
            };
            assert_eq!(describe(&entry), text);
        }
    }

    /// A label can be a name from `.sopsy.yml`, which `rotate` noted.
    #[test]
    fn a_label_is_shown_with_its_control_characters_escaped() {
        let entry = Entry {
            line: 3,
            label: Some("a\u{1b}[2J".into()),
            public_key: None,
            flaw: None,
        };
        assert_eq!(describe(&entry), r"a\u{1b}[2J (public key not noted)");
    }

    #[serial_test::serial]
    #[test]
    fn a_change_is_asked_about_unless_yes_was_given() {
        let _env = crate::test_support::EnvGuard::new().remove(crate::ui::ASSUME_YES_ENV);
        for answer in [true, false] {
            let ui = Ui::scripted(vec![Answer::Yes(answer)]);
            assert_eq!(is_agreed(&ui, Path::new("keys.txt")).unwrap(), answer);
        }
        let silent = Ui::new(false, false, false);
        assert!(is_agreed(&silent, Path::new("keys.txt")).is_err());
        assert!(is_agreed(&silent.with_yes_flag(true), Path::new("keys.txt")).unwrap());
    }

    #[test]
    fn age_has_two_units_at_most() {
        let ago = |seconds| age(SystemTime::now() - Duration::from_secs(seconds));
        assert_eq!(ago(5), "just now");
        assert_eq!(ago(120), "2m ago");
        assert_eq!(ago(3 * 3600 + 12 * 60 + 5), "3h 12m ago");
        assert_eq!(ago(3 * 86_400 + 2 * 3600 + 60), "3 days 2h ago");
        assert_eq!(age(SystemTime::now() + Duration::from_secs(60)), "just now");
    }
}
