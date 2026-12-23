//! The doctor's report on the keys file and its backups. It names lines and
//! files, never an identity.

use std::path::Path;

use crate::commands::keys_file::age;
use crate::keystore::{self, Health, line_numbers};
use crate::shell_words;
use crate::ui::{Ui, printable};

/// Report on the keys file.
pub(super) fn check(ui: &Ui) {
    ui.header("Keys file");
    let named = keystore::ensure_named_keys();
    if let Err(err) = &named {
        ui.failure(err.to_string());
    }
    match keystore::health() {
        Ok(health) => report(ui, &health, named.is_err()),
        // Already told.
        Err(_) if named.is_err() => {}
        Err(err) => ui.failure(format!(
            "cannot read {}: {err}",
            keystore::keys_file().display()
        )),
    }
}

/// `is_told` when a failure line has named the file already.
fn report(ui: &Ui, health: &Health, is_told: bool) {
    let path = health.path.display();
    match &health.entries {
        None if is_told => {}
        None => ui.info(format!("no keys file yet ({path})")),
        Some(_) if health.is_encrypted => ui.info(format!(
            "{path} is encrypted with a passphrase, so sopsy cannot check its entries"
        )),
        Some(entries) => {
            let malformed: Vec<_> = entries
                .iter()
                .filter_map(|entry| Some((entry.line, entry.flaw?)))
                .collect();
            for (line, flaw) in &malformed {
                ui.failure(format!("line {line} of {path} is malformed: {flaw}"));
            }
            if malformed.is_empty() {
                ui.success(format!("{path}: {} valid", keys(entries.len())));
            } else {
                ui.warn(format!(
                    "sops rejects a whole file for one malformed line. sopsy goes on with the {} \
                     valid in it; repair the file with `sopsy keys restore`, or edit it",
                    keys(entries.len() - malformed.len())
                ));
            }
        }
    }
    for lines in &health.duplicates {
        ui.warn(format!(
            "{path} lists one key twice ({})",
            line_numbers(lines)
        ));
    }
    for (exposed, mode) in &health.exposed {
        let private = if exposed.is_dir() { 700 } else { 600 };
        let remedy = match shell_words::path_argument(exposed) {
            Some(path) => format!("run `chmod {private} {path}`"),
            None => format!("set its mode to {private}"),
        };
        ui.failure(format!(
            "other users can get at {} (mode {mode:o}): {remedy}",
            printable(exposed.display())
        ));
    }
    for (folder, mode) in &health.open_folders {
        ui.warn(open_folder_line(folder, *mode));
    }
    for leftover in &health.leftovers {
        ui.warn(format!(
            "{} was left behind when sopsy was killed. It may hold a copy of your keys, plaintext \
             ones included: check that {path} has everything in it, then delete it",
            leftover.display()
        ));
    }
    match health.backup_times {
        Some((newest, oldest)) => ui.success(format!(
            "{} of the keys file, the newest from {}, the oldest from {}: `sopsy keys restore` \
             lists them",
            counted(health.backup_count, "backup"),
            age(newest),
            age(oldest)
        )),
        None => ui.info(
            "no backups of the keys file yet: sopsy saves one before each change, for `sopsy keys \
             restore`",
        ),
    }
}

/// The warning about a folder of the user's keys that others can write to.
fn open_folder_line(folder: &Path, mode: u32) -> String {
    let named = printable(folder.display());
    // In such a folder, as `/tmp`, only the owner of a file replaces it.
    if mode & 0o1000 != 0 {
        return format!(
            "other users can add files in {named} (mode {mode:o}), the folder of your keys file. \
             With the sticky bit they cannot replace yours, but one that is not there yet could be \
             theirs: keep your keys file in a folder of your own"
        );
    }
    let remedy = match shell_words::path_argument(folder) {
        Some(path) => format!("run `chmod go-w {path}`"),
        None => "take their write access away".to_string(),
    };
    format!(
        "other users can write in {named} (mode {mode:o}), the folder of your keys file, so they \
         can replace it or a list of your keys there. It is not sopsy's default folder, so sopsy \
         leaves its mode alone: if nobody else needs to write there, {remedy}"
    )
}

fn keys(count: usize) -> String {
    counted(count, "key")
}

pub(super) fn counted(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}
