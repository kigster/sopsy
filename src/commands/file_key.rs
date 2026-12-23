//! What sopsy says about the removed `file` key store: a config that still
//! names it, and secrets it left in the keys file. Nothing here changes either.

use crate::config::{CONFIG_FILE_NAME, Config, only_file_allowed_message};
use crate::hardware::retired;
use crate::keystore::{self, PlaintextKey};
use crate::ui::Ui;

/// Warn when `config` still names the `file` store, in its policy or on a member.
///
/// For a command that goes on to ask for [`Config::allowed_stores`], use
/// [`warn_before_policy_check`].
pub(crate) fn warn_about_config(ui: &Ui, config: &Config) {
    if config.allows_only_file_store() {
        ui.warn(format!("{}.", only_file_allowed_message()));
    }
    warn_before_policy_check(ui, config);
}

/// [`warn_about_config`] without a policy of only `file`: the command is about
/// to fail on it, with the same text.
pub(crate) fn warn_before_policy_check(ui: &Ui, config: &Config) {
    if config.allows_file_store() && !config.allows_only_file_store() {
        ui.warn(format!(
            "key_policy.allowed in {CONFIG_FILE_NAME} lists `{}`, a key store sopsy removed. It is \
             ignored; the other stores listed keep their meaning. Take it out of the list, then \
             run `sopsy doctor` to accept the edit.",
            retired::FILE
        ));
    }
    let members: Vec<String> = config
        .recipients
        .iter()
        .filter(|r| r.has_file_key())
        .map(|r| format!("`{}`", r.name))
        .collect();
    if !members.is_empty() {
        ui.warn(format!(
            "{} {} in the removed `{}` store: plaintext on disk. It still decrypts. Each member \
             moves to another store with `sopsy recipient rotate`.",
            members.join(", "),
            if members.len() == 1 {
                "has a key"
            } else {
                "have keys"
            },
            retired::FILE
        ));
    }
}

/// Warn about each plaintext private key in the keys file sopsy uses.
pub(crate) fn warn_about_keys_file(ui: &Ui) {
    let path = keystore::keys_file();
    let keys = match keystore::plaintext_keys() {
        Ok(keys) => keys,
        Err(err) => {
            ui.warn(format!("could not read {}: {err}", path.display()));
            return;
        }
    };
    if keys.is_empty() {
        return;
    }
    ui.warn(format!(
        "plaintext private key in {} ({}): anyone who can read the file can decrypt with it",
        path.display(),
        lines(&keys)
    ));
    ui.info(
        "  If it is your member key, move to another store with `sopsy recipient rotate`, which \
         also says when to remove the old key. If it is a break-glass or CI key, keep it in its \
         vault and not here.",
    );
}

/// After a rotation: where the old private key still is, and when it is safe
/// to remove. sopsy never removes it, since other repositories may use it.
pub(crate) fn explain_leftover_key(ui: &Ui, old_public_key: &str) {
    let keys = keystore::plaintext_keys().unwrap_or_default();
    // A key with no public key noted above it may well be the old one.
    let leftover: Vec<PlaintextKey> = keys
        .into_iter()
        .filter(|key| {
            key.public_key
                .as_deref()
                .is_none_or(|pk| pk == old_public_key)
        })
        .collect();
    if leftover.is_empty() {
        return;
    }
    let path = keystore::keys_file();
    let certain = leftover.iter().all(|key| key.public_key.is_some());
    ui.warn(format!(
        "Your old private key {} in plaintext in {} ({}). sopsy did not delete it. Remove that \
         line yourself once all of these are true:",
        if certain { "is still" } else { "may still be" },
        path.display(),
        lines(&leftover)
    ));
    for condition in [
        "  1. this rotation is merged, and every branch and clone you use has it;",
        "  2. `sopsy decrypt` works here without it: put a # in front of the line or, when it is \
         the only key in the file, move the file aside;",
        "  3. no other repository lists the old public key: rotate there first.",
    ] {
        ui.warn(condition);
    }
    ui.info(
        "If nothing but comments is left in the file, delete the file. Backups may still hold the \
         old key: if others can read them, run `sopsy recipient rotate --new-data-key` and change \
         the secret values.",
    );
}

/// `line 3`, or `lines 3, 7`.
fn lines(keys: &[PlaintextKey]) -> String {
    let numbers: Vec<String> = keys.iter().map(|key| key.line.to_string()).collect();
    let noun = if numbers.len() == 1 { "line" } else { "lines" };
    format!("{noun} {}", numbers.join(", "))
}
