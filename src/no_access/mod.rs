//! What to say when a file cannot be opened.
//!
//! `sops` answers with the whole public key of every recipient, and a
//! post-quantum one is about 2,000 characters.
//!
//! - [`refusal`] is sopsy's own message after `sops` failed to open a file,
//!   for when none of the keys of this machine is on its list, or a handle
//!   leaves that open. It says nothing when a plugin gave a reason of its own,
//!   or when there may be keys that sopsy does not see.
//! - [`refusal_before_editing`] is the same before `sops edit`, whose words go
//!   straight to the terminal, and only for what is sure.
//! - [`with_short_keys`] keeps what `sops` said, with each long key shortened.
//!
//! `--verbose` turns both off.

use std::path::Path;

use crate::access::EncryptedFile;
use crate::commands::recipient::system_username;
use crate::error::Error;
use crate::hardware::enclave;
use crate::keystore::{KeysHere, Prove};
use crate::ui::is_verbose;

mod members;
mod message;
mod shorten;
mod situation;

use situation::Situation;

/// The error to give in place of `said` by `sops`, which could not open `file`,
/// when sopsy can say more.
pub(crate) fn refusal(file: &Path, said: &str) -> Option<Error> {
    // A plugin that failed has its own reason, such as a missing Enclave key.
    if gives_a_plugin_reason(said) {
        return None;
    }
    diagnose(file, &enclave::public_keys_of).map(|(error, _)| error)
}

/// [`refusal`] before `sops` starts, only when sopsy is sure without asking a
/// plugin: it must not refuse a file that `sops` could open.
pub(crate) fn refusal_before_editing(file: &Path) -> Option<Error> {
    diagnose(file, &|_| None)
        .filter(|(_, situation)| *situation != Situation::CannotTell)
        .map(|(error, _)| error)
}

/// Whether the arguments for `sops` name a key service, which has keys that are
/// on no list of this machine.
pub(crate) fn names_a_key_service(sops_args: &[String]) -> bool {
    sops_args.iter().any(|argument| {
        let flag = argument.trim_start_matches('-');
        argument.starts_with('-') && flag.split('=').next() == Some("keyservice")
    })
}

/// Whether `said` names a plugin for more than a key that does not fit. With one
/// identity, age says `<name> plugin: incorrect identity for recipient block`
/// for that, and `sops` wraps the line.
fn gives_a_plugin_reason(said: &str) -> bool {
    const NO_MATCH: &str = "plugin: incorrect identity for recipient block";
    let words: Vec<&str> = said
        .split_whitespace()
        .filter(|word| *word != "|")
        .collect();
    let mut rest = words.join(" ");
    while let Some(at) = rest.find(NO_MATCH) {
        let name = rest[..at]
            .trim_end()
            .rfind(' ')
            .map_or(0, |space| space + 1);
        rest.replace_range(name..at + NO_MATCH.len(), "");
    }
    rest.contains("plugin")
}

fn diagnose(file: &Path, prove: Prove) -> Option<(Error, Situation)> {
    let has_key_service =
        std::env::var_os("SOPS_KEYSERVICE").is_some_and(|value| !value.is_empty());
    if is_verbose() || has_key_service {
        return None;
    }
    let encrypted = EncryptedFile::read(file)?;
    // Another kind of key, or a group of them, may be the user's way in.
    if encrypted.has_key_groups || !encrypted.other_keys.is_empty() {
        return None;
    }
    let members = members::of_project(file);
    let keys = KeysHere::current(prove);
    let situation = situation::of(
        &encrypted.recipients,
        members.as_deref().unwrap_or_default(),
        system_username().as_deref(),
        &|key| keys.holds(key),
    )?;
    let text = message::render(
        file,
        &situation,
        &encrypted.age_groups.concat(),
        members.as_deref(),
    );
    Some((Error::Other(anyhow::anyhow!(text)), situation))
}

/// `message` of `sops` with each long public key replaced by its start, and the
/// name of the member it belongs to in the project of `path`.
pub(crate) fn with_short_keys(message: &str, path: &Path) -> String {
    if is_verbose() {
        return message.to_string();
    }
    shorten::keys_in(message, || members::of_project(path).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &[&str]) -> Vec<String> {
        line.iter().map(|word| word.to_string()).collect()
    }

    #[test]
    fn only_a_failure_of_a_plugin_is_a_reason_of_its_own() {
        for (said, is_a_reason) in [
            (
                "any of the recipients: se\n      | plugin: incorrect identity for recipient\n | block.",
                false,
            ),
            (
                "yubikey plugin: incorrect identity for recipient block, se plugin: incorrect identity for recipient block",
                false,
            ),
            (
                "se plugin: incorrect identity for recipient block; yubikey plugin: PIN",
                true,
            ),
            ("plugin: incorrect identity for recipient block", false),
            ("age: se plugin: cannot load this identity", true),
            ("identity did not match any of the recipients", false),
        ] {
            assert_eq!(gives_a_plugin_reason(said), is_a_reason, "{said}");
        }
    }

    #[test]
    fn a_key_service_is_told_by_its_flag() {
        for line in [
            &["--keyservice", "tcp://x"][..],
            &["--keyservice=tcp://x"],
            &["-keyservice"],
        ] {
            assert!(names_a_key_service(&words(line)), "{line:?}");
        }
        for line in [
            &["keyservice"][..],
            &["--enable-local-keyservice=false"],
            &[],
        ] {
            assert!(!names_a_key_service(&words(line)), "{line:?}");
        }
    }
}
