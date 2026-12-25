//! The words. Names and paths come from files that a pull request can change.

use std::collections::BTreeSet;
use std::path::Path;

use crate::config::{CONFIG_FILE_NAME, Recipient};
use crate::keystore::canonical_public_key;
use crate::shell_words;
use crate::ui::printable;

use super::members::owner_of;
use super::shorten::start_of;
use super::situation::Situation;

/// How many recipients are named before "and N more".
const NAMED: usize = 5;

/// The message about `file`, encrypted for `recipients`. `members` is `None`
/// without a `.sopsy.yml`, and then there is nothing to join.
pub(super) fn render(
    file: &Path,
    situation: &Situation,
    recipients: &[String],
    members: Option<&[Recipient]>,
) -> String {
    let why = match situation {
        Situation::RequestWaiting { .. } => "your request to join is waiting for approval",
        _ => "none of your keys is on its list",
    };
    let file = printable(file.display());
    let list = opens_for(recipients, members.unwrap_or_default());
    let next = match situation {
        Situation::RequestWaiting { name } => {
            let approve = match shell_words::argument(name) {
                Some(name) => format!("sopsy approve {name}"),
                None => "sopsy approve".to_string(),
            };
            format!("  A member it opens for can approve it:  {approve}\n")
        }
        Situation::MemberLeftOut { name } => format!(
            "  {CONFIG_FILE_NAME} names you as the member {}, but this file is not encrypted \
             for that key.\n  Pull the latest changes. If it still fails, a member it opens for \
             has to encrypt it for you.\n",
            printable(name)
        ),
        Situation::NotListed { namesake } => {
            let note = namesake.as_ref().map_or_else(String::new, |name| {
                format!(
                    "  {} on that list has your user name, but sopsy finds that key nowhere on \
                     this machine.\n",
                    printable(name)
                )
            });
            let ask = if members.is_some() {
                "  To ask for access:  sopsy join \"Your Name\"\n"
            } else {
                "  To ask for access, send your public key to someone it opens for.\n"
            };
            format!("{note}{ask}")
        }
    };
    format!(
        "You can't open {file} yet: {why}.\n\n  It opens for: {list}\n\n{next}  \
         To see the full message from sops, add --verbose"
    )
}

/// Who the recipients are: each key once, by name where `.sopsy.yml` has one.
fn opens_for(recipients: &[String], members: &[Recipient]) -> String {
    let mut seen = BTreeSet::new();
    let keys: Vec<&String> = recipients
        .iter()
        .filter(|key| seen.insert(canonical_public_key(key)))
        .collect();
    let mut names: Vec<String> = keys
        .iter()
        .take(NAMED)
        .map(|key| name_of(key, members))
        .collect();
    if keys.len() > NAMED {
        names.push(format!("and {} more", keys.len() - NAMED));
    }
    names.join(", ")
}

fn name_of(key: &str, members: &[Recipient]) -> String {
    let Some(member) = owner_of(members, key) else {
        return format!("the key {}", start_of(key));
    };
    let name = printable(&member.name);
    let kept = if member.break_glass {
        Some("break-glass")
    } else {
        member.effective_store().map(|store| store.display_name())
    };
    match kept {
        Some(kept) => format!("{name} ({kept})"),
        None => name,
    }
}
