//! Whether `.sopsy.yml`, which lists the members, and `.sops.yaml`, which
//! decides who new secrets are encrypted for, name the same people.

use std::path::Path;

use crate::commands::recipient::sops_yaml_age_keys;
use crate::config::{CONFIG_FILE_NAME, Config};
use crate::ui::{Ui, printable};

/// Warn about each difference. `init` settles none of them: adding a key would
/// let someone in, and removing one would lock someone out.
pub(super) fn report(ui: &Ui, root: &Path, config: &Config) {
    let Ok(keys) = sops_yaml_age_keys(&root.join(".sops.yaml")) else {
        return;
    };
    let left_out: Vec<String> = config
        .recipients
        .iter()
        .filter(|member| !member.is_pending() && !keys.contains(&member.public_key))
        .map(|member| format!("`{}`", printable(&member.name)))
        .collect();
    if !left_out.is_empty() {
        ui.warn(format!(
            "{} in {CONFIG_FILE_NAME} but not in .sops.yaml, so new secrets are not encrypted for \
             them: {}. Restore .sops.yaml from git, or remove them with `sopsy recipient remove`.",
            count(left_out.len(), "active member is", "active members are"),
            left_out.join(", ")
        ));
    }
    let mut unlisted: Vec<&String> = keys
        .iter()
        .filter(|key| !config.recipients.iter().any(|m| &m.public_key == *key))
        .collect();
    unlisted.sort();
    unlisted.dedup();
    if !unlisted.is_empty() {
        ui.warn(format!(
            "{} in .sops.yaml but not in {CONFIG_FILE_NAME}, so sopsy cannot say whose. Restore \
             {CONFIG_FILE_NAME} from git, or name each one with `sopsy recipient add NAME \
             --public-key KEY`.",
            count(unlisted.len(), "key is", "keys are")
        ));
    }
}

fn count(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}
