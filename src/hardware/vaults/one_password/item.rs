//! The 1Password item that holds a key, and how sopsy finds it again.

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::hardware::vaults::NewKey;

/// The field that holds the secret key.
const SECRET_FIELD: &str = "password";

/// The item for `key`, as the JSON template `op item create -` reads:
/// <https://www.1password.dev/cli/item-create/>.
pub(super) fn template(key: &NewKey<'_>) -> String {
    serde_json::json!({
        "title": title(key),
        "category": "PASSWORD",
        "tags": ["sopsy"],
        "fields": [
            {
                "id": SECRET_FIELD,
                "type": "CONCEALED",
                "purpose": "PASSWORD",
                "label": SECRET_FIELD,
                "value": key.secret,
            },
            {
                "id": "notesPlain",
                "type": "STRING",
                "purpose": "NOTES",
                "label": "notesPlain",
                "value": "The age secret key sopsy decrypts this member's repositories with. \
                          Deleting it, or moving it to another vault, stops that.",
            },
            { "type": "STRING", "label": "public key", "value": key.public_key },
        ],
    })
    .to_string()
}

/// `sopsy age key: ada (webapp)`. For people only: sopsy finds the item by ID,
/// so titles may repeat and be changed.
pub(super) fn title(key: &NewKey<'_>) -> String {
    match key.repository {
        Some(repository) => format!("sopsy age key: {} ({repository})", key.label),
        None => format!("sopsy age key: {}", key.label),
    }
}

/// Where an item is: its secret reference, by ID, and the account when the
/// user named one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ItemLocation {
    pub reference: String,
    pub account: Option<String>,
}

impl ItemLocation {
    /// The location of the item `op item create --format json` printed, which
    /// must be in `vault_id`.
    pub fn of_created_item(
        printed: &str,
        vault_id: &str,
        account: Option<&str>,
    ) -> Result<ItemLocation> {
        #[derive(Deserialize)]
        struct Created {
            id: String,
            vault: Vault,
        }
        #[derive(Deserialize)]
        struct Vault {
            id: String,
        }
        // The parser's own message could quote the input, and with it the
        // secret, so it is left out.
        let created: Created = serde_json::from_str(printed).map_err(|_| {
            Error::Validation(
                "`op item create` succeeded, but its answer names no item; look for a \
                 `sopsy age key` item in 1Password and delete it"
                    .into(),
            )
        })?;
        if created.vault.id != vault_id {
            return Err(Error::Validation(format!(
                "1Password saved item {} in vault {}, not in {vault_id} as asked; delete it",
                created.id, created.vault.id
            )));
        }
        let location = ItemLocation {
            reference: format!("op://{vault_id}/{}/{SECRET_FIELD}", created.id),
            account: account.map(String::from),
        };
        // Refuse now what could not be read back from the index later.
        Self::parse(&location.to_locator())
    }

    /// Read a location back from the index. Anything but a plain reference is
    /// refused, so an edited index cannot add flags to the `op` command line.
    pub fn parse(locator: &str) -> Result<ItemLocation> {
        let invalid = || Error::Validation(format!("`{locator}` is not a 1Password item"));
        let plain = |id: &str| !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric());
        let mut words = locator.split_whitespace();
        let reference = words.next().ok_or_else(invalid)?;
        let ids: Vec<&str> = reference
            .strip_prefix("op://")
            .ok_or_else(invalid)?
            .split('/')
            .collect();
        let account = words
            .next()
            .map(|word| word.strip_prefix("account=").ok_or_else(invalid))
            .transpose()?;
        if ids.len() != 3
            || !ids.into_iter().all(plain)
            || words.next().is_some()
            || !account.is_none_or(is_account)
        {
            return Err(invalid());
        }
        Ok(ItemLocation {
            reference: reference.to_string(),
            account: account.map(String::from),
        })
    }

    /// The text [`Self::parse`] reads.
    pub fn to_locator(&self) -> String {
        match &self.account {
            Some(account) => format!("{} account={account}", self.reference),
            None => self.reference.clone(),
        }
    }
}

/// Whether `account` is safe to pass to `op --account`: a shorthand, sign-in
/// address, ID or email, and never a flag.
pub(super) fn is_account(account: &str) -> bool {
    account.starts_with(|c: char| c.is_ascii_alphanumeric())
        && account
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.@+:/".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdefghijklmnopqrstuvwxyz";

    fn key(repository: Option<&'static str>) -> NewKey<'static> {
        NewKey {
            label: "Ada \"the first\"",
            repository,
            public_key: "age1qpub",
            secret: "AGE-SECRET-KEY-1X",
        }
    }

    #[test]
    fn the_template_is_json_with_the_secret_in_the_password_field() {
        let item: serde_json::Value =
            serde_json::from_str(&template(&key(Some("webapp")))).unwrap();
        assert_eq!(item["title"], "sopsy age key: Ada \"the first\" (webapp)");
        assert_eq!(item["category"], "PASSWORD");
        assert_eq!(item["fields"][0]["id"], "password");
        assert_eq!(item["fields"][0]["value"], "AGE-SECRET-KEY-1X");
        assert_eq!(item["fields"][2]["value"], "age1qpub");
        assert_eq!(title(&key(None)), "sopsy age key: Ada \"the first\"");
    }

    #[test]
    fn locations_survive_the_index() {
        for locator in [
            format!("op://{ID}/{ID}/password"),
            format!("op://{ID}/{ID}/password account=ada.1password.com"),
        ] {
            assert_eq!(ItemLocation::parse(&locator).unwrap().to_locator(), locator);
        }
    }

    #[test]
    fn a_tampered_location_is_refused() {
        for locator in [
            "",
            "--out-file=/tmp/x",
            "op://vault/item",
            "op://vault/item/password/extra",
            "op://va$ult/item/password",
            "op://vault//password",
            "op://vault/item/password --debug",
            "op://vault/item/password account=--debug",
            "op://vault/item/password account=ada more",
        ] {
            assert!(ItemLocation::parse(locator).is_err(), "{locator:?}");
        }
    }

    #[test]
    fn a_created_item_must_be_in_the_vault_asked_for() {
        let printed = format!(r#"{{"id":"{ID}","vault":{{"id":"other","name":"Team"}}}}"#);
        let err = ItemLocation::of_created_item(&printed, "mine", None).unwrap_err();
        assert!(err.to_string().contains("not in mine"), "{err}");
        let found = ItemLocation::of_created_item(&printed, "other", Some("ada")).unwrap();
        assert_eq!(
            found.to_locator(),
            format!("op://other/{ID}/password account=ada")
        );
    }

    #[test]
    fn an_unreadable_answer_is_not_quoted() {
        let err = ItemLocation::of_created_item("AGE-SECRET-KEY-1X", "v", None).unwrap_err();
        assert!(!err.to_string().contains("SECRET-KEY"), "{err}");
    }
}
