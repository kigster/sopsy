//! Choosing the 1Password vault a new key goes in.
//!
//! Everyone who can open that vault can decrypt as the member, so sopsy takes
//! only the member's own built-in vault. 1Password names it Personal, Private
//! or Employee by account type, so sopsy goes by its type, not its name.

use serde::Deserialize;

use super::op;
use crate::error::{Error, Result};

/// The type of a vault that only its owner can open. The others are
/// `EVERYONE`, `USER_CREATED` and `TRANSFER`:
/// <https://github.com/1Password/connect-sdk-go/blob/main/onepassword/vaults.go>.
const PERSONAL: &str = "PERSONAL";

/// A vault, as `op vault get --format json` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct InnerVault {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "type")]
    kind: Option<String>,
}

impl InnerVault {
    /// Whether other people may be able to open it. A type sopsy does not
    /// know, or none, counts as shared.
    pub fn is_shared(&self) -> bool {
        self.kind.as_deref() != Some(PERSONAL)
    }
}

/// The vault called `name` (or with that ID).
pub(super) fn named(name: &str, account: Option<&str>) -> Result<InnerVault> {
    // `-` alone would make `op` read names from stdin.
    if name.trim().is_empty() || name.starts_with('-') {
        return Err(Error::Validation(format!(
            "`{name}` is not a 1Password vault name"
        )));
    }
    let printed = op::run(
        op::command(account).args(["vault", "get", name, "--format", "json"]),
        None,
        None,
        op::MAY_ASK,
    )?;
    parse(&printed)?
        .into_iter()
        .next()
        .ok_or_else(|| Error::Validation(format!("1Password described no vault `{name}`")))
}

/// The user's built-in vault, found by its type.
pub(super) fn built_in(account: Option<&str>) -> Result<InnerVault> {
    let list = op::run(
        op::command(account).args(["vault", "list", "--format", "json"]),
        None,
        None,
        op::MAY_ASK,
    )?;
    let described = op::run(
        op::command(account).args(["vault", "get", "-", "--format", "json"]),
        Some(&list),
        None,
        op::MAY_ASK,
    )?;
    let mut personal = parse(&described)?
        .into_iter()
        .filter(|vault| !vault.is_shared());
    match (personal.next(), personal.next()) {
        (Some(vault), None) => Ok(vault),
        (None, _) => Err(Error::Validation(
            "1Password shows no personal vault here (a service account cannot reach one); \
             name a vault with --op-vault"
                .into(),
        )),
        (Some(first), Some(second)) => Err(Error::Validation(format!(
            "1Password shows several personal vaults (`{}`, `{}`); pick one with --op-vault",
            first.name, second.name
        ))),
    }
}

/// Read vaults printed one by one, as an array, or one after another.
fn parse(printed: &str) -> Result<Vec<InnerVault>> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<InnerVault>),
        One(InnerVault),
    }
    let mut vaults = Vec::new();
    for value in serde_json::Deserializer::from_str(printed).into_iter::<OneOrMany>() {
        match value {
            Ok(OneOrMany::One(vault)) => vaults.push(vault),
            Ok(OneOrMany::Many(many)) => vaults.extend(many),
            Err(err) => {
                return Err(Error::Validation(format!(
                    "could not read what `op vault get` printed: {err}"
                )));
            }
        }
    }
    Ok(vaults)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_personal_vault_is_private() {
        let vaults = parse(
            r#"{"id":"a","name":"Private","type":"PERSONAL"}
               {"id":"b","name":"Shared","type":"EVERYONE"}
               [{"id":"c","name":"Team","type":"USER_CREATED"},{"id":"d","type":"NEW_KIND"}]
               {"id":"e","name":"No type"}"#,
        )
        .unwrap();
        let shared: Vec<bool> = vaults.iter().map(InnerVault::is_shared).collect();
        assert_eq!(shared, [false, true, true, true, true]);
    }

    #[test]
    fn an_answer_that_is_not_json_is_an_error() {
        assert!(parse("Name: Private").is_err());
        for name in ["-", "--debug", " "] {
            assert!(named(name, None).is_err(), "{name:?}");
        }
    }
}
