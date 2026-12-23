//! At a terminal, on a Mac whose Secure Enclave only lacks `age-plugin-se`:
//! say so and offer to install it, before `auto` settles for another store.

use crate::error::{Error, Result};
use crate::hardware::enclave::{PLUGIN_BIN, presence};
use crate::hardware::{Availability, Store, StoreKind};
use crate::platform::is_virtual_mac;
use crate::ui::Ui;

/// The answer that makes no key. It comes first, so ENTER alone never picks a
/// weaker store.
const STOP: &str = "stop — make no key now";

/// The store to use when `auto`, trying `order`, would pass over an Enclave
/// that Homebrew can get the plugin for: the Enclave once `install` has
/// installed it, or the store the user picks after a no (`install` returns
/// `false`). `None` when the Enclave is not in that state, or when a store
/// ahead of it works.
///
/// Everything but an answer ends the command: a canceled prompt, a failed
/// install and a plugin that is still not found.
pub(crate) fn enclave_or_another(
    ui: &Ui,
    order: &[Store],
    probe: impl Fn(Store) -> Availability,
    install: impl FnOnce() -> Result<bool>,
) -> Result<Option<Store>> {
    let ahead = order.iter().take_while(|store| **store != Store::Enclave);
    if !order.contains(&Store::Enclave)
        || !matches!(probe(Store::Enclave), Availability::MissingTool { .. })
        || ahead.into_iter().any(|s| probe(*s) == Availability::Ready)
    {
        return Ok(None);
    }
    ui.warn(format!(
        "{}. Keeping your key there needs {PLUGIN_BIN}, which is not installed.",
        presence(is_virtual_mac())
    ));
    let installed = install().map_err(|err| match err {
        Error::Canceled => Error::Canceled,
        err => Error::Validation(format!(
            "{PLUGIN_BIN} could not be installed: {err}. No key was made. Install it and run this \
             again, or pick another store with --store"
        )),
    })?;
    if !installed {
        return pick_another(ui, order, probe).map(Some);
    }
    if probe(Store::Enclave) != Availability::Ready {
        return Err(Error::Validation(format!(
            "{PLUGIN_BIN} was installed but is not on your PATH. No key was made. Add its \
             directory to PATH and run this again"
        )));
    }
    Ok(Some(Store::Enclave))
}

/// After a no: stop, use a YubiKey, or choose a software store by name.
fn pick_another(ui: &Ui, order: &[Store], probe: impl Fn(Store) -> Availability) -> Result<Store> {
    let mut stores = Vec::new();
    let mut options = vec![STOP.to_string()];
    for store in order.iter().copied() {
        let option = match (store, probe(store)) {
            (Store::Enclave, _) => continue,
            // Such a store is used only when `--store` names it.
            _ if !store.picked_by_auto() => continue,
            // It may still be plugged in.
            (Store::YubiKey, _) => "yubikey — keep the key on a YubiKey".to_string(),
            (_, Availability::Ready) if store.kind() == StoreKind::Software => format!(
                "{store} — keep the key in the {} instead (software, weaker)",
                store.display_name()
            ),
            _ => continue,
        };
        stores.push(store);
        options.push(option);
    }
    let picked = if stores.is_empty() {
        None
    } else {
        let answer = ui.select(
            "Without the Secure Enclave, where should your private key live?",
            "--store",
            options.clone(),
        )?;
        options[1..].iter().position(|option| *option == answer)
    };
    picked.map(|index| stores[index]).ok_or_else(|| {
        Error::Validation(format!(
            "no key was made; install {PLUGIN_BIN} with `sopsy deps` and run this again, or pick \
             another store with --store"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{Answer, Key};
    use std::cell::Cell;

    fn pick(down: usize) -> Ui {
        let mut keys = vec![Key::Down; down];
        keys.push(Key::Submit);
        Ui::scripted(vec![Answer::Keys(keys)])
    }

    fn missing() -> Availability {
        Availability::MissingTool {
            install: "brew install age-plugin-se".into(),
        }
    }

    /// No plugin and no YubiKey; the keychain works.
    fn no_plugin(store: Store) -> Availability {
        match store {
            Store::Enclave => missing(),
            Store::YubiKey => Availability::Unavailable {
                reason: "unplugged".into(),
            },
            _ => Availability::Ready,
        }
    }

    fn after_a_no(ui: &Ui, order: &[Store]) -> Result<Option<Store>> {
        enclave_or_another(ui, order, no_plugin, || Ok(false))
    }

    #[test]
    fn a_yes_uses_the_enclave_once_the_plugin_is_there() {
        let installed = Cell::new(false);
        let probe = |store| match store {
            Store::Enclave if installed.get() => Availability::Ready,
            store => no_plugin(store),
        };
        let install = || {
            installed.set(true);
            Ok(true)
        };
        let store = enclave_or_another(&Ui::scripted(vec![]), &Store::ALL, probe, install);
        assert_eq!(store.unwrap(), Some(Store::Enclave));
    }

    #[test]
    fn after_a_no_only_a_named_choice_reaches_the_keychain() {
        // ENTER alone stops.
        let err = after_a_no(&pick(0), &Store::ALL).unwrap_err().to_string();
        assert!(err.contains("no key was made"), "{err}");
        assert!(err.contains("sopsy deps"), "{err}");
        let picked = |down| after_a_no(&pick(down), &Store::ALL).unwrap();
        assert_eq!(picked(1), Some(Store::YubiKey));
        assert_eq!(picked(2), Some(Store::KEYCHAIN));
        // 1Password is only for `--store`: the menu ends before it.
        assert!(after_a_no(&pick(3), &Store::ALL).is_err());
        // Nothing else is allowed: no menu.
        let none = Ui::scripted(vec![]);
        assert!(after_a_no(&none, &[Store::Enclave]).is_err());
        let canceled = Ui::scripted(vec![Answer::Cancel]);
        let err = after_a_no(&canceled, &Store::ALL).unwrap_err();
        assert!(matches!(err, Error::Canceled), "{err}");
    }

    #[test]
    fn a_failed_or_canceled_install_ends_the_command() {
        let ui = Ui::scripted(vec![]);
        let with = |result| {
            enclave_or_another(&ui, &Store::ALL, no_plugin, || result)
                .unwrap_err()
                .to_string()
        };
        let failed = with(Err(Error::Validation("no bottle".into())));
        assert!(failed.contains("no bottle"), "{failed}");
        assert!(failed.contains("No key was made"), "{failed}");
        assert_eq!(with(Err(Error::Canceled)), Error::Canceled.to_string());
        // It ran, but the plugin is still not found.
        assert!(with(Ok(true)).contains("not on your PATH"));
    }

    #[test]
    fn nothing_is_asked_when_the_enclave_would_not_be_passed_over() {
        let ui = Ui::scripted(vec![]);
        let asks = |order: &[Store], enclave: Availability| {
            let probe = |store| match store {
                Store::Enclave => enclave.clone(),
                store => no_plugin(store),
            };
            let install = || panic!("offered to install the plugin");
            assert_eq!(
                enclave_or_another(&ui, order, probe, install).unwrap(),
                None
            );
        };
        // The user ranked the keychain first, or left the Enclave out.
        asks(&[Store::KEYCHAIN, Store::Enclave], missing());
        asks(&[Store::YubiKey, Store::KEYCHAIN], missing());
        asks(&Store::ALL, Availability::Ready);
        let absent = Availability::Unavailable {
            reason: "none".into(),
        };
        asks(&Store::ALL, absent);
        let by_hand = Availability::NeedsManualInstall { how: "x".into() };
        asks(&Store::ALL, by_hand);
    }
}
