//! The tool checks before a key is generated: upgrade what is too old, or
//! settle for a key type the installed tools can use, before anything is made.

use crate::age::KeyType;
use crate::error::{Error, Result};
use crate::hardware::{tag, yubikey};
use crate::sops;
use crate::tools::{
    self, AGE_POST_QUANTUM, AGE_TAG_HELPERS, Outcome, Requirement, Status, YUBIKEY_TAG,
};
use crate::ui::{Ui, stderr};

/// The key type to ask `age-keygen` for. Offers to upgrade an age that makes
/// no post-quantum keys; without the upgrade, a key that need not be
/// post-quantum is classic. `--pq` stays as asked, and generation refuses it.
pub(crate) fn portable_key_type(ui: &Ui, wanted: KeyType) -> KeyType {
    if wanted == KeyType::Classic
        || crate::age::resolved_path().is_none()
        || !sops::installed_supports_post_quantum()
    {
        return wanted;
    }
    match tools::ensure(ui, &AGE_POST_QUANTUM) {
        Outcome::Met => wanted,
        Outcome::Unmet(problem) if wanted == KeyType::PostQuantum => {
            stderr::warn(problem);
            wanted
        }
        Outcome::Unmet(problem) => {
            stderr::warn(format!(
                "{problem}; until then, new keys are classic X25519"
            ));
            KeyType::Classic
        }
        // age-keygen itself rejects `-pq` when it is too old for it.
        Outcome::Unknown(problem) => {
            stderr::warn(problem);
            wanted
        }
    }
}

/// Before a YubiKey key is made or reused with `options`, check that sops will
/// be able to encrypt to it.
///
/// Plugin 0.6.0 and newer make only tag keys, which need a helper plugin from
/// age. Without it there is no other key type, so this fails before the PIN,
/// the PUK or a slot is touched. An older plugin makes an `age1yubikey1…` key,
/// which needs no helper: it is offered an upgrade only once the helper is
/// there, and is used as it is otherwise.
pub(crate) fn check_yubikey_key(
    ui: &Ui,
    options: &yubikey::GenerateOptions,
    new_slot: bool,
    extra_args: &[String],
) -> Result<()> {
    let plugin = YUBIKEY_TAG.status();
    let needed = helper_for_new_key(options.key_type, extra_args);
    if plugin == Status::Met && needed.helpers_on_path() {
        return Ok(());
    }
    if !new_slot && let Some(existing) = yubikey::find_reusable(&yubikey::list(false)?, options) {
        check_reused_key(ui, existing.preferred_recipient());
        return Ok(());
    }
    match plugin {
        Status::Met => match tools::ensure(ui, &needed) {
            Outcome::Met => Ok(()),
            Outcome::Unmet(problem) | Outcome::Unknown(problem) => Err(Error::Validation(format!(
                "{problem}. No key was made: sops could not encrypt to it with these tools"
            ))),
        },
        Status::Outdated(_) => {
            if let Some(problem) = offer_newer_plugin(ui, &needed) {
                stderr::warn(format!(
                    "{problem}; until then, new YubiKey keys are `age1yubikey1…` keys, which \
                     work with the installed tools"
                ));
            }
            Ok(())
        }
        // Generation itself refuses a plugin that is missing or tells no
        // version, before it uses a slot.
        _ => Ok(()),
    }
}

/// `--pq` with a plugin too old for it: offer the upgrade before the key type
/// is settled, which refuses `--pq` when it is still too old.
pub(crate) fn offer_post_quantum_plugin(ui: &Ui) {
    if matches!(YUBIKEY_TAG.status(), Status::Outdated(_))
        && let Some(problem) =
            offer_newer_plugin(ui, &helper_for_new_key(KeyType::PostQuantum, &[]))
    {
        stderr::warn(problem);
    }
}

/// The helper a new YubiKey key needs: the one for the type `extra_args` name
/// (`-- --type=tag`), or for `key_type`.
fn helper_for_new_key(key_type: KeyType, extra_args: &[String]) -> Requirement {
    let forwarded = |suffix: &str| extra_args.iter().any(|arg| arg.ends_with(suffix));
    let classic = !forwarded("tagpq") && (forwarded("tag") || key_type == KeyType::Classic);
    tools::tag_helpers_for(if classic {
        tag::CLASSIC_PREFIX
    } else {
        tag::POST_QUANTUM_PREFIX
    })
    .unwrap_or(AGE_TAG_HELPERS)
}

/// A key already on the YubiKey takes no slot, so tools too old for it are
/// only a warning.
fn check_reused_key(ui: &Ui, recipient: &str) {
    let Some(needed) = tools::tag_helpers_for(recipient) else {
        return;
    };
    if let Outcome::Unmet(problem) | Outcome::Unknown(problem) = tools::ensure(ui, &needed) {
        stderr::warn(format!(
            "{problem}; until then, encrypting to this YubiKey key fails"
        ));
    }
}

/// Offer the plugin that makes tag keys, after the helper those keys need.
/// Returns why the plugin is still the old one, or `None` when it is not.
fn offer_newer_plugin(ui: &Ui, helper: &Requirement) -> Option<String> {
    for requirement in [helper, &YUBIKEY_TAG] {
        if let Outcome::Unmet(problem) | Outcome::Unknown(problem) = tools::ensure(ui, requirement)
        {
            return Some(problem);
        }
    }
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::{EnvGuard, write_sh_script};
    use crate::ui::Answer;

    /// A YubiKey plugin 0.5.1 that Cargo installed, age's helpers on `PATH`,
    /// and a fake `cargo` that "upgrades" the plugin to 0.6.0.
    fn old_cargo_plugin() -> (tempfile::TempDir, EnvGuard) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("bin")).unwrap();
        std::fs::write(root.join("version"), "0.5.1\n").unwrap();
        let plugin = write_sh_script(
            &root.join("bin"),
            "age-plugin-yubikey",
            &format!(
                "[ \"$1\" = --version ] && echo \"plugin $(cat '{}')\"\nexit 0",
                root.join("version").display()
            ),
        );
        for helper in ["age-plugin-tag", "age-plugin-tagpq"] {
            write_sh_script(root, helper, "exit 0");
        }
        let cargo = write_sh_script(
            root,
            "fake-cargo",
            &format!(
                "if [ \"$2\" = --list ]; then printf 'the-crate v0.5.1:\\n    age-plugin-yubikey\\n'\n\
                 else echo 0.6.0 > '{}'; fi",
                root.join("version").display()
            ),
        );
        let env = EnvGuard::new()
            .set("PATH", format!("{}:/usr/bin:/bin", root.display()))
            .set("CARGO_HOME", root)
            .remove("CARGO_INSTALL_ROOT")
            .remove(crate::brew::BREW_BIN_ENV)
            .set(crate::cargo::CARGO_BIN_ENV, cargo)
            .set(yubikey::PLUGIN_BIN_ENV, plugin);
        (dir, env)
    }

    #[test]
    #[serial_test::serial]
    fn at_a_terminal_the_answer_decides() {
        let (dir, _env) = old_cargo_plugin();
        let version = || std::fs::read_to_string(dir.path().join("version")).unwrap();
        let check = |answer| {
            check_yubikey_key(
                &Ui::scripted(vec![Answer::Yes(answer)]),
                &yubikey::GenerateOptions::new("me"),
                true,
                &[],
            )
        };
        check(false).unwrap();
        assert_eq!(version(), "0.5.1\n", "a no changes nothing");
        check(true).unwrap();
        assert_eq!(version(), "0.6.0\n");
    }

    #[test]
    fn a_forwarded_type_picks_the_helper() {
        let needs = |key_type, arg: &str| helper_for_new_key(key_type, &[arg.to_string()]);
        let classic = tools::tag_helpers_for("age1tag1").unwrap();
        let post_quantum = tools::tag_helpers_for("age1tagpq1").unwrap();
        assert_eq!(needs(KeyType::PreferPostQuantum, "--force"), post_quantum);
        assert_eq!(needs(KeyType::Classic, "--force"), classic);
        assert_eq!(needs(KeyType::PostQuantum, "--type=tag"), classic);
        assert_eq!(needs(KeyType::Classic, "tagpq"), post_quantum);
    }
}
