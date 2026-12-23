//! The tool checks before a key is generated: upgrade what is too old, or
//! settle for a key type the installed tools can use, before anything is made. Each check
//! fails with [`Error::Canceled`] when the user cancels its upgrade prompt.

use std::path::Path;

use crate::age::KeyType;
use crate::commands::keys::NextStep;
use crate::error::{Error, Result};
use crate::hardware::{enclave, enclave_pq, tag, yubikey};
use crate::sops;
use crate::tools::{
    self, AGE_POST_QUANTUM, AGE_TAG_HELPERS, ENCLAVE_TAG, Outcome, Requirement, Status, YUBIKEY_TAG,
};
use crate::ui::{Ui, stderr};

/// The key type to ask `age-keygen` for. Offers to upgrade an age that makes
/// no post-quantum keys; without the upgrade, a key that need not be
/// post-quantum is classic. `--pq` stays as asked, and generation refuses it.
///
/// A sops that is silent even when asked again is an error, not a reason for a
/// classic key.
pub(crate) fn portable_key_type(ui: &Ui, wanted: KeyType) -> Result<KeyType> {
    if wanted != KeyType::Classic && sops::ask_again_for_key()? {
        // The startup check could not tell that it is too old.
        crate::preflight::check_sops(ui)?;
    }
    if wanted == KeyType::Classic
        || crate::age::resolved_path().is_none()
        || !sops::installed_supports_post_quantum()
    {
        return Ok(wanted);
    }
    Ok(match tools::ensure(ui, &AGE_POST_QUANTUM)? {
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
    })
}

/// Before a YubiKey key is made or reused with `options`, check that sops will
/// be able to encrypt to it.
///
/// Plugin 0.6.0 and newer make only tag keys, which need a helper plugin from
/// age. Without it there is no other key type, so a key this machine encrypts
/// to `next` is refused before the PIN, the PUK or a slot is touched. An older
/// plugin makes an `age1yubikey1…` key, which needs no helper: it is offered an
/// upgrade only once the helper is there, and is used as it is otherwise.
pub(crate) fn check_yubikey_key(
    ui: &Ui,
    options: &yubikey::GenerateOptions,
    new_slot: bool,
    extra_args: &[String],
    next: NextStep,
) -> Result<()> {
    let plugin = YUBIKEY_TAG.status();
    let needed = helper_for_new_key(options.key_type, extra_args);
    if plugin == Status::Met && needed.helpers_on_path() {
        return Ok(());
    }
    if !new_slot && let Some(existing) = yubikey::find_reusable(&yubikey::list(false)?, options) {
        return match tools::tag_helpers_for(existing.preferred_recipient()) {
            Some(needed) => require_helper(ui, &needed, next),
            None => Ok(()),
        };
    }
    match plugin {
        Status::Met => require_helper(ui, &needed, next),
        Status::Outdated(_) => {
            if let Some(problem) = offer_newer_plugin(ui, &needed)? {
                stderr::warn(format!(
                    "{problem}; until then, new YubiKey keys are `age1yubikey1…` keys, which \
                     work with the installed tools"
                ));
            }
            Ok(())
        }
        // It may answer now, and then its keys need the helper too.
        Status::Unreadable(_) if yubikey::makes_tag_recipients()? => {
            require_helper(ui, &needed, next)
        }
        // Generation itself refuses a missing plugin, before it uses a slot.
        _ => Ok(()),
    }
}

/// The key type to ask `age-plugin-se` for, never
/// [`KeyType::PreferPostQuantum`]: post-quantum when this Mac, the plugin and
/// age's helper can all do it, after offering upgrades, and classic with a
/// warning otherwise.
///
/// With `--pq` a machine that cannot is an error when `named` (`--store` was
/// given too), and a warning when sopsy picked the store: in `init`, `--pq`
/// still governs the break-glass key. A missing helper is an error only when
/// this machine encrypts to the key `next`.
pub(crate) fn enclave_key_type(
    ui: &Ui,
    asked: KeyType,
    named: bool,
    extra_args: &[String],
    next: NextStep,
) -> Result<KeyType> {
    let wanted = enclave_pq::wanted_key_type(asked, extra_args)?;
    if wanted == KeyType::Classic {
        if enclave_pq::forwards_classic_tag(extra_args) {
            require_helper(ui, &tag_helper(tag::CLASSIC_PREFIX), next)?;
            require_plugin_for_classic_tag_key(ui)?;
        }
        return Ok(KeyType::Classic);
    }
    let insists = wanted == KeyType::PostQuantum;
    let helper = tag_helper(tag::POST_QUANTUM_PREFIX);
    let problem = match enclave_plugin_problem(ui, (!insists).then_some(&helper))? {
        Some(problem) => problem,
        None if insists => {
            require_helper(ui, &helper, next)?;
            return Ok(KeyType::PostQuantum);
        }
        None => return Ok(KeyType::PostQuantum),
    };
    if insists && (named || enclave_pq::forwarded_key_type(extra_args).is_some()) {
        return Err(Error::Validation(format!(
            "{problem}. No key was made; pass --no-pq for a classic Secure Enclave key"
        )));
    }
    stderr::warn(format!(
        "{problem}; this Secure Enclave key is classic P-256 (`age1se1…`)"
    ));
    Ok(KeyType::Classic)
}

/// Refuse a classic tag key that the installed plugin could not decrypt with:
/// `recipient rotate` would replace a working key with it.
fn require_plugin_for_classic_tag_key(ui: &Ui) -> Result<()> {
    enclave::ask_again_for_key()?;
    match tools::ensure(ui, &ENCLAVE_TAG)? {
        Outcome::Unmet(problem) | Outcome::Unknown(problem) => Err(Error::Validation(format!(
            "{problem}. No key was made, since that plugin may not decrypt with an `age1tag1…` \
             key; drop `--recipient-type=tag` for an `age1se1…` one"
        ))),
        _ => Ok(()),
    }
}

/// Why this machine makes no post-quantum Enclave key, after offering to
/// upgrade. `helper` is checked before the plugin is upgraded, and not at all
/// when the plugin could not make the key anyway.
fn enclave_plugin_problem(ui: &Ui, helper: Option<&Requirement>) -> Result<Option<String>> {
    if let Some(reason) = enclave_pq::unsupported_here() {
        return Ok(Some(reason));
    }
    enclave::ask_again_for_key()?;
    let upgradable = matches!(ENCLAVE_TAG.status(), Status::Met | Status::Outdated(_));
    let helper = helper.filter(|_| upgradable);
    for requirement in helper.into_iter().chain([&ENCLAVE_TAG]) {
        if let Outcome::Unmet(problem) | Outcome::Unknown(problem) = tools::ensure(ui, requirement)?
        {
            return Ok(Some(problem));
        }
    }
    Ok(None)
}

/// The helper that encrypts to a tag recipient with this `prefix`.
fn tag_helper(prefix: &str) -> Requirement {
    tools::tag_helpers_for(prefix).unwrap_or(AGE_TAG_HELPERS)
}

/// `--pq` with a plugin too old for it: offer the upgrade before the key type
/// is settled, which refuses `--pq` when it is still too old.
pub(crate) fn offer_post_quantum_plugin(ui: &Ui) -> Result<()> {
    if matches!(YUBIKEY_TAG.status(), Status::Outdated(_))
        && let Some(problem) =
            offer_newer_plugin(ui, &helper_for_new_key(KeyType::PostQuantum, &[]))?
    {
        stderr::warn(problem);
    }
    Ok(())
}

/// The helper a new YubiKey key needs: the one for the type `extra_args` name
/// (`-- --type=tag`), or for `key_type`.
fn helper_for_new_key(key_type: KeyType, extra_args: &[String]) -> Requirement {
    let classic = match yubikey::forwarded_key_type(extra_args) {
        Some(forwarded) => forwarded == "tag",
        None => key_type == KeyType::Classic,
    };
    tag_helper(if classic {
        tag::CLASSIC_PREFIX
    } else {
        tag::POST_QUANTUM_PREFIX
    })
}

/// Offer to upgrade age for the helper `needed`. Without it, a key this machine
/// encrypts to next is refused. For any other key it is a warning: the member
/// who approves it does the encrypting, on their own machine.
fn require_helper(ui: &Ui, needed: &Requirement, next: NextStep) -> Result<()> {
    let (Outcome::Unmet(problem) | Outcome::Unknown(problem)) = tools::ensure(ui, needed)? else {
        return Ok(());
    };
    if next == NextStep::EncryptHere {
        return Err(Error::Validation(format!(
            "{problem}. No key was made: sops on this machine could not encrypt to it"
        )));
    }
    stderr::warn(format!(
        "{problem}. This machine cannot encrypt to the key; the member who approves it needs \
         the same helper"
    ));
    Ok(())
}

/// Before changing the recipients of `repo`, check that sops can re-key for
/// them: the keys `added`, and those in `.sops.yaml` but `removed`. Offers to
/// upgrade age, and fails without the helper, before any file changes.
pub(crate) fn require_rekeying_tools(
    ui: &Ui,
    repo: &Path,
    added: &[&str],
    removed: Option<&str>,
) -> Result<()> {
    require(ui, tools::rekeying_needs(repo, added, removed)?)
}

/// Before writing files that sops encrypts to `public_key`, check that it can.
pub(crate) fn require_encrypting_tools(ui: &Ui, public_key: &str) -> Result<()> {
    require(ui, tools::tag_helpers_for(public_key))
}

/// Meet `needed`, offering to upgrade age, or fail.
fn require(ui: &Ui, needed: Option<Requirement>) -> Result<()> {
    let Some(needed) = needed else {
        return Ok(());
    };
    match tools::ensure(ui, &needed)? {
        Outcome::Met => Ok(()),
        Outcome::Unmet(problem) | Outcome::Unknown(problem) => {
            Err(Error::Validation(format!("{problem}. No file was changed")))
        }
    }
}

/// Offer the plugin that makes tag keys, after the helper those keys need.
/// Returns why the plugin is still the old one, or `None` when it is not.
fn offer_newer_plugin(ui: &Ui, helper: &Requirement) -> Result<Option<String>> {
    for requirement in [helper, &YUBIKEY_TAG] {
        if let Outcome::Unmet(problem) | Outcome::Unknown(problem) = tools::ensure(ui, requirement)?
        {
            return Ok(Some(problem));
        }
    }
    Ok(None)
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
            .set("SOPSY_CONFIG_DIR", root.join("config"))
            .remove("CARGO_INSTALL_ROOT")
            .remove(crate::brew::BREW_BIN_ENV)
            .remove(crate::ui::ASSUME_YES_ENV)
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
                NextStep::EncryptHere,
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
        assert_eq!(needs(KeyType::PreferPostQuantum, "--type=tag"), classic);
        assert_eq!(
            needs(KeyType::PreferPostQuantum, "--type=tagpq"),
            post_quantum
        );
        assert_eq!(
            needs(KeyType::PreferPostQuantum, "--name=tag"),
            post_quantum
        );
    }

    #[test]
    #[serial_test::serial]
    fn canceling_ends_every_check() {
        let canceled = || Ui::scripted(vec![Answer::Cancel]);
        let ended = |result: Result<()>| {
            let err = result.unwrap_err();
            assert!(matches!(err, Error::Canceled), "{err}");
        };
        let tools = crate::test_support::FakeTools::new();
        tools.repository_of("age1tag1qmine");
        tools.version("age-plugin-yubikey", "0.5.1");
        ended(offer_post_quantum_plugin(&canceled()));

        tools.version("age", "1.2.1");
        tools.without_helpers();
        ended(portable_key_type(&canceled(), KeyType::PreferPostQuantum).map(|_| ()));
        ended(portable_key_type(&canceled(), KeyType::PostQuantum).map(|_| ()));
        ended(require_encrypting_tools(&canceled(), "age1tag1qmine"));
        ended(require_rekeying_tools(
            &canceled(),
            &tools.repo(),
            &[],
            None,
        ));
        // The member who only prints or requests a key is not asked to go on.
        for next in [
            NextStep::EncryptHere,
            NextStep::AwaitApproval,
            NextStep::Print,
        ] {
            tools.version("age-plugin-yubikey", "0.6.0");
            let options = yubikey::GenerateOptions::new("me");
            ended(check_yubikey_key(&canceled(), &options, true, &[], next));
        }
    }
}
