//! Telling the user that their YubiKey waits for them.
//!
//! `sops` shows nothing while `age-plugin-yubikey` waits for a touch, and the
//! plugin gives up after a few seconds with an error that does not mention one.
//! So sopsy says it before `sops` starts, and again when that error came.

use std::path::Path;
use std::sync::Mutex;

use super::yubikey::{PinPolicy, TouchPolicy, comment_value};
use crate::keystore::{self, YubikeyUse};
use crate::ui::{printable, stderr};

const PIN_LABEL: &str = "PIN policy:";
const TOUCH_LABEL: &str = "Touch policy:";

/// What the plugin says when a key did not decrypt: the touch was missed, or
/// anything else went wrong at that point. See `plugin-err-decryption-failed` in
/// <https://github.com/str4d/age-plugin-yubikey/blob/v0.6.0/i18n/en-US/age_plugin_yubikey.ftl>.
/// The plugin has no other language.
const DECRYPTION_FAILED: &str = "Failed to decrypt YubiKey stanza";

/// What a key asks for when it is used, as far as it is known. Fixed when the
/// key is made. The handle does not hold it, so the keys file notes it above.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policies {
    /// When it asks for the PIN.
    pub pin: Option<PinPolicy>,
    /// When it asks for a touch.
    pub touch: Option<TouchPolicy>,
}

impl Policies {
    /// The policies named in `comments`, as the plugin or
    /// [`Self::to_comments`] writes them.
    pub(crate) fn from_comments(comments: &[String]) -> Self {
        let value = |label| comments.iter().rev().find_map(|c| comment_value(c, label));
        Self {
            pin: value(PIN_LABEL).and_then(PinPolicy::parse),
            touch: value(TOUCH_LABEL).and_then(TouchPolicy::parse),
        }
    }

    /// The comment lines for the keys file, without a policy that is not known.
    pub(crate) fn to_comments(self) -> Vec<String> {
        let line = |label: &str, value: &str| format!("# {label} {value}");
        self.pin
            .map(|pin| line(PIN_LABEL, pin.as_str()))
            .into_iter()
            .chain(self.touch.map(|touch| line(TOUCH_LABEL, touch.as_str())))
            .collect()
    }
}

/// What this command said about a touch so far.
static ANNOUNCED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Whether [`announce`] said that a touch is or may be needed.
pub(crate) fn was_announced() -> bool {
    let announced = ANNOUNCED.lock().unwrap_or_else(|lock| lock.into_inner());
    !announced.is_empty()
}

/// Say that the YubiKey has to be touched, when `sops` is about to use a key
/// on it for `file`.
///
/// Once per command: a cached touch covers the files that follow, and nothing is
/// known about a key without noted policies. A key that wants a touch for every
/// decryption gets a line for each file, which names it.
pub(crate) fn announce(file: &Path) {
    let Some(notice) = keystore::yubikey_used_for(file).and_then(notice) else {
        return;
    };
    let mut announced = ANNOUNCED.lock().unwrap_or_else(|lock| lock.into_inner());
    match notice {
        Notice::PerCommand(text) => {
            if !announced.contains(&text) {
                stderr::attention(format!("{text}."));
                announced.push(text);
            }
        }
        Notice::PerFile(text) => {
            let here = std::env::current_dir().unwrap_or_default();
            let shown = file
                .strip_prefix(here)
                .unwrap_or(file)
                .display()
                .to_string();
            stderr::attention(format!("{text}, for {}.", printable(shown)));
            announced.push(text);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Notice {
    PerCommand(String),
    PerFile(String),
}

/// `None` for a key that asks for no touch.
fn notice(used: YubikeyUse) -> Option<Notice> {
    let Policies { pin, touch } = used.policies;
    if touch == Some(TouchPolicy::Never) {
        return None;
    }
    let is_certain = used.is_certain && pin.is_some() && touch.is_some();
    let verb = if is_certain { "needs" } else { "may need" };
    let wanted = match pin {
        Some(PinPolicy::Never) => "a touch when it blinks",
        // The YubiKey remembers it until it is unplugged.
        Some(PinPolicy::Once) => "your PIN (once per session), then a touch when it blinks",
        Some(PinPolicy::Always) | None => "your PIN, then a touch when it blinks",
    };
    let text = format!("Your YubiKey {verb} {wanted}");
    Some(if touch == Some(TouchPolicy::Always) {
        Notice::PerFile(text)
    } else {
        Notice::PerCommand(text)
    })
}

/// What to do about `error`, when it holds the plugin's own that a missed touch
/// gives too.
pub(crate) fn explain_failure(error: &str) -> Option<&'static str> {
    error.contains(DECRYPTION_FAILED).then_some(
        "The YubiKey did not answer: perhaps a touch was missed. Run the command again, and \
         touch the YubiKey when it blinks.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(
        pin: Option<PinPolicy>,
        touch: Option<TouchPolicy>,
        is_certain: bool,
    ) -> Option<Notice> {
        notice(YubikeyUse {
            policies: Policies { pin, touch },
            is_certain,
        })
    }

    #[test]
    fn the_notice_follows_the_policies() {
        use {PinPolicy as Pin, TouchPolicy as Touch};
        let command = |text: &str| Some(Notice::PerCommand(text.into()));
        for (pin, touch, is_certain, expected) in [
            (
                Some(Pin::Once),
                Some(Touch::Cached),
                true,
                command(
                    "Your YubiKey needs your PIN (once per session), then a touch when it blinks",
                ),
            ),
            (
                Some(Pin::Never),
                Some(Touch::Cached),
                true,
                command("Your YubiKey needs a touch when it blinks"),
            ),
            (
                Some(Pin::Never),
                Some(Touch::Cached),
                false,
                command("Your YubiKey may need a touch when it blinks"),
            ),
            (
                None,
                None,
                true,
                command("Your YubiKey may need your PIN, then a touch when it blinks"),
            ),
            (
                Some(Pin::Always),
                Some(Touch::Always),
                true,
                Some(Notice::PerFile(
                    "Your YubiKey needs your PIN, then a touch when it blinks".into(),
                )),
            ),
            (Some(Pin::Always), Some(Touch::Never), true, None),
            (None, Some(Touch::Never), false, None),
        ] {
            assert_eq!(text(pin, touch, is_certain), expected, "{pin:?} {touch:?}");
        }
    }

    #[test]
    fn policies_are_read_as_they_and_the_plugin_are_written() {
        let policies = Policies {
            pin: Some(PinPolicy::Once),
            touch: Some(TouchPolicy::Always),
        };
        assert_eq!(Policies::from_comments(&policies.to_comments()), policies);
        let plugins = [
            "#   PIN policy: Once   (A PIN is required once per session, if set)",
            "# Touch policy: Always (A physical touch is required for every decryption)",
        ];
        assert_eq!(
            Policies::from_comments(&plugins.map(String::from)),
            policies
        );
        let unknown = Policies::default();
        assert!(unknown.to_comments().is_empty());
        let odd = ["# Touch policy: sometimes", "# my key"].map(String::from);
        assert_eq!(Policies::from_comments(&odd), unknown);
    }

    #[test]
    fn only_the_plugins_failure_is_explained() {
        let sops = "Failed to get the data key\nage: yubikey plugin: Failed to decrypt YubiKey \
                    stanza";
        assert!(explain_failure(sops).unwrap().contains("perhaps"));
        assert_eq!(explain_failure("no identity matched"), None);
    }
}
