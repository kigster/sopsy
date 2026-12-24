//! YubiKey-backed age identities via `age-plugin-yubikey`.
//!
//! The plugin generates a P-256 key inside one of the YubiKey's 20 retired PIV
//! slots. That private key never leaves the device; what sopsy stores locally is
//! an `AGE-PLUGIN-YUBIKEY-1…` *stub* (serial + slot + tag), which is not secret.
//! A post-quantum key adds an ML-KEM-768 seed, kept in a PIV data object, which
//! unlike the P-256 key can be read off the device.
//!
//! Recipient formats:
//!
//! - `age1yubikey1…` — printed by `age-plugin-yubikey` 0.5.x and earlier.
//! - `age1tagpq1…` (post-quantum, the default) and `age1tag1…` (P-256) —
//!   printed by 0.6.0 and later; see [`tag`]. For identities created by 0.5.x
//!   it prints `age1tag1…` plus the legacy `age1yubikey1…` recipient in a
//!   `# Legacy recipient:` comment, which sopsy prefers: encrypting to it needs
//!   only this plugin.
//!
//! The plugin's output is localized, so every invocation runs with `LC_ALL=C`
//! to get the English (parseable) strings.
//!
//! The binary is resolved via `SOPSY_AGE_PLUGIN_YUBIKEY_BIN` (default
//! `age-plugin-yubikey`) so tests can inject a fake that emits canned output.

use std::ffi::OsString;
use std::process::{Command, Output, Stdio};

use self::piv::Piv;
use super::yubikey_touch::Policies;
use super::{Availability, GeneratedIdentity, Store, tag};
use crate::age::KeyType;
use crate::error::{Error, Result};

mod piv;

/// The default name of the external binary this module drives.
pub const PLUGIN_BIN: &str = "age-plugin-yubikey";

/// Environment variable that overrides the `age-plugin-yubikey` binary path.
pub const PLUGIN_BIN_ENV: &str = "SOPSY_AGE_PLUGIN_YUBIKEY_BIN";

/// Prefix of every YubiKey identity stub.
pub const IDENTITY_PREFIX: &str = "AGE-PLUGIN-YUBIKEY-";

/// Recipient prefix used by `age-plugin-yubikey` 0.5.x and earlier.
pub const LEGACY_RECIPIENT_PREFIX: &str = "age1yubikey1";

/// The first plugin release that makes tag recipients and takes `--type`.
pub const TAG_RECIPIENTS_SINCE: (u32, u32, u32) = (0, 6, 0);

/// Highest usable retired PIV slot (the plugin numbers them 1–20).
pub const MAX_SLOT: u8 = 20;

/// Whether `public_key` has a format this plugin prints. A [`tag`] recipient
/// may be a Secure Enclave key too, so this does not prove a YubiKey.
pub fn is_recipient(public_key: &str) -> bool {
    public_key.starts_with(LEGACY_RECIPIENT_PREFIX) || tag::is_recipient(public_key)
}

/// When the YubiKey asks for its PIN. Fixed at generation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PinPolicy {
    /// Every decryption.
    Always,
    /// Once per session (until the key is unplugged). Called `once` by the plugin.
    #[value(name = "cached", alias = "once")]
    Once,
    /// Never.
    Never,
}

/// When the YubiKey requires a physical touch. Fixed at generation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum TouchPolicy {
    /// Every decryption.
    Always,
    /// Cached by the firmware for 15 seconds.
    Cached,
    /// Never.
    Never,
}

impl PinPolicy {
    /// The value the plugin accepts on `--pin-policy`.
    pub fn as_str(self) -> &'static str {
        match self {
            PinPolicy::Always => "always",
            PinPolicy::Once => "once",
            PinPolicy::Never => "never",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        match first_word_lowercase(value).as_str() {
            "always" => Some(PinPolicy::Always),
            "once" => Some(PinPolicy::Once),
            "never" => Some(PinPolicy::Never),
            _ => None,
        }
    }
}

impl TouchPolicy {
    /// The value the plugin accepts on `--touch-policy`.
    pub fn as_str(self) -> &'static str {
        match self {
            TouchPolicy::Always => "always",
            TouchPolicy::Cached => "cached",
            TouchPolicy::Never => "never",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        match first_word_lowercase(value).as_str() {
            "always" => Some(TouchPolicy::Always),
            "cached" => Some(TouchPolicy::Cached),
            "never" => Some(TouchPolicy::Never),
            _ => None,
        }
    }
}

/// One age identity found in a YubiKey slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotIdentity {
    /// YubiKey serial number.
    pub serial: u32,
    /// Retired slot, 1-indexed as the plugin shows it.
    pub slot: u8,
    /// Name given at generation time.
    pub name: String,
    /// Creation timestamp as printed by the plugin.
    pub created: String,
    /// PIN policy, if the plugin could read it.
    pub pin_policy: Option<PinPolicy>,
    /// Touch policy, if the plugin could read it.
    pub touch_policy: Option<TouchPolicy>,
    /// The recipient the plugin printed (`age1tagpq1…`, `age1tag1…` or
    /// `age1yubikey1…`).
    pub recipient: String,
    /// The `age1yubikey1…` recipient, for identities created by plugin ≤ 0.5.
    pub legacy_recipient: Option<String>,
    /// The `AGE-PLUGIN-YUBIKEY-1…` stub, when the output included one.
    pub identity: Option<String>,
}

impl SlotIdentity {
    /// The recipient sopsy should commit: the legacy `age1yubikey1…` form when
    /// available, so a key made by 0.5.x keeps the recipient it is registered
    /// under, else the printed one.
    pub fn preferred_recipient(&self) -> &str {
        self.legacy_recipient.as_deref().unwrap_or(&self.recipient)
    }

    /// Whether this identity was generated with exactly these policies.
    pub fn matches_policies(&self, pin: PinPolicy, touch: TouchPolicy) -> bool {
        self.pin_policy == Some(pin) && self.touch_policy == Some(touch)
    }

    /// Whether this key is what `key_type` asks for. Without `--pq` or
    /// `--no-pq`, any existing key is.
    pub fn matches_key_type(&self, key_type: KeyType) -> bool {
        match key_type {
            KeyType::PreferPostQuantum => true,
            KeyType::PostQuantum => tag::is_post_quantum(&self.recipient),
            KeyType::Classic => !tag::is_post_quantum(&self.recipient),
        }
    }

    /// Fail unless [`SlotIdentity::matches_key_type`].
    pub fn require_key_type(&self, key_type: KeyType) -> Result<()> {
        if self.matches_key_type(key_type) {
            return Ok(());
        }
        let (held, asked) = match key_type {
            KeyType::Classic => ("post-quantum", "--no-pq"),
            _ => ("classic", "--pq"),
        };
        Err(Error::Validation(format!(
            "YubiKey slot {} holds a {held} key, which is not what {asked} asks for; \
             pick another slot, or drop {asked}",
            self.slot
        )))
    }
}

/// Options for [`generate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerateOptions {
    /// Name stored in the slot's certificate (e.g. `sopsy-kig`).
    pub name: String,
    /// Which YubiKey to use when several are connected.
    pub serial: Option<u32>,
    /// Which retired slot (1–20) to use; the plugin picks a free one if `None`.
    pub slot: Option<u8>,
    /// PIN policy for the new key.
    pub pin_policy: PinPolicy,
    /// Touch policy for the new key.
    pub touch_policy: TouchPolicy,
    /// Post-quantum (`tagpq`, the default) or classic (`tag`). A plugin older
    /// than [`TAG_RECIPIENTS_SINCE`] makes classic keys only.
    pub key_type: KeyType,
}

impl GenerateOptions {
    /// Options with sopsy's `convenience` defaults: PIN once, touch cached.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            serial: None,
            slot: None,
            pin_policy: PinPolicy::Once,
            touch_policy: TouchPolicy::Cached,
            key_type: KeyType::default(),
        }
    }

    /// The `--type` argument for a plugin that knows it.
    fn type_arg(&self) -> &'static str {
        match self.key_type {
            KeyType::Classic => "--type=tag",
            KeyType::PreferPostQuantum | KeyType::PostQuantum => "--type=tagpq",
        }
    }

    fn to_args(&self) -> Result<Vec<String>> {
        let mut args = vec![
            "--generate".to_string(),
            format!("--name={}", self.name),
            format!("--pin-policy={}", self.pin_policy.as_str()),
            format!("--touch-policy={}", self.touch_policy.as_str()),
        ];
        if let Some(serial) = self.serial {
            args.push(format!("--serial={serial}"));
        }
        if let Some(slot) = self.slot {
            args.push(format!("--slot={}", validate_slot(slot)?));
        }
        Ok(args)
    }
}

/// Resolve the `age-plugin-yubikey` binary to invoke, honoring [`PLUGIN_BIN_ENV`].
fn plugin_bin() -> OsString {
    crate::hardware_guard::tool_binary(PLUGIN_BIN_ENV, PLUGIN_BIN)
}

/// Verify `age-plugin-yubikey` is available, returning a friendly error otherwise.
pub fn ensure_available() -> Result<()> {
    let bin = plugin_bin();
    if which::which(&bin).is_ok() {
        return Ok(());
    }
    Err(Error::ToolNotFound(format!(
        "{} (install it with `brew install age-plugin-yubikey`; on Linux also run `pcscd`)",
        bin.to_string_lossy()
    )))
}

/// The plugin sopsy runs (honoring [`PLUGIN_BIN_ENV`]), resolved on `PATH`;
/// `None` when it is not installed.
pub fn resolved_path() -> Option<std::path::PathBuf> {
    which::which(plugin_bin()).ok()
}

/// The installed plugin's version, from `age-plugin-yubikey --version`.
///
/// Needs no YubiKey. Fails with [`Error::ToolNotFound`] when the plugin is not
/// installed, and with [`Error::Validation`] when it prints no version.
pub fn version() -> Result<(u32, u32, u32)> {
    ensure_available()?;
    crate::tool_version::version_of(PLUGIN_BIN, &plugin_bin())
}

/// Whether the installed plugin makes tag recipients, post-quantum ones
/// included ([`TAG_RECIPIENTS_SINCE`]). It decides the type of a new key, so a
/// plugin that did not answer in time is asked once more.
pub fn makes_tag_recipients() -> Result<bool> {
    crate::tool_version::ask_again_for_key(PLUGIN_BIN, &plugin_bin(), "try again")?;
    Ok(version()? >= TAG_RECIPIENTS_SINCE)
}

/// The key type `args` name for the plugin: `--type tag`, `--type=tag`, or the
/// short `-t` (alone or ending a cluster of short flags). Empty when the flag
/// comes without a value, which the plugin rejects.
pub(crate) fn forwarded_key_type(args: &[String]) -> Option<&str> {
    args.iter().enumerate().find_map(|(at, arg)| {
        let attached = match arg.strip_prefix("--") {
            Some("type") => "",
            Some(long) => return long.strip_prefix("type="),
            None => arg.strip_prefix('-')?.split_once('t')?.1,
        };
        Some(match attached {
            "" => args.get(at + 1).map_or("", String::as_str),
            value => value,
        })
    })
}

/// Refuse a forwarded `--type` that contradicts `--pq` or `--no-pq`. Without
/// either flag, a forwarded type simply wins.
pub fn check_forwarded_key_type(key_type: KeyType, extra_args: &[String]) -> Result<()> {
    let contradicted = match (key_type, forwarded_key_type(extra_args)) {
        (KeyType::PostQuantum, Some("tag")) => "--pq",
        (KeyType::Classic, Some("tagpq")) => "--no-pq",
        _ => return Ok(()),
    };
    Err(Error::Validation(format!(
        "{contradicted} contradicts the `--type` passed to {PLUGIN_BIN} after `--`; drop one"
    )))
}

/// Whether a new key made with these arguments is post-quantum.
pub fn makes_post_quantum_key(key_type: KeyType, extra_args: &[String]) -> Result<bool> {
    match forwarded_key_type(extra_args) {
        Some(forwarded) => Ok(forwarded == "tagpq"),
        None => Ok(key_type != KeyType::Classic && makes_tag_recipients()?),
    }
}

/// Where the plugin sopsy runs is, for messages.
pub fn plugin_path() -> String {
    let bin = plugin_bin();
    which::which(&bin)
        .unwrap_or_else(|_| bin.into())
        .display()
        .to_string()
}

/// Environment variable naming a command whose stdout lists USB devices,
/// replacing the platform probe (`ioreg` on macOS, sysfs on Linux). For tests.
pub const USB_LIST_BIN_ENV: &str = "SOPSY_USB_LIST_BIN";

/// Whether the YubiKey store can be used: a YubiKey with PIV is plugged in and
/// `age-plugin-yubikey` is installed. One that may have PIV counts, so ask
/// [`doubt`] before calling the store available.
pub fn probe() -> Availability {
    match absence() {
        Some(absence) => Availability::Unavailable {
            reason: absence.to_string(),
        },
        None if which::which(plugin_bin()).is_ok() => Availability::Ready,
        None => Availability::MissingTool {
            install: "brew install age-plugin-yubikey".into(),
        },
    }
}

/// Why no YubiKey can be used right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Absence {
    /// None with a CCID interface is plugged in.
    NotPluggedIn,
    /// Those that are plugged in cannot hold an age key. Why, for the user.
    WithoutPiv(String),
}

impl std::fmt::Display for Absence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Absence::NotPluggedIn => "no YubiKey with PIV (CCID) is plugged in",
            Absence::WithoutPiv(why) => why,
        })
    }
}

/// `None` when a YubiKey that has PIV, or may have it, is plugged in.
pub fn absence() -> Option<Absence> {
    let mut reasons = Vec::new();
    for device in piv::connected() {
        match device.piv {
            // Two of one model give one reason.
            Piv::Missing(why) if !reasons.contains(&why) => reasons.push(why),
            Piv::Missing(_) => {}
            Piv::Present | Piv::Unknown(_) => return None,
        }
    }
    Some(if reasons.is_empty() {
        Absence::NotPluggedIn
    } else {
        Absence::WithoutPiv(reasons.join("; "))
    })
}

/// [`absence`] by the USB name alone, for a command that decrypts. `ykman`
/// selects another application on the YubiKey, which makes it forget the PIN
/// it was given, so asking would cost the user a PIN each time.
pub fn absence_by_name() -> Option<Absence> {
    (!piv::may_be_connected()).then_some(Absence::NotPluggedIn)
}

/// Why sopsy cannot tell whether a plugged-in YubiKey has PIV. `None` when one
/// surely has it, or none may.
pub fn doubt() -> Option<String> {
    let mut doubt = None;
    for device in piv::connected() {
        match device.piv {
            Piv::Present => return None,
            Piv::Unknown(why) => doubt = Some(why),
            Piv::Missing(_) => {}
        }
    }
    doubt.map(|why| {
        format!(
            "cannot tell whether this YubiKey has PIV, which sopsy needs: {why}. \
             A Bio FIDO Edition or a Security Key does not have it"
        )
    })
}

/// How many YubiKeys that have PIV, or may have it, are connected.
pub fn device_count() -> usize {
    piv::connected()
        .iter()
        .filter(|device| !matches!(device.piv, Piv::Missing(_)))
        .count()
}

/// Environment variable that overrides the `ykman` binary. For tests.
pub const YKMAN_BIN_ENV: &str = "SOPSY_YKMAN_BIN";

fn ykman_bin() -> OsString {
    crate::hardware_guard::tool_binary(YKMAN_BIN_ENV, "ykman")
}

/// Whether `ykman` (YubiKey Manager) is installed.
pub fn ykman_available() -> bool {
    which::which(ykman_bin()).is_ok()
}

/// What [`ykman_change`] can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    Pin,
    Puk,
}

fn ykman_change_args(serial: Option<u32>, credential: Credential) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(serial) = serial {
        args.extend(["--device".to_string(), serial.to_string()]);
    }
    args.extend(["piv", "access"].map(String::from));
    args.push(
        match credential {
            Credential::Pin => "change-pin",
            Credential::Puk => "change-puk",
        }
        .to_string(),
    );
    args
}

/// Change the PIN or PUK with `ykman`, which prompts on the terminal for the
/// current value and the new one.
pub fn ykman_change(serial: Option<u32>, credential: Credential) -> Result<()> {
    let status = Command::new(ykman_bin())
        .args(ykman_change_args(serial, credential))
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::ProcessFailed {
            tool: "ykman".to_string(),
            code: status.code().unwrap_or(-1),
            message: "see ykman's output above".to_string(),
        })
    }
}

/// Serials of the connected YubiKeys that can be learned without a PIN.
///
/// YubiKeys hide their serial from USB by default, so this asks `ykman list
/// --serials` when it is installed, and adds the serials of keys that already
/// hold an age identity, without those that have no PIV. It may return fewer
/// serials than [`device_count`].
pub fn known_serials() -> Vec<u32> {
    let mut command = Command::new(ykman_bin());
    command.args(["list", "--serials"]);
    let mut serials: Vec<u32> = capture(command)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect();
    serials.extend(list(true).unwrap_or_default().iter().map(|id| id.serial));
    serials.sort_unstable();
    serials.dedup();
    let without_piv: Vec<u32> = piv::connected()
        .into_iter()
        .filter(|device| matches!(device.piv, Piv::Missing(_)))
        .filter_map(|device| device.serial)
        .collect();
    serials.retain(|serial| !without_piv.contains(serial));
    serials
}

fn usb_listing() -> Option<String> {
    if let Some(bin) = std::env::var_os(USB_LIST_BIN_ENV) {
        return capture(Command::new(bin));
    }
    if cfg!(target_os = "macos") {
        let mut ioreg = Command::new("ioreg");
        ioreg.args(["-p", "IOUSB", "-w0"]);
        return capture(ioreg);
    }
    piv::sysfs_listing(std::path::Path::new("/sys/bus/usb/devices"))
}

fn capture(mut command: Command) -> Option<String> {
    let output = command.stderr(Stdio::null()).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Pick an existing identity to reuse instead of consuming a new slot: the
/// requested slot if there is one, else the first key whose PIN policy, touch
/// policy and key type match. Restricted to the requested serial when given.
pub fn find_reusable<'a>(
    identities: &'a [SlotIdentity],
    options: &GenerateOptions,
) -> Option<&'a SlotIdentity> {
    identities
        .iter()
        .filter(|id| options.serial.is_none_or(|s| s == id.serial))
        .find(|id| match options.slot {
            Some(slot) => id.slot == slot,
            None => {
                id.matches_policies(options.pin_policy, options.touch_policy)
                    && id.matches_key_type(options.key_type)
            }
        })
}

/// List the age identities on every connected YubiKey (`--list`).
///
/// With `all`, includes slots whose metadata could not be fully read
/// (`--list-all`). An empty vector means no YubiKey or no identities.
pub fn list(all: bool) -> Result<Vec<SlotIdentity>> {
    let flag = if all { "--list-all" } else { "--list" };
    let output = run(&[flag.to_string()])?;
    Ok(parse_blocks(&String::from_utf8_lossy(&output.stdout)))
}

/// Generate a new identity in a free (or the given) slot (`--generate`).
///
/// The plugin itself prompts for the PIN (and to change a default PIN/PUK on
/// first use) and asks for a touch, so stdin and stderr stay attached to the
/// user's terminal and only stdout (the identity file) is captured.
///
/// The key type is always passed to a plugin that takes one, so it never
/// depends on the plugin's default. A `--type` in `extra_args` replaces it.
pub fn generate(options: &GenerateOptions, extra_args: &[String]) -> Result<GeneratedIdentity> {
    let mut args = options.to_args()?;
    if forwarded_key_type(extra_args).is_none() && makes_tag_recipients()? {
        args.push(options.type_arg().to_string());
    }
    args.extend(extra_args.iter().cloned());
    let output = run_interactive(&args)?;
    single_identity(&String::from_utf8_lossy(&output.stdout))
}

/// Re-derive the identity stub for an existing key (`--identity`), without
/// consuming a new slot. Refuses a post-quantum key whose seed the plugin says
/// is gone: it can be encrypted to, but never decrypts.
pub fn identity_for(serial: u32, slot: u8) -> Result<GeneratedIdentity> {
    let args = vec![
        "--identity".to_string(),
        format!("--serial={serial}"),
        format!("--slot={}", validate_slot(slot)?),
    ];
    let output = run(&args)?;
    // `warn-hybrid-seed-missing` in the plugin, which still exits 0.
    if String::from_utf8_lossy(&output.stderr).contains("holds a hybrid identity") {
        return Err(Error::Validation(format!(
            "the post-quantum key in YubiKey slot {slot} has lost its ML-KEM seed, so it cannot \
             decrypt anything; pick another slot, or pass --always-new-slot for a new key"
        )));
    }
    single_identity(&String::from_utf8_lossy(&output.stdout))
}

/// Run the plugin with `args` in the C locale, mapping a non-zero exit to
/// [`Error::ProcessFailed`].
fn run(args: &[String]) -> Result<Output> {
    let output = plugin_command(args).output()?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: PLUGIN_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(output)
}

/// Like [`run`], but the plugin keeps the terminal for its PIN and touch
/// prompts. Its errors go straight to the user, so the error message points there.
fn run_interactive(args: &[String]) -> Result<Output> {
    let output = plugin_command(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .spawn()?
        .wait_with_output()?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: PLUGIN_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: "see the plugin's output above".to_string(),
        });
    }
    Ok(output)
}

/// Run the plugin with `args` on the user's terminal, for `sopsy yubikey`.
pub fn passthrough(args: &[String]) -> Result<()> {
    ensure_available()?;
    super::passthrough(PLUGIN_BIN, plugin_bin(), args)
}

fn plugin_command(args: &[String]) -> Command {
    let mut command = Command::new(plugin_bin());
    command.args(args).env("LC_ALL", "C").env("LANG", "C");
    command
}

fn validate_slot(slot: u8) -> Result<u8> {
    if (1..=MAX_SLOT).contains(&slot) {
        Ok(slot)
    } else {
        Err(Error::Validation(format!(
            "YubiKey slot must be between 1 and {MAX_SLOT} (got {slot})"
        )))
    }
}

/// Turn identity-file output into exactly one [`GeneratedIdentity`].
fn single_identity(stdout: &str) -> Result<GeneratedIdentity> {
    let block = parse_blocks(stdout).into_iter().next().ok_or_else(|| {
        Error::Validation("could not find a YubiKey identity in age-plugin-yubikey output".into())
    })?;
    let identity = block.identity.clone().ok_or_else(|| {
        Error::Validation(format!(
            "could not find an {IDENTITY_PREFIX} identity in age-plugin-yubikey output"
        ))
    })?;
    Ok(GeneratedIdentity {
        store: Store::YubiKey,
        public_key: block.preferred_recipient().to_string(),
        identity,
        policies: Policies {
            pin: block.pin_policy,
            touch: block.touch_policy,
        },
    })
}

/// Parse the plugin's slot blocks. Each block starts at a
/// `#       Serial: N, Slot: M` line and looks like:
///
/// ```text
/// #       Serial: 12345678, Slot: 1
/// #         Name: age identity 1a2b3c4d
/// #      Created: Sun, 28 Oct 2026 17:00:00 +0000
/// #   PIN policy: Once   (A PIN is required once per session, if set)
/// # Touch policy: Cached (A physical touch is required for decryption, ...)
/// #    Recipient: age1tagpq1…          (identity output)
/// # Legacy recipient: age1yubikey1…    (plugin ≤ 0.5 keys only)
/// AGE-PLUGIN-YUBIKEY-1…                (identity output)
/// age1tagpq1…                          (list output)
/// ```
///
/// Blocks without any recipient are dropped.
fn parse_blocks(stdout: &str) -> Vec<SlotIdentity> {
    let mut blocks = Vec::new();
    let mut current: Option<SlotIdentity> = None;

    for line in stdout.lines().map(str::trim) {
        if let Some((serial, slot)) = parse_serial_slot(line) {
            if let Some(done) = current.take() {
                blocks.push(done);
            }
            current = Some(SlotIdentity {
                serial,
                slot,
                name: String::new(),
                created: String::new(),
                pin_policy: None,
                touch_policy: None,
                recipient: String::new(),
                legacy_recipient: None,
                identity: None,
            });
            continue;
        }
        let Some(block) = current.as_mut() else {
            continue;
        };
        if let Some(value) = comment_value(line, "Name:") {
            block.name = value.to_string();
        } else if let Some(value) = comment_value(line, "Created:") {
            block.created = value.to_string();
        } else if let Some(value) = comment_value(line, "PIN policy:") {
            block.pin_policy = PinPolicy::parse(value);
        } else if let Some(value) = comment_value(line, "Touch policy:") {
            block.touch_policy = TouchPolicy::parse(value);
        } else if let Some(value) = comment_value(line, "Legacy recipient:") {
            block.legacy_recipient = Some(value.to_string());
        } else if let Some(value) = comment_value(line, "Recipient:") {
            block.recipient = value.to_string();
        } else if line.starts_with(IDENTITY_PREFIX) {
            block.identity = Some(line.to_string());
        } else if is_recipient(line) && block.recipient.is_empty() {
            block.recipient = line.to_string();
        }
    }
    if let Some(done) = current {
        blocks.push(done);
    }

    blocks
        .into_iter()
        .filter(|b| !b.recipient.is_empty() || b.legacy_recipient.is_some())
        .map(|mut b| {
            if b.recipient.is_empty() {
                b.recipient = b.legacy_recipient.clone().unwrap_or_default();
            }
            b
        })
        .collect()
}

/// Parse `#       Serial: 12345678, Slot: 1`.
fn parse_serial_slot(line: &str) -> Option<(u32, u8)> {
    let rest = comment_value(line, "Serial:")?;
    let (serial, slot) = rest.split_once(',')?;
    let slot = slot.trim().strip_prefix("Slot:")?.trim();
    Some((serial.trim().parse().ok()?, slot.parse().ok()?))
}

/// For a `# <label> <value>` comment line, return the trimmed value.
pub(super) fn comment_value<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    let body = line.strip_prefix('#')?.trim_start();
    body.strip_prefix(label).map(str::trim)
}

fn first_word_lowercase(value: &str) -> String {
    value
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvGuard;

    const IDENTITY_NEW: &str = "\
#       Serial: 12345678, Slot: 3
#         Name: sopsy-kig
#      Created: Wed, 28 Oct 2026 17:00:00 +0000
#   PIN policy: Once   (A PIN is required once per session, if set)
# Touch policy: Cached (A physical touch is required for decryption, and is cached for 15 seconds)
#    Recipient: age1tag1qnewrecipient
AGE-PLUGIN-YUBIKEY-1QNEWSTUB
";

    const IDENTITY_LEGACY: &str = "\
#       Serial: 12345678, Slot: 1
#         Name: age identity 1a2b3c4d
#      Created: Sun, 01 Jan 2023 00:00:00 +0000
#   PIN policy: Always (A PIN is required for every decryption, if set)
# Touch policy: Always (A physical touch is required for every decryption)
#    Recipient: age1tag1qtagform
# Legacy recipient: age1yubikey1qlegacyform
AGE-PLUGIN-YUBIKEY-1QLEGACYSTUB
";

    const LIST_TWO: &str = "\
#       Serial: 12345678, Slot: 1
#         Name: age identity 1a2b3c4d
#      Created: Sun, 01 Jan 2023 00:00:00 +0000
#   PIN policy: Always (A PIN is required for every decryption, if set)
# Touch policy: Always (A physical touch is required for every decryption)
# Legacy recipient: age1yubikey1qlegacyform
age1tag1qtagform

#       Serial: 87654321, Slot: 2
#         Name: sopsy-kig
#      Created: Wed, 28 Oct 2026 17:00:00 +0000
#   PIN policy: Unknown
# Touch policy: Never  (A physical touch is NOT required to decrypt)
age1tag1qsecond


";

    #[test]
    fn parses_new_identity_output() {
        let id = single_identity(IDENTITY_NEW).unwrap();
        assert_eq!(id.store, Store::YubiKey);
        assert_eq!(id.public_key, "age1tag1qnewrecipient");
        assert_eq!(id.identity, "AGE-PLUGIN-YUBIKEY-1QNEWSTUB");
    }

    #[test]
    fn prefers_legacy_recipient_when_present() {
        let id = single_identity(IDENTITY_LEGACY).unwrap();
        assert_eq!(id.public_key, "age1yubikey1qlegacyform");
        assert_eq!(id.identity, "AGE-PLUGIN-YUBIKEY-1QLEGACYSTUB");
    }

    #[test]
    fn parses_metadata_and_policies() {
        let block = &parse_blocks(IDENTITY_NEW)[0];
        assert_eq!(block.serial, 12345678);
        assert_eq!(block.slot, 3);
        assert_eq!(block.name, "sopsy-kig");
        assert_eq!(block.created, "Wed, 28 Oct 2026 17:00:00 +0000");
        assert!(block.matches_policies(PinPolicy::Once, TouchPolicy::Cached));
        assert!(!block.matches_policies(PinPolicy::Always, TouchPolicy::Cached));
    }

    #[test]
    fn parses_list_output_with_several_keys() {
        let blocks = parse_blocks(LIST_TWO);
        assert_eq!(blocks.len(), 2);

        assert_eq!(blocks[0].recipient, "age1tag1qtagform");
        assert_eq!(blocks[0].preferred_recipient(), "age1yubikey1qlegacyform");
        assert_eq!(blocks[0].identity, None);

        assert_eq!(blocks[1].serial, 87654321);
        assert_eq!(blocks[1].slot, 2);
        assert_eq!(blocks[1].pin_policy, None, "Unknown is not a policy");
        assert_eq!(blocks[1].touch_policy, Some(TouchPolicy::Never));
        assert_eq!(blocks[1].preferred_recipient(), "age1tag1qsecond");
    }

    #[test]
    fn empty_output_means_no_identities() {
        assert!(parse_blocks("").is_empty());
        assert!(parse_blocks("\n\n").is_empty());
    }

    #[test]
    fn blocks_without_a_recipient_are_dropped() {
        let out = "#       Serial: 1, Slot: 1\n#         Name: half\n";
        assert!(parse_blocks(out).is_empty());
    }

    #[test]
    fn legacy_only_block_uses_legacy_as_recipient() {
        let out = "#       Serial: 1, Slot: 4\n# Legacy recipient: age1yubikey1qonly\n";
        let blocks = parse_blocks(out);
        assert_eq!(blocks[0].recipient, "age1yubikey1qonly");
    }

    #[test]
    fn lines_before_the_first_block_are_ignored() {
        let out = format!("noise\nage1tag1qstray\n{IDENTITY_NEW}");
        let blocks = parse_blocks(&out);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].recipient, "age1tag1qnewrecipient");
    }

    #[test]
    fn missing_stub_is_an_error() {
        let out = "#       Serial: 1, Slot: 1\n#    Recipient: age1tag1qx\n";
        let err = single_identity(out).unwrap_err();
        assert!(matches!(err, Error::Validation(m) if m.contains(IDENTITY_PREFIX)));
    }

    #[test]
    fn no_block_is_an_error() {
        assert!(matches!(
            single_identity("garbage\n").unwrap_err(),
            Error::Validation(_)
        ));
    }

    #[test]
    fn malformed_serial_lines_are_not_blocks() {
        assert_eq!(parse_serial_slot("#       Serial: abc, Slot: 1"), None);
        assert_eq!(parse_serial_slot("#       Serial: 1"), None);
        assert_eq!(parse_serial_slot("#       Serial: 1, Port: 2"), None);
        assert_eq!(parse_serial_slot("Serial: 1, Slot: 2"), None);
    }

    #[test]
    fn generate_options_build_plugin_args() {
        let mut opts = GenerateOptions::new("sopsy-kig");
        assert_eq!(
            opts.to_args().unwrap(),
            [
                "--generate",
                "--name=sopsy-kig",
                "--pin-policy=once",
                "--touch-policy=cached"
            ]
        );

        opts.serial = Some(42);
        opts.slot = Some(20);
        opts.pin_policy = PinPolicy::Always;
        opts.touch_policy = TouchPolicy::Never;
        let args = opts.to_args().unwrap();
        assert!(args.contains(&"--serial=42".to_string()));
        assert!(args.contains(&"--slot=20".to_string()));
        assert!(args.contains(&"--pin-policy=always".to_string()));
        assert!(args.contains(&"--touch-policy=never".to_string()));
    }

    #[test]
    fn slots_outside_1_to_20_are_rejected() {
        let mut opts = GenerateOptions::new("x");
        for bad in [0, 21] {
            opts.slot = Some(bad);
            assert!(matches!(opts.to_args(), Err(Error::Validation(_))));
        }
        assert!(matches!(identity_for(1, 0), Err(Error::Validation(_))));
    }

    #[test]
    fn recipient_prefixes_are_recognised() {
        assert!(is_recipient("age1yubikey1qabc"));
        assert!(is_recipient("age1tag1qabc"));
        assert!(is_recipient("age1tagpq1qabc"));
        assert!(!is_recipient("age1se1qabc"));
        assert!(!is_recipient("age1qabc"));
    }

    #[test]
    fn ykman_changes_the_puk_or_pin_on_the_chosen_device() {
        assert_eq!(
            ykman_change_args(None, Credential::Puk),
            ["piv", "access", "change-puk"]
        );
        assert_eq!(
            ykman_change_args(Some(12345678), Credential::Pin),
            ["--device", "12345678", "piv", "access", "change-pin"]
        );
    }

    #[test]
    fn reuses_requested_slot_or_matching_policies() {
        let ids = parse_blocks(LIST_TWO);
        let mut opts = GenerateOptions::new("x");
        opts.pin_policy = PinPolicy::Always;
        opts.touch_policy = TouchPolicy::Always;
        assert_eq!(find_reusable(&ids, &opts).map(|i| i.slot), Some(1));

        opts.serial = Some(87654321);
        assert_eq!(
            find_reusable(&ids, &opts),
            None,
            "policies differ on that key"
        );

        opts.slot = Some(2);
        assert_eq!(find_reusable(&ids, &opts).map(|i| i.serial), Some(87654321));

        assert_eq!(find_reusable(&ids, &GenerateOptions::new("x")), None);
    }

    /// `--list` of 0.6.0 for a post-quantum key, a P-256 one, and one made by
    /// 0.5.x, in the plugin's own format:
    /// <https://github.com/str4d/age-plugin-yubikey/blob/v0.6.0/src/main.rs>.
    fn list_of_each_type() -> Vec<SlotIdentity> {
        let block = |slot: u8, recipients: &str| {
            format!(
                "#       Serial: 12345678, Slot: {slot}\n\
                 #         Name: sopsy-kig\n\
                 #      Created: Wed, 23 Dec 2026 09:00:00 +0000\n\
                 #   PIN policy: Once   (A PIN is required once per session, if set)\n\
                 # Touch policy: Cached (A physical touch is required for decryption, and is cached for 15 seconds)\n\
                 {recipients}\n\n"
            )
        };
        parse_blocks(&format!(
            "{}{}{}",
            block(1, "age1tagpq1qhybrid"),
            block(2, "age1tag1qclassic"),
            block(
                3,
                "# Legacy recipient: age1yubikey1qlegacy\nage1tag1qlegacy"
            ),
        ))
    }

    #[test]
    fn every_recipient_type_is_listed_and_committed_in_its_own_form() {
        let ids = list_of_each_type();
        let committed: Vec<_> = ids.iter().map(SlotIdentity::preferred_recipient).collect();
        assert_eq!(
            committed,
            [
                "age1tagpq1qhybrid",
                "age1tag1qclassic",
                "age1yubikey1qlegacy"
            ]
        );
    }

    #[test]
    fn identity_output_of_0_5_is_parsed() {
        // https://github.com/str4d/age-plugin-yubikey/blob/v0.5.1/i18n/en-US/age_plugin_yubikey.ftl
        let id = single_identity(
            "#       Serial: 12345678, Slot: 1\n#         Name: sopsy-kig\n\
             #      Created: Tue, 07 Apr 2026 09:00:00 +0000\n\
             #   PIN policy: Once   (A PIN is required once per session, if set)\n\
             # Touch policy: Always (A physical touch is required for every decryption)\n\
             #    Recipient: age1yubikey1qold\nAGE-PLUGIN-YUBIKEY-1QOLD\n",
        )
        .unwrap();
        assert_eq!(id.public_key, "age1yubikey1qold");
        assert_eq!(id.identity, "AGE-PLUGIN-YUBIKEY-1QOLD");
    }

    #[test]
    fn reuse_never_answers_a_key_type_with_the_other_one() {
        let ids = list_of_each_type();
        let mut opts = GenerateOptions::new("x");
        let mut reused = |key_type| {
            opts.key_type = key_type;
            find_reusable(&ids, &opts).map(|id| id.slot)
        };
        assert_eq!(reused(KeyType::PreferPostQuantum), Some(1));
        assert_eq!(reused(KeyType::PostQuantum), Some(1));
        assert_eq!(reused(KeyType::Classic), Some(2));

        for (slot, wrong, flag) in [
            (0, KeyType::Classic, "--no-pq"),
            (1, KeyType::PostQuantum, "--pq"),
            (2, KeyType::PostQuantum, "--pq"),
        ] {
            let err = ids[slot].require_key_type(wrong).unwrap_err();
            assert!(err.to_string().contains(flag), "{err}");
            assert!(ids[slot].require_key_type(KeyType::default()).is_ok());
        }
    }

    #[test]
    fn a_forwarded_key_type_is_recognised_in_every_spelling() {
        let owned = |args: &[&str]| args.iter().map(ToString::to_string).collect::<Vec<_>>();
        for given in [
            &["--force", "--type", "tag"][..],
            &["--type=tag"],
            &["-t", "tag"],
            &["-ttag"],
            &["-ft", "tag"],
        ] {
            assert_eq!(forwarded_key_type(&owned(given)), Some("tag"), "{given:?}");
        }
        assert_eq!(forwarded_key_type(&owned(&["--type"])), Some(""));
        for other in [&["--force", "--touch-policy=never", "-f", "tag"][..], &[]] {
            assert_eq!(forwarded_key_type(&owned(other)), None);
        }

        let check = |key_type, arg: &str| check_forwarded_key_type(key_type, &owned(&[arg]));
        assert!(check(KeyType::PostQuantum, "--type=tag").is_err());
        assert!(check(KeyType::Classic, "--type=tagpq").is_err());
        assert!(check(KeyType::PostQuantum, "--type=tagpq").is_ok());
        assert!(check(KeyType::PreferPostQuantum, "--type=tag").is_ok());
    }

    #[test]
    #[serial_test::serial]
    fn a_post_quantum_key_without_its_seed_is_refused() {
        // `warn-hybrid-seed-missing` in 0.6.0's age_plugin_yubikey.ftl.
        let _plugin = FakePlugin::running(
            "echo 'Warning: Slot 3 holds a hybrid identity, but its ML-KEM private key is' >&2\n\
             printf '%s\\n' '#       Serial: 1, Slot: 3' '#    Recipient: age1tagpq1qx' \
             'AGE-PLUGIN-YUBIKEY-1QX'",
        );
        let err = identity_for(1, 3).unwrap_err();
        assert!(
            err.to_string().contains("slot 3 has lost its ML-KEM seed"),
            "{err}"
        );
    }

    #[test]
    fn policy_names_match_plugin_flags() {
        assert_eq!(PinPolicy::Never.as_str(), "never");
        assert_eq!(TouchPolicy::Always.as_str(), "always");
        assert_eq!(
            PinPolicy::parse("Never  (A PIN is NOT required)"),
            Some(PinPolicy::Never)
        );
        assert_eq!(TouchPolicy::parse(""), None);
    }

    /// Points [`PLUGIN_BIN_ENV`] at a fake plugin until dropped.
    struct FakePlugin {
        _env: EnvGuard,
        _dir: tempfile::TempDir,
    }

    impl FakePlugin {
        fn running(body: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let script = crate::test_support::write_sh_script(dir.path(), PLUGIN_BIN, body);
            Self::at(script, dir)
        }

        fn missing() -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self::at(dir.path().join("no-plugin"), dir)
        }

        fn at(path: std::path::PathBuf, dir: tempfile::TempDir) -> Self {
            Self {
                _env: EnvGuard::new().set(PLUGIN_BIN_ENV, path),
                _dir: dir,
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn version_reads_what_the_plugin_prints() {
        for (printed, expected) in [
            ("age-plugin-yubikey 0.5.1", (0, 5, 1)),
            ("age-plugin-yubikey 0.6.0", (0, 6, 0)),
        ] {
            let _plugin =
                FakePlugin::running(&format!("[ \"$1\" = --version ] && echo '{printed}'"));
            assert_eq!(version().unwrap(), expected);
        }
    }

    #[test]
    #[serial_test::serial]
    fn version_fails_clearly_without_a_readable_one() {
        {
            let _plugin = FakePlugin::running("echo 'development build'");
            let err = version().unwrap_err();
            assert!(
                matches!(&err, Error::Validation(msg) if msg.contains("`development build`")),
                "{err}"
            );
        }
        {
            let _plugin = FakePlugin::running("echo broken >&2; exit 3");
            assert!(matches!(
                version(),
                Err(Error::ProcessFailed { code: 3, message, .. }) if message == "broken"
            ));
        }
        let _plugin = FakePlugin::missing();
        assert!(matches!(version(), Err(Error::ToolNotFound(_))));
    }

    #[test]
    #[serial_test::serial]
    fn probe_reports_a_missing_plugin_and_absent_keys() {
        let dir = tempfile::tempdir().unwrap();
        let usb = crate::test_support::write_sh_script(
            dir.path(),
            "usb",
            "echo '  +-o YubiKey OTP+FIDO+CCID'",
        );
        let env = EnvGuard::new()
            .set(USB_LIST_BIN_ENV, &usb)
            .set(PLUGIN_BIN_ENV, dir.path().join("no-plugin"))
            .set(YKMAN_BIN_ENV, dir.path().join("no-ykman"));
        let present = probe();
        let ykman = ykman_available();
        let serials = known_serials();
        let _env = env.set(USB_LIST_BIN_ENV, dir.path().join("no-usb"));
        let absent = probe();
        assert!(
            matches!(present, Availability::MissingTool { install } if install.contains("age-plugin-yubikey"))
        );
        assert!(!ykman);
        assert!(serials.is_empty());
        assert!(matches!(absent, Availability::Unavailable { .. }));
    }

    /// `ykman` would make the YubiKey forget its PIN.
    #[test]
    #[serial_test::serial]
    fn decrypting_goes_by_the_usb_name_without_asking_ykman() {
        let dir = tempfile::tempdir().unwrap();
        let asked = dir.path().join("asked");
        let script =
            |name: &str, body: &str| crate::test_support::write_sh_script(dir.path(), name, body);
        let usb = script("usb", "echo '  +-o YubiKey FIDO+CCID@01100000'");
        let ykman = script("ykman", &format!("touch '{}'", asked.display()));
        let env = EnvGuard::new()
            .set(USB_LIST_BIN_ENV, &usb)
            .set(YKMAN_BIN_ENV, &ykman);
        assert_eq!(absence_by_name(), None);
        assert!(!asked.exists());
        let _env = env.set(USB_LIST_BIN_ENV, dir.path().join("no-usb"));
        assert_eq!(absence_by_name(), Some(Absence::NotPluggedIn));
    }

    #[test]
    #[serial_test::serial]
    fn a_serial_without_piv_is_not_offered() {
        let dir = tempfile::tempdir().unwrap();
        let script =
            |name: &str, body: &str| crate::test_support::write_sh_script(dir.path(), name, body);
        let usb = script(
            "usb",
            "echo 'YubiKey FIDO+CCID@1'\necho 'YubiKey OTP+FIDO+CCID@2'",
        );
        let ykman = script(
            "ykman",
            "[ \"$*\" = 'list --serials' ] && printf '11111111\\n33333333\\n' && exit\n\
             echo 'YubiKey C Bio - FIDO Edition (5.8.0) [FIDO+CCID] Serial: 11111111'\n\
             echo 'YubiKey 5 NFC (5.7.4) [OTP+FIDO+CCID] Serial: 33333333'",
        );
        let _env = EnvGuard::new()
            .set(USB_LIST_BIN_ENV, &usb)
            .set(YKMAN_BIN_ENV, &ykman)
            .set(PLUGIN_BIN_ENV, dir.path().join("no-plugin"));
        assert_eq!(known_serials(), [33333333]);
        assert_eq!(device_count(), 1);
        assert_eq!(doubt(), None);
    }
}
