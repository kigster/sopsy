//! Helpers for Secure Enclave-backed age identities via `age-plugin-se`.
//!
//! On a Mac with Apple Silicon or a T2 chip, `age-plugin-se` generates an age
//! identity whose private key is bound to the Secure Enclave and never leaves
//! the device. sopsy shells out to this binary.
//!
//! > [!IMPORTANT]
//! > Real identity generation requires Apple hardware with a Secure Enclave, so
//! > these paths cannot run in CI. Tests exercise them against a **faked**
//! > `age-plugin-se` binary; production use requires the real plugin on macOS.
//!
//! The binary is resolved via the `SOPSY_AGE_PLUGIN_SE_BIN` environment variable
//! (defaulting to `age-plugin-se`) so tests can inject a fake script that emits
//! canned `keygen` output.

use std::ffi::OsString;
use std::process::Command;
use std::time::Duration;

use super::{Availability, GeneratedIdentity, Store};
use crate::error::{Error, Result};
use crate::platform::Platform;

/// How long the plugin gets to tell the public keys of handles.
const PUBLIC_KEYS_LIMIT: Duration = Duration::from_secs(10);

/// The default name of the external binary this module drives.
pub const PLUGIN_BIN: &str = "age-plugin-se";

/// Environment variable that overrides the `age-plugin-se` binary path.
pub const PLUGIN_BIN_ENV: &str = "SOPSY_AGE_PLUGIN_SE_BIN";

/// Prefix of every Secure Enclave identity handle.
pub const IDENTITY_PREFIX: &str = "AGE-PLUGIN-SE-";

/// Prefix of a recipient that can only be a Secure Enclave key. One may also
/// be a [`super::tag`] recipient.
pub const RECIPIENT_PREFIX: &str = "age1se1";

/// Resolve the `age-plugin-se` binary to invoke, honoring [`PLUGIN_BIN_ENV`].
fn plugin_bin() -> OsString {
    crate::hardware_guard::tool_binary(PLUGIN_BIN_ENV, PLUGIN_BIN)
}

/// The public key of each of `handles`, from `age-plugin-se recipients`, which
/// reads them on stdin. It only loads each key and reads its public half, so
/// nothing is asked of the user:
/// <https://github.com/remko/age-plugin-se/blob/v0.3.0/Sources/Plugin.swift>.
/// `None` when it cannot tell all of them.
pub(crate) fn public_keys_of(handles: &[String]) -> Option<Vec<String>> {
    let input = handles.join("\n") + "\n";
    let limit = crate::time_limit::unless_a_test_shortens(PUBLIC_KEYS_LIMIT);
    let mut command = Command::new(plugin_bin());
    command.arg("recipients");
    let output = crate::time_limit::answer(&mut command, Some(&input), limit, None).ok()?;
    if !output.status.success() {
        return None;
    }
    let keys: Vec<String> = String::from_utf8(output.stdout)
        .ok()?
        .lines()
        .map(|line| line.trim().to_string())
        .collect();
    let are_keys = keys.iter().all(|key| key.starts_with(RECIPIENT_PREFIX));
    (keys.len() == handles.len() && are_keys).then_some(keys)
}

/// Run the plugin with `args` on the user's terminal, for `sopsy enclave`.
pub fn passthrough(args: &[String]) -> Result<()> {
    ensure_available()?;
    super::passthrough(PLUGIN_BIN, plugin_bin(), args)
}

/// Verify the `age-plugin-se` binary is available on `PATH` (or via
/// [`PLUGIN_BIN_ENV`]), returning a friendly error otherwise.
pub fn ensure_available() -> Result<()> {
    let bin = plugin_bin();
    if which::which(&bin).is_ok() {
        return Ok(());
    }
    Err(Error::ToolNotFound(format!(
        "{} ({})",
        bin.to_string_lossy(),
        install_hint(&Platform::current())
    )))
}

/// The plugin sopsy runs, resolved on `PATH`; `None` when not installed.
pub fn resolved_path() -> Option<std::path::PathBuf> {
    which::which(plugin_bin()).ok()
}

/// The installed plugin's version. Touches no key.
pub fn version() -> Result<crate::tools::Version> {
    ensure_available()?;
    crate::tool_version::version_of(PLUGIN_BIN, &plugin_bin())
}

/// Before a key whose type depends on the plugin's version is made: ask a plugin
/// that did not answer once more. Still no answer is an error.
pub(crate) fn ask_again_for_key() -> Result<()> {
    crate::tool_version::ask_again_for_key(
        PLUGIN_BIN,
        &plugin_bin(),
        "try again, or pass --no-pq for a classic key",
    )
    .map(drop)
}

/// How to install the plugin on `platform`.
fn install_hint(platform: &Platform) -> String {
    if homebrew_has_plugin(platform) {
        "install it with `brew install age-plugin-se`".into()
    } else {
        install_by_hand(platform)
    }
}

/// How to install the plugin on a Mac where Homebrew cannot: every release has
/// a zip that runs on Apple Silicon and Intel, but recent ones need macOS 26.
fn install_by_hand(platform: &Platform) -> String {
    let (release, page) = match platform.macos_major {
        Some(major) if major < CURRENT_RELEASE_MACOS_MINIMUM => (
            "0.1.4, the last release for this macOS",
            format!("{RELEASES_URL}/tag/v0.1.4"),
        ),
        _ => ("the latest release", format!("{RELEASES_URL}/latest")),
    };
    format!(
        "Homebrew cannot install age-plugin-se here, so install it by hand: take the macOS zip of \
         {release} ({page}), and follow the plugin's own steps for it ({INSTRUCTIONS_URL})"
    )
}

/// The plugin's own steps for a downloaded release. They include the one macOS
/// needs to run it, which differs by macOS and is theirs to explain.
const INSTRUCTIONS_URL: &str = "https://github.com/remko/age-plugin-se#pre-built-binary";

/// The plugin's releases.
const RELEASES_URL: &str = "https://github.com/remko/age-plugin-se/releases";

/// The oldest macOS the plugin's current releases run on (0.2.0 and newer).
const CURRENT_RELEASE_MACOS_MINIMUM: u32 = 26;

/// The oldest macOS any release of the plugin runs on (up to 0.1.4).
const ANY_RELEASE_MACOS_MINIMUM: u32 = 13;

/// The oldest macOS Homebrew's `age-plugin-se` formula installs on.
const HOMEBREW_MACOS_MINIMUM: u32 = 26;

/// Whether `brew install age-plugin-se` works on `platform`: Homebrew has
/// Linux builds, and Apple Silicon ones from macOS 26 on, but none for Intel
/// Macs. An unreadable macOS version counts as recent enough.
pub(crate) fn homebrew_has_plugin(platform: &Platform) -> bool {
    match (platform.os, platform.arch) {
        ("macos", "aarch64") => platform
            .macos_major
            .is_none_or(|major| major >= HOMEBREW_MACOS_MINIMUM),
        ("linux", "aarch64" | "x86_64") => true,
        _ => false,
    }
}

/// Whether the Secure Enclave store can be used on this machine.
///
/// Only a Mac has an Enclave: elsewhere the plugin just encrypts to other
/// people's Enclave keys. On a Mac a working `age-plugin-se` is taken as proof
/// of one, however it was installed. Without it, a Mac with an Enclave is
/// "hardware present, tool missing" (install, never downgrade): by Homebrew
/// where it can, by hand elsewhere. A Mac without one reports unavailable.
pub fn probe() -> Availability {
    let platform = Platform::current();
    let found = probe_on(
        &platform,
        which::which(plugin_bin()).is_ok(),
        std::env::var_os(PLUGIN_BIN_ENV).is_some(),
    );
    confirm(found, Presence::here)
}

/// What is known about a Secure Enclave on a machine. Every message about it
/// takes its words from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presence {
    /// Apple Silicon, or an Intel Mac with a T2 chip.
    Present,
    /// The same, in a virtual machine: whether it works shows only when the
    /// plugin makes a key.
    Virtual,
    /// An Intel Mac without a T2 chip.
    Absent,
    /// An Intel Mac that does not say whether it has one.
    Unknown,
    /// Only Macs have one.
    NotAMac,
}

impl Presence {
    /// On this machine.
    pub(crate) fn here() -> Self {
        Self::on(
            &Platform::current(),
            crate::platform::mac_has_secure_enclave,
            crate::platform::is_virtual_mac,
        )
    }

    /// On `platform`, asking `has_enclave` only where the platform does not
    /// answer: every Apple Silicon Mac has one.
    fn on(
        platform: &Platform,
        has_enclave: impl FnOnce() -> Option<bool>,
        is_virtual_mac: impl FnOnce() -> bool,
    ) -> Self {
        if platform.os != "macos" {
            return Self::NotAMac;
        }
        let has_enclave = if platform.arch == "aarch64" {
            Some(true)
        } else {
            has_enclave()
        };
        match has_enclave {
            Some(true) if is_virtual_mac() => Self::Virtual,
            Some(true) => Self::Present,
            Some(false) => Self::Absent,
            None => Self::Unknown,
        }
    }

    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::Present => "This Mac has a Secure Enclave",
            Self::Virtual => {
                "This Mac is a virtual machine, which may have no usable Secure Enclave"
            }
            Self::Absent => "no Secure Enclave on this Mac (no Apple T2 chip)",
            Self::Unknown => "a Secure Enclave needs Apple Silicon or an Apple T2 chip",
            Self::NotAMac => "no Secure Enclave on this platform",
        }
    }
}

/// `found`, unless it asks to install the plugin by hand on a Mac not known to
/// have an Enclave. On a virtual one that may be for nothing: say so.
fn confirm(found: Availability, presence: impl FnOnce() -> Presence) -> Availability {
    let Availability::NeedsManualInstall { how } = found else {
        return found;
    };
    match presence() {
        Presence::Present => Availability::NeedsManualInstall { how },
        Presence::Virtual => Availability::NeedsManualInstall {
            how: format!("{how}. {}", Presence::Virtual.text()),
        },
        none => Availability::Unavailable {
            reason: none.text().into(),
        },
    }
}

/// [`probe`] for an explicit platform and environment, so every platform's
/// rules are testable anywhere. It takes an Intel Mac to have an Enclave.
pub(crate) fn probe_on(platform: &Platform, has_plugin: bool, overridden: bool) -> Availability {
    // An explicit override is trusted as-is (tests inject a fake plugin).
    if has_plugin && (platform.os == "macos" || overridden) {
        return Availability::Ready;
    }
    if platform.os != "macos" {
        return Availability::Unavailable {
            reason: Presence::NotAMac.text().into(),
        };
    }
    if homebrew_has_plugin(platform) {
        return Availability::MissingTool {
            install: "brew install age-plugin-se".into(),
        };
    }
    if platform
        .macos_major
        .is_some_and(|major| major < ANY_RELEASE_MACOS_MINIMUM)
    {
        return Availability::Unavailable {
            reason: "age-plugin-se needs macOS 13 or newer".into(),
        };
    }
    Availability::NeedsManualInstall {
        how: install_by_hand(platform),
    }
}

/// Generate a new Secure Enclave-backed identity, returning its public key and
/// identity stanza.
///
/// Runs `age-plugin-se keygen` (adding `--access-control=<value>` when
/// `access_control` is `Some`). The identity is written to standard output,
/// which contains a `# public key: age1se1...` comment line and the
/// `AGE-PLUGIN-SE-...` identity line; the public key may also appear on stderr
/// as `Public key: age1se1...`. Both stdout and stderr are parsed.
pub fn generate_identity(access_control: Option<&str>) -> Result<GeneratedIdentity> {
    let args: Vec<String> = access_control
        .map(|value| vec![format!("--access-control={value}")])
        .unwrap_or_default();
    generate_identity_with_args(&args)
}

/// Generate a new Secure Enclave-backed identity, forwarding `extra_args`
/// verbatim to `age-plugin-se keygen`.
///
/// This is the escape hatch behind `sopsy recipient keygen -- <age flags>`: it
/// lets callers pass arbitrary plugin flags (e.g. `--access-control=...`) while
/// still parsing the public key and identity out of the output.
pub fn generate_identity_with_args(extra_args: &[String]) -> Result<GeneratedIdentity> {
    let mut command = Command::new(plugin_bin());
    command.arg("keygen");
    command.args(extra_args);

    let output = command.output()?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: PLUGIN_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: failure_message(&output),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_keygen_output(&stdout, &stderr)
}

/// Why the plugin failed. It prints its errors on stdout.
fn failure_message(output: &std::process::Output) -> String {
    let printed = |stream: &[u8]| String::from_utf8_lossy(stream).trim().to_string();
    match printed(&output.stderr) {
        message if message.is_empty() => printed(&output.stdout),
        message => message,
    }
}

/// Parse the public key and identity from `age-plugin-se keygen` output.
///
/// The public key is taken from the first line containing `public key:`
/// (case-insensitive) — covering both the `# public key:` comment in the
/// identity file and the `Public key:` summary printed to stderr. A
/// post-quantum key has two: `# public key:` with its classic name, and
/// `# public key (post-quantum):`, which wins, since encrypting to the classic
/// name leaves the ML-KEM half out. The identity is the first line beginning
/// with `AGE-PLUGIN-SE`.
fn parse_keygen_output(stdout: &str, stderr: &str) -> Result<GeneratedIdentity> {
    let named = |label: &str| {
        stdout
            .lines()
            .chain(stderr.lines())
            .find_map(|line| extract_public_key(line, label))
    };
    let public_key = named("public key (post-quantum):")
        .or_else(|| named("public key:"))
        .ok_or_else(|| {
            Error::Validation("could not find a public key in age-plugin-se output".to_string())
        })?;

    let identity = stdout
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("AGE-PLUGIN-SE"))
        .map(str::to_string)
        .ok_or_else(|| {
            Error::Validation(
                "could not find an AGE-PLUGIN-SE identity in age-plugin-se output".to_string(),
            )
        })?;

    Ok(GeneratedIdentity {
        store: Store::Enclave,
        public_key,
        identity,
        policies: Default::default(),
    })
}

/// Extract an `age1...` recipient from a line containing the lowercase `label`.
fn extract_public_key(line: &str, label: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find(label)?;
    let rest = line[idx + label.len()..].trim();
    let key = rest.split_whitespace().next()?;
    if key.starts_with("age1") {
        Some(key.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform(os: &'static str, arch: &'static str, macos_major: Option<u32>) -> Platform {
        Platform {
            os,
            arch,
            macos_major,
        }
    }

    #[test]
    fn the_plugin_is_no_enclave_off_macos() {
        for arch in ["x86_64", "aarch64"] {
            for has_plugin in [true, false] {
                assert!(
                    matches!(
                        probe_on(&platform("linux", arch, None), has_plugin, false),
                        Availability::Unavailable { reason } if reason.contains("this platform")
                    ),
                    "{arch}, plugin: {has_plugin}"
                );
            }
        }
    }

    #[test]
    fn an_overridden_plugin_is_trusted_only_when_it_exists() {
        let linux = platform("linux", "x86_64", None);
        assert_eq!(probe_on(&linux, true, true), Availability::Ready);
        assert!(matches!(
            probe_on(&linux, false, true),
            Availability::Unavailable { .. }
        ));
    }

    #[test]
    fn a_mac_with_the_plugin_is_ready_on_any_release() {
        for (arch, major) in [
            ("aarch64", Some(26)),
            ("aarch64", Some(15)),
            ("aarch64", None),
            ("x86_64", Some(15)),
        ] {
            assert_eq!(
                probe_on(&platform("macos", arch, major), true, false),
                Availability::Ready
            );
        }
    }

    #[test]
    fn a_mac_without_the_plugin_is_told_to_install_it_only_where_brew_can() {
        for major in [Some(26), Some(27), None] {
            assert!(matches!(
                probe_on(&platform("macos", "aarch64", major), false, false),
                Availability::MissingTool { .. }
            ));
        }
        for (arch, major, release) in [
            ("aarch64", Some(25), "releases/tag/v0.1.4"),
            ("aarch64", Some(13), "releases/tag/v0.1.4"),
            ("x86_64", Some(15), "releases/tag/v0.1.4"),
            ("x86_64", Some(26), "releases/latest"),
            ("x86_64", None, "releases/latest"),
        ] {
            assert!(
                matches!(
                    probe_on(&platform("macos", arch, major), false, false),
                    Availability::NeedsManualInstall { how } if how.contains(release)
                ),
                "{arch} {major:?}"
            );
        }
        // No release of the plugin runs there.
        assert!(matches!(
            probe_on(&platform("macos", "aarch64", Some(12)), false, false),
            Availability::Unavailable { reason } if reason.contains("macOS 13")
        ));
    }

    #[test]
    fn an_enclave_is_claimed_only_where_it_is_known() {
        let apple_silicon = platform("macos", "aarch64", Some(26));
        let intel = platform("macos", "x86_64", Some(15));
        let asked = || panic!("asked for the hardware of a known machine");
        let physical = || false;
        assert_eq!(
            Presence::on(&apple_silicon, asked, physical),
            Presence::Present
        );
        assert_eq!(
            Presence::on(&apple_silicon, asked, || true),
            Presence::Virtual
        );
        for (has_enclave, presence) in [
            (Some(true), Presence::Present),
            (Some(false), Presence::Absent),
            (None, Presence::Unknown),
        ] {
            assert_eq!(Presence::on(&intel, || has_enclave, physical), presence);
        }
        for arch in ["x86_64", "aarch64"] {
            let linux = platform("linux", arch, None);
            assert_eq!(Presence::on(&linux, asked, || true), Presence::NotAMac);
        }
        // Where the Mac does not say, neither does sopsy.
        assert!(!Presence::Unknown.text().contains("this Mac"));
        assert!(Presence::Unknown.text().contains("T2"));
    }

    #[test]
    fn the_plugin_is_asked_for_only_where_there_is_an_enclave() {
        let needed = probe_on(&platform("macos", "x86_64", Some(15)), false, false);
        let confirmed = |presence| confirm(needed.clone(), || presence);
        assert_eq!(confirmed(Presence::Present), needed);
        assert!(matches!(
            confirmed(Presence::Virtual),
            Availability::NeedsManualInstall { how }
                if how.contains("v0.1.4") && how.contains("may have no usable")
        ));
        for presence in [Presence::Absent, Presence::Unknown] {
            assert_eq!(
                confirmed(presence),
                Availability::Unavailable {
                    reason: presence.text().into()
                }
            );
        }
        let asked = || panic!("asked where it changes nothing");
        assert_eq!(confirm(Availability::Ready, asked), Availability::Ready);
    }

    #[test]
    fn the_install_hint_names_brew_only_where_it_works() {
        for (os, arch, major) in [("macos", "aarch64", Some(26)), ("linux", "x86_64", None)] {
            assert!(install_hint(&platform(os, arch, major)).contains("brew install"));
        }
        for (arch, major) in [("aarch64", 15), ("x86_64", 26)] {
            let hint = install_hint(&platform("macos", arch, Some(major)));
            assert!(!hint.contains("brew install"), "{hint}");
            assert!(hint.contains(RELEASES_URL), "{hint}");
        }
    }

    #[test]
    fn enclave_identity_is_constructible() {
        let id = GeneratedIdentity {
            store: Store::Enclave,
            public_key: "age1se1qexample".into(),
            identity: "AGE-PLUGIN-SE-1...".into(),
            policies: Default::default(),
        };
        assert!(id.public_key.starts_with("age1se1"));
    }

    #[test]
    fn parses_identity_file_style_stdout() {
        let stdout = "# created: 2026-06-27T00:00:00Z\n\
             # access control: any biometry or passcode\n\
             # public key: age1se1qg8vwwqhztnh3vpt2nf2xwn7famktxlmp0nmkflt\n\
             AGE-PLUGIN-SE-1QABCDEF\n";
        let id = parse_keygen_output(stdout, "").unwrap();
        assert_eq!(
            id.public_key,
            "age1se1qg8vwwqhztnh3vpt2nf2xwn7famktxlmp0nmkflt"
        );
        assert_eq!(id.identity, "AGE-PLUGIN-SE-1QABCDEF");
    }

    #[test]
    fn parses_public_key_from_stderr() {
        let stdout = "AGE-PLUGIN-SE-1QXYZ\n";
        let stderr = "Public key: age1se1qg8vwwqhztnh3\n";
        let id = parse_keygen_output(stdout, stderr).unwrap();
        assert_eq!(id.public_key, "age1se1qg8vwwqhztnh3");
        assert_eq!(id.identity, "AGE-PLUGIN-SE-1QXYZ");
    }

    /// What `keygen --pq` of 0.3.0 prints:
    /// <https://github.com/remko/age-plugin-se/blob/v0.3.0/Sources/Plugin.swift>.
    #[test]
    fn a_post_quantum_key_is_registered_under_its_post_quantum_name() {
        let stdout = "# created: 2026-12-23T09:00:00Z\n\
             # access control: any biometry or passcode\n\
             # public key: age1se1qclassic\n\
             # public key (post-quantum): age1tagpq1qhybrid\n\
             AGE-PLUGIN-SE-1QABC\n\n";
        let id = parse_keygen_output(stdout, "").unwrap();
        assert_eq!(id.public_key, "age1tagpq1qhybrid");
    }

    #[test]
    fn missing_identity_is_an_error() {
        let err = parse_keygen_output("# public key: age1se1abc\n", "").unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    #[test]
    fn missing_public_key_is_an_error() {
        let err = parse_keygen_output("AGE-PLUGIN-SE-1QXYZ\n", "").unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    #[test]
    fn skips_public_key_lines_without_an_age_token() {
        // A `public key:` line whose token is not an `age1...` recipient must be
        // ignored (the non-`age1` branch of `extract_public_key`), so parsing
        // falls through to the next, valid line.
        let stdout = "# public key: not-an-age-key\n\
             # public key: age1se1qrealkey\n\
             AGE-PLUGIN-SE-1QABC\n";
        let id = parse_keygen_output(stdout, "").unwrap();
        assert_eq!(id.public_key, "age1se1qrealkey");

        // And a lone non-age token yields the "no public key" validation error.
        assert!(extract_public_key("Public key: nope", "public key:").is_none());
    }
}
