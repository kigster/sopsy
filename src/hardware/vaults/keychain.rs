//! Software age keys kept in the OS keyring.
//!
//! - macOS: the login Keychain, through `security`. The secret is written with
//!   `security -i` reading commands from stdin, so it never appears in a
//!   process's argument list.
//! - Linux: the Secret Service (GNOME Keyring, KWallet), through `secret-tool`,
//!   which reads the secret from stdin.
//!
//! Items are filed under service [`SERVICE`] with the age public key as the
//! account, so a recipient maps to exactly one item. The key is encrypted at
//! rest and unlocked with the login session, which makes it weaker than a
//! hardware store: any process running as the user can read it.
//!
//! The binary is resolved via `SOPSY_KEYCHAIN_BIN` (default `security` on
//! macOS, `secret-tool` elsewhere) so tests can inject a fake.

use std::ffi::OsString;
use std::io::{ErrorKind, Write};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use super::index::IndexEntry;
use super::{NewKey, Placement, SecretVault};
use crate::error::{Error, Result};
use crate::hardware::Availability;
use crate::time_limit;

/// Environment variable that overrides the keyring binary.
pub const BIN_ENV: &str = "SOPSY_KEYCHAIN_BIN";

/// Keyring service name every sopsy item is filed under.
pub const SERVICE: &str = "sopsy";

#[cfg(target_os = "macos")]
const DEFAULT_BIN: &str = "security";
#[cfg(not(target_os = "macos"))]
const DEFAULT_BIN: &str = "secret-tool";

/// Human name of the keyring on this platform.
#[cfg(target_os = "macos")]
pub const DISPLAY_NAME: &str = "macOS Keychain";
/// Human name of the keyring on this platform.
#[cfg(not(target_os = "macos"))]
pub const DISPLAY_NAME: &str = "Secret Service keyring";

/// What makes the keyring usable where it is not.
#[cfg(target_os = "macos")]
const REMEDY: &str = "put macOS's `security` tool back on PATH";
/// What makes the keyring usable where it is not.
#[cfg(not(target_os = "macos"))]
const REMEDY: &str = "log in to a desktop session that runs a keyring (GNOME Keyring or KWallet)";

/// The OS keyring adapter.
pub(super) struct Keychain;

impl SecretVault for Keychain {
    fn display_name(&self) -> &'static str {
        DISPLAY_NAME
    }

    fn probe(&self) -> Availability {
        probe()
    }

    fn remedy(&self) -> Option<&'static str> {
        Some(REMEDY)
    }

    fn store(&self, key: &NewKey<'_>, _placement: &Placement) -> Result<Option<String>> {
        store(key.public_key, key.secret).map(|()| None)
    }

    fn print_command(&self, entry: &IndexEntry) -> Result<Command> {
        check_token(&entry.public_key)?;
        let mut command = Command::new(bin());
        command.args(read_args(MACOS, &entry.public_key));
        Ok(command)
    }

    fn can_be_read_by_sopsy(&self) -> bool {
        true
    }

    fn read(&self, entry: &IndexEntry) -> Result<Option<String>> {
        read(&entry.public_key)
    }
}

fn bin() -> OsString {
    crate::hardware_guard::tool_binary(BIN_ENV, DEFAULT_BIN)
}

/// Whether the keyring can be used on this machine.
fn probe() -> Availability {
    let overridden = std::env::var_os(BIN_ENV).is_some();
    let probed = probe_with(
        MACOS,
        which::which(bin()).is_ok(),
        overridden,
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some(),
    );
    if probed == Availability::Ready
        && !MACOS
        && !overridden
        && let Some(reason) = known_secret_service_problem()
    {
        return Availability::Unavailable { reason };
    }
    probed
}

/// How long the Secret Service may take to answer. D-Bus may have to start the
/// keyring first, which takes a moment.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);

/// [`secret_service_problem`], asked once per process: one command may probe
/// the stores several times.
fn known_secret_service_problem() -> Option<String> {
    static PROBLEM: OnceLock<Option<String>> = OnceLock::new();
    PROBLEM
        .get_or_init(|| secret_service_problem(ANSWER_LIMIT))
        .clone()
}

/// Why the Secret Service does not answer, or `None` when it does.
///
/// A server login has a D-Bus session too, but nothing on it that stores
/// secrets. A lookup of an item that cannot exist tells the two apart: it
/// fails silently when the service answers, and `secret-tool` prints why when
/// it does not. No answer within `limit` counts as none.
fn secret_service_problem(limit: Duration) -> Option<String> {
    let mut lookup = Command::new(bin());
    lookup.args(read_args(false, "probe"));
    let output = match time_limit::output(&mut lookup, limit) {
        Err(err) if err.kind() == ErrorKind::TimedOut => {
            return Some(format!(
                "the Secret Service does not answer (waited {} seconds)",
                limit.as_secs()
            ));
        }
        output => output.ok()?,
    };
    if output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("secret-tool: "))
        .map(|problem| format!("the Secret Service does not answer: {}", problem.trim()))
}

/// Whether this build targets macOS (the Keychain) rather than the Secret Service.
const MACOS: bool = cfg!(target_os = "macos");

/// [`probe`] for an explicit platform and environment, so both platforms' rules
/// are testable anywhere.
fn probe_with(macos: bool, has_bin: bool, overridden: bool, dbus: bool) -> Availability {
    // Checked before the tool: installing it does not help without a session.
    // An explicit override is trusted as-is (tests inject a fake keyring).
    if !macos && !overridden && !dbus {
        return Availability::Unavailable {
            reason: "no D-Bus session for the Secret Service".into(),
        };
    }
    if !has_bin {
        return if macos {
            Availability::Unavailable {
                reason: "`security` not found".into(),
            }
        } else {
            Availability::MissingTool {
                install: "sudo apt install libsecret-tools (or your distro's libsecret package)"
                    .into(),
            }
        };
    }
    Availability::Ready
}

/// Store `secret` for `public_key`, replacing any existing item.
fn store(public_key: &str, secret: &str) -> Result<()> {
    check_token(public_key)?;
    check_token(secret)?;
    let (args, stdin) = store_command(MACOS, public_key, secret);
    run(&args, Some(&stdin))?;
    // `security -i` exits 0 even when a command inside it fails, so confirm.
    match read(public_key)? {
        Some(stored) if stored == secret => Ok(()),
        _ => Err(Error::Validation(format!(
            "could not store the key in the {DISPLAY_NAME}"
        ))),
    }
}

/// Arguments and stdin that store `secret`: the secret only ever goes to stdin.
fn store_command(macos: bool, public_key: &str, secret: &str) -> (Vec<String>, String) {
    if macos {
        (
            vec!["-i".into()],
            format!(
                "add-generic-password -U -s {SERVICE} -a {public_key} -l sopsy-age-key -w {secret}\n"
            ),
        )
    } else {
        (
            vec![
                "store".into(),
                "--label=sopsy age key".into(),
                "service".into(),
                SERVICE.into(),
                "account".into(),
                public_key.into(),
            ],
            secret.to_string(),
        )
    }
}

/// Read the secret for `public_key`, or `None` when there is no such item.
fn read(public_key: &str) -> Result<Option<String>> {
    check_token(public_key)?;
    match run(&read_args(MACOS, public_key), None) {
        Ok(stdout) => {
            let secret = stdout.trim().to_string();
            Ok((!secret.is_empty()).then_some(secret))
        }
        Err(Error::ProcessFailed { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}

/// Arguments that print the secret stored for `public_key`.
fn read_args(macos: bool, public_key: &str) -> Vec<String> {
    if macos {
        [
            "find-generic-password",
            "-s",
            SERVICE,
            "-a",
            public_key,
            "-w",
        ]
        .map(String::from)
        .to_vec()
    } else {
        ["lookup", "service", SERVICE, "account", public_key]
            .map(String::from)
            .to_vec()
    }
}

/// Keys and public keys are base32/bech32 plus `-`; refuse anything else so
/// nothing can be smuggled into the `security -i` command line.
fn check_token(value: &str) -> Result<()> {
    if !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        Ok(())
    } else {
        Err(Error::Validation(
            "refusing to pass a malformed key to the keychain".into(),
        ))
    }
}

fn run(args: &[String], stdin: Option<&str>) -> Result<String> {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        // A tool that exits without reading its stdin closes the pipe; its
        // exit status, checked below, is the error worth reporting.
        if let Err(e) = pipe.write_all(input.as_bytes())
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(e.into());
        }
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: bin().to_string_lossy().into_owned(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_must_be_plain_key_characters() {
        assert!(check_token("AGE-SECRET-KEY-1ABC").is_ok());
        assert!(check_token("age1qxyz").is_ok());
        for bad in ["", "a b", "a\nb", "a;b", "a'b"] {
            assert!(check_token(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn probe_rules_for_both_platforms() {
        assert!(matches!(
            probe_with(true, false, false, false),
            Availability::Unavailable { .. }
        ));
        assert!(matches!(
            probe_with(false, false, false, true),
            Availability::MissingTool { .. }
        ));
        for has_bin in [true, false] {
            assert!(matches!(
                probe_with(false, has_bin, false, false),
                Availability::Unavailable { reason } if reason.contains("D-Bus")
            ));
        }
        assert_eq!(probe_with(false, true, true, false), Availability::Ready);
        assert_eq!(probe_with(false, true, false, true), Availability::Ready);
        assert_eq!(probe_with(true, true, false, false), Availability::Ready);
    }

    #[test]
    fn the_secret_goes_to_stdin_on_both_platforms() {
        let (args, stdin) = store_command(true, "age1qpub", "AGE-SECRET-KEY-1X");
        assert_eq!(args, ["-i"]);
        assert!(stdin.contains("add-generic-password -U -s sopsy -a age1qpub"));
        assert!(stdin.contains("-w AGE-SECRET-KEY-1X"));
        let (args, stdin) = store_command(false, "age1qpub", "AGE-SECRET-KEY-1X");
        assert!(!args.iter().any(|a| a.contains("SECRET")), "{args:?}");
        assert_eq!(stdin, "AGE-SECRET-KEY-1X");
        assert_eq!(
            read_args(true, "age1qpub")[..2],
            ["find-generic-password", "-s"]
        );
        assert_eq!(read_args(false, "age1qpub")[0], "lookup");
    }

    fn fake_keyring(body: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::test_support::write_sh_script(dir.path(), "keyring", body)
            .to_string_lossy()
            .into_owned();
        (dir, path)
    }

    fn with_bin<T>(bin: &str, f: impl FnOnce() -> T) -> T {
        let _env = crate::test_support::EnvGuard::new().set(BIN_ENV, bin);
        f()
    }

    #[test]
    #[serial_test::serial]
    fn a_secret_service_that_does_not_answer_is_told_from_a_missing_item() {
        let missing = "secret-tool: The name org.freedesktop.secrets was not provided";
        let (_dir, bin) = fake_keyring(&format!("echo '{missing}' >&2; exit 1"));
        let ask = || secret_service_problem(Duration::from_secs(30));
        let problem = with_bin(&bin, ask).unwrap();
        assert!(problem.contains("org.freedesktop.secrets"), "{problem}");

        // No such item, with or without a library's warning on stderr.
        for body in ["exit 1", "echo '(process:7): GLib-WARNING' >&2; exit 1"] {
            let (_dir, bin) = fake_keyring(body);
            assert_eq!(with_bin(&bin, ask), None);
        }
    }

    #[test]
    #[serial_test::serial]
    fn a_secret_service_that_hangs_is_given_up_on() {
        let (_dir, bin) = fake_keyring("exec sleep 60");
        let started = std::time::Instant::now();
        let problem = with_bin(&bin, || secret_service_problem(Duration::ZERO)).unwrap();
        assert!(problem.contains("does not answer (waited"), "{problem}");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[test]
    #[serial_test::serial]
    fn a_keyring_that_drops_the_item_is_reported() {
        // Accepts every command but stores nothing (like `security -i` on error).
        let (_dir, bin) = fake_keyring("cat >/dev/null; exit 0");
        let err = with_bin(&bin, || store("age1qpub", "AGE-SECRET-KEY-1X")).unwrap_err();
        assert!(err.to_string().contains("could not store the key"));
    }

    #[test]
    #[serial_test::serial]
    fn keyring_failures_surface() {
        // A failing store command is a process error; a failing lookup is "absent".
        let (_dir, bin) = fake_keyring("echo boom >&2; exit 4");
        let err = with_bin(&bin, || store("age1qpub", "AGE-SECRET-KEY-1X")).unwrap_err();
        assert!(matches!(err, Error::ProcessFailed { code: 4, .. }), "{err}");
        assert_eq!(with_bin(&bin, || read("age1qpub")).unwrap(), None);
        // A keyring binary that cannot be started is an error, not "absent".
        assert!(with_bin("/nonexistent/keyring", || read("age1qpub")).is_err());
    }
}
