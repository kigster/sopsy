//! Helpers for generating **portable** age key pairs via external `age-keygen`.
//!
//! Unlike Secure Enclave identities (see [`crate::hardware::enclave`]), these are ordinary
//! age keys whose private half is a portable string. sopsy uses them for
//! the **break-glass** emergency recipient, which must be exportable so it can be
//! stored offline (e.g. in 1Password) rather than bound to a single device.
//!
//! Since age 1.4.0, `age-keygen` makes a post-quantum hybrid (ML-KEM-768 +
//! X25519) pair by default: an `age1pq1…` recipient and an
//! `AGE-SECRET-KEY-PQ-1…` secret. Only sops 3.12.0 and newer read those, so
//! [`generate_keypair_for`] makes a classic X25519 pair for an older sops, or
//! when asked to with sopsy's `--no-pq` ([`KeyType::Classic`]).
//!
//! The binary is resolved via the `SOPSY_AGE_KEYGEN_BIN` environment variable
//! (defaulting to `age-keygen`) so tests can inject a fake script that emits
//! canned `keygen` output.

use std::ffi::OsString;
use std::process::Command;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::secret_memory::{wipe, wipe_string};

/// The default name of the external binary this module drives.
pub const KEYGEN_BIN: &str = "age-keygen";

/// Environment variable that overrides the `age-keygen` binary path (for testing).
pub const KEYGEN_BIN_ENV: &str = "SOPSY_AGE_KEYGEN_BIN";

/// Resolve the `age-keygen` binary to invoke, honoring [`KEYGEN_BIN_ENV`].
fn keygen_bin() -> OsString {
    std::env::var_os(KEYGEN_BIN_ENV).unwrap_or_else(|| OsString::from(KEYGEN_BIN))
}

/// A freshly generated, portable age key pair. Its private half is wiped from
/// memory when it is dropped, and never printed by `{:?}`.
#[derive(Clone, PartialEq, Eq)]
pub struct AgeKeypair {
    /// The age recipient (public key), e.g. `age1...`.
    pub public_key: String,
    /// The full identity-file contents, including the `AGE-SECRET-KEY-…` line
    /// (this is what an operator stores to retain decryption ability).
    pub identity: String,
}

/// The `age-keygen` sopsy runs (honoring [`KEYGEN_BIN_ENV`]), resolved on
/// `PATH`; `None` when it is not installed.
pub fn resolved_path() -> Option<std::path::PathBuf> {
    which::which(keygen_bin()).ok()
}

/// The installed age version, from `age-keygen --version`.
pub fn version() -> Result<(u32, u32, u32)> {
    crate::tool_version::version_of("age", &keygen_bin())
}

/// Verify the `age-keygen` binary is available on `PATH` (or via
/// [`KEYGEN_BIN_ENV`]), returning a friendly error otherwise.
pub fn ensure_available() -> Result<()> {
    let bin = keygen_bin();
    if which::which(&bin).is_ok() {
        return Ok(());
    }
    Err(Error::ToolNotFound(format!(
        "{} (install it with `brew install age`)",
        bin.to_string_lossy()
    )))
}

/// The prefix of a post-quantum hybrid (ML-KEM-768 + X25519) age recipient.
pub const POST_QUANTUM_RECIPIENT_PREFIX: &str = "age1pq1";

/// The `age-keygen` flag (age 1.3.0+) that asks for a post-quantum pair.
const POST_QUANTUM_KEY_FLAG: &str = "-pq";

/// The `age-keygen` flag (age 1.3.0+) that asks for a classic X25519 pair.
const CLASSIC_KEY_FLAG: &str = "-pq=false";

/// Which kind of age key pair to generate: sopsy's `--pq` / `--no-pq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyType {
    /// Neither flag: post-quantum when sops reads it (3.12.0+) and age makes
    /// it (1.3.0+), classic X25519 otherwise.
    #[default]
    PreferPostQuantum,
    /// `--pq`: post-quantum, or an error naming what to upgrade.
    PostQuantum,
    /// `--no-pq`: classic X25519, which every sops reads.
    Classic,
}

/// It takes milliseconds, and `doctor` may have waited for `--version` already.
const CONVERSION_LIMIT: Duration = Duration::from_secs(3);

/// The public key of each of `secret_keys`, from `age-keygen -y`. `None` when
/// age is missing, too old for one of them (post-quantum keys need 1.3.0), slow,
/// or fails in any other way, or when an answer cannot be the public key.
///
/// The keys go to its standard input only. Why it failed is not passed on: its
/// message can quote a part of a key.
pub(crate) fn public_keys_of(secret_keys: &[String]) -> Option<Vec<String>> {
    let input = secret_keys.join("\n") + "\n";
    let mut command = Command::new(keygen_bin());
    command.arg("-y");
    let limit = crate::time_limit::unless_a_test_shortens(CONVERSION_LIMIT);
    let output = crate::time_limit::answer(&mut command, Some(&input), limit, None).ok()?;
    if !output.status.success() {
        return None;
    }
    let printed = String::from_utf8(output.stdout).ok()?;
    let public_keys: Vec<String> = printed.lines().map(|line| line.trim().into()).collect();
    let is_one_for_each = public_keys.len() == secret_keys.len()
        && public_keys
            .iter()
            .zip(secret_keys)
            .all(|(public, secret)| crate::keystore::may_be_a_pair(public, secret));
    is_one_for_each.then_some(public_keys)
}

/// Whether `recipient` is a post-quantum hybrid age recipient (`age1pq1…`).
pub fn is_post_quantum_recipient(recipient: &str) -> bool {
    recipient.trim().starts_with(POST_QUANTUM_RECIPIENT_PREFIX)
}

impl std::fmt::Debug for AgeKeypair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgeKeypair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl Drop for AgeKeypair {
    fn drop(&mut self) {
        wipe_string(&mut self.identity);
    }
}

impl AgeKeypair {
    /// The `AGE-SECRET-KEY-…` line alone. CI systems mask a secret of one line
    /// in their logs more reliably than one of several.
    pub fn secret_key(&self) -> &str {
        self.identity
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("AGE-SECRET-KEY"))
            .unwrap_or_else(|| self.identity.trim())
    }

    /// Whether this is a post-quantum hybrid pair.
    pub fn is_post_quantum(&self) -> bool {
        is_post_quantum_recipient(&self.public_key)
    }
}

/// Generate a portable age key pair by running `age-keygen` with its default
/// key type (post-quantum since age 1.4.0, classic X25519 before).
///
/// `age-keygen` writes the identity file (a header comment block plus the
/// `AGE-SECRET-KEY-…` line) to standard output and prints `Public key:
/// age1...` to standard error. Both are parsed.
pub fn generate_keypair() -> Result<AgeKeypair> {
    run_keygen(&[])
}

/// Generate a `key_type` pair the installed sops can use.
///
/// `sops_reads_post_quantum` is whether sops reads post-quantum keys
/// (3.12.0+, see `sops::reads_new_key`):
///
/// - [`KeyType::Classic`], or [`KeyType::PreferPostQuantum`] with an older
///   sops: a classic X25519 pair.
/// - [`KeyType::PreferPostQuantum`] with a current sops: a post-quantum pair,
///   or a classic one from an age older than 1.3.0, which has no `-pq`.
/// - [`KeyType::PostQuantum`]: a post-quantum pair, or an error naming the
///   tool to upgrade.
///
/// Every age `-pq` flag is tried first and dropped only when age rejects it,
/// so the key type never depends on which default the installed age has.
pub fn generate_keypair_for(
    key_type: KeyType,
    sops_reads_post_quantum: bool,
) -> Result<AgeKeypair> {
    match key_type {
        KeyType::PostQuantum if !sops_reads_post_quantum => Err(Error::Validation(format!(
            "--pq makes a post-quantum key, which needs sops {} or newer; upgrade it ({}), \
             or pass --no-pq for a classic key",
            crate::sops::display_version(crate::sops::POST_QUANTUM_SINCE),
            crate::sops::UPGRADE_HINT
        ))),
        KeyType::Classic => generate_classic(),
        KeyType::PreferPostQuantum if !sops_reads_post_quantum => generate_classic(),
        KeyType::PostQuantum => generate_post_quantum(true),
        KeyType::PreferPostQuantum => generate_post_quantum(false),
    }
}

/// A classic X25519 pair: `-pq=false`, or a plain run on an age older than
/// 1.3.0, whose only key type is classic. Any other failure is returned.
fn generate_classic() -> Result<AgeKeypair> {
    let pair = match run_keygen(&[CLASSIC_KEY_FLAG]) {
        Ok(pair) => pair,
        Err(err) if rejects_flag(&err) => generate_keypair()?,
        Err(err) => return Err(err),
    };
    if pair.is_post_quantum() {
        return Err(Error::Validation(format!(
            "age-keygen ignored `{CLASSIC_KEY_FLAG}` and made a post-quantum key; \
             upgrade sops ({}) to use it",
            crate::sops::UPGRADE_HINT
        )));
    }
    Ok(pair)
}

/// A post-quantum pair with `-pq`. An age older than 1.3.0 rejects the flag:
/// then a `required` key is an error, and otherwise its classic pair is used,
/// with a warning. Any other failure is returned.
fn generate_post_quantum(required: bool) -> Result<AgeKeypair> {
    match run_keygen(&[POST_QUANTUM_KEY_FLAG]) {
        Ok(pair) if pair.is_post_quantum() => return Ok(pair),
        Ok(_) => {}
        Err(err) if rejects_flag(&err) => {}
        Err(err) => return Err(err),
    }
    if required {
        return Err(Error::Validation(
            "--pq needs age 1.3.0 or newer, which makes post-quantum keys; \
             upgrade it (`brew upgrade age`), or pass --no-pq for a classic key"
                .into(),
        ));
    }
    crate::ui::stderr::warn(
        "age-keygen is older than 1.3.0 and makes no post-quantum keys, so this key is \
         classic X25519; `brew upgrade age` for post-quantum keys",
    );
    generate_classic()
}

/// Whether `age-keygen` failed because it does not know a flag: Go's flag
/// parser exits 2 with `flag provided but not defined`.
fn rejects_flag(err: &Error) -> bool {
    matches!(err, Error::ProcessFailed { message, .. }
        if message.contains("flag provided but not defined"))
}

/// Run `age-keygen` with `args` and parse the pair it prints.
fn run_keygen(args: &[&str]) -> Result<AgeKeypair> {
    let mut output = Command::new(keygen_bin()).args(args).output()?;
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: KEYGEN_BIN.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let pair = parse_keygen_output(&stdout, &stderr);
    if let std::borrow::Cow::Owned(mut copy) = stdout {
        wipe_string(&mut copy);
    }
    wipe(&mut output.stdout);
    pair
}

/// Parse the public key and identity-file contents from `age-keygen` output.
///
/// The public key is taken from the first line containing `public key:`
/// (case-insensitive) — covering both the `# public key:` comment written to the
/// identity file and the `Public key:` summary on stderr. The identity is the
/// full stdout, which must contain an `AGE-SECRET-KEY` line.
fn parse_keygen_output(stdout: &str, stderr: &str) -> Result<AgeKeypair> {
    let public_key = stdout
        .lines()
        .chain(stderr.lines())
        .find_map(extract_public_key)
        .ok_or_else(|| {
            Error::Validation("could not find a public key in age-keygen output".to_string())
        })?;

    if !stdout.contains("AGE-SECRET-KEY") {
        return Err(Error::Validation(
            "could not find an AGE-SECRET-KEY in age-keygen output".to_string(),
        ));
    }

    // Sized in advance, so that it does not grow and leave a copy behind.
    let contents = stdout.trim_end();
    let mut identity = String::with_capacity(contents.len() + 1);
    identity.push_str(contents);
    identity.push('\n');
    Ok(AgeKeypair {
        public_key,
        identity,
    })
}

/// Extract an `age1...` recipient from a line containing `public key:`.
fn extract_public_key(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find("public key:")?;
    let rest = line[idx + "public key:".len()..].trim();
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
    use crate::test_support::EnvGuard;

    #[test]
    fn parses_identity_file_and_public_key() {
        let stdout = "# created: 2026-06-27T00:00:00Z\n\
             # public key: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n\
             AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQ\n";
        let stderr = "Public key: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n";
        let pair = parse_keygen_output(stdout, stderr).unwrap();
        assert_eq!(
            pair.public_key,
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p" // pragma: allowlist secret
        );
        assert!(pair.identity.contains("AGE-SECRET-KEY-1"));
        assert!(pair.identity.ends_with('\n'));
    }

    #[test]
    fn a_pair_gives_its_secret_line_but_never_prints_it() {
        let stdout = "# public key: age1abc\nAGE-SECRET-KEY-1QXYZ\n";
        let pair = parse_keygen_output(stdout, "").unwrap();
        assert_eq!(pair.secret_key(), "AGE-SECRET-KEY-1QXYZ");
        let printed = format!("{pair:?}");
        assert!(printed.contains("age1abc"), "{printed}");
        assert!(!printed.contains("QXYZ"), "{printed}");
    }

    #[test]
    fn missing_public_key_is_an_error() {
        let err = parse_keygen_output("AGE-SECRET-KEY-1QXYZ\n", "").unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    #[test]
    fn missing_secret_key_is_an_error() {
        let err = parse_keygen_output("# public key: age1abc\n", "").unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    #[test]
    fn skips_public_key_lines_without_an_age_token() {
        assert!(extract_public_key("Public key: nope").is_none());
        assert_eq!(
            extract_public_key("# public key: age1real").as_deref(),
            Some("age1real")
        );
    }

    /// Write an executable fake `age-keygen` to `dir` and point the override at it.
    fn install_fake_keygen(dir: &std::path::Path, body: &str) -> EnvGuard {
        let script = crate::test_support::write_sh_script(dir, "fake-age-keygen", body);
        EnvGuard::new().set(KEYGEN_BIN_ENV, script)
    }

    #[test]
    #[serial_test::serial]
    fn ensure_available_errs_when_binary_missing() {
        let _env = EnvGuard::new().set(KEYGEN_BIN_ENV, "/nonexistent/age-keygen-xyz");
        assert!(matches!(ensure_available(), Err(Error::ToolNotFound(_))));
    }

    #[test]
    #[serial_test::serial]
    fn generate_keypair_parses_fake_success() {
        let dir = assert_fs::TempDir::new().unwrap();
        let _env = install_fake_keygen(
            dir.path(),
            "cat <<'EOF'\n\
             # created: 2026-06-27T00:00:00Z\n\
             # public key: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n\
             AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQ\n\
             EOF\n",
        );
        let pair = generate_keypair().unwrap();
        assert!(pair.public_key.starts_with("age1"));
        assert!(pair.identity.contains("AGE-SECRET-KEY-1"));
    }

    /// The `age-keygen` versions the fakes behave like.
    #[derive(Clone, Copy)]
    enum FakeAge {
        /// 1.4.0+: post-quantum by default; `-pq=false` makes a classic pair.
        PostQuantumDefault,
        /// 1.3.x: classic by default; `-pq` makes a post-quantum pair.
        ClassicDefault,
        /// Before 1.3.0: classic only, and any flag is an error.
        NoPqFlag,
        /// A broken age that answers `-pq=false` with a post-quantum pair.
        IgnoresClassicFlag,
        /// An age that fails on every run, for a reason other than a flag.
        Fails,
    }

    /// Install a fake `age-keygen` behaving like `age`, logging its
    /// arguments to `keygen.log`.
    fn install_age(dir: &std::path::Path, age: FakeAge) -> EnvGuard {
        const PQ: &str =
            "echo '# public key: age1pq1hybridqqqq'; echo 'AGE-SECRET-KEY-PQ-1HYBRID'; exit 0";
        const CLASSIC: &str =
            "echo '# public key: age1classicqqqq'; echo 'AGE-SECRET-KEY-1CLASSIC'; exit 0";
        const UNKNOWN: &str = "echo \"flag provided but not defined: $1\" >&2; exit 2";
        const BOOM: &str = "echo 'boom: cannot read /dev/urandom' >&2; exit 1";
        let (pq, classic, none) = match age {
            FakeAge::PostQuantumDefault => (PQ, CLASSIC, PQ),
            FakeAge::ClassicDefault => (PQ, CLASSIC, CLASSIC),
            FakeAge::NoPqFlag => (UNKNOWN, UNKNOWN, CLASSIC),
            FakeAge::IgnoresClassicFlag => (PQ, PQ, PQ),
            FakeAge::Fails => (BOOM, BOOM, BOOM),
        };
        install_fake_keygen(
            dir,
            &format!(
                "echo \"args:$*\" >> '{log}'\n\
                 case \"$1\" in\n\
                 -pq) {pq};;\n\
                 -pq=false) {classic};;\n\
                 *) {none};;\n\
                 esac\n",
                log = dir.join("keygen.log").display()
            ),
        )
    }

    fn keygen_calls(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("keygen.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Generate with `age`, returning the pair (or error) and the calls.
    fn generate_with(
        age: FakeAge,
        key_type: KeyType,
        sops_reads_post_quantum: bool,
    ) -> (Result<AgeKeypair>, Vec<String>) {
        let dir = assert_fs::TempDir::new().unwrap();
        let _env = install_age(dir.path(), age);
        let result = generate_keypair_for(key_type, sops_reads_post_quantum);
        let calls = keygen_calls(dir.path());
        (result, calls)
    }

    fn assert_post_quantum(result: &Result<AgeKeypair>) {
        let pair = result.as_ref().expect("a key pair");
        assert!(pair.is_post_quantum(), "{pair:?}");
        assert!(pair.identity.contains("AGE-SECRET-KEY-PQ-1HYBRID"));
    }

    fn assert_classic(result: &Result<AgeKeypair>) {
        let pair = result.as_ref().expect("a key pair");
        assert!(!pair.is_post_quantum(), "{pair:?}");
        assert!(pair.identity.contains("AGE-SECRET-KEY-1CLASSIC"));
    }

    #[test]
    #[serial_test::serial]
    fn a_failing_age_is_reported_not_downgraded() {
        for key_type in [
            KeyType::PreferPostQuantum,
            KeyType::PostQuantum,
            KeyType::Classic,
        ] {
            let (result, calls) = generate_with(FakeAge::Fails, key_type, true);
            let err = result.unwrap_err();
            assert!(err.to_string().contains("boom"), "{key_type:?}: {err}");
            assert_eq!(calls.len(), 1, "no retry after a real failure: {calls:?}");
        }
    }

    #[test]
    fn recognizes_post_quantum_recipients() {
        assert!(is_post_quantum_recipient("age1pq1abc"));
        assert!(is_post_quantum_recipient("  age1pq1abc\n"));
        assert!(!is_post_quantum_recipient("age1ql3z7hjy"));
        assert!(!is_post_quantum_recipient("age1se1qabc"));
        assert!(!is_post_quantum_recipient(""));
    }

    #[test]
    fn parses_a_post_quantum_identity() {
        let pair = parse_keygen_output(
            "# public key: age1pq1hybridqqqq\nAGE-SECRET-KEY-PQ-1HYBRID\n",
            "",
        )
        .unwrap();
        assert_eq!(pair.public_key, "age1pq1hybridqqqq");
        assert!(pair.is_post_quantum());
        assert!(pair.identity.contains("AGE-SECRET-KEY-PQ-1HYBRID"));
    }

    #[test]
    #[serial_test::serial]
    fn the_default_is_post_quantum_on_every_age_that_makes_it() {
        for age in [FakeAge::PostQuantumDefault, FakeAge::ClassicDefault] {
            let (result, calls) = generate_with(age, KeyType::PreferPostQuantum, true);
            assert_post_quantum(&result);
            assert_eq!(calls, ["args:-pq"]);
        }
    }

    #[test]
    #[serial_test::serial]
    fn the_default_is_classic_for_an_old_sops() {
        let (result, calls) = generate_with(
            FakeAge::PostQuantumDefault,
            KeyType::PreferPostQuantum,
            false,
        );
        assert_classic(&result);
        assert_eq!(calls, ["args:-pq=false"], "no post-quantum key is made");
    }

    #[test]
    #[serial_test::serial]
    fn the_default_is_classic_on_an_age_without_pq() {
        let (result, calls) = generate_with(FakeAge::NoPqFlag, KeyType::PreferPostQuantum, true);
        assert_classic(&result);
        assert_eq!(calls, ["args:-pq", "args:-pq=false", "args:"]);
    }

    #[test]
    #[serial_test::serial]
    fn no_pq_is_classic_on_every_age() {
        for age in [FakeAge::PostQuantumDefault, FakeAge::ClassicDefault] {
            let (result, calls) = generate_with(age, KeyType::Classic, true);
            assert_classic(&result);
            assert_eq!(calls, ["args:-pq=false"]);
        }
        let (result, calls) = generate_with(FakeAge::NoPqFlag, KeyType::Classic, true);
        assert_classic(&result);
        assert_eq!(calls, ["args:-pq=false", "args:"]);
    }

    #[test]
    #[serial_test::serial]
    fn pq_is_post_quantum_when_sops_and_age_allow_it() {
        let (result, calls) = generate_with(FakeAge::ClassicDefault, KeyType::PostQuantum, true);
        assert_post_quantum(&result);
        assert_eq!(calls, ["args:-pq"]);
    }

    #[test]
    #[serial_test::serial]
    fn pq_with_an_old_sops_fails_before_running_age() {
        let (result, calls) =
            generate_with(FakeAge::PostQuantumDefault, KeyType::PostQuantum, false);
        let err = result.unwrap_err();
        assert!(
            matches!(&err, Error::Validation(msg)
                if msg.contains("sops 3.12.0") && msg.contains("brew upgrade sops") && msg.contains("--no-pq")),
            "{err}"
        );
        assert!(calls.is_empty(), "{calls:?}");
    }

    #[test]
    #[serial_test::serial]
    fn pq_on_an_age_without_pq_names_the_age_upgrade() {
        let (result, _) = generate_with(FakeAge::NoPqFlag, KeyType::PostQuantum, true);
        let err = result.unwrap_err();
        assert!(
            matches!(&err, Error::Validation(msg) if msg.contains("brew upgrade age")),
            "{err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn an_age_that_ignores_the_classic_flag_is_an_error() {
        let (result, _) = generate_with(FakeAge::IgnoresClassicFlag, KeyType::Classic, true);
        let err = result.unwrap_err();
        assert!(
            matches!(&err, Error::Validation(msg) if msg.contains("ignored `-pq=false`")),
            "{err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn generate_keypair_maps_nonzero_exit_to_process_failed() {
        let dir = assert_fs::TempDir::new().unwrap();
        let _env = install_fake_keygen(dir.path(), "echo 'boom' >&2\nexit 1\n");
        assert!(matches!(
            generate_keypair(),
            Err(Error::ProcessFailed { .. })
        ));
    }
}
