//! Local age identity store that `sops` reads from.
//!
//! `sops` decrypts (and `updatekeys` re-wraps) a file by finding a matching
//! *identity*. For a Secure Enclave recipient (`age1se1…`) that identity is the
//! `AGE-PLUGIN-SE-1…` handle emitted by `age-plugin-se keygen`. The handle is
//! **not** secret key material — the private key never leaves the Secure Enclave
//! and every use requires Touch ID — so it is safe to keep on disk. But `sops`
//! has to be told where it is, or decryption fails with "identity did not match
//! any of the recipients".
//!
//! This module owns three responsibilities:
//!
//! 1. [`store_identity`] appends a freshly generated identity to the per-user
//!    `keys.txt` that `sops` auto-discovers, and [`restore`] brings back one of
//!    the [`backups`] made before each change.
//! 2. [`configure_sops_env`] points `sops` at that file via
//!    `SOPS_AGE_KEY_FILE`, so discovery is deterministic across `sops`/`age`
//!    versions and platforms. `SOPSY_KEYS_FILE` wins over an inherited
//!    `SOPS_AGE_KEY_FILE`. Keys in a vault ([`crate::hardware::vaults`])
//!    reach `sops` through `SOPS_AGE_KEY` or `SOPS_AGE_KEY_CMD`. A user-supplied
//!    `SOPS_AGE_KEY` turns all of this off.
//! 3. [`health`] and [`plaintext_keys`] tell `sopsy doctor` what is wrong with
//!    the file.
//!
//! No secret key is ever written here: [`store_identity`] refuses one. A keys
//! file from sopsy 2.3.0 or older may still hold a member's secret from the
//! removed `file` store. `sops` keeps decrypting with it, and
//! [`plaintext_keys`] finds it so the member can be told.
//!
//! Break-glass *portable* keys (`AGE-SECRET-KEY-PQ-1…`, or `AGE-SECRET-KEY-1…`
//! for a classic key) are real secret material
//! and are deliberately **not** stored here — they live offline only.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Once;

use crate::error::{Error, Result};
use crate::hardware::vaults;
use crate::key_command::{self, KEY_COMMAND_ENV};

mod backups;
mod bech32;
mod bound;
mod change;
mod contents;
mod files;
mod health;
mod identity;
mod public_key;
mod restore;

pub use backups::{Backup, Saved};
pub(crate) use bound::{LocalKeys, local_keys};
pub use contents::Entry;
pub use health::{Health, health};
pub use identity::Flaw;
pub(crate) use public_key::canonical_public_key;
pub use restore::{Malformed, Mode as RestoreMode, Plan as RestorePlan};

/// For the vault index, which deserves the same care as the keys file.
pub(crate) use files::{Replacement, read as read_regular_file, target as link_target};

use backups::Backups;
use identity::holds_secret_key;

/// Environment variable `sops` reads to locate an age identity file.
pub const SOPS_AGE_KEY_FILE_ENV: &str = "SOPS_AGE_KEY_FILE";
/// Environment variable `sops` reads for a literal age identity.
pub const SOPS_AGE_KEY_ENV: &str = "SOPS_AGE_KEY";
/// sopsy-specific override for the keystore path. Takes precedence over
/// `SOPS_AGE_KEY_FILE` and the platform default; used by tests to keep identities out of the real per-user
/// keys file, and available to anyone who wants sopsy to manage a separate file.
pub const KEYS_FILE_ENV: &str = "SOPSY_KEYS_FILE";

/// The user's home directory, if discoverable.
pub(crate) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

/// Resolve the age identity file `sops` uses, mirroring its own lookup.
///
/// Honors the sopsy-specific [`KEYS_FILE_ENV`] override first, then
/// `SOPS_AGE_KEY_FILE`. Otherwise it returns the per-user default that `sops`
/// derives from Go's `os.UserConfigDir`:
/// `~/Library/Application Support/sops/age/keys.txt` on macOS, and
/// `${XDG_CONFIG_HOME:-~/.config}/sops/age/keys.txt` elsewhere.
pub fn keys_file() -> PathBuf {
    let path = resolve_keys_file();
    crate::real_home_guard::assert_test_path(&path);
    path
}

/// Whether the user names the keys file to use with [`KEYS_FILE_ENV`]. Then only
/// that file counts, and what is listed beside it.
pub(crate) fn is_keys_file_named() -> bool {
    std::env::var_os(KEYS_FILE_ENV).is_some()
}

fn resolve_keys_file() -> PathBuf {
    if let Some(explicit) = std::env::var_os(KEYS_FILE_ENV) {
        return PathBuf::from(explicit);
    }
    if let Some(explicit) = std::env::var_os(SOPS_AGE_KEY_FILE_ENV) {
        return PathBuf::from(explicit);
    }
    default_keys_file()
}

/// The [`keys_file`] in use, then the other ones that may hold keys of this
/// machine: those an environment variable hides now.
fn every_keys_file() -> Vec<PathBuf> {
    let mut all = vec![keys_file()];
    let inherited = std::env::var_os(SOPS_AGE_KEY_FILE_ENV).map(PathBuf::from);
    for path in inherited.into_iter().chain([default_keys_file()]) {
        crate::real_home_guard::assert_test_path(&path);
        if !all.contains(&path) {
            all.push(path);
        }
    }
    all
}

fn default_keys_file() -> PathBuf {
    let home = home_dir().unwrap_or_else(|| PathBuf::from("."));

    #[cfg(target_os = "macos")]
    let base = home.join("Library").join("Application Support");
    #[cfg(not(target_os = "macos"))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| home.join(".config"));

    base.join("sops").join("age").join("keys.txt")
}

/// A private key found in plaintext in the [`keys_file`]. It says where the key
/// is and never what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaintextKey {
    /// Its line number, from 1.
    pub line: usize,
    /// The public key noted in a comment above it, if any.
    pub public_key: Option<String>,
}

/// The plaintext private keys in the [`keys_file`]; none without such a file.
pub fn plaintext_keys() -> Result<Vec<PlaintextKey>> {
    let contents = files::read(&keys_file())?.unwrap_or_default();
    Ok(plaintext_keys_in(&String::from_utf8_lossy(&contents)))
}

fn plaintext_keys_in(contents: &str) -> Vec<PlaintextKey> {
    let mut found = Vec::new();
    let mut public_key = None;
    for (index, line) in contents.lines().enumerate() {
        let line = line.trim();
        if holds_secret_key(line) {
            found.push(PlaintextKey {
                line: index + 1,
                public_key: public_key.take(),
            });
        } else if contents::is_disabled_entry(line) {
            public_key = None;
        } else if line.starts_with('#') {
            if let Some(noted) = line.split_whitespace().find(|w| w.starts_with("age1")) {
                public_key = Some(noted.to_string());
            }
        } else if !line.is_empty() {
            public_key = None;
        }
    }
    found
}

/// Append `identity`, a plugin's handle for a key it holds, to the
/// [`keys_file`], creating it (and parents) if needed.
///
/// Idempotent: if the exact identity line is already present, the file is left
/// unchanged. `label` and `public_key` are written as comments for humans. The
/// file gets mode `0600` and its directory `0700`. The old file is backed up
/// first; without a backup nothing changes. Returns the path written so callers
/// can show it.
///
/// Fails, writing nothing, for anything but a valid handle: a secret key must
/// never reach the disk, and one malformed line would make `sops` reject every
/// identity in the file.
pub fn store_identity(label: &str, public_key: &str, identity: &str) -> Result<PathBuf> {
    let entry = new_entry(label, public_key, identity.trim())?;
    let path = keys_file();
    prepare_directory_of(&path)?;
    let saved = change::change(&path, &Backups::of_user, &|contents| {
        refuse_encrypted(&path, contents)?;
        let is_stored = contents::identities(contents)
            .iter()
            .any(|stored| stored.entry.flaw.is_none() && stored.text() == identity.trim());
        Ok((!is_stored).then(|| contents::append(contents, &entry)))
    })?;
    if let Some(saved) = saved {
        warn_about_left_out_keys(&path, &saved);
    }
    Ok(path)
}

/// Fail when [`store_identity`] could not add to the [`keys_file`]: it is
/// encrypted, too large or not a regular file, or sopsy cannot write there or
/// use its backups directory.
///
/// For use before a key is made, which would otherwise exist with nowhere to
/// save its handle. Takes the steps of a change and stops before the change.
/// The directory is made usable but, unless it is new, no more private: only a
/// save does that. [`check_label`] checks the name.
pub fn ensure_can_store() -> Result<()> {
    let path = keys_file();
    make_directory_usable(&path)?;
    change::change(&path, &Backups::of_user, &|contents| {
        refuse_encrypted(&path, contents).map(|()| None)
    })?;
    files::check_writable(&path)
        .map_err(|err| Error::Validation(format!("cannot write {}: {err}", path.display())))
}

/// Fail when `label` cannot stand in the comment above a key: a line break
/// would start a line of its own, and a secret key must never reach the disk.
/// For use before a key is made; saving one checks again.
pub fn check_label(label: &str) -> Result<()> {
    if label.contains(['\n', '\r']) {
        return Err(Error::Validation(format!(
            "the name `{}` is malformed: it has a line break",
            label.escape_debug()
        )));
    }
    if holds_secret_key(label) {
        // Not shown, since it may be real.
        return Err(Error::Validation(
            "refusing to write a private key to the disk: the name given for this key looks like one"
                .into(),
        ));
    }
    Ok(())
}

fn refuse_encrypted(path: &Path, contents: &[u8]) -> Result<()> {
    if !contents::is_encrypted(contents) {
        return Ok(());
    }
    Err(Error::Validation(format!(
        "{} is encrypted with a passphrase, so sopsy cannot add a key to it: decrypt it first, or \
         set {KEYS_FILE_ENV} to another file",
        path.display()
    )))
}

/// The lines [`store_identity`] adds, once they are known to be good.
fn new_entry(label: &str, public_key: &str, identity: &str) -> Result<String> {
    check_label(label)?;
    let entry = contents::entry_text(label, public_key, identity);
    if !identity::is_handle(identity) || holds_secret_key(&entry) {
        return Err(Error::Validation(
            "refusing to write a private key to the keys file: only the handle of a key that \
             hardware holds may go there"
                .into(),
        ));
    }
    match contents::identities(entry.as_bytes()).as_slice() {
        [only] if only.entry.flaw.is_none() && only.text() == identity => Ok(entry),
        _ => Err(Error::Validation(format!(
            "refusing to save the key `{}`: its identity is malformed, and sops would then \
             reject every key in the keys file",
            label.escape_debug()
        ))),
    }
}

/// Say on stderr that a backup lacks the plaintext private keys of the file.
fn warn_about_left_out_keys(path: &Path, saved: &Saved) {
    if saved.left_out.is_empty() {
        return;
    }
    crate::ui::stderr::warn(format!(
        "the backup {} lacks the plaintext private key in {} ({}): backups are not encrypted, so \
         sopsy never copies one there",
        saved.path.display(),
        path.display(),
        line_numbers(&saved.left_out)
    ));
}

/// `line 3`, or `lines 3, 7`.
pub(crate) fn line_numbers(lines: &[usize]) -> String {
    let numbers: Vec<String> = lines.iter().map(usize::to_string).collect();
    let noun = if lines.len() == 1 { "line" } else { "lines" };
    format!("{noun} {}", numbers.join(", "))
}

/// Every backup of a keys file sopsy made, newest first.
pub fn backups() -> Result<Vec<Backup>> {
    Ok(Backups::of_user()?.list()?)
}

/// What restoring `backup` would do to the [`keys_file`]. Changes nothing.
pub fn plan_restore(backup: &Backup, mode: RestoreMode) -> Result<RestorePlan> {
    let current = files::read(&keys_file())?.unwrap_or_default();
    restore::plan(&current, &backup.contents, mode)
}

/// Carry out `plan`, after a backup of the current file, which is returned.
/// Fails when the file is no longer what it was when the plan was made.
pub fn restore(plan: &RestorePlan, backup: &Backup) -> Result<Option<Saved>> {
    let path = keys_file();
    prepare_directory_of(&path)?;
    let backups = || Ok(Backups::of_user()?.keeping(&backup.path));
    let saved = change::change(&path, &backups, &|contents| {
        if contents != plan.before {
            return Err(Error::Validation(format!(
                "{} changed in the meantime, so nothing was restored; run the command again",
                path.display()
            )));
        }
        Ok(Some(plan.after.clone()))
    })?;
    if let Some(saved) = &saved {
        warn_about_left_out_keys(&path, saved);
    }
    Ok(saved)
}

/// The recipients the [`keys_file`] names in comments above an identity that
/// starts with `identity_prefix`: `# public key: age1…`, as sopsy writes it, or
/// a plugin's own `# Recipient: age1…`. What is noted above an entry that was
/// put out of use is not about the next one. Empty without a readable file.
pub fn recipients_of(identity_prefix: &str) -> Vec<String> {
    let contents = files::read(&keys_file()).ok().flatten().unwrap_or_default();
    recipients_in(&String::from_utf8_lossy(&contents), identity_prefix)
}

fn recipients_in(contents: &str, identity_prefix: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut named = Vec::new();
    for line in contents.lines().map(str::trim) {
        if contents::is_disabled_entry(line) {
            named.clear();
        } else if line.starts_with('#') {
            named.extend(
                line.split_whitespace()
                    .filter(|word| word.starts_with("age1"))
                    .map(String::from),
            );
        } else if !line.is_empty() {
            if line.starts_with(identity_prefix) {
                found.append(&mut named);
            }
            named.clear();
        }
    }
    found
}

/// Point `cmd` (a `sops` invocation) at the local identities, unless the user
/// already supplied a literal key.
///
/// - `SOPS_AGE_KEY_FILE` is set to the [`keys_file`] (hardware handles, and
///   any secret key an older sopsy left there) when it exists, which removes any ambiguity about the
///   platform default path across `sops`/`age` versions. Since [`keys_file`]
///   prefers [`KEYS_FILE_ENV`], `SOPSY_KEYS_FILE` replaces an inherited
///   `SOPS_AGE_KEY_FILE`.
/// - A `SOPSY_KEYS_FILE` that does not exist is still handed to `sops`, so a
///   mistyped or vanished path fails loudly instead of falling back to another
///   identity. The one exception is a vault-only setup (a key listed beside that
///   path comes from a vault): then the inherited variable is removed.
/// - For keys in a vault `sops` gets a command that prints them, in
///   `SOPS_AGE_KEY_CMD` (see [`crate::key_command`]). So neither sopsy nor what
///   `sops` starts, such as the editor of `sopsy edit`, ever holds one.
/// - A `sops` that cannot run that command gets the keys of the OS keyring in
///   `SOPS_AGE_KEY`, as sopsy may read those.
/// - When the file has a malformed line, `sops` would reject all of it. The
///   valid identities then go in `SOPS_AGE_KEY` too, instead of the file, and
///   a warning names the bad lines.
///
/// A user-supplied `SOPS_AGE_KEY` (e.g. a restored break-glass key) is never
/// touched.
pub fn configure_sops_env(cmd: &mut Command) {
    if std::env::var_os(SOPS_AGE_KEY_ENV).is_some() {
        return;
    }
    let mut secrets = Vec::new();
    let mut has_vault_key = false;
    match vault_keys() {
        Ok(VaultKeys::None) => {}
        Ok(VaultKeys::FromCommand(key_command)) => {
            vaults::check_time_limit();
            has_vault_key = true;
            cmd.env(KEY_COMMAND_ENV, key_command);
        }
        Ok(VaultKeys::Read(read)) => {
            has_vault_key = !read.is_empty();
            secrets = read;
        }
        Err(err) => crate::ui::stderr::warn(format!("your vault keys are not used: {err}")),
    }
    let path = keys_file();
    let from_file = identities_of_damaged_file(&path);
    if !from_file.is_empty() {
        cmd.env_remove(SOPS_AGE_KEY_FILE_ENV);
        secrets.extend(from_file);
        cmd.env(SOPS_AGE_KEY_ENV, secrets.join("\n"));
        return;
    }
    let explicit = is_keys_file_named();
    if path.exists() || (explicit && !has_vault_key) {
        cmd.env(SOPS_AGE_KEY_FILE_ENV, &path);
    } else if explicit {
        cmd.env_remove(SOPS_AGE_KEY_FILE_ENV);
    }
    if !secrets.is_empty() {
        cmd.env(SOPS_AGE_KEY_ENV, secrets.join("\n"));
    }
}

/// How the user's vault keys get to `sops`.
enum VaultKeys {
    /// There are none.
    None,
    /// `sops` runs this command.
    FromCommand(String),
    /// `sops` cannot run a command, so sopsy read these secrets.
    Read(Vec<String>),
}

fn vault_keys() -> Result<VaultKeys> {
    static EXPLAINED: Once = Once::new();
    if !vaults::hold_a_key()? {
        return Ok(VaultKeys::None);
    }
    let problem = match key_command::for_sops() {
        Ok(key_command) => return Ok(VaultKeys::FromCommand(key_command)),
        Err(problem) => problem,
    };
    let keys = vaults::read_keys()?;
    if !keys.unread.is_empty() {
        EXPLAINED.call_once(|| {
            crate::ui::stderr::warn(format!(
                "your key in {} is not used: {problem}",
                keys.unread.join(", ")
            ));
        });
    }
    Ok(VaultKeys::Read(keys.secrets))
}

/// Why `sops` may have found no key, when some of the user's are in a vault.
/// `None` when no vault key was offered to it.
pub(crate) fn explain_failed_decryption() -> Option<String> {
    if std::env::var_os(SOPS_AGE_KEY_ENV).is_some() || key_command::is_users_own() {
        return None;
    }
    vaults::explain_failed_decryption()
}

/// The valid identities of the keys file at `path` when it also has a malformed
/// line, which is reported once on stderr. Empty for a good file, and for one
/// with nothing valid in it, which `sops` then reports itself.
///
/// `sops` 3.11 and newer goes on when it cannot parse one of its key sources. An
/// older one stops, if the damaged file is the one it always reads.
fn identities_of_damaged_file(path: &Path) -> Vec<String> {
    let Ok(Some(contents)) = files::read(path) else {
        return Vec::new();
    };
    let identities = contents::identities(&contents);
    let malformed: Vec<usize> = identities
        .iter()
        .filter(|identity| identity.entry.flaw.is_some())
        .map(|identity| identity.entry.line)
        .collect();
    if malformed.is_empty() {
        return Vec::new();
    }
    let usable: Vec<String> = identities
        .iter()
        .filter(|identity| identity.is_usable())
        .map(|identity| identity.text().to_string())
        .collect();
    static WARNING: Once = Once::new();
    WARNING.call_once(|| {
        crate::ui::stderr::warn(format!(
            "{} is damaged ({}), and sops rejects all of a damaged file. {} Run `sopsy doctor` \
             for details, and `sopsy keys restore` to repair the file.",
            path.display(),
            line_numbers(&malformed),
            match usable.len() {
                0 => "It has no valid identity.".to_string(),
                1 => "sopsy goes on with its one valid identity.".to_string(),
                count => format!("sopsy goes on with its {count} valid identities."),
            }
        ));
    });
    usable
}

/// Make the directory of the keys file, or of a file beside it, ready to write.
pub(crate) fn prepare_directory_of(path: &Path) -> Result<()> {
    if let Some(directory) = create_directory_of(path)? {
        restrict(directory, 0o700);
    }
    Ok(())
}

/// Create the directory of `path` if it is missing, and give its owner access
/// if they have none. Others keep the access they have: they may share it.
fn make_directory_usable(path: &Path) -> Result<()> {
    let is_new = path.parent().is_some_and(|parent| !parent.exists());
    let Some(directory) = create_directory_of(path)? else {
        return Ok(());
    };
    if is_new {
        restrict(directory, 0o700);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        const OWNER_ACCESS: u32 = 0o700;
        if let Ok(metadata) = std::fs::metadata(directory) {
            let mode = metadata.permissions().mode();
            if mode & OWNER_ACCESS != OWNER_ACCESS {
                restrict(directory, mode | OWNER_ACCESS);
            }
        }
    }
    Ok(())
}

/// The directory of `path`, created with its parents if needed.
fn create_directory_of(path: &Path) -> Result<Option<&Path>> {
    crate::real_home_guard::refuse_write(path)?;
    let Some(directory) = path.parent() else {
        return Ok(None);
    };
    std::fs::create_dir_all(directory).map_err(|err| {
        Error::Validation(format!(
            "cannot create the folder {}: {err}",
            directory.display()
        ))
    })?;
    Ok(Some(directory))
}

/// Restrict `path` to `mode` on Unix; a no-op elsewhere.
fn restrict(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mut perms = metadata.permissions();
            perms.set_mode(mode);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{EnvGuard, KeysFileEnv};

    #[test]
    fn recipients_belong_to_the_identity_below_them() {
        let keys = "# sopsy: me\n# public key: age1tag1qmine\nAGE-PLUGIN-YUBIKEY-1A\n\n\
                    # public key: age1se1qenclave\nAGE-PLUGIN-SE-1B\n\
                    #    Recipient: age1tagpq1qtwo\nAGE-PLUGIN-YUBIKEY-1C\n\
                    # public key: age1qorphan\n";
        assert_eq!(
            recipients_in(keys, "AGE-PLUGIN-YUBIKEY-"),
            ["age1tag1qmine", "age1tagpq1qtwo"]
        );
        assert!(recipients_in("", "AGE-PLUGIN-YUBIKEY-").is_empty());
    }

    /// `sopsy keys restore` turns a malformed line into such a comment.
    #[test]
    fn a_disabled_entry_keeps_its_recipient_to_itself() {
        for disabled in [
            "# malformed: AGE-PLUGIN-YUBIKEY-1BAD",
            "# AGE-PLUGIN-YUBIKEY-1OFF",
        ] {
            let keys = format!(
                "# public key: age1tag1qold\n{disabled}\n\
                 # public key: age1yubikey1qmine\nAGE-PLUGIN-YUBIKEY-1A\n"
            );
            assert_eq!(
                recipients_in(&keys, "AGE-PLUGIN-YUBIKEY-"),
                ["age1yubikey1qmine"],
                "{disabled}"
            );
        }
    }

    /// `keys_file` honors an explicit `SOPS_AGE_KEY_FILE`.
    #[serial_test::serial]
    #[test]
    fn keys_file_honors_explicit_override() {
        let dir = assert_fs::TempDir::new().unwrap();
        let keys = dir.path().join("custom/keys.txt");
        let _env = KeysFileEnv::set(SOPS_AGE_KEY_FILE_ENV, &keys);
        assert_eq!(keys_file(), keys);
    }

    /// The developer may have exported their own keys file.
    #[serial_test::serial]
    #[test]
    fn a_unit_test_never_gets_an_exported_keys_file() {
        let _env = KeysFileEnv::set(SOPS_AGE_KEY_FILE_ENV, Path::new("/unused"));
        let _exported = EnvGuard::new().set(KEYS_FILE_ENV, "/custom/exported/keys.txt");
        assert!(std::panic::catch_unwind(keys_file).is_err());
    }

    #[serial_test::serial]
    #[test]
    fn store_identity_refuses_secret_key_material() {
        let dir = assert_fs::TempDir::new().unwrap();
        let keys = dir.path().join("new/keys.txt");
        let _env = KeysFileEnv::set(KEYS_FILE_ENV, &keys);
        for (label, identity) in [
            ("ada", "AGE-SECRET-KEY-1CLASSIC"),
            ("ada", "AGE-SECRET-KEY-PQ-1HYBRID"),
            ("ada", "  age-secret-key-1lower"),
            ("ada", "# a header\nAGE-SECRET-KEY-1CLASSIC"),
            ("ada", "AGE-PLUGIN-SE-1Q\nAGE-SECRET-KEY-1CLASSIC"),
            ("ada", "AGE-PLUGIN-SE-1Q\nage-secret-key-1lower"),
            ("AGE-SECRET-KEY-1LABEL", "AGE-PLUGIN-SE-1Q"),
            ("ada", ""),
        ] {
            let err = store_identity(label, "age1qada", identity)
                .unwrap_err()
                .to_string();
            assert!(err.contains("refusing to write a private key"), "{err}");
            assert!(!err.contains("1CLASSIC"), "{err}");
        }
        assert!(!keys.parent().unwrap().exists(), "nothing was created");
    }

    #[test]
    fn plaintext_keys_are_found_by_line_with_their_public_key() {
        let key = |line, public_key: Option<&str>| PlaintextKey {
            line,
            public_key: public_key.map(String::from),
        };
        let contents = "# created: today\n# public key: age1qone\nAGE-SECRET-KEY-1ONE\n\
                        AGE-SECRET-KEY-PQ-1TWO\n\
                        # public key: age1se1qchip\nAGE-PLUGIN-SE-1Q\n\
                        # public key: age1qthree\n\n  # AGE-SECRET-KEY-1THREE\n\
                        # an AGE-SECRET-KEY- belongs in a vault\n";
        assert_eq!(
            plaintext_keys_in(contents),
            [
                key(3, Some("age1qone")),
                key(4, None),
                key(9, Some("age1qthree"))
            ]
        );
    }

    /// `store_identity` writes the handle and is idempotent.
    #[serial_test::serial]
    #[test]
    fn store_identity_appends_once() {
        let dir = assert_fs::TempDir::new().unwrap();
        let keys = dir.path().join("keys.txt");
        let _env = KeysFileEnv::set(KEYS_FILE_ENV, &keys);

        let id = "AGE-PLUGIN-SE-1VESKKEGWFK8LM";
        store_identity("admin", "age1se1abc", id).unwrap();
        store_identity("admin", "age1se1abc", id).unwrap();

        let contents = std::fs::read_to_string(&keys).unwrap();
        assert_eq!(
            contents.matches(id).count(),
            1,
            "identity written exactly once"
        );
        assert!(contents.contains("# public key: age1se1abc"));
    }

    /// The user decides on what they were shown, not on what came after.
    #[serial_test::serial]
    #[test]
    fn a_plan_is_dropped_when_the_file_changed_since() {
        let dir = assert_fs::TempDir::new().unwrap();
        let keys = dir.path().join("keys.txt");
        let _env = KeysFileEnv::set(KEYS_FILE_ENV, &keys);
        let handle = identity::sample_handle("SE", 1);
        let backup = Backup {
            name: String::new(),
            taken: std::time::SystemTime::now(),
            source: String::new(),
            path: PathBuf::new(),
            contents: format!("{handle}\n").into_bytes(),
        };
        let plan = plan_restore(&backup, RestoreMode::Merge).unwrap();
        std::fs::write(&keys, "# changed\n").unwrap();
        let err = restore(&plan, &backup).unwrap_err().to_string();
        assert!(err.contains("changed in the meantime"), "{err}");
        assert_eq!(std::fs::read_to_string(&keys).unwrap(), "# changed\n");
    }
}
