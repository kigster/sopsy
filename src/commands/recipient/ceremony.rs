//! `sopsy recipient break-glass`: generate an exportable age key, write it to
//! disk for the operator to store offline, delete the local copies, then
//! register the recipient and re-key.

use super::portable_key::{PortableKeyKind, PortableKeyType, Registration, generate};
use super::*;
use crate::cli::RecipientBreakGlassArgs;

/// [`break_glass`] as a step of `init`, for a `key_type` that
/// [`portable_key_type`] already settled.
pub(crate) fn break_glass_in_init(ui: &Ui, output: &Path, key_type: age::KeyType) -> Result<()> {
    file_ceremony(
        ui,
        output,
        None,
        false,
        false,
        PortableKeyType::Settled(key_type),
    )
}

/// Generate a portable break-glass emergency key, hand it to the operator for
/// offline storage, then delete it locally and register it as a recipient.
///
/// The break-glass key is an ordinary (exportable) age key — *not* a Secure
/// Enclave identity — precisely because it must survive the loss of any single
/// device.
pub(super) fn break_glass(ui: &Ui, args: &RecipientBreakGlassArgs) -> Result<()> {
    file_ceremony(
        ui,
        &args.output,
        args.name.as_deref(),
        args.overwrite,
        args.no_updatekeys,
        PortableKeyType::Wanted(args.post_quantum.key_type()),
    )
}

/// Paths to shred if the process is terminated by a signal mid-ceremony. A
/// portable key's private half must never survive the ceremony, so it is
/// registered here the moment it touches disk (see [`KeyFileGuard`]).
static CEREMONY_CLEANUP: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Install a one-shot SIGINT/SIGTERM/SIGHUP handler that shreds every path
/// registered in [`CEREMONY_CLEANUP`] and clears a private key off the screen,
/// then exits. Idempotent: installed at most
/// once per process, so repeated ceremonies (e.g. in tests) reuse the handler.
///
/// `ctrlc` runs the handler on its own thread rather than in raw async-signal
/// context, so file I/O and locking here are safe.
pub(super) fn arm_signal_cleanup() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        // Best-effort: if a handler is somehow already installed, the
        // `KeyFileGuard` Drop still covers every non-signal exit path.
        let _ = ctrlc::set_handler(|| {
            if let Ok(paths) = CEREMONY_CLEANUP.lock() {
                for path in paths.iter() {
                    let _ = std::fs::remove_file(path);
                }
            }
            crate::ui::secret_screen::hide();
            // 128 + SIGINT(2): conventional "terminated by Ctrl-C" exit status.
            std::process::exit(130);
        });
    });
}

/// RAII guard ensuring the on-disk halves of a portable key never outlive the
/// ceremony — the Rust equivalent of a shell `trap … EXIT` over the key files.
///
/// `Drop` shreds both halves on every normal return, error (`?`), and panic;
/// the signal handler armed by [`arm_signal_cleanup`] covers
/// SIGINT/SIGTERM/SIGHUP, which terminate the process without running `Drop`.
struct KeyFileGuard {
    paths: [PathBuf; 2],
}

impl KeyFileGuard {
    /// Register the two key-file paths for signal cleanup and arm the handler.
    fn arm(private: &Path, public: &Path) -> Self {
        arm_signal_cleanup();
        let paths = [private.to_path_buf(), public.to_path_buf()];
        if let Ok(mut registry) = CEREMONY_CLEANUP.lock() {
            registry.extend(paths.iter().cloned());
        }
        KeyFileGuard { paths }
    }
}

impl Drop for KeyFileGuard {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
        if let Ok(mut registry) = CEREMONY_CLEANUP.lock() {
            registry.retain(|p| !self.paths.contains(p));
        }
    }
}

/// The break-glass ceremony: generate → write to disk → operator stores it
/// out-of-band → press ENTER → delete local copies → register the recipient and
/// re-wrap secrets (rolling back atomically on failure).
///
/// The flow is deliberately interactive: the local files exist only for the
/// operator to copy from, and are removed the moment storage is confirmed.
fn file_ceremony(
    ui: &Ui,
    output: &Path,
    name: Option<&str>,
    overwrite: bool,
    no_updatekeys: bool,
    key_type: PortableKeyType,
) -> Result<()> {
    let kind = PortableKeyKind::BreakGlass;
    ui.header("sopsy recipient break-glass");
    let registration = Registration::prepare(ui, kind, name, no_updatekeys)?;

    // This flow blocks on an interactive confirmation. Fail fast — before any
    // key material touches disk — when we cannot prompt (and automation has not
    // opted in via SOPSY_ASSUME_YES).
    let assume_yes = ui.assumes_yes();
    if !ui.is_interactive() && !assume_yes {
        return Err(Error::NonInteractive {
            prompt: "press ENTER to confirm the break-glass key is stored safely".into(),
            flag: format!("an interactive terminal (or set {ASSUME_YES_ENV} for automation)"),
        });
    }

    // Resolve the two output paths and refuse to clobber existing files. A
    // symlinked public half is refused here, before the cleanup guard is
    // armed, so the guard never removes a link it did not create.
    let private_path = with_suffix(output, "private");
    let public_path = with_suffix(output, "public");
    crate::fs_guard::require_real_file(&public_path)?;
    for path in [&private_path, &public_path] {
        if path.exists() && !overwrite {
            return Err(Error::Validation(format!(
                "{} already exists (pass --overwrite to replace it)",
                path.display()
            )));
        }
    }

    let keypair = generate(ui, kind, key_type)?;

    // The private key is about to exist on disk. Guarantee it never survives
    // the ceremony: this guard shreds both halves on any normal/error return or
    // panic, and the signal handler it arms shreds them on SIGINT/SIGTERM/SIGHUP
    // (e.g. Ctrl-C at the prompt below), which bypass `Drop`. It is armed before
    // the first write, so a failure part-way through (the public half cannot be
    // written, say) leaves no orphan private key behind.
    let _cleanup = KeyFileGuard::arm(&private_path, &public_path);

    // Write both halves to disk. The private key is owner-only from the moment
    // the file is created (see `write_private_key`).
    write_private_key(&private_path, &keypair.identity)?;
    // The public half is not secret: it keeps the default mode. It is opened
    // without following a link swapped in after the check above.
    std::io::Write::write_all(
        &mut crate::fs_guard::create_real_file(&public_path, false)?,
        format!("{}\n", keypair.public_key).as_bytes(),
    )?;

    ui.success(format!("wrote private key to {}", private_path.display()));
    ui.success(format!("wrote public key to {}", public_path.display()));

    // Hand off to the operator and block until they confirm safe storage.
    ui.banner_warn("ACTION REQUIRED — store the break-glass key offline");
    ui.warn(
        "Please copy these files and place them in 1Password (or another secure, offline store):",
    );
    ui.info(format!("  • {}", private_path.display()));
    ui.info(format!("  • {}", public_path.display()));
    ui.warn("Both files will be DELETED from this machine as soon as you continue.");
    if assume_yes {
        ui.info(format!(
            "{ASSUME_YES_ENV} set — assuming the keys are stored; continuing."
        ));
    } else {
        ui.press_enter(
            "Please press ENTER when you copied the keys to a secure storage (eg 1Password):",
        )?;
    }

    // Remove the local copies; the only surviving private key now lives in the
    // out-of-band store (a vault).
    std::fs::remove_file(&private_path)?;
    std::fs::remove_file(&public_path)?;
    ui.success("removed the local key files");

    let repo = registration.repo().to_path_buf();
    registration
        .complete(ui, &keypair.public_key)
        .map_err(|failure| failure.error)?;
    maybe_stage(ui, &repo, "Add sopsy break-glass recipient")
}

/// Return `path` with `.<suffix>` appended (e.g. `key` + `private` → `key.private`).
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

/// Create the private-key file at `path`, readable and writable by its owner
/// only (unix).
///
/// The mode is part of the `open` call, so the key is never on disk with the
/// permissions a permissive umask would give it, not even for the moment
/// between a write and a later `chmod`. A path that already exists (reachable
/// only with `--overwrite`) is removed first and created fresh: a planted symlink is
/// replaced, never followed, and an old file's looser mode is not inherited.
fn write_private_key(path: &Path, identity: &str) -> std::io::Result<()> {
    use std::io::Write;

    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(identity.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn write_private_key_creates_an_owner_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bg.private");
        write_private_key(&path, "AGE-SECRET-KEY-1TEST\n").unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "AGE-SECRET-KEY-1TEST\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_private_key_does_not_inherit_an_existing_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bg.private");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_key(&path, "new").unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    }

    #[cfg(unix)]
    #[test]
    fn write_private_key_replaces_a_symlink_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "untouched").unwrap();
        let path = dir.path().join("bg.private");
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();

        write_private_key(&path, "AGE-SECRET-KEY-1TEST\n").unwrap();

        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "untouched");
        assert!(!std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn with_suffix_appends_dotted_extension() {
        assert_eq!(
            with_suffix(Path::new("key"), "private"),
            PathBuf::from("key.private")
        );
        assert_eq!(
            with_suffix(Path::new("/tmp/bg"), "public"),
            PathBuf::from("/tmp/bg.public")
        );
        // An existing extension is preserved, not replaced.
        assert_eq!(
            with_suffix(Path::new("bg.key"), "private"),
            PathBuf::from("bg.key.private")
        );
    }

    /// A no makes a classic key instead; Ctrl-C makes none.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_canceled_upgrade_prompt_makes_no_key() {
        use crate::test_support::FakeTools;
        use crate::ui::Answer;
        let tools = FakeTools::new();
        tools.version("age", "1.2.1");
        tools.repository_of("age1qmine");
        let before = tools.state();
        let make = |answers| {
            file_ceremony(
                &Ui::scripted(answers),
                Path::new("bg"),
                None,
                false,
                true,
                PortableKeyType::Wanted(age::KeyType::PreferPostQuantum),
            )
        };
        let err = make(vec![Answer::Cancel]).unwrap_err();
        assert!(matches!(err, Error::Canceled), "{err}");
        assert_eq!(tools.state(), before);

        make(vec![Answer::Yes(false), Answer::Enter]).unwrap();
        assert!(tools.runs_of("age-keygen").contains("-pq=false"));
    }
}
