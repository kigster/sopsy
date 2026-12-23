//! `sopsy recipient break-glass`: generate an exportable age key, write it to
//! disk for the operator to store offline, delete the local copies, then
//! register the recipient and re-key.

use super::key_files::{INTERRUPTED, KeyFiles};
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

/// The break-glass ceremony: generate → write to disk → operator stores it
/// out-of-band → types `stored` → delete local copies → register the recipient and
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
    if !assume_yes && !ui.can_wait_for_a_word() {
        return Err(Error::NonInteractive {
            prompt: "type `stored` once the break-glass key is stored safely".into(),
            flag: format!(
                "an interactive terminal, for input too and in the foreground (or set {ASSUME_YES_ENV} for automation)"
            ),
        });
    }

    let paths = KeyFiles::paths(output, overwrite)?;
    let keypair = generate(ui, kind, key_type)?;
    let files = KeyFiles::write(paths, &keypair.identity, &keypair.public_key, overwrite)?;
    ui.success(format!("wrote private key to {}", files.private.display()));
    ui.success(format!("wrote public key to {}", files.public.display()));

    // Hand off to the operator and block until they confirm safe storage.
    ui.banner_warn("ACTION REQUIRED — store the break-glass key offline");
    ui.warn(
        "Please copy these files and place them in 1Password (or another secure, offline store):",
    );
    ui.info(format!("  • {}", files.private.display()));
    ui.info(format!("  • {}", files.public.display()));
    ui.warn("Both files will be DELETED from this machine as soon as you type `stored`.");
    ui.warn(
        "Copy them, do not move them. Ctrl-C deletes them too and registers nothing: a copy you \
         already stored then opens nothing.",
    );
    if assume_yes {
        ui.info(format!(
            "{ASSUME_YES_ENV} set — assuming the keys are stored; continuing."
        ));
    } else if let Err(err) = ui.wait_for_word(
        "Type `stored` and press ENTER once both files are in a secure, offline store:",
        "stored",
    ) {
        drop(files);
        crate::ui::stderr::warn(INTERRUPTED);
        return Err(err);
    }

    // The only surviving private key now lives in the out-of-band store (a
    // vault).
    files.delete_stored(ui)?;

    let repo = registration.repo().to_path_buf();
    registration
        .complete(ui, &keypair.public_key)
        .map_err(|failure| failure.explain(kind, &keypair.public_key))?;
    maybe_stage(ui, &repo, "Add sopsy break-glass recipient")
}

/// Return `path` with `.<suffix>` appended (e.g. `key` + `private` → `key.private`).
pub(super) fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        make(vec![Answer::Yes(false), Answer::Text("stored".into())]).unwrap();
        assert!(tools.runs_of("age-keygen").contains("-pq=false"));
    }
}
