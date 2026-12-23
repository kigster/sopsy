//! `sopsy recipient ci`: a decryption key for a CI pipeline.
//!
//! The private key is never written to disk. It exists in sopsy's memory until
//! a command has read it (`--pipe-to`) or the user has copied it off the screen.
//! Only then is its public half registered: a key that was not stored must
//! never become a recipient.

use super::key_pipe;
use super::portable_key::{
    NotRegistered, PortableKeyKind, PortableKeyType, Registration, generate,
};
use super::*;
use crate::cli::RecipientCiArgs;
use crate::secret_memory::NoCoreDumps;

/// How the private key leaves sopsy.
#[derive(Debug, PartialEq, Eq)]
enum Handover<'a> {
    /// To the standard input of this command.
    Pipe(&'a str),
    /// Shown once on the terminal.
    Screen,
}

impl<'a> Handover<'a> {
    /// `SOPSY_ASSUME_YES` does not count as having stored the key: nobody would
    /// have read it.
    fn choose(ui: &Ui, pipe_to: Option<&'a str>) -> Result<Self> {
        match pipe_to {
            Some(command) => Ok(Self::Pipe(command)),
            None if ui.can_wait_for_a_word() => Ok(Self::Screen),
            None => Err(Error::NonInteractive {
                prompt: "show the private CI key once".into(),
                flag: "--pipe-to '<command>' (for example --pipe-to 'gh secret set SOPS_AGE_KEY')"
                    .into(),
            }),
        }
    }

    /// Returns once the key is stored, as far as sopsy can tell.
    fn deliver(&self, ui: &Ui, secret_key: &str) -> Result<()> {
        match self {
            Self::Pipe(command) => {
                ui.info("sending the private key to the --pipe-to command's standard input…");
                key_pipe::send(command, secret_key)?;
                ui.success("the --pipe-to command took the private key");
            }
            Self::Screen => {
                show(ui, secret_key)?;
                ui.success("cleared the private key from the screen");
                ui.warn(
                    "Your terminal's scrollback, tmux or a session recording may still hold it.",
                );
            }
        }
        Ok(())
    }
}

/// Kept short, so that the key and the prompt fit on 24 rows.
fn show(ui: &Ui, secret_key: &str) -> Result<()> {
    ui.show_secret_until_typed(
        secret_key,
        |ui| {
            ui.warn("Store this private key in your CI's secret store. It is shown only once.");
        },
        |ui| {
            ui.info("Secret name:  SOPS_AGE_KEY");
            ui.info("On GitHub:    Settings → Secrets and variables → Actions");
            ui.info("It decrypts every secret in this repository, so paste it nowhere else.");
            ui.info("Ctrl-C discards it and changes nothing.");
        },
        "Type `stored` and press ENTER once SOPS_AGE_KEY is in your CI secrets:",
        "stored",
    )
}

/// Make a CI key, hand its private half over, then register its public half
/// and re-key every secret.
///
/// CI runners have no Secure Enclave, so this is how automation decrypts:
/// `sops` reads the identity from `SOPS_AGE_KEY`, which sopsy never overrides
/// (see [`crate::keystore::configure_sops_env`]).
pub(super) fn ci(ui: &Ui, args: &RecipientCiArgs) -> Result<()> {
    ui.header("sopsy recipient ci");
    let handover = Handover::choose(ui, args.pipe_to.as_deref())?;
    let kind = PortableKeyKind::Ci;
    let registration = Registration::prepare(ui, kind, args.name.as_deref(), args.no_updatekeys)?;

    ci_preflight::check(ui, &registration)?;

    let public_key = {
        let _no_core_dumps = NoCoreDumps::start();
        let wanted = PortableKeyType::Wanted(args.post_quantum.key_type());
        let keypair = generate(ui, kind, wanted)?;
        handover.deliver(ui, keypair.secret_key())?;
        keypair.public_key.clone()
        // The private key is wiped here, before anything can fail below.
    };

    let repo = registration.repo().to_path_buf();
    registration
        .complete(ui, &public_key)
        .map_err(|failure| stored_but_not_registered(failure, &public_key))?;

    ui.info("Expose the secret to the jobs that decrypt, e.g. in GitHub Actions:");
    ui.info("    env:");
    ui.info("      SOPS_AGE_KEY: ${{ secrets.SOPS_AGE_KEY }}");
    ui.info("Then decrypt with: sopsy decrypt .env.encrypted");
    maybe_stage(ui, &repo, "Add sopsy CI recipient")
}

/// The CI store already has the new private key, so say what it is worth now
/// and what to do about it.
fn stored_but_not_registered(failure: NotRegistered, public_key: &str) -> Error {
    let NotRegistered { error, unchanged } = failure;
    // A post-quantum key is about 2,000 characters long.
    let public_key = truncate(public_key, KEY_COL_MAX);
    let state = if unchanged {
        "Every file in the repository is as it was, and the key is not a recipient, so it \
         decrypts nothing. If it replaced a key that worked, CI cannot decrypt until this is done."
    } else {
        "First restore the files as described above; the key may be listed in some of them."
    };
    Error::Validation(format!(
        "{error}\n\nThe new private key is already in your CI secret store (its public key is \
         {public_key}). {state} Then fix the cause and run `sopsy recipient ci` again: it makes a \
         new key, which must replace the stored one."
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::FakeTools;
    use crate::ui::Answer;

    fn told(unchanged: bool) -> String {
        let failure = NotRegistered {
            error: Error::Validation("no space left".into()),
            unchanged,
        };
        stored_but_not_registered(failure, "age1qnew").to_string()
    }

    #[test]
    fn a_stored_key_that_was_not_registered_is_explained() {
        for told in [told(true), told(false)] {
            assert!(told.contains("no space left"), "{told}");
            assert!(told.contains("already in your CI secret store"), "{told}");
            assert!(told.contains("age1qnew"), "{told}");
        }
        assert!(told(true).contains("Every file in the repository is as it was"));
        assert!(told(false).contains("First restore the files"));
        assert!(!told(false).contains("as it was"));
    }

    #[test]
    #[serial_test::serial]
    fn at_a_terminal_only_the_word_registers_the_key() {
        let tools = FakeTools::new();
        tools.repository_of("age1qmine");
        let args = RecipientCiArgs {
            pipe_to: None,
            name: None,
            no_updatekeys: true,
            post_quantum: Default::default(),
        };
        let members = || std::fs::read_to_string(tools.repo().join(".sopsy.yml")).unwrap();
        let before = members();

        let canceled = ci(&Ui::scripted(vec![Answer::Cancel]), &args).unwrap_err();
        assert!(matches!(canceled, Error::Canceled), "{canceled}");
        assert_eq!(members(), before);

        ci(
            &Ui::scripted(vec![
                Answer::Text(String::new()),
                Answer::Text("stored".into()),
            ]),
            &args,
        )
        .unwrap();
        assert!(members().contains("age1qnew"), "{}", members());
        assert!(!members().contains("break_glass: true"), "{}", members());
    }

    /// A `.sops.yaml` that cannot be edited fails after `.sopsy.yml` is saved.
    #[test]
    #[serial_test::serial]
    fn a_failure_between_the_two_files_puts_both_back() {
        let tools = FakeTools::new();
        tools.repository_of("age1qmine");
        let ui = Ui::new(false, false, false);
        let kind = PortableKeyKind::Ci;
        let registration = Registration::prepare(&ui, kind, None, true).unwrap();
        std::fs::write(tools.repo().join(".sops.yaml"), "creation_rules: [").unwrap();
        let members = std::fs::read(tools.repo().join(".sopsy.yml")).unwrap();

        let failure = registration.complete(&ui, "age1qnew").unwrap_err();

        assert!(failure.unchanged, "{}", failure.error);
        assert_eq!(
            std::fs::read(tools.repo().join(".sopsy.yml")).unwrap(),
            members
        );
    }
}
