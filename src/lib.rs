//! `sopsy` — the missing developer experience for SOPS.
//!
//! This crate wraps [SOPS](https://github.com/getsops/sops),
//! [age](https://github.com/FiloSottile/age), and `age-plugin-se` to make
//! managing Git-stored encrypted secrets delightful on macOS. The binary is a
//! thin shell over [`run`].
//!
//! ## Module map
//!
//! - [`cli`] — clap definition for every command and flag.
//! - [`help`] — colorizer for the clap-rendered help screens.
//! - [`ui`] — colorful output + interactive/non-interactive prompting.
//! - [`config`] — serde model for `.sopsy.yml`.
//! - [`error`] — the library [`Error`](error::Error) enum and [`Result`].
//! - `fs_guard` — the real-files-only rule: refuse a symlink, never follow it.
//! - [`commands`] — one module per subcommand.
//! - [`sops`], [`hardware`], [`age`], [`git`], [`brew`] — helpers wrapping external tools.
//! - `no_access` — what to say when a file cannot be opened.
//! - `platform` — the operating system, architecture and macOS release.
//! - `preflight` — the startup check that sops reads post-quantum keys.
//! - `projects` — the list of projects sopsy is used in.
//! - `shell_words` — values as words of a command to paste.
//! - `time_limit` — running a command that may never end.
//! - `user_files` — sopsy's own files in the user's config directory.

pub(crate) mod access;
pub mod age;
pub mod brew;
pub mod cargo;
pub mod cli;
pub mod commands;
pub mod config;
pub mod dotenv_syntax;
pub mod env_policy;
pub mod error;
pub(crate) mod file_state;
pub(crate) mod fs_guard;
pub mod git;
pub mod hardware;
pub(crate) mod hardware_guard;
pub mod help;
pub(crate) mod installer_guard;
pub(crate) mod key_command;
pub mod keystore;
pub(crate) mod no_access;
pub(crate) mod platform;
pub(crate) mod preflight;
pub(crate) mod projects;
pub(crate) mod real_home_guard;
pub(crate) mod regular_file;
pub(crate) mod secret_memory;
pub(crate) mod shell_words;
pub(crate) mod signals;
pub mod sops;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod time_limit;
pub(crate) mod tool_version;
pub mod tools;
pub mod ui;
pub(crate) mod user_files;

use std::io::IsTerminal;

use clap::Parser;

use crate::cli::{Cli, Command, SecretsCommand};
use crate::error::Result;
use crate::ui::Ui;

/// What the user may do about `error`, to print before it. `None` when it speaks
/// for itself.
pub fn advice_on(error: &error::Error) -> Option<&'static str> {
    hardware::yubikey_touch::explain_failure(&error.to_string())
}

/// Parse arguments, build the UI layer, and dispatch to the requested command.
///
/// This is the single entry point used by the binary. It returns a
/// [`Result`]; the binary maps the error to a process exit code.
pub fn run() -> Result<()> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => return handle_parse_error(err),
    };
    ui::set_color_flag(cli.global.resolve_color());
    ui::set_verbose_flag(cli.global.verbose);
    let ui = Ui::new(
        cli.global.resolve_color(),
        cli.global.verbose,
        cli.global.resolve_interactive(),
    )
    .with_git(cli.global.git)
    .with_yes_flag(cli.global.non_interactive);
    let uses_project = projects::used_by(&cli.command);
    preflight::run(&ui, &cli.command)?;
    dispatch(&ui, cli.command)?;
    if uses_project {
        projects::remember_current();
    }
    Ok(())
}

/// Whether a help screen of `kind` is colored: decided by the TTY state of the
/// stream it is written to.
fn help_color(kind: clap::error::ErrorKind, stdout_tty: bool, stderr_tty: bool) -> bool {
    help::color_wanted(help_stream_tty(kind, stdout_tty, stderr_tty))
}

/// The TTY state of the stream a help screen of `kind` goes to: stderr for
/// bare `sopsy`, stdout otherwise.
fn help_stream_tty(kind: clap::error::ErrorKind, stdout_tty: bool, stderr_tty: bool) -> bool {
    use clap::error::ErrorKind;
    match kind {
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => stderr_tty,
        _ => stdout_tty,
    }
}

fn stdout_tty() -> bool {
    std::io::stdout().is_terminal()
}

fn stderr_tty() -> bool {
    std::io::stderr().is_terminal()
}

/// Handle a clap parse error, routing help screens through the
/// [`help`] colorizer while preserving clap's exit semantics.
///
/// `Cli::parse` would print clap's own (single-style) help; we intercept it so
/// commands, options, and headings can carry distinct colors.
fn handle_parse_error(err: clap::Error) -> Result<()> {
    use clap::error::ErrorKind;
    match err.kind() {
        // `--help` / `help <cmd>`: colorized help on stdout, exit 0.
        ErrorKind::DisplayHelp => {
            let color = help_color(err.kind(), stdout_tty(), stderr_tty());
            print!("{}", help::render(&err.to_string(), color));
            Ok(())
        }
        // Bare `sopsy` (or a bare subcommand group): clap prints help to
        // stderr and exits 2 — keep that contract, but colorized when stderr
        // is a terminal.
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            let color = help_color(err.kind(), stdout_tty(), stderr_tty());
            eprint!("{}", help::render(&err.to_string(), color));
            std::process::exit(2);
        }
        // Version requests and genuine usage errors keep clap's rendering,
        // output stream, and exit codes.
        _ => err.exit(),
    }
}

/// Dispatch a parsed [`Command`] using the given [`Ui`].
///
/// Separated from [`run`] so it can be unit-tested without touching argv.
fn dispatch(ui: &Ui, command: Command) -> Result<()> {
    match command {
        Command::Init(args) => commands::init::run(ui, &args),
        Command::Doctor(args) => commands::doctor::run(ui, &args),
        Command::Edit(args) => commands::edit::run(ui, &args),
        Command::Join(args) => commands::join::run(ui, &args),
        Command::Approve(args) => commands::approve::run(ui, &args),
        Command::Recipient(cmd) => commands::recipient::run(ui, &cmd),
        Command::Secrets(cmd) => commands::secrets::run(ui, &cmd),
        // `sopsy encrypt`/`sopsy decrypt` are shorthands for the `secrets`
        // subcommands, routed through the same handler.
        Command::Encrypt(args) => commands::secrets::run(ui, &SecretsCommand::Encrypt(args)),
        Command::Decrypt(args) => commands::secrets::run(ui, &SecretsCommand::Decrypt(args)),
        Command::ListSupportedTypes => {
            commands::secrets::list_supported_types(ui);
            Ok(())
        }
        Command::Check => commands::check::run(ui),
        Command::Deps(args) => commands::deps::run(ui, &args),
        Command::Completion(args) => commands::completion::run(&args),
        Command::Run(args) => commands::env::run(ui, &args),
        Command::Dotenv(cmd) => commands::dotenv::run(ui, &cmd),
        Command::Set(args) => commands::env::set(ui, &args),
        Command::Unset(args) => commands::env::unset(ui, &args),
        Command::RotateDataKey(args) => commands::env::rotate_data_key(ui, &args),
        Command::Keys(cmd) => commands::keys_file::run(ui, &cmd),
        Command::VaultKey => key_command::run(),
        Command::Yubikey(args) => crate::hardware::yubikey::passthrough(&args.args),
        Command::Enclave(args) => crate::hardware::enclave::passthrough(&args.args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{CompletionArgs, DepsArgs, InitArgs, SecretsDecryptArgs, SecretsEncryptArgs};

    fn test_ui() -> Ui {
        Ui::new(false, false, false)
    }

    /// Help is colored by the stream it goes to: a terminal on the *other*
    /// stream never counts. Independent of `NO_COLOR` and `--no-color`, which
    /// `help::color_wanted` applies afterwards.
    #[test]
    fn help_color_follows_the_stream_the_help_is_written_to() {
        use clap::error::ErrorKind;
        let bare = ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand;
        assert!(
            !help_stream_tty(bare, true, false),
            "stderr help, stderr piped"
        );
        assert!(
            help_stream_tty(bare, false, true),
            "stderr help, stderr a TTY"
        );
        let help = ErrorKind::DisplayHelp;
        assert!(!help_stream_tty(help, false, true), "--help, stdout piped");
        assert!(help_stream_tty(help, true, false), "--help, stdout a TTY");
        assert!(!help_color(bare, true, false), "never colored off a pipe");
    }

    #[test]
    #[serial_test::serial]
    fn dispatch_doctor_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        let _env = test_support::EnvGuard::with_user_files_in(dir.path());
        assert!(dispatch(&test_ui(), Command::Doctor(Default::default())).is_ok());
    }

    #[test]
    #[serial_test::serial]
    fn dispatch_deps_and_completion_are_ok() {
        let ui = test_ui();
        // `--dry-run` only prints the would-be `brew install` line. Without
        // Homebrew it fails where a tool is missing, as the real run would.
        let dir = tempfile::tempdir().unwrap();
        let brew = crate::test_support::write_sh_script(dir.path(), "brew", "exit 0");
        let _env = test_support::EnvGuard::with_user_files_in(dir.path())
            .set(crate::brew::BREW_BIN_ENV, brew);
        assert!(
            dispatch(
                &ui,
                Command::Deps(DepsArgs {
                    check: false,
                    dry_run: true,
                    upgrade: false,
                })
            )
            .is_ok()
        );
        assert!(
            dispatch(
                &ui,
                Command::Completion(CompletionArgs {
                    shell: clap_complete::Shell::Bash,
                })
            )
            .is_ok()
        );
    }

    #[test]
    #[serial_test::serial]
    fn dispatch_encrypt_decrypt_shorthands_route_to_secrets() {
        // Both arms route through `commands::secrets::run`; a nonexistent
        // input file proves the arm is taken and the shared validation
        // rejects it before any external tool is invoked.
        let ui = test_ui();
        assert!(
            dispatch(
                &ui,
                Command::Encrypt(SecretsEncryptArgs {
                    file: "no-such-file.env".into(),
                    output: None,
                    file_type: None,
                    write: Default::default(),
                })
            )
            .is_err()
        );
        assert!(
            dispatch(
                &ui,
                Command::Decrypt(SecretsDecryptArgs {
                    file: "no-such-file.env.encrypted".into(),
                    output: None,
                    file_type: None,
                    write: Default::default(),
                })
            )
            .is_err()
        );
    }

    #[test]
    #[serial_test::serial]
    fn dispatch_stub_commands_are_ok() {
        let ui = test_ui();
        assert!(dispatch(&ui, Command::Check).is_ok());
        // `init` is a real command now: with no key and `--no-generate` it
        // errors *before* touching the filesystem, which is what we assert
        // here (a full happy-path init lives in `tests/init.rs`).
        assert!(
            dispatch(
                &ui,
                Command::Init(InitArgs {
                    recipient_name: None,
                    username: None,
                    public_key: None,
                    no_generate: true,
                    allow_stores: vec![],
                    key: Default::default(),
                    no_break_glass: true,
                    skip_deps: true,
                    overwrite: false,
                    allow_ancestor_repo: false,
                })
            )
            .is_err()
        );
        // `Command::Edit` is no longer a stub; its behavior (file existence,
        // sops invocation) is covered by `tests/edit.rs` against real `sops`.
    }
}
