//! Command-line interface definition (clap derive).
//!
//! Every interactive prompt in sopsy has an equivalent flag here so the tool is
//! fully scriptable. Global flags ([`GlobalArgs`]) control color, verbosity and
//! interactivity and are flattened into the top-level [`Cli`].
//!
//! Non-interactivity is auto-enabled when stdout is not a TTY; see
//! [`GlobalArgs::resolve_interactive`].

use std::io::IsTerminal;
use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand};

use crate::age::KeyType;
use crate::hardware::yubikey::{PinPolicy, TouchPolicy};
use crate::sops::FileType;

mod doctor_args;
mod keys_args;
mod store_choice;
mod write_args;

pub use doctor_args::DoctorArgs;
pub use keys_args::{KeysCommand, KeysRestoreArgs};
pub use store_choice::{StoreChoice, StoreChoiceParser};
pub use write_args::{DESTINATION_GROUP, WriteArgs};

/// Top-level CLI parser.
#[derive(Debug, Parser)]
#[command(name = "sopsy")]
#[command(version)]
#[command(about = "The missing developer experience for SOPS")]
#[command(propagate_version = true)]
// Wrap help output at 100 columns (capped, so narrower terminals still wrap to
// their width). Set on the root command, this applies to every subcommand too.
#[command(max_term_width = 100)]
// The canonical shape shown at the top of `sopsy --help`; rendering (own line,
// indented, bold bright yellow) is handled by `crate::help`.
#[command(override_usage = "sopsy [OPTIONS] <COMMAND> [COMMAND-OPTIONS]")]
pub struct Cli {
    /// Global flags shared by every subcommand.
    #[command(flatten)]
    pub global: GlobalArgs,

    /// The subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Flags available on every subcommand.
#[derive(Debug, Args, Clone)]
#[command(next_help_heading = "Global options")]
pub struct GlobalArgs {
    /// Never prompt: a question that needs an answer fails instead. On by
    /// default when stdout is not a TTY. As `--yes`/`-y` it also lets
    /// `encrypt`/`decrypt` replace an existing output file and
    /// `keys restore` change your keys file, lets `init --overwrite` start
    /// over, lets
    /// `recipient remove`/`rotate` and `rotate-data-key` re-key only the
    /// `encrypted_globs` matches when the `.sops.yaml` rules cannot be
    /// followed, and upgrades a sops, age, age-plugin-yubikey or age-plugin-se
    /// that is too old for the key at hand without asking (with Homebrew, or
    /// with Cargo for an age-plugin-yubikey that Cargo installed). It never
    /// approves a key or confirms a portable key is stored; automation sets
    /// `SOPSY_ASSUME_YES=1` for those.
    #[arg(
        long,
        short = 'y',
        visible_alias = "yes",
        global = true,
        display_order = 100
    )]
    pub non_interactive: bool,

    /// Disable colored output (also honors the `NO_COLOR` environment variable).
    #[arg(long, global = true, display_order = 103)]
    pub no_color: bool,

    /// Increase output verbosity (show debug detail).
    #[arg(long, short = 'v', global = true, display_order = 102)]
    pub verbose: bool,

    /// After a command changes files, `git add` exactly those files and print
    /// ready-to-paste commit and pull-request instructions. A no-op for commands
    /// that don't modify committed files.
    #[arg(long, short = 'g', global = true, display_order = 101)]
    pub git: bool,
}

impl GlobalArgs {
    /// Resolve whether interactive prompting is allowed, accounting for the
    /// explicit flag and TTY detection.
    pub fn resolve_interactive(&self) -> bool {
        !self.non_interactive && std::io::stdout().is_terminal()
    }

    /// Resolve whether color should be used (subject to further `NO_COLOR`/TTY
    /// checks performed inside [`crate::ui::Ui::new`]).
    pub fn resolve_color(&self) -> bool {
        !self.no_color
    }
}

/// All sopsy subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Bootstrap an encrypted repository (tools, identity, `.sops.yaml`, …).
    Init(InitArgs),

    /// Run health checks on the local setup and repository.
    Doctor(DoctorArgs),

    /// Edit an encrypted file with your editor via `sops`.
    Edit(EditArgs),

    /// Request membership: generate an identity and record a pending entry.
    #[command(visible_alias = "request-access")]
    Join(JoinArgs),

    /// Approve a pending member: re-key secrets so they can decrypt.
    Approve(ApproveArgs),

    /// Manage repository recipients (add/remove/list).
    #[command(subcommand)]
    Recipient(RecipientCommand),

    /// Deprecated alias for the top-level `encrypt`/`decrypt` commands, kept
    /// (hidden) for backwards compatibility with scripts written before they
    /// existed. Prefer `sopsy encrypt` / `sopsy decrypt`.
    #[command(subcommand, hide = true)]
    Secrets(SecretsCommand),

    /// Encrypt a plaintext file to stdout (or a file).
    Encrypt(SecretsEncryptArgs),

    /// Decrypt an encrypted file to stdout (or a file).
    Decrypt(SecretsDecryptArgs),

    /// List the file types sopsy understands (for `--type`).
    ///
    /// `list-supported-types` is the command's original name, kept as a
    /// hidden alias for backwards compatibility (parses, but is not shown
    /// in help or offered by shell completion).
    #[command(name = "types", alias = "list-supported-types")]
    ListSupportedTypes,

    /// CI gate: verify the repo's encrypted-secrets hygiene (exit 0/1).
    Check,

    /// Install sopsy's external tools with Homebrew or Cargo, and upgrade them.
    ///
    /// Every tool sopsy installs or upgrades, here or when another command
    /// offers it, gets a row in `deps-manifest.csv` in `$XDG_CONFIG_HOME/sopsy`
    /// (or `~/.config/sopsy`). The file starts empty: tools installed earlier
    /// or by other means are not listed. sopsy never reads it.
    ///
    /// The 1Password CLI (`op`) is installed only while the 1Password app is
    /// running. To find that out, sopsy looks at the names of your own running
    /// programs.
    Deps(DepsArgs),

    /// Generate a shell completion script (bash, zsh, fish, …).
    Completion(CompletionArgs),

    /// Run a command with the decrypted secrets in its environment. Nothing
    /// is written to disk: `sopsy run -- rails server`.
    Run(RunArgs),

    /// Work with an encrypted dotenv file as shell `export` lines: print them
    /// for `eval`, or source them in `/bin/sh` to run a command.
    #[command(subcommand)]
    Dotenv(DotenvCommand),

    /// Set one value in an encrypted file without opening an editor:
    /// `sopsy set API_KEY` (asks for the value, hidden).
    Set(SetArgs),

    /// Remove one value from an encrypted file: `sopsy unset API_KEY`.
    Unset(UnsetArgs),

    /// Re-encrypt every encrypted file under a new data key, for the same
    /// recipients. Run it after removing someone who may have kept a copy of
    /// the old data key.
    RotateDataKey(RotateDataKeyArgs),

    /// Look after your keys file, which lists your own age identities.
    #[command(subcommand)]
    Keys(KeysCommand),

    /// Print the vault key for `SOPS_AGE_RECIPIENT`: what sopsy gives sops as
    /// `SOPS_AGE_KEY_CMD`. Not for people.
    #[command(hide = true)]
    VaultKey,

    /// Run `age-plugin-yubikey` with the given arguments, passed through
    /// unchanged: `sopsy yubikey --list`, `sopsy yubikey --identity`.
    #[command(disable_help_flag = true)]
    Yubikey(PluginArgs),

    /// Run `age-plugin-se` (Secure Enclave) with the given arguments, passed
    /// through unchanged: `sopsy enclave --help`, `sopsy enclave keygen`.
    #[command(disable_help_flag = true)]
    Enclave(PluginArgs),
}

/// Arguments for `sopsy run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Encrypted file(s) to load, in order; later files win on duplicate keys.
    #[arg(
        short = 'f',
        long = "file",
        value_name = "FILE",
        default_value = ".env.encrypted"
    )]
    pub files: Vec<PathBuf>,

    /// Pass only the decrypted values (no inherited environment, not even
    /// `PATH`) to the command; the dropped variables are listed on stderr.
    #[arg(long)]
    pub pristine: bool,

    /// Override the detected file type of every `--file`; give it when a name
    /// does not say the type (`-f app.encrypted --type dotenv`).
    #[arg(long = "type", value_enum)]
    pub file_type: Option<FileType>,

    /// The command and its arguments.
    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "COMMAND"
    )]
    pub command: Vec<String>,
}

/// Arguments for `sopsy set`.
#[derive(Debug, Args)]
pub struct SetArgs {
    /// The key to set (a top-level name, or a sops path such as `["db"]["password"]`).
    pub key: String,

    /// The value. Omit it to be asked (hidden) or, without a terminal, to read
    /// it from stdin; a value typed here lands in your shell history. With
    /// prompts off (`-y`) and no pipe on stdin, `set` fails instead of waiting.
    pub value: Option<String>,

    /// The encrypted file to change.
    #[arg(
        short = 'f',
        long = "file",
        value_name = "FILE",
        default_value = ".env.encrypted"
    )]
    pub file: PathBuf,

    /// Override the detected file type.
    #[arg(long = "type", value_enum)]
    pub file_type: Option<FileType>,
}

/// Arguments for `sopsy unset`.
#[derive(Debug, Args)]
pub struct UnsetArgs {
    /// The key to remove (a top-level name, or a sops path).
    pub key: String,

    /// The encrypted file to change.
    #[arg(
        short = 'f',
        long = "file",
        value_name = "FILE",
        default_value = ".env.encrypted"
    )]
    pub file: PathBuf,

    /// Override the detected file type.
    #[arg(long = "type", value_enum)]
    pub file_type: Option<FileType>,
}

/// Arguments for `sopsy rotate-data-key`.
#[derive(Debug, Args)]
pub struct RotateDataKeyArgs {
    /// Files to rotate. Defaults to every encrypted file in the repository:
    /// those `encrypted_globs` in `.sopsy.yml` select, and those a `.sops.yaml`
    /// creation rule covers.
    pub files: Vec<PathBuf>,
}

/// Arguments for `sopsy yubikey` and `sopsy enclave`.
#[derive(Debug, Args)]
pub struct PluginArgs {
    /// Arguments for the plugin, passed through unchanged (`--help` shows the
    /// plugin's own help).
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "ARGS"
    )]
    pub args: Vec<String>,
}

/// Heading for where a key is generated (`--store`, `--age-public-key`, …).
const KEY_HEADING: &str = "Key options";

/// Heading for the YubiKey PIV tuning flags.
const YUBIKEY_HEADING: &str = "YubiKey options";

/// Heading for the options of `--store 1password`.
const ONE_PASSWORD_HEADING: &str = "1Password options";

/// `sopsy init` heading for flags recorded in the repository for every member.
const INIT_REPO_HEADING: &str = "Repository options (affect everyone using this repository)";

/// `sopsy init` heading for flags that only shape the admin's own key.
const INIT_PERSONAL_HEADING: &str = "Personal options (affect only you)";

/// Shown at the end of `sopsy init --help`.
const INIT_EXAMPLES: &str = "\
Examples:
  # Interactive: asks for the store policy and your key store, then creates
  # the offline break-glass emergency key
  sopsy init

  # Your key on a YubiKey (even on a Mac with a Secure Enclave);
  # members may use any hardware store (the default policy)
  sopsy init --store yubikey

  # Your key on a YubiKey, and every member must use a YubiKey too
  sopsy init --store yubikey --allow-stores yubikey

  # Allow software keys (keychain, 1password) as well as hardware
  sopsy init --allow-stores onchip,exthardware,software

  # No store restriction at all
  sopsy init --allow-stores any

  # Register an existing public key instead of generating one
  sopsy init --age-public-key age1… --recipient-name \"Alan Turing\"

  # Scripted, on your laptop (no prompts, so no emergency key):
  # Secure Enclave key, hardware-only policy
  sopsy init -y --store enclave --allow-stores onchip,exthardware

  # CI never runs `init`: runners have no Enclave or YubiKey. After init,
  # give CI its own portable key, stored as the `SOPS_AGE_KEY` CI secret
  sopsy recipient ci --pipe-to 'gh secret set SOPS_AGE_KEY'

  # Emergency key: interactive runs create it; after an unattended run, do it here
  sopsy recipient break-glass";

/// Arguments for `sopsy init`.
#[derive(Debug, Args)]
#[command(mut_arg("store", |a| {
    let help = "Where the admin's (your) private key lives. Applies to the admin only: other \
                members pick their own store with `sopsy join --store`, limited by `--allow-stores`. \
                `auto` picks the most secure store this machine supports, in the order of \
                `SOPSY_PRIVATE_KEY_STORE_PRIORITY` (default: enclave, yubikey, keychain)";
    a.help(help).long_help(help)
}))]
// `--help` separates flags recorded for everyone using the repository from
// flags that only shape the admin's own key; within each, most used first.
#[command(
    mut_arg("allow_stores", |a| a.help_heading(INIT_REPO_HEADING).display_order(1)),
    mut_arg("no_break_glass", |a| a.help_heading(INIT_REPO_HEADING).display_order(3)),
    mut_arg("store", |a| a.help_heading(INIT_PERSONAL_HEADING).display_order(4)),
    mut_arg("recipient_name", |a| a.help_heading(INIT_PERSONAL_HEADING).display_order(5)),
    mut_arg("username", |a| a.help_heading(INIT_PERSONAL_HEADING).display_order(6)),
    mut_arg("public_key", |a| a.help_heading(INIT_PERSONAL_HEADING).display_order(7)),
    mut_arg("no_generate", |a| a.help_heading(INIT_PERSONAL_HEADING).display_order(8)),
    mut_arg("pin_policy", |a| a.display_order(9)),
    mut_arg("touch_policy", |a| a.display_order(10)),
    mut_arg("new_slot", |a| a.display_order(11)),
    mut_arg("yubikey_slot", |a| a.display_order(11)),
    mut_arg("skip_deps", |a| a.display_order(98)),
    mut_arg("overwrite", |a| a.display_order(12)),
    mut_arg("allow_ancestor_repo", |a| a.display_order(13)),
)]
#[command(after_long_help = INIT_EXAMPLES)]
pub struct InitArgs {
    /// Name to record for the recipient created/registered during init.
    #[arg(long, short = 'n')]
    pub recipient_name: Option<String>,

    /// Username of who is generating the key (recorded in `.sopsy.yml`). When a
    /// new identity is generated interactively, this is the default offered at
    /// the prompt; falls back to the current system user.
    #[arg(long, short = 'u')]
    pub username: Option<String>,

    /// Use an existing age public key instead of generating a new identity.
    #[arg(
        long = "age-public-key",
        short = 'p',
        alias = "public-key",
        value_name = "AGE1…"
    )]
    pub public_key: Option<String>,

    /// Skip identity generation (e.g. when supplying a key).
    #[arg(long)]
    pub no_generate: bool,

    /// Key stores (or groups) members of this repository may use, in order of
    /// preference, recorded as `key_policy.allowed` in `.sopsy.yml`.
    /// Comma-separated or repeated: `enclave`, `yubikey`, `keychain`, `1password`,
    /// or the groups `onchip`, `exthardware`, `software`. The order is also the
    /// default order `--store auto` tries, within each tier (hardware stores
    /// always come first); each developer can override it with
    /// `SOPSY_PRIVATE_KEY_STORE_PRIORITY`. `any` or `all` records no restriction.
    /// Non-interactive default: hardware only (`onchip,exthardware`). Interactive
    /// runs ask, with the hardware stores pre-selected.
    #[arg(
        long = "allow-stores",
        short = 'A',
        value_name = "STORES",
        value_delimiter = ','
    )]
    pub allow_stores: Vec<String>,

    /// Where to generate the admin's key.
    #[command(flatten)]
    pub key: StoreArgs,

    /// Skip the break-glass emergency key that interactive runs create.
    /// Unattended runs (`-y`) always skip it; create it later with
    /// `sopsy recipient break-glass`.
    #[arg(long = "no-emergency-keys", alias = "no-break-glass")]
    pub no_break_glass: bool,

    /// Do not install missing supporting tools (the `sopsy deps` step). Useful
    /// on shared or managed machines where `brew install` must not run.
    #[arg(long)]
    pub skip_deps: bool,

    /// Start over: replace `.sops.yaml` and `.env.encrypted`, and reset
    /// `.sopsy.yml`, members included. Lists what is lost and asks first;
    /// `--yes` agrees. Settings this version of sopsy does not know are kept.
    #[arg(long)]
    pub overwrite: bool,

    /// Proceed when the nearest git repository is a parent directory (for
    /// example `$HOME`) rather than the current one.
    #[arg(long)]
    pub allow_ancestor_repo: bool,
}

/// Arguments for `sopsy edit`.
#[derive(Debug, Args)]
pub struct EditArgs {
    /// The encrypted file to edit.
    pub file: PathBuf,

    /// Editor to use (overrides `$EDITOR`); falls back to a sensible default.
    #[arg(long)]
    pub editor: Option<String>,

    /// Extra arguments forwarded verbatim to `sops` after `--`.
    #[arg(last = true)]
    pub sops_args: Vec<String>,
}

/// Arguments for `sopsy join`.
#[derive(Debug, Args)]
pub struct JoinArgs {
    /// Your name as recorded in `.sopsy.yml` (full name or first name,
    /// e.g. `"Alan Turing"` or `alan`).
    pub name: String,

    /// System username recorded alongside the name (defaults to `$USER`).
    #[arg(long, short = 'u')]
    pub username: Option<String>,

    /// Path to the `.sopsy.yml` to update (defaults to the one in the repo root).
    #[arg(long)]
    pub sopsy_file: Option<PathBuf>,

    /// Use this existing age public key instead of generating a new identity.
    #[arg(
        long = "age-public-key",
        short = 'p',
        alias = "public-key",
        value_name = "AGE1…",
        help_heading = KEY_HEADING,
    )]
    pub public_key: Option<String>,

    /// Whether the new key asks for presence (Touch ID or a YubiKey touch).
    #[command(flatten)]
    pub presence: PresenceArgs,

    /// Where to generate your key.
    #[command(flatten)]
    pub key: StoreArgs,

    /// Extra arguments forwarded verbatim to the store's plugin after `--`.
    #[arg(last = true)]
    pub age_args: Vec<String>,
}

/// `--pq` / `--no-pq`: the type of age key generated in every store, and for
/// portable (break-glass, CI) keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Args)]
pub struct PostQuantumArgs {
    /// Generate a post-quantum hybrid key (ML-KEM-768 + X25519), the default.
    /// Every member then needs sops 3.12.0 or newer. The flag insists: it
    /// fails when this machine's sops or age is too old, where the default
    /// falls back to a classic key. The Secure Enclave and a
    /// YubiKey make ML-KEM-768 + P-256: that needs age-plugin-se 0.3.0 and macOS
    /// 26, or age-plugin-yubikey 0.6.0, and every member who encrypts needs
    /// age-plugin-tagpq, which comes with age.
    #[arg(long = "pq", overrides_with = "no_pq", help_heading = KEY_HEADING, display_order = 1)]
    pub pq: bool,

    /// Generate a classic X25519 key, which every sops reads: for a team
    /// whose members cannot upgrade sops yet. A YubiKey
    /// makes a P-256 key instead, which with age-plugin-yubikey 0.6.0 is no more
    /// compatible: members who encrypt to it need age-plugin-tag, from age.
    /// The Secure Enclave makes an `age1se1…` P-256 key: members who encrypt to
    /// it need age-plugin-se.
    #[arg(long = "no-pq", overrides_with = "pq", help_heading = KEY_HEADING, display_order = 2)]
    pub no_pq: bool,
}

impl PostQuantumArgs {
    /// The key type these flags ask for (the last one given wins).
    pub fn key_type(self) -> KeyType {
        match (self.pq, self.no_pq) {
            (true, _) => KeyType::PostQuantum,
            (_, true) => KeyType::Classic,
            _ => KeyType::PreferPostQuantum,
        }
    }
}

/// Key-store selection shared by `init`, `join` and `recipient keygen`.
#[derive(Debug, Clone, Default, Args)]
pub struct StoreArgs {
    /// Where the private key lives. `auto` picks the most secure store this
    /// machine supports, in the order of `SOPSY_PRIVATE_KEY_STORE_PRIORITY`
    /// (default: enclave, yubikey, keychain). It never picks `1password`.
    #[arg(long, short = 's', value_parser = StoreChoiceParser, default_value = "auto", help_heading = KEY_HEADING,
        display_order = 0)]
    pub store: StoreChoice,

    /// YubiKey serial, for scripts; interactive runs list the plugged-in keys.
    #[arg(long, value_name = "SERIAL", hide = true)]
    pub yubikey_serial: Option<u32>,

    /// Always generate a new YubiKey key instead of reusing an existing one.
    #[arg(long = "always-new-slot", short = 'a', alias = "new-slot", help_heading = YUBIKEY_HEADING,
        display_order = 22)]
    pub new_slot: bool,

    /// When the YubiKey asks for its PIN: every decryption, once per session
    /// (`cached`), or never [default: cached].
    #[arg(
        long = "yubikey-pin-policy",
        short = 'c',
        alias = "pin-policy",
        value_enum,
        help_heading = YUBIKEY_HEADING,
        display_order = 20,
    )]
    pub pin_policy: Option<PinPolicy>,

    /// When the YubiKey asks for a touch: every decryption, once per 15
    /// seconds (`cached`), or never [default: cached].
    #[arg(
        long = "yubikey-touch-policy",
        short = 'b',
        alias = "touch-policy",
        value_enum,
        help_heading = YUBIKEY_HEADING,
        display_order = 21,
    )]
    pub touch_policy: Option<TouchPolicy>,

    /// Use the existing key in this YubiKey slot (1-20) instead of asking;
    /// `sopsy yubikey --list` shows the slots. Interactive runs offer the keys
    /// already on the YubiKey.
    #[arg(long, value_name = "SLOT", help_heading = YUBIKEY_HEADING, display_order = 23,
        value_parser = clap::value_parser!(u8).range(1..=20))]
    pub yubikey_slot: Option<u8>,

    /// The vault inside 1Password for a `--store 1password` key, by name or ID
    /// [default: your own built-in vault: Personal, Private or Employee].
    #[arg(long, value_name = "VAULT", help_heading = ONE_PASSWORD_HEADING, display_order = 30)]
    pub op_vault: Option<String>,

    /// Accept a 1Password vault that other people may open. Everyone in that
    /// vault can then decrypt as you.
    #[arg(long, help_heading = ONE_PASSWORD_HEADING, display_order = 31)]
    pub allow_shared_vault: bool,

    /// Post-quantum or classic, for every store.
    #[command(flatten)]
    pub post_quantum: PostQuantumArgs,
}

/// Arguments for `sopsy approve`.
#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// The pending member(s) to approve. Pass several to approve them together
    /// and re-key once: `sopsy approve annie colin`. With no names, walk every
    /// pending member interactively and approve the ones you confirm.
    #[arg(num_args = 0..)]
    pub names: Vec<String>,

    /// Approve even if a join request is older than the configured window.
    #[arg(long)]
    pub allow_expired: bool,

    /// Skip running `sops updatekeys` after editing `.sops.yaml`.
    #[arg(long)]
    pub no_updatekeys: bool,
}

/// `sopsy secrets` subcommands.
#[derive(Debug, Subcommand)]
pub enum SecretsCommand {
    /// Encrypt a plaintext file (`.env`/YAML/JSON) to stdout (or `-o <file>`).
    Encrypt(SecretsEncryptArgs),

    /// Decrypt an encrypted file to stdout (or `-o <file>`).
    Decrypt(SecretsDecryptArgs),
}

/// Arguments for `sopsy secrets encrypt`.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new(DESTINATION_GROUP).args(["write", "output"])))]
pub struct SecretsEncryptArgs {
    /// The plaintext file to encrypt (e.g. `.env`, `config.yaml`, `data.json`).
    pub file: PathBuf,

    /// Write the ciphertext to this file instead of stdout. Name it
    /// `<name>.<ext>.encrypted` (e.g. `-o .env.encrypted`) so it matches the
    /// `.sops.yaml` rule. Any name works; sopsy warns when membership changes
    /// will not re-key the file.
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,

    /// Override the file type (inferred from `<file>`'s extension otherwise).
    #[arg(long = "type", value_enum)]
    pub file_type: Option<FileType>,
    /// `-w`/`--write` and `-O`/`--overwrite`.
    #[command(flatten)]
    pub write: WriteArgs,
}

/// Arguments for `sopsy secrets decrypt`.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new(DESTINATION_GROUP).args(["write", "output"])))]
pub struct SecretsDecryptArgs {
    /// The encrypted file to decrypt.
    pub file: PathBuf,

    /// Write the plaintext here instead of stdout.
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,

    /// Override the detected file type (when the name has no usable extension).
    #[arg(long = "type", value_enum)]
    pub file_type: Option<FileType>,
    /// `-w`/`--write` and `-O`/`--overwrite`.
    #[command(flatten)]
    pub write: WriteArgs,
}

/// Arguments for `sopsy deps`.
#[derive(Debug, Args)]
pub struct DepsArgs {
    /// Only report each tool's version; do not install or upgrade anything.
    /// Exits non-zero if any is missing, or too old for a recipient this
    /// repository lists (handy in CI / pre-flight checks).
    #[arg(long)]
    pub check: bool,

    /// Print the install and upgrade commands that would run, without running them.
    #[arg(long)]
    pub dry_run: bool,

    /// Also upgrade every installed tool to its latest release, even one that
    /// is new enough for sopsy, with Homebrew or Cargo, whichever installed it.
    /// The flag is the consent: it never asks. Cargo compiles from source and
    /// can take minutes.
    #[arg(long, conflicts_with = "check")]
    pub upgrade: bool,
}

/// Arguments for `sopsy completion`.
#[derive(Debug, Args)]
pub struct CompletionArgs {
    /// The shell to generate a completion script for.
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

/// `sopsy dotenv` subcommands.
#[derive(Debug, Subcommand)]
pub enum DotenvCommand {
    /// Print the values as `export NAME='value'` lines, one per variable,
    /// safe for any value. In `.envrc`, capture then eval, so a failure is not
    /// lost: `sopsy_env="$(sopsy dotenv decrypt)" || exit 1; eval "$sopsy_env"`.
    Decrypt(DotenvDecryptArgs),

    /// Run a command through `/bin/sh` with the values sourced, so the
    /// command can expand them: `sopsy dotenv run -- 'psql "$DATABASE_URL"'`.
    Run(DotenvRunArgs),
}

/// Arguments for `sopsy dotenv decrypt`.
#[derive(Debug, Args)]
pub struct DotenvDecryptArgs {
    /// The encrypted dotenv file.
    #[arg(value_name = "FILE", default_value = ".env.encrypted")]
    pub file: PathBuf,

    /// Write the `export` lines here (mode 0600) instead of stdout. An
    /// existing file is replaced only after you agree (or with `--yes`), and
    /// backed up first.
    #[arg(short = 'o', long = "output", value_name = "OUTPUT")]
    pub output: Option<PathBuf>,
}

/// Arguments for `sopsy dotenv run`.
#[derive(Debug, Args)]
pub struct DotenvRunArgs {
    /// The encrypted dotenv file.
    #[arg(value_name = "FILE", default_value = ".env.encrypted")]
    pub file: PathBuf,

    /// Pass the whole inherited environment except the variables on
    /// `.sopsy.yml`'s `dotenv.environment.disallowlist`. Without it the shell
    /// inherits only the allowlisted ones (`HOME`, `PATH`, `LANG`, … by default).
    #[arg(long)]
    pub with_current_env: bool,

    /// With `--with-current-env`, pass the disallowlisted variables too.
    #[arg(long, requires = "with_current_env")]
    pub ignore_disallow_list: bool,

    /// The command, after `--`. Its words are joined with spaces into one
    /// shell command line, so `$NAME` expands: quote it to keep it whole.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

/// `sopsy recipient` subcommands.
#[derive(Debug, Subcommand)]
pub enum RecipientCommand {
    /// Add a recipient and re-encrypt secrets (`sops updatekeys -r .`).
    Add(RecipientAddArgs),

    /// Remove a recipient and re-encrypt secrets.
    Remove(RecipientRemoveArgs),

    /// List configured recipients.
    List,

    /// Generate a new identity (Secure Enclave, YubiKey, keychain or
    /// 1Password) and print its public key.
    Keygen(RecipientKeygenArgs),

    /// Replace your key with a new one under the same name, and re-encrypt
    /// secrets. Use it to move to a new store or YubiKey slot, or to change a
    /// YubiKey's PIN or touch policy.
    Rotate(RecipientRotateArgs),

    /// Generate a portable break-glass emergency key for offline storage.
    BreakGlass(RecipientBreakGlassArgs),

    /// Generate a portable CI decryption key, hand it to your CI's secret store
    /// (as `SOPS_AGE_KEY`), and register it as a recipient. The private key is
    /// never written to disk.
    Ci(RecipientCiArgs),
}

/// The presence-gate flag shared by every command that generates a hardware key
/// (`join`, `recipient keygen`, `recipient rotate`).
#[derive(Debug, Default, Args)]
pub struct PresenceArgs {
    /// Generate the key without a presence gate: for the Secure Enclave,
    /// `--access-control none` (no Touch ID / passcode); for a YubiKey, touch
    /// policy `never` (the PIN is kept). An Enclave or P-256 private key still
    /// never leaves the device; the post-quantum half of an `age1tagpq1…` YubiKey
    /// key can be read off it with the PIN, and a touch never protected it. Rejected for software stores, and ignored with `--age-public-key`.
    #[arg(short = 't', long = "without-touch-id", help_heading = KEY_HEADING)]
    pub without_touch_id: bool,
}

/// Arguments for `sopsy recipient keygen`.
#[derive(Debug, Args)]
pub struct RecipientKeygenArgs {
    /// Where to generate the key.
    #[command(flatten)]
    pub key: StoreArgs,

    /// Whether the new key asks for presence (Touch ID or a YubiKey touch).
    #[command(flatten)]
    pub presence: PresenceArgs,

    /// Extra arguments forwarded verbatim to the store's plugin after `--`
    /// (e.g. `--access-control=any-biometry-or-passcode` for `age-plugin-se`).
    #[arg(last = true)]
    pub age_args: Vec<String>,
}

/// Arguments for `sopsy recipient rotate`.
#[derive(Debug, Args)]
pub struct RecipientRotateArgs {
    /// The recipient to rotate. Defaults to your own key (matched by `$USER`);
    /// with several, interactive runs ask which one.
    pub name: Option<String>,

    /// Where to generate the new key. With a YubiKey, interactive runs offer
    /// the keys already on it, so you can switch to one of them.
    #[command(flatten)]
    pub key: StoreArgs,

    /// Whether the new key asks for presence (Touch ID or a YubiKey touch).
    #[command(flatten)]
    pub presence: PresenceArgs,

    /// Also re-encrypt every secret under a new data key (`sops rotate`).
    /// Without it only the recipient changes, and the old key can still read
    /// the files. Use it when the old key was lost or stolen.
    #[arg(long)]
    pub new_data_key: bool,

    /// Rotate even when the key's owner is unknown (no `username` recorded in
    /// `.sopsy.yml`, or `$USER` unset). Only for a key you know is yours.
    #[arg(long)]
    pub skip_owner_check: bool,

    /// Extra arguments forwarded verbatim to the store's plugin after `--`.
    #[arg(last = true)]
    pub age_args: Vec<String>,
}

/// Arguments for `sopsy recipient break-glass`.
#[derive(Debug, Args)]
pub struct RecipientBreakGlassArgs {
    /// Output path prefix; writes `<output>.private` and `<output>.public`.
    /// Both files are deleted from disk after you confirm they are stored safely.
    #[arg(short = 'o', long = "output")]
    pub output: PathBuf,

    /// Recipient name to record (defaults to `break-glass`).
    #[arg(long = "name")]
    pub name: Option<String>,

    /// Overwrite the `<output>.private` / `<output>.public` files if they exist.
    #[arg(long)]
    pub overwrite: bool,

    /// Skip running `sops updatekeys` after editing `.sops.yaml`.
    #[arg(long)]
    pub no_updatekeys: bool,

    /// Post-quantum (the default) or classic.
    #[command(flatten)]
    pub post_quantum: PostQuantumArgs,
}

/// Arguments for `sopsy recipient ci`.
#[derive(Debug, Args)]
#[command(after_help = "\
Examples:
  # GitHub Actions, with the GitHub CLI
  sopsy recipient ci --pipe-to 'gh secret set SOPS_AGE_KEY'

  # Any other CI: copy the key off the screen into its secret store
  sopsy recipient ci")]
pub struct RecipientCiArgs {
    /// Send the private key to this command's standard input, on one line, and
    /// register it only if the command succeeds. sopsy runs it with `sh`.
    /// Required without a terminal; without it, the key is shown once.
    #[arg(long = "pipe-to", value_name = "COMMAND")]
    pub pipe_to: Option<String>,

    /// Recipient name to record (defaults to `ci`).
    #[arg(long = "name")]
    pub name: Option<String>,

    /// Skip running `sops updatekeys` after editing `.sops.yaml`.
    #[arg(long)]
    pub no_updatekeys: bool,

    /// Post-quantum (the default) or classic.
    #[command(flatten)]
    pub post_quantum: PostQuantumArgs,
}

/// Arguments for `sopsy recipient add`.
#[derive(Debug, Args)]
pub struct RecipientAddArgs {
    /// Positional recipient name (equivalent to `--name`).
    pub name_pos: Option<String>,

    /// Recipient name.
    #[arg(long = "name")]
    pub name: Option<String>,

    /// The recipient's age public key (`age1...`).
    #[arg(
        long = "age-public-key",
        short = 'p',
        alias = "public-key",
        value_name = "AGE1…"
    )]
    pub public_key: Option<String>,

    /// Where this key's private half lives, recorded in `.sopsy.yml`. Needed
    /// when the repo restricts key stores and the key does not tell: a plain
    /// `age1…` key, or an `age1tag1…` / `age1tagpq1…` one, which the
    /// Secure Enclave and a YubiKey both make, unless both are allowed.
    #[arg(long, value_parser = StoreChoiceParser)]
    pub store: Option<StoreChoice>,

    /// Mark this recipient as the break-glass emergency key.
    #[arg(long)]
    pub break_glass: bool,

    /// Skip running `sops updatekeys` after editing `.sops.yaml`.
    #[arg(long)]
    pub no_updatekeys: bool,
}

impl RecipientAddArgs {
    /// The effective recipient name from either the positional or `--name`.
    pub fn resolved_name(&self) -> Option<&str> {
        self.name.as_deref().or(self.name_pos.as_deref())
    }
}

/// Arguments for `sopsy recipient remove`.
#[derive(Debug, Args)]
pub struct RecipientRemoveArgs {
    /// Positional recipient name (equivalent to `--name`).
    pub name_pos: Option<String>,

    /// Recipient name to remove.
    #[arg(long = "name")]
    pub name: Option<String>,

    /// Skip running `sops updatekeys` after editing `.sops.yaml`.
    #[arg(long)]
    pub no_updatekeys: bool,
}

impl RecipientRemoveArgs {
    /// The effective recipient name from either the positional or `--name`.
    pub fn resolved_name(&self) -> Option<&str> {
        self.name.as_deref().or(self.name_pos.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        // clap's debug assertions catch malformed derive definitions.
        Cli::command().debug_assert();
    }

    #[test]
    fn init_store_help_says_admin_only() {
        let help = |sub: &str| {
            let mut cmd = Cli::command();
            cmd.find_subcommand_mut(sub)
                .unwrap()
                .render_long_help()
                .to_string()
        };
        assert!(help("init").contains("Applies to the admin only"));
        assert!(!help("join").contains("admin only"));
    }

    #[test]
    fn init_help_groups_repository_and_personal_flags() {
        let mut cmd = Cli::command();
        cmd.build(); // propagate the global flags into subcommands
        let help = cmd
            .find_subcommand_mut("init")
            .unwrap()
            .render_long_help()
            .to_string();
        // Index of the flag's own entry line, ignoring mentions in help prose.
        let pos = |flag: &str| {
            help.lines()
                .position(|l| {
                    (l.starts_with(flag) || l.trim_start().starts_with('-')) && l.contains(flag)
                })
                .unwrap_or_else(|| panic!("{flag} missing from init help"))
        };
        // clap always lists its default `Options:` group first.
        let order = [
            "Options:",
            "--overwrite",
            "--allow-ancestor-repo",
            "Repository options",
            "--allow-stores",
            "--no-emergency-keys",
            "Personal options",
            "--store",
            "--recipient-name",
            "--username",
            "--age-public-key",
            "--no-generate",
            "YubiKey options",
            "--yubikey-pin-policy",
            "--yubikey-touch-policy",
            "--always-new-slot",
            "Global options",
            "--non-interactive",
            "--git",
            "--verbose",
            "--no-color",
        ];
        for pair in order.windows(2) {
            assert!(
                pos(pair[0]) < pos(pair[1]),
                "{} should precede {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn init_accepts_short_flags() {
        let cli = Cli::try_parse_from([
            "sopsy",
            "init",
            "-g",
            "-n",
            "admin",
            "-u",
            "sam",
            "-p",
            "age1sam",
            "-A",
            "yubikey,keychain",
            "-s",
            "yubikey",
            "-a",
            "-c",
            "cached",
            "-b",
            "always",
        ])
        .unwrap();
        assert!(cli.global.git);
        let Command::Init(args) = cli.command else {
            panic!("expected init");
        };
        assert_eq!(args.recipient_name.as_deref(), Some("admin"));
        assert_eq!(args.username.as_deref(), Some("sam"));
        assert_eq!(args.public_key.as_deref(), Some("age1sam"));
        assert_eq!(args.allow_stores, ["yubikey", "keychain"]);
        assert_eq!(args.key.store, StoreChoice::Yubikey);
        assert!(args.key.new_slot);
        assert_eq!(args.key.pin_policy, Some(PinPolicy::Once));
        assert_eq!(args.key.touch_policy, Some(TouchPolicy::Always));
    }

    #[test]
    fn init_accepts_allow_stores_any_and_all() {
        for token in ["any", "all", "ANY"] {
            let cli = Cli::try_parse_from(["sopsy", "init", "--allow-stores", token]).unwrap();
            let Command::Init(args) = cli.command else {
                panic!("expected init");
            };
            assert_eq!(args.allow_stores, [token]);
        }
    }

    #[test]
    fn init_keeps_the_old_long_flags_as_aliases() {
        let cli = Cli::try_parse_from([
            "sopsy",
            "init",
            "--public-key",
            "age1sam",
            "--no-break-glass",
            "--new-slot",
            "--pin-policy",
            "once",
            "--touch-policy",
            "never",
        ])
        .unwrap();
        let Command::Init(args) = cli.command else {
            panic!("expected init");
        };
        assert!(args.no_break_glass && args.key.new_slot);
        assert_eq!(args.key.pin_policy, Some(PinPolicy::Once));
        assert_eq!(args.key.touch_policy, Some(TouchPolicy::Never));
    }

    #[test]
    fn parses_recipient_add_with_flags() {
        let cli = Cli::try_parse_from([
            "sopsy",
            "--non-interactive",
            "recipient",
            "add",
            "--name",
            "alice",
            "--public-key",
            "age1alice",
        ])
        .unwrap();
        assert!(cli.global.non_interactive);
        match cli.command {
            Command::Recipient(RecipientCommand::Add(args)) => {
                assert_eq!(args.resolved_name(), Some("alice"));
                assert_eq!(args.public_key.as_deref(), Some("age1alice"));
            }
            _ => panic!("expected recipient add"),
        }
    }

    #[test]
    fn yes_alias_enables_non_interactive() {
        let cli = Cli::try_parse_from(["sopsy", "-y", "doctor"]).unwrap();
        assert!(cli.global.non_interactive);
    }

    #[test]
    fn request_access_is_an_alias_for_join() {
        let cli = Cli::try_parse_from(["sopsy", "request-access", "annie"]).unwrap();
        assert!(matches!(cli.command, Command::Join(args) if args.name == "annie"));
    }

    #[test]
    fn join_accepts_username_flag() {
        let cli = Cli::try_parse_from([
            "sopsy",
            "join",
            "Konstantin Gredeskoul",
            "--username",
            "kig",
        ])
        .unwrap();
        match cli.command {
            Command::Join(args) => {
                assert_eq!(args.name, "Konstantin Gredeskoul");
                assert_eq!(args.username.as_deref(), Some("kig"));
            }
            _ => panic!("expected join"),
        }
    }

    #[test]
    fn join_without_touch_id_flag_parses() {
        // Long and short forms both set the flag; it defaults to false.
        for argv in [
            vec!["sopsy", "join", "annie", "--without-touch-id"],
            vec!["sopsy", "join", "annie", "-t"],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            assert!(matches!(cli.command, Command::Join(a) if a.presence.without_touch_id));
        }
        let cli = Cli::try_parse_from(["sopsy", "join", "annie"]).unwrap();
        assert!(matches!(cli.command, Command::Join(a) if !a.presence.without_touch_id));
    }

    #[test]
    fn hidden_secrets_alias_still_parses() {
        // `secrets encrypt`/`secrets decrypt` remain functional (hidden from
        // help) so pre-existing scripts keep working after the top-level verbs.
        let cli = Cli::try_parse_from(["sopsy", "secrets", "decrypt", ".env.encrypted"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Secrets(SecretsCommand::Decrypt(a)) if a.file == *std::path::Path::new(".env.encrypted")
        ));
        let cli = Cli::try_parse_from(["sopsy", "secrets", "encrypt", ".env"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Secrets(SecretsCommand::Encrypt(_))
        ));
    }

    #[test]
    fn hidden_list_supported_types_alias_still_parses() {
        // The original spelling remains functional as a hidden alias of
        // `types` (absent from help and completion menus).
        let cli = Cli::try_parse_from(["sopsy", "list-supported-types"]).unwrap();
        assert!(matches!(cli.command, Command::ListSupportedTypes));
        let cli = Cli::try_parse_from(["sopsy", "types"]).unwrap();
        assert!(matches!(cli.command, Command::ListSupportedTypes));
    }

    #[test]
    fn top_level_encrypt_decrypt_are_shorthands() {
        let cli = Cli::try_parse_from(["sopsy", "decrypt", ".env.encrypted"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Decrypt(a) if a.file == *std::path::Path::new(".env.encrypted")
        ));

        let cli =
            Cli::try_parse_from(["sopsy", "encrypt", ".env", "-o", ".env.encrypted"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Encrypt(a) if a.output == Some(PathBuf::from(".env.encrypted"))
        ));
    }

    #[test]
    fn approve_accepts_multiple_names() {
        let cli = Cli::try_parse_from(["sopsy", "approve", "annie", "colin"]).unwrap();
        assert!(matches!(cli.command, Command::Approve(args) if args.names == ["annie", "colin"]));
    }

    #[test]
    fn approve_accepts_no_names_for_interactive_mode() {
        let cli = Cli::try_parse_from(["sopsy", "approve"]).unwrap();
        assert!(matches!(cli.command, Command::Approve(args) if args.names.is_empty()));
    }

    #[test]
    fn approve_keeps_multiword_names_intact() {
        // The shell delivers each quoted name as one argv element, so spaces in a
        // name must survive as a single positional, not split into extra names.
        let cli =
            Cli::try_parse_from(["sopsy", "approve", "Konstantin Gredeskoul", "Colin Powell"])
                .unwrap();
        assert!(matches!(
            cli.command,
            Command::Approve(args) if args.names == ["Konstantin Gredeskoul", "Colin Powell"]
        ));
    }
}
