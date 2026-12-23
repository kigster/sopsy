//! `sopsy keys`: the arguments.

use clap::{Args, Subcommand};

/// `sopsy keys` subcommands.
#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Restore your keys file from a backup, or list the backups. sopsy saves
    /// one before every change it makes to the file.
    Restore(KeysRestoreArgs),
}

/// Arguments for `sopsy keys restore`.
#[derive(Debug, Args)]
pub struct KeysRestoreArgs {
    /// The backup to restore, by the name the list shows. Without one, list the
    /// backups. Keys that only the current file has are kept, and lines sops
    /// cannot read are removed.
    pub backup: Option<String>,

    /// Make the file match the backup, so keys that only the current file has
    /// are removed from it. The current file is backed up first.
    #[arg(long, requires = "backup")]
    pub replace_existing: bool,

    /// Show what would change, and change nothing.
    #[arg(long, short = 'n', requires = "backup")]
    pub dry_run: bool,
}
