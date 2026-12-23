//! `sopsy doctor`: the arguments.

use clap::Args;

/// Arguments for `sopsy doctor`.
#[derive(Debug, Default, Args)]
pub struct DoctorArgs {
    /// List the other projects sopsy has been used in on this machine, instead
    /// of only counting them. This names your projects by their paths, so do not
    /// put the output in a public bug report.
    #[arg(long)]
    pub all: bool,
}
