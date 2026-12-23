//! Find the managed encrypted files under a repository.
//!
//! Every membership change and data-key rotation hands each file found here to
//! `sops`, which rewrites it in place, so this module decides which files sopsy
//! is allowed to touch.
//!
//! A file is a candidate when one of `.sopsy.yml`'s `encrypted_globs` selects
//! it in the working tree, or when it is named `*.encrypted`, git lists it
//! (tracked, or untracked and not ignored) and a `.sops.yaml` creation rule
//! covers it (a rule without a `path_regex` covers everything, as in sops).
//! The second source finds nested files, which single-level globs miss (#40).
//! When the rules cannot be followed (git fails, `.sops.yaml` is unreadable,
//! has no rule, or uses regex syntax sopsy cannot read), discovery falls back
//! to the globs and says so.
//! Only candidates carrying sops ciphertext are selected.
//!
//! sopsy works on real files only (#95). For both sources:
//!
//! - A glob with a `..` or `.` segment, or an absolute one, selects nothing.
//!   [`crate::config::Config::load`] refuses such a config outright.
//! - A symbolic link, to a file or a directory, is never followed. Each one
//!   met is reported in [`Discovery::links`], and every re-keying command
//!   refuses on it before changing anything, naming the link and its target.
//!   The target is re-keyed only when a glob or rule selects it in its own
//!   right, once the link is gone.
//! - A file with more than one hard link is skipped, since its other names may
//!   live outside the repository.
//! - Each selected file is re-checked right before `sops` rewrites it.

mod admission;
mod discover;
mod fallback;
mod glob;
mod links;
mod rule_source;
mod skipped;
#[cfg(test)]
mod test_support;

pub(crate) use discover::{
    Discovery, Limits, collect_encrypted_files, discover_encrypted_files, survey_encrypted_files,
};
pub(crate) use fallback::{
    Fallback, discover_and_warn, preflight_rekey, preflight_rekey_with_own_key,
};
pub(crate) use glob::globs_select;
pub(crate) use links::{is_hard_linked, verify_before_rewrite};
pub(crate) use skipped::{SkipReason, Skipped};
