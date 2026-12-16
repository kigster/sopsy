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
//! The link rules, under the default [`LinkPolicy::RepoOnly`], hold for both
//! sources:
//!
//! - A glob with a `..` or `.` segment, or an absolute one, selects nothing.
//!   [`crate::config::Config::load`] refuses such a config outright.
//! - A symbolic link is followed only when it resolves inside the repository
//!   and, for a file, when git tracks the file it resolves to.
//! - A file with more than one hard link is skipped, since its other names may
//!   live outside the repository.
//! - Every selected file must canonicalize to a path inside the repository.
//!
//! `--external-symlinks` ([`LinkPolicy::AllowExternal`]) lifts the link and
//! hard-link rules. The glob rule always holds.

mod admission;
mod discover;
mod fallback;
mod glob;
mod links;
mod policy;
mod rule_source;
#[cfg(test)]
mod test_support;

pub(crate) use discover::{Discovery, collect_encrypted_files, discover_encrypted_files};
pub(crate) use fallback::{Fallback, discover_and_warn, refuse_incomplete_rekey};
pub(crate) use glob::globs_select;
pub(crate) use links::{link_problem, verify_before_rewrite};
pub(crate) use policy::{LinkPolicy, SkipReason, Skipped};
