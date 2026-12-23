//! Who could still open a project if this machine died?
//!
//! The question is not how many keys a project has. Two Secure Enclave keys of
//! one Mac are lost together, while one YubiKey is not lost with any Mac.
//!
//! - [`WaysIn`] is the answer. Only evidence of a key elsewhere makes it good;
//!   what sopsy does not know is an answer of its own.
//! - [`ThisMachine`] knows the keys that would be lost with this machine.
//! - [`Project`] knows the keys that open each encrypted file, read from the
//!   file itself, and whether the project looks like more than a trial.
//!
//! Nothing here decrypts a file or runs `sops`, and no value is ever kept, only
//! the names of variables.

mod encrypted_file;
#[cfg(test)]
mod evidence_tests;
mod machine;
mod project;
mod usage;
mod verdict;

pub(crate) use encrypted_file::EncryptedFile;
pub(crate) use machine::ThisMachine;
pub(crate) use project::Project;
pub(crate) use usage::{Usage, usage_of};
pub(crate) use verdict::WaysIn;
