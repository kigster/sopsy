//! A link to standard input, such as `/dev/stdin`.
//!
//! Neither the file at its end nor another name of it can stand in: sopsy
//! starts `sops` without standard input.

use std::path::Path;

use super::{MAX_LINK_HOPS, tidy};
use crate::error::Error;

/// The names of standard input. On Linux a chain of links goes on from the
/// last two to a pipe or a terminal, so each step is compared.
const NAMES: [&str; 3] = ["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"];

/// Whether `path` is a link that is, or leads through, standard input.
pub(super) fn is_named_by(path: &Path) -> bool {
    let mut current = path.to_path_buf();
    let mut links = 0;
    let mut passes = false;
    for _ in 0..MAX_LINK_HOPS {
        passes |= NAMES.iter().any(|name| tidy(&current) == Path::new(name));
        let Ok(next) = std::fs::read_link(&current) else {
            break;
        };
        links += 1;
        current = match current.parent() {
            Some(parent) if next.is_relative() => parent.join(next),
            _ => next,
        };
    }
    // On macOS `/dev/fd/0` is no link, and is left to `sops` to fail on.
    links > 0 && passes
}

/// The error for `path`, which offers only what works.
pub(super) fn refusal(path: &Path) -> Error {
    // Linux names the pipe of a process substitution with a link, which sopsy
    // refuses, so only macOS can be told about one.
    let substitution = if cfg!(target_os = "macos") {
        ". To decrypt what a command prints, give its format, as in `sopsy decrypt --type \
         dotenv <(command)`"
    } else {
        ""
    };
    Error::Validation(format!(
        "`{}` is a symlink to standard input; sopsy works on real files only, and runs sops \
         without standard input, so name a file instead{substitution}",
        path.display()
    ))
}
