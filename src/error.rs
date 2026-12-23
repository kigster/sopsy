//! Error types for the `sopsy` library.
//!
//! The crate uses [`thiserror`] to define a structured [`Error`] enum for the
//! library surface, while the binary and higher-level orchestration code use
//! [`anyhow`]/[`color_eyre`] for ergonomic context-rich reporting. Downstream
//! command implementations should return [`Result`] and convert lower-level
//! failures into the appropriate [`Error`] variant.

use std::fmt;
use std::path::PathBuf;

/// Convenient result alias used throughout the library.
pub type Result<T> = std::result::Result<T, Error>;

/// All errors that `sopsy` can produce.
///
/// Variants are intentionally coarse-grained for now; later phases will add
/// finer-grained context as command logic is implemented.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A required external binary (e.g. `sops`, `age`, `age-plugin-se`, `git`)
    /// could not be found on `PATH`.
    #[error("required tool `{0}` was not found on PATH")]
    ToolNotFound(String),

    /// An external process exited with a non-zero status.
    #[error("`{tool}` exited with status {code}: {message}")]
    ProcessFailed {
        /// The tool that was invoked.
        tool: String,
        /// The exit code reported by the process (or -1 if terminated by signal).
        code: i32,
        /// Captured stderr or a human-readable summary.
        message: String,
    },

    /// A tool did not tell its version in time. That says nothing about the
    /// version, and the next try may work.
    #[error("`{tool} --version` did not answer within {seconds} seconds")]
    NoAnswer {
        /// The tool that was asked.
        tool: String,
        /// How long sopsy waited.
        seconds: u64,
    },

    /// An interactive prompt was requested while running in non-interactive
    /// mode. The caller should supply the corresponding command-line flag.
    #[error(
        "interactive input required for `{prompt}` but running in --non-interactive mode; pass {flag} instead"
    )]
    NonInteractive {
        /// Human-readable description of what was being asked.
        prompt: String,
        /// The flag the user should pass to provide the value non-interactively.
        flag: String,
    },

    /// The user canceled a prompt (Esc, Ctrl-C, or end of input). The command
    /// stops there: this is never an answer to fall back from.
    #[error("prompt canceled")]
    Canceled,

    /// A configuration or data file could not be found.
    #[error("file not found: {0}")]
    FileNotFound(PathBuf),

    /// A configuration file failed to parse.
    #[error("failed to parse {path}: {source}")]
    Parse {
        /// The file that failed to parse.
        path: PathBuf,
        /// The underlying YAML error.
        #[source]
        source: serde_yaml_ng::Error,
    },

    /// A validation/health check failed (used by `check` / `doctor`).
    #[error("validation failed: {0}")]
    Validation(String),

    /// sopsy works on real files only: a symbolic link, which sopsy refuses
    /// rather than follows (issue #95).
    #[error("{0}")]
    Symlink(RefusedLink),

    /// Several symbolic links refused at once, one per line.
    #[error("{}", list_links(.0))]
    Symlinks(Vec<RefusedLink>),

    /// The current directory is not inside a git repository.
    #[error("not inside a git repository")]
    NotAGitRepo,

    /// A feature is only available on macOS (e.g. Secure Enclave identities).
    #[error("{0} is only supported on macOS")]
    UnsupportedPlatform(String),

    /// Wrapper for I/O errors.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Wrapper for YAML (de)serialization errors not tied to a specific file.
    #[error(transparent)]
    Yaml(#[from] serde_yaml_ng::Error),

    /// Catch-all for errors bubbled up from `anyhow`-based helpers.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// What the user should do about a refused symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymlinkFix {
    /// Pass the real file instead: the link was a command's argument or
    /// destination.
    UseTarget,
    /// Replace the link with the file it points at: the link lives in the
    /// repository, where sopsy finds files by name.
    ReplaceLink,
    /// Replace the link with the directory it points at: [`Self::ReplaceLink`]
    /// for a link to a directory.
    ReplaceDirectoryLink,
    /// Remove the link: it leads to nothing.
    RemoveLink,
}

/// A symbolic link sopsy refused, and the real file at its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedLink {
    /// The link, as sopsy names it to the user.
    pub link: PathBuf,
    /// The file at the end of the link (which may not exist).
    pub target: PathBuf,
    /// What to do about it.
    pub fix: SymlinkFix,
}

impl fmt::Display for RefusedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (link, target) = (self.link.display(), self.target.display());
        match self.fix {
            SymlinkFix::UseTarget => write!(
                f,
                "`{link}` is a symlink to `{target}`; sopsy works on real files only, \
                 so use `{target}` itself"
            ),
            SymlinkFix::ReplaceLink => write!(
                f,
                "`{link}` is a symlink to `{target}`; sopsy works on real files only, \
                 so replace the link with the file it points at"
            ),
            SymlinkFix::ReplaceDirectoryLink => write!(
                f,
                "`{link}` is a symlink to `{target}`; sopsy works on real files only, \
                 so replace the link with the directory it points at"
            ),
            SymlinkFix::RemoveLink => write!(
                f,
                "`{link}` is a symlink to `{target}`, which does not exist; sopsy works \
                 on real files only, so remove the link"
            ),
        }
    }
}

/// [`Error::Symlinks`] as text: a heading, then one link per line.
fn list_links(links: &[RefusedLink]) -> String {
    let mut text = format!("refused {} symlinks:", links.len());
    for link in links {
        text.push_str(&format!("\n  - {link}"));
    }
    text
}
