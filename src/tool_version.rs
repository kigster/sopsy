//! Reading the version an external tool prints for `--version`.
//!
//! Every such run goes through [`printed`]. It starts no online check and has a
//! time limit, so a tool that does not answer cannot hang sopsy: its version
//! counts as unreadable.

use std::ffi::OsStr;
use std::io::{ErrorKind, IsTerminal};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, mpsc};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::file_state::FileState;
use crate::time_limit;
use crate::ui::stderr;

/// How long a tool may take to tell its version. That takes milliseconds, but
/// macOS checks a new executable the first time it runs.
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// The user is told what sopsy waits for after this part of the limit: a fifth,
/// so 2 seconds.
const SLOW_SHARE: u32 = 5;

#[cfg(not(any(test, debug_assertions)))]
fn answer_limit() -> Duration {
    ANSWER_LIMIT
}

/// Tests shorten the limit with `SOPSY_TOOL_ANSWER_SECONDS`, which a release
/// build does not read.
#[cfg(any(test, debug_assertions))]
fn answer_limit() -> Duration {
    std::env::var("SOPSY_TOOL_ANSWER_SECONDS")
        .ok()
        .and_then(|seconds| seconds.parse().ok())
        .map_or(ANSWER_LIMIT, Duration::from_secs)
}

/// Tells sops not to ask GitHub for its latest release, which `sops --version`
/// does otherwise. Behind a proxy that never answers, it waits for ever.
const NO_ONLINE_CHECK: (&str, &str) = ("SOPS_DISABLE_VERSION_CHECK", "1");

/// The version `<binary> --version` prints. `tool` names it in an error.
pub(crate) fn version_of(tool: &str, binary: &OsStr) -> Result<(u32, u32, u32)> {
    let text = printed(tool, binary)?;
    parse_version(&text).ok_or_else(|| {
        Error::Validation(format!(
            "could not read the {tool} version from `{}`",
            text.lines().next().unwrap_or("").trim()
        ))
    })
}

/// What `<binary> --version` prints.
pub(crate) fn printed(tool: &str, binary: &OsStr) -> Result<String> {
    printed_within(tool, binary, answer_limit())
}

/// Before a key whose type depends on the version of `tool` is made: ask one that
/// did not answer once more, since only its first start may be slow. Returns
/// whether it answers only now. Still no answer is an error that ends with
/// `advice`, as a guess could make a weaker key.
pub(crate) fn ask_again_for_key(tool: &str, binary: &OsStr, advice: &str) -> Result<bool> {
    if !matches!(printed(tool, binary), Err(Error::NoAnswer { .. })) {
        return Ok(false);
    }
    if let Some(file) = state(binary) {
        silent().retain(|known| *known != file);
    }
    match printed(tool, binary) {
        Err(silence @ Error::NoAnswer { .. }) => Err(Error::Validation(format!(
            "{silence}, twice. No key was made; {advice}"
        ))),
        _ => Ok(true),
    }
}

/// The tools that did not answer. One command asks for a version several times,
/// and should wait only once. An upgrade puts another file there, which is asked.
fn silent() -> MutexGuard<'static, Vec<FileState>> {
    static SILENT: Mutex<Vec<FileState>> = Mutex::new(Vec::new());
    SILENT.lock().unwrap_or_else(|err| err.into_inner())
}

fn state(binary: &OsStr) -> Option<FileState> {
    FileState::of(&which::which(binary).ok()?).ok()
}

/// Do `work`, and `tell` the user when it is not done after `patience`.
fn telling_after<T>(patience: Duration, tell: impl FnOnce() + Send, work: impl FnOnce() -> T) -> T {
    let (done, waiting) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            if waiting.recv_timeout(patience) == Err(mpsc::RecvTimeoutError::Timeout) {
                tell();
            }
        });
        let result = work();
        drop(done);
        result
    })
}

fn printed_within(tool: &str, binary: &OsStr, limit: Duration) -> Result<String> {
    let no_answer = || Error::NoAnswer {
        tool: tool.to_string(),
        seconds: limit.as_secs(),
    };
    let file = state(binary);
    if file.as_ref().is_some_and(|file| silent().contains(file)) {
        return Err(no_answer());
    }
    let mut command = Command::new(binary);
    command
        .arg("--version")
        .env(NO_ONLINE_CHECK.0, NO_ONLINE_CHECK.1)
        .env("LC_ALL", "C")
        .env("LANG", "C");
    let explain = || {
        if std::io::stderr().is_terminal() {
            stderr::info(format!("waiting for `{tool} --version`…"));
        }
    };
    let output = match telling_after(limit / SLOW_SHARE, explain, || {
        time_limit::output(&mut command, limit)
    }) {
        Err(err) if err.kind() == ErrorKind::TimedOut => {
            silent().extend(file);
            return Err(no_answer());
        }
        output => output?,
    };
    if !output.status.success() {
        return Err(Error::ProcessFailed {
            tool: tool.to_string(),
            code: output.status.code().unwrap_or(-1),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// `sops 3.13.2 (latest)` → `(3, 13, 2)`: the first word that starts with a
/// digit, after an optional `v`. A missing patch number is 0.
pub(crate) fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let word = text
        .split_whitespace()
        .map(|w| w.trim_start_matches('v'))
        .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut parts = word.split('.').map(|p| {
        p.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .ok()
    });
    Some((
        parts.next()??,
        parts.next()??,
        parts.next().flatten().unwrap_or(0),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_versions_are_parsed() {
        assert_eq!(parse_version("sops 3.13.2 (latest)\n"), Some((3, 13, 2)));
        assert_eq!(parse_version("sops 3.9.4"), Some((3, 9, 4)));
        assert_eq!(parse_version("sops v3.11.0-rc1"), Some((3, 11, 0)));
        assert_eq!(parse_version("sops 3.12"), Some((3, 12, 0)));
        assert_eq!(parse_version("age-plugin-yubikey 0.5.1"), Some((0, 5, 1)));
        assert_eq!(parse_version("no version here"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_version_is_read_or_the_reason_is_given() {
        let dir = tempfile::tempdir().unwrap();
        let read = |body: &str| {
            let script = crate::test_support::write_sh_script(dir.path(), "tool", body);
            version_of("tool", script.as_os_str())
        };
        assert_eq!(read("echo 'tool v1.2.3'").unwrap(), (1, 2, 3));
        let failed = read("echo broken >&2; exit 3").unwrap_err();
        assert!(
            matches!(&failed, Error::ProcessFailed { code: 3, message, .. } if message == "broken")
        );
        let garbled = read("echo nothing useful").unwrap_err().to_string();
        assert!(garbled.contains("`nothing useful`"), "{garbled}");
    }

    /// As sops behind a proxy that never answers.
    #[cfg(unix)]
    #[test]
    fn the_online_check_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let sops = crate::test_support::write_sh_script(
            dir.path(),
            "sops",
            "[ \"$SOPS_DISABLE_VERSION_CHECK\" = 1 ] || exec sleep 60\necho 'sops 3.13.3'",
        );
        assert_eq!(version_of("sops", sops.as_os_str()).unwrap(), (3, 13, 3));
    }

    #[cfg(unix)]
    #[test]
    fn a_silent_tool_is_waited_for_once() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("runs");
        let tool = crate::test_support::write_sh_script(
            dir.path(),
            "tool",
            &format!("echo run >> '{}'\nexec sleep 60", log.display()),
        );
        for _ in 0..2 {
            let err = printed_within("tool", tool.as_os_str(), Duration::from_secs(1)).unwrap_err();
            assert_eq!(
                err.to_string(),
                "`tool --version` did not answer within 1 seconds"
            );
        }
        assert_eq!(std::fs::read_to_string(log).unwrap(), "run\n");
    }

    #[test]
    fn only_slow_work_is_explained() {
        let told = std::sync::atomic::AtomicBool::new(false);
        let tell = || told.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(telling_after(Duration::from_secs(60), tell, || 1), 1);
        assert!(!told.load(std::sync::atomic::Ordering::SeqCst));
        telling_after(Duration::from_millis(1), tell, || {
            std::thread::sleep(Duration::from_millis(300));
        });
        assert!(told.load(std::sync::atomic::Ordering::SeqCst));
    }
}
