//! Whether the 1Password desktop app is running, read from the list of the
//! user's own processes. The one definition of it in sopsy.

use std::process::Command;
use std::time::Duration;

use crate::time_limit;

/// Environment variable that overrides the process listing: a command that
/// prints one running program per line.
pub const PROCESS_LIST_BIN_ENV: &str = "SOPSY_PROCESS_LIST_BIN";

/// Listing processes takes milliseconds.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);

/// Whether the app is running. It may still be locked: only using it tells.
pub(super) fn is_running() -> std::io::Result<bool> {
    Ok(running_programs()?.lines().any(is_desktop_app))
}

/// Whether a line of the process listing is the main 1Password app.
///
/// macOS lists full paths, and the app may live outside `/Applications`. Linux
/// lists program names, and the app's is `1password`
/// (<https://support.1password.com/install-linux/>). Its helpers have other
/// names, so one left behind does not count.
fn is_desktop_app(program: &str) -> bool {
    let program = program.trim();
    program == "1password" || program.ends_with("/1Password.app/Contents/MacOS/1Password")
}

/// The user's own running programs, one per line.
fn running_programs() -> std::io::Result<String> {
    let mut command = match std::env::var_os(PROCESS_LIST_BIN_ENV) {
        Some(bin) => Command::new(bin),
        None => own_processes(),
    };
    let output = time_limit::output(&mut command, ANSWER_LIMIT)?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    Err(std::io::Error::other(format!(
        "`{}` failed: {}",
        command.get_program().to_string_lossy(),
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

fn own_processes() -> Command {
    let mut ps = Command::new("ps");
    #[cfg(unix)]
    // SAFETY: `getuid` has no preconditions and cannot fail.
    ps.args(["-U", &unsafe { libc::getuid() }.to_string()]);
    ps.args(["-o", "comm="]);
    ps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_main_app_counts_as_running() {
        for app in [
            "/Applications/1Password.app/Contents/MacOS/1Password",
            "/Users/ada/Applications/1Password.app/Contents/MacOS/1Password",
            "1password",
        ] {
            assert!(is_desktop_app(app), "{app}");
        }
        for other in [
            "/Applications/1Password.app/Contents/Frameworks/1Password Helper.app/Contents/MacOS/1Password Helper",
            "/Applications/1Password.app/Contents/MacOS/1Password-Crash-Handler",
            "2BUA8C4S2C.com.1password.browser-helper",
            "1Password-BrowserSupport",
            "/usr/local/bin/op",
            "",
        ] {
            assert!(!is_desktop_app(other), "{other}");
        }
    }

    /// The real listing works on this platform and shows this very process.
    #[cfg(unix)]
    #[test]
    fn the_users_own_processes_are_listed() {
        let output = own_processes().output().unwrap();
        assert!(output.status.success());
        assert!(!output.stdout.is_empty());
    }
}
