//! Helpers shared by the unit tests.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::keystore::{KEYS_FILE_ENV, SOPS_AGE_KEY_FILE_ENV};

/// Points the keys file somewhere harmless, and restores the environment when
/// dropped. Every test that reads or writes the keys file needs one, and is
/// `#[serial]`: without it the path is the developer's own keys file.
pub(crate) struct KeysFileEnv([(&'static str, Option<OsString>); 2]);

impl KeysFileEnv {
    /// Set `variable` to `path` and clear the other variable that names the
    /// keys file.
    pub(crate) fn set(variable: &'static str, path: &Path) -> Self {
        let saved =
            [KEYS_FILE_ENV, SOPS_AGE_KEY_FILE_ENV].map(|name| (name, std::env::var_os(name)));
        // SAFETY: every test that uses this is `#[serial]`.
        unsafe {
            for (name, _) in &saved {
                std::env::remove_var(name);
            }
            std::env::set_var(variable, path);
        }
        Self(saved)
    }
}

impl Drop for KeysFileEnv {
    fn drop(&mut self) {
        for (name, value) in &self.0 {
            // SAFETY: as above.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }
}

/// Write an executable script named `name` in `dir` running `body`, and return
/// its path. This helper adds the `#!/bin/sh` line itself, so `body` holds
/// only the commands. Tests point a `SOPSY_*_BIN` override at the result.
///
/// A child `sh` writes the file, so this process never holds it open for
/// writing. Written in-process, a child that another test thread forks in
/// that window inherits the descriptor until it execs, and Linux refuses to
/// run the script meanwhile (`ETXTBSY`, issue #86).
pub(crate) fn write_sh_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let path = dir.join(name);
    let mut writer = Command::new("/bin/sh")
        .args(["-c", r#"cat > "$1" && chmod 755 "$1""#, "sh"])
        .arg(&path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
        .unwrap();
    let status = writer.wait().unwrap();
    assert!(
        status.success(),
        "writing {} failed: {status}",
        path.display()
    );
    path
}

/// Changes environment variables for one test and restores them on drop, a
/// failed assertion included. Every test using it is `#[serial]`.
#[derive(Default)]
pub(crate) struct EnvGuard(Vec<(&'static str, Option<std::ffi::OsString>)>);

impl EnvGuard {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn set(self, name: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let guard = self.remember(name);
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::set_var(name, value) };
        guard
    }

    pub(crate) fn remove(self, name: &'static str) -> Self {
        let guard = self.remember(name);
        // SAFETY: serialized via `#[serial]`.
        unsafe { std::env::remove_var(name) };
        guard
    }

    fn remember(mut self, name: &'static str) -> Self {
        self.0.push((name, std::env::var_os(name)));
        self
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        // Newest first, so a variable set twice gets its first value back.
        for (name, value) in self.0.drain(..).rev() {
            // SAFETY: serialized via `#[serial]`.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Issue #86: other test threads spawn processes all the time. A child
    /// forked while a script is still open for writing holds that descriptor
    /// until it execs, and Linux then refuses to run the script (`ETXTBSY`,
    /// "Text file busy"). A fake that cannot start reads as a missing device,
    /// so a fresh script must run however busy the other threads are.
    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "only Linux refuses to exec a busy file"
    )]
    fn a_fresh_script_runs_while_other_threads_spawn() {
        let stop = Arc::new(AtomicBool::new(false));
        let spawners: Vec<_> = (0..4)
            .map(|_| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = Command::new("true").status();
                    }
                })
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let failures: Vec<String> = (0..300)
            .filter_map(|i| {
                let script = write_sh_script(dir.path(), &format!("fake-{i}"), "exit 0");
                match Command::new(&script).status() {
                    Ok(status) if status.success() => None,
                    Ok(status) => Some(format!("{i}: {status}")),
                    Err(err) => Some(format!("{i}: {err}")),
                }
            })
            .collect();
        stop.store(true, Ordering::Relaxed);
        for spawner in spawners {
            spawner.join().unwrap();
        }
        assert!(
            failures.is_empty(),
            "{} failed: {failures:?}",
            failures.len()
        );
    }
}
