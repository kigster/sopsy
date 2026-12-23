//! Helpers shared by the unit tests.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::keystore::{KEYS_FILE_ENV, SOPS_AGE_KEY_FILE_ENV};
use crate::user_files::CONFIG_DIR_ENV;

/// Points the keys file, and sopsy's own directory with the backups of it,
/// somewhere harmless, and restores the environment when
/// dropped. Every test that reads or writes the keys file needs one, and is
/// `#[serial]`: without it the path is the developer's own keys file.
pub(crate) struct KeysFileEnv([(&'static str, Option<OsString>); 3]);

impl KeysFileEnv {
    /// Set `variable` to `path` and clear the other variable that names the
    /// keys file. The backups go beside it.
    pub(crate) fn set(variable: &'static str, path: &Path) -> Self {
        let saved = [KEYS_FILE_ENV, SOPS_AGE_KEY_FILE_ENV, CONFIG_DIR_ENV]
            .map(|name| (name, std::env::var_os(name)));
        // SAFETY: every test that uses this is `#[serial]`.
        unsafe {
            for (name, _) in &saved {
                std::env::remove_var(name);
            }
            std::env::set_var(variable, path);
            std::env::set_var(CONFIG_DIR_ENV, path.with_file_name("sopsy"));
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

/// Changes the working directory for one test and restores it on drop. Every
/// test using it is `#[serial]`, and so is every other unit test that reads or
/// writes in the working directory.
struct WorkingDirectory(PathBuf);

impl WorkingDirectory {
    fn enter(directory: &Path) -> Self {
        let before = std::env::current_dir().unwrap();
        std::env::set_current_dir(directory).unwrap();
        Self(before)
    }
}

impl Drop for WorkingDirectory {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

/// Fake tools, all current and all Homebrew's, and a repository the test runs
/// in. The fake `brew upgrade` writes a new version number and logs the call.
pub(crate) struct FakeTools {
    _directory: WorkingDirectory,
    _env: EnvGuard,
    dir: tempfile::TempDir,
}

impl FakeTools {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display().to_string();
        let tool = |formula: &str, executable: &str, version: &str, body: &str| {
            let prefix = dir.path().join("homebrew").join(formula);
            std::fs::create_dir_all(&prefix).unwrap();
            std::fs::write(prefix.join("version"), version).unwrap();
            write_sh_script(
                &prefix,
                executable,
                &format!(
                    "[ \"$1\" = --version ] && echo \"tool $(cat '{}')\" && exit 0\n\
                     echo \"$*\" >> '{root}/{executable}.log'\n{body}\nexit 0",
                    prefix.join("version").display()
                ),
            )
        };
        let sops = tool("sops", "sops", "3.13.3", "");
        let keygen = tool(
            "age",
            "age-keygen",
            "1.4.0",
            "echo '# public key: age1qnew'; echo AGE-SECRET-KEY-1X",
        );
        let plugin = tool(
            "age-plugin-yubikey",
            "age-plugin-yubikey",
            "0.6.0",
            "case \"$*\" in *--generate*) echo '#       Serial: 1, Slot: 2'\n\
             echo '#    Recipient: age1yubikey1qnew'; echo AGE-PLUGIN-YUBIKEY-1FEZ4WS6VRE6;; esac",
        );
        let usb = write_sh_script(dir.path(), "usb", "echo 'YubiKey OTP+FIDO+CCID'");
        let brew = write_sh_script(
            dir.path(),
            "fake-brew",
            &format!(
                "case \"$1\" in\n\
                 list) echo \"$3 $(cat \"{root}/homebrew/$3/version\")\";;\n\
                 --prefix) echo \"{root}/homebrew/$2\";;\n\
                 upgrade) echo \"$2\" >> '{root}/upgrades.log'\n\
                 echo 9.0.0 > \"{root}/homebrew/$2/version\";;\nesac"
            ),
        );
        for helper in ["age-plugin-tag", "age-plugin-tagpq"] {
            write_sh_script(dir.path(), helper, "exit 0");
        }
        let repo = dir.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        let git = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(git.success());
        let env = EnvGuard::new()
            .set("PATH", format!("{root}:/usr/bin:/bin"))
            .set(crate::keystore::KEYS_FILE_ENV, dir.path().join("keys.txt"))
            .set("SOPSY_CONFIG_DIR", dir.path().join("config"))
            .set(crate::sops::SOPS_BIN_ENV, sops)
            .set(crate::age::KEYGEN_BIN_ENV, keygen)
            .set(crate::hardware::yubikey::PLUGIN_BIN_ENV, plugin)
            .set(crate::hardware::yubikey::USB_LIST_BIN_ENV, usb)
            .set(crate::brew::BREW_BIN_ENV, brew)
            .remove(crate::keystore::SOPS_AGE_KEY_ENV)
            .remove(crate::ui::ASSUME_YES_ENV);
        Self {
            _directory: WorkingDirectory::enter(&repo),
            _env: env,
            dir,
        }
    }

    /// Make Homebrew's copy of `formula` this `version`.
    pub(crate) fn version(&self, formula: &str, version: &str) {
        let file = self.dir.path().join("homebrew").join(formula);
        std::fs::write(file.join("version"), version).unwrap();
    }

    pub(crate) fn without_helpers(&self) {
        for helper in ["age-plugin-tag", "age-plugin-tagpq"] {
            std::fs::remove_file(self.dir.path().join(helper)).unwrap();
        }
    }

    pub(crate) fn repo(&self) -> PathBuf {
        self.dir.path().join("repo")
    }

    /// Make `me` the repository's one member, with `public_key`.
    pub(crate) fn repository_of(&self, public_key: &str) {
        for (name, text) in [
            (
                ".sops.yaml",
                format!("creation_rules:\n  - path_regex: \\.encrypted$\n    age: {public_key}\n"),
            ),
            (
                ".sopsy.yml",
                format!(
                    "recipients:\n  - name: me\n    public_key: {public_key}\n    state: active\n"
                ),
            ),
            (".env.encrypted", "A=ENC[x]\nsops_mac=x\n".to_string()),
        ] {
            std::fs::write(self.repo().join(name), text).unwrap();
        }
    }

    /// Put a YubiKey identity for `public_key` in the user's keys file.
    pub(crate) fn owns(&self, public_key: &str) {
        std::fs::write(
            self.dir.path().join("keys.txt"),
            format!("# sopsy: me\n# public key: {public_key}\nAGE-PLUGIN-YUBIKEY-1F4Y5U3GMLTK7Q\n"),
        )
        .unwrap();
    }

    /// What `executable` was run with, its version checks left out.
    pub(crate) fn runs_of(&self, executable: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(format!("{executable}.log")))
            .unwrap_or_default()
    }

    /// Everything a canceled command must leave alone: the repository's files,
    /// the keys file, the keys that were made, and Homebrew's upgrades.
    pub(crate) fn state(&self) -> Vec<(String, String)> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(self.repo())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .collect();
        for name in [
            "keys.txt",
            "age-keygen.log",
            "upgrades.log",
            "config/deps-manifest.csv",
        ] {
            files.push(self.dir.path().join(name));
        }
        files.sort();
        files
            .into_iter()
            .map(|path| {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                (path.display().to_string(), text)
            })
            .collect()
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
