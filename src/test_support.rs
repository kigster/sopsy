//! Helpers shared by the unit tests.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::keystore::{KEYS_FILE_ENV, SOPS_AGE_KEY_FILE_ENV};
use crate::user_files::CONFIG_DIR_ENV;

/// Small, repeatable pseudo-random numbers (Knuth's MMIX constants).
pub(crate) struct Numbers(u64);

impl Numbers {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn below(&mut self, limit: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % limit
    }

    /// True once in `limit` times.
    pub(crate) fn once_in(&mut self, limit: usize) -> bool {
        self.below(limit) == 0
    }

    pub(crate) fn pick<'a, T>(&mut self, some: &'a [T]) -> &'a T {
        &some[self.below(some.len())]
    }

    pub(crate) fn shuffle<T>(&mut self, some: &mut [T]) {
        for last in (1..some.len()).rev() {
            some.swap(last, self.below(last + 1));
        }
    }
}

/// Changes the environment and working directory for one test and puts both
/// back when dropped, a failed assertion included, so a panicking test cannot
/// strand the next. Nothing else in the unit tests may change them: `clippy.toml`
/// disallows the functions that do. Guards may nest.
///
/// Both belong to the whole process, and `#[serial]` excludes only other
/// `#[serial]` tests. So a test that reads the working directory, or a variable
/// some test changes, is `#[serial]` too, `PATH` included: running a program by
/// its bare name reads it. [`EnvGuard::new`] panics in a test that is not.
#[must_use = "the environment and working directory are restored when the guard drops"]
pub(crate) struct EnvGuard {
    variables: Vec<(&'static str, Option<OsString>)>,
    directory: Option<PathBuf>,
}

#[allow(clippy::disallowed_methods)]
impl EnvGuard {
    #[track_caller]
    pub(crate) fn new() -> Self {
        assert!(
            serial_test::is_locked_serially(None),
            "a test that changes the environment or working directory must be #[serial]"
        );
        Self {
            variables: Vec::new(),
            directory: None,
        }
    }

    /// Puts every per-user file, which need not exist, in `dir`: the keys file
    /// and sopsy's own files.
    #[track_caller]
    pub(crate) fn with_user_files_in(dir: &Path) -> Self {
        Self::new()
            .set(KEYS_FILE_ENV, dir.join("keys.txt"))
            .set(CONFIG_DIR_ENV, dir)
    }

    pub(crate) fn set(self, name: &'static str, value: impl AsRef<OsStr>) -> Self {
        let original = std::env::var_os(name);
        // SAFETY: `new` checked that the test is `#[serial]`.
        unsafe { std::env::set_var(name, value) };
        self.remember(name, original)
    }

    pub(crate) fn remove(self, name: &'static str) -> Self {
        let original = std::env::var_os(name);
        // SAFETY: as in `set`.
        unsafe { std::env::remove_var(name) };
        self.remember(name, original)
    }

    /// Work in `directory`. The guard must drop before the directory is deleted:
    /// declare it after the `TempDir`, or before it in a struct.
    pub(crate) fn enter(mut self, directory: &Path) -> Self {
        let original = std::env::current_dir().unwrap();
        if let Err(error) = std::env::set_current_dir(directory) {
            panic!("cannot enter {}: {error:?}", directory.display());
        }
        self.directory.get_or_insert(original);
        self
    }

    /// Called once the change succeeded: `std` panics on an invalid name, and
    /// restoring that name in `drop` would panic again and abort.
    fn remember(mut self, name: &'static str, original: Option<OsString>) -> Self {
        self.variables.push((name, original));
        self
    }
}

#[allow(clippy::disallowed_methods)]
impl Drop for EnvGuard {
    fn drop(&mut self) {
        // Newest first, so a variable set twice gets its first value back.
        for (name, value) in self.variables.drain(..).rev() {
            // SAFETY: as in `set`.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
        // Not a panic: during another one it would abort the test binary.
        if let Some(directory) = self.directory.take()
            && let Err(error) = std::env::set_current_dir(&directory)
        {
            eprintln!(
                "EnvGuard cannot restore the working directory {}: {error}",
                directory.display()
            );
        }
    }
}

/// Points the keys file, and sopsy's own directory with the backups of it,
/// somewhere harmless until dropped. Every test that reads or writes the keys
/// file needs one: without it the path is the developer's own keys file.
pub(crate) struct KeysFileEnv {
    _env: EnvGuard,
}

impl KeysFileEnv {
    /// Set `variable` to `path` and clear the other variable that names the
    /// keys file. The backups go beside it.
    #[track_caller]
    pub(crate) fn set(variable: &'static str, path: &Path) -> Self {
        let env = EnvGuard::new()
            .remove(KEYS_FILE_ENV)
            .remove(SOPS_AGE_KEY_FILE_ENV)
            .set(variable, path)
            .set(CONFIG_DIR_ENV, path.with_file_name("sopsy"));
        Self { _env: env }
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

/// Fake tools, all current and all Homebrew's, and a repository the test runs
/// in. The fake `brew upgrade` writes a new version number and logs the call.
pub(crate) struct FakeTools {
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
        let env = EnvGuard::with_user_files_in(dir.path())
            .set("PATH", format!("{root}:/usr/bin:/bin"))
            .set(crate::user_files::CONFIG_DIR_ENV, dir.path().join("config"))
            .set(crate::sops::SOPS_BIN_ENV, sops)
            .set(crate::age::KEYGEN_BIN_ENV, keygen)
            .set(crate::hardware::yubikey::PLUGIN_BIN_ENV, plugin)
            .set(crate::hardware::yubikey::USB_LIST_BIN_ENV, usb)
            .set(crate::brew::BREW_BIN_ENV, brew)
            .remove(crate::keystore::SOPS_AGE_KEY_ENV)
            .remove(crate::ui::ASSUME_YES_ENV)
            .enter(&repo);
        Self { _env: env, dir }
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

    const UNSET: &str = "SOPSY_TEST_GUARD_UNSET";
    const PRESET: &str = "SOPSY_TEST_GUARD_PRESET";

    fn panic_message(f: impl FnOnce()) -> String {
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
            .expect_err("the closure should panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap()
    }

    #[test]
    #[serial_test::serial]
    fn a_panic_restores_the_environment_and_the_working_directory() {
        let _outer = EnvGuard::new().set(PRESET, "before");
        let directory = std::env::current_dir().unwrap();
        let message = panic_message(|| {
            let dir = tempfile::tempdir().unwrap();
            let elsewhere = tempfile::tempdir().unwrap();
            let _guard = EnvGuard::new()
                .set(UNSET, "1")
                .set(UNSET, "2")
                .remove(PRESET)
                .enter(dir.path())
                .enter(elsewhere.path());
            assert_eq!(std::env::var(UNSET).unwrap(), "2");
            assert!(std::env::var_os(PRESET).is_none());
            assert_ne!(std::env::current_dir().unwrap(), directory);
            panic!("on purpose");
        });
        assert_eq!(message, "on purpose");
        assert!(std::env::var_os(UNSET).is_none());
        assert_eq!(std::env::var(PRESET).unwrap(), "before");
        assert_eq!(std::env::current_dir().unwrap(), directory);
    }

    /// Setup that fails restores what had changed, and never panics twice.
    #[test]
    #[serial_test::serial]
    fn a_panic_halfway_through_setup_restores_what_had_changed() {
        let missing = Path::new("/nonexistent/sopsy-test");
        let message = panic_message(|| drop(EnvGuard::new().set(UNSET, "1").enter(missing)));
        assert!(message.contains("/nonexistent/sopsy-test"), "{message}");
        assert!(std::env::var_os(UNSET).is_none());

        let invalid: [fn(EnvGuard) -> EnvGuard; 2] =
            [|env| env.set("A=B", "x"), |env| env.remove("A=B")];
        for change in invalid {
            let message = panic_message(|| drop(change(EnvGuard::new().set(UNSET, "1"))));
            assert!(message.contains("A=B"), "{message}");
            assert!(std::env::var_os(UNSET).is_none());
        }
    }

    #[test]
    #[serial_test::serial]
    fn a_panic_keeps_its_message_when_the_original_directory_is_gone() {
        let _outer = EnvGuard::new().enter(&std::env::temp_dir());
        let original = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let _inside = EnvGuard::new().enter(original.path());
        let message = panic_message(|| {
            let _guard = EnvGuard::new().enter(other.path());
            original.close().unwrap();
            panic!("on purpose");
        });
        assert_eq!(message, "on purpose");
    }

    /// Not `#[serial]` on purpose.
    #[test]
    fn a_guard_in_a_test_that_is_not_serial_is_refused() {
        let message = panic_message(|| drop(EnvGuard::new()));
        assert!(message.contains("must be #[serial]"), "{message}");
    }

    /// Issue #86: other test threads spawn processes all the time. A child
    /// forked while a script is still open for writing holds that descriptor
    /// until it execs, and Linux then refuses to run the script (`ETXTBSY`,
    /// "Text file busy"). A fake that cannot start reads as a missing device,
    /// so a fresh script must run however busy the other threads are.
    #[test]
    #[serial_test::serial]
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
