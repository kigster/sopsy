//! Helpers shared by the unit tests.

use std::path::{Path, PathBuf};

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
