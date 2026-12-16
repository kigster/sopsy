//! Helpers shared by the unit tests.

use std::path::{Path, PathBuf};

/// Write an executable `#!/bin/sh` script named `name` in `dir` running
/// `body`, and return its path. Tests point a `SOPSY_*_BIN` override at it.
pub(crate) fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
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
                let script = write_script(dir.path(), &format!("fake-{i}"), "exit 0");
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
