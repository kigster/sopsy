//! Running a command that may never end.

use std::io::{self, ErrorKind, Read};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// What `command` prints, or an error when it takes longer than `limit`: it is
/// then killed. Its error output is dropped.
pub(super) fn output(mut command: Command, limit: Duration) -> io::Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut pipe = child.stdout.take().expect("stdout is piped");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut printed = Vec::new();
        let result = pipe.read_to_end(&mut printed).map(|_| printed);
        let _ = sender.send(result);
    });
    match receiver.recv_timeout(limit) {
        Ok(printed) => Ok(Output {
            status: child.wait()?,
            stdout: printed?,
            stderr: Vec::new(),
        }),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(io::Error::new(
                ErrorKind::TimedOut,
                format!("it took more than {} seconds", limit.as_secs()),
            ))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn output_is_returned_and_a_slow_command_is_killed() {
        let mut quick = Command::new("/bin/sh");
        quick.args(["-c", "printf out; exit 3"]);
        let result = output(quick, Duration::from_secs(10)).unwrap();
        assert_eq!(result.stdout, b"out");
        assert_eq!(result.status.code(), Some(3));

        let started = Instant::now();
        let mut slow = Command::new("/bin/sleep");
        slow.arg("60");
        let err = output(slow, Duration::from_millis(100)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(30));
    }
}
