//! Running a command that may never end.

use std::io::{self, ErrorKind, Read};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

/// What `command` prints, like [`Command::output`]. One that takes longer than
/// `limit` is killed, which is a [`ErrorKind::TimedOut`] error. It gets no input.
pub(crate) fn output(command: &mut Command, limit: Duration) -> io::Result<Output> {
    let deadline = Instant::now() + limit;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = read_aside(child.stdout.take());
    let stderr = read_aside(child.stderr.take());
    let finished = (|| {
        Ok(Output {
            stdout: received(&stdout, deadline)?,
            stderr: received(&stderr, deadline)?,
            status: ended(&mut child, deadline)?,
        })
    })();
    if finished.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    finished.map_err(|err: io::Error| match err.kind() {
        ErrorKind::TimedOut => io::Error::new(
            ErrorKind::TimedOut,
            format!("no answer within {} seconds", limit.as_secs()),
        ),
        _ => err,
    })
}

/// Read `pipe` to its end in a thread. The thread outlives a killed command
/// whose own child keeps the pipe open, and harms nothing.
fn read_aside(pipe: Option<impl Read + Send + 'static>) -> Receiver<io::Result<Vec<u8>>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut printed = Vec::new();
        let result = pipe.map_or(Ok(0), |mut pipe| pipe.read_to_end(&mut printed));
        let _ = sender.send(result.map(|_| printed));
    });
    receiver
}

fn received(pipe: &Receiver<io::Result<Vec<u8>>>, deadline: Instant) -> io::Result<Vec<u8>> {
    pipe.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| io::Error::from(ErrorKind::TimedOut))?
}

/// The exit status, for a command that has closed its output: that is at once,
/// unless it goes on without it.
fn ended(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn run(script: &str, limit: Duration) -> io::Result<Output> {
        output(Command::new("/bin/sh").args(["-c", script]), limit)
    }

    #[test]
    fn a_command_that_ends_in_time_returns_all_it_printed() {
        // More than a pipe holds, on both streams.
        let script = "head -c 200000 /dev/zero; head -c 200000 /dev/zero >&2; exit 3";
        let result = run(script, Duration::from_secs(30)).unwrap();
        assert_eq!(result.stdout.len(), 200_000);
        assert_eq!(result.stderr.len(), 200_000);
        assert_eq!(result.status.code(), Some(3));
    }

    #[test]
    fn a_command_that_does_not_end_is_given_up_on() {
        for script in [
            "exec sleep 60",
            // Its child keeps the output open.
            "sleep 60 & exit 0",
            // It closes its output and goes on.
            "exec >&- 2>&-; sleep 60",
        ] {
            let started = Instant::now();
            let err = run(script, Duration::from_millis(200)).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::TimedOut, "{script}");
            assert!(started.elapsed() < Duration::from_secs(30), "{script}");
        }
    }

    #[test]
    fn a_missing_command_is_not_found() {
        let mut missing = Command::new("/nonexistent/sopsy-no-such-tool");
        let err = output(&mut missing, Duration::from_secs(1)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }
}
