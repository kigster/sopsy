//! Running a command that may never end.

use std::cell::Cell;
use std::io::{self, ErrorKind, Read, Write};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// `limit`, or fewer seconds when a test names them in
/// `SOPSY_TOOL_ANSWER_SECONDS`. A release build does not read that.
#[cfg(any(test, debug_assertions))]
pub(crate) fn unless_a_test_shortens(limit: Duration) -> Duration {
    std::env::var("SOPSY_TOOL_ANSWER_SECONDS")
        .ok()
        .and_then(|seconds| seconds.parse().ok())
        .map_or(limit, |seconds| limit.min(Duration::from_secs(seconds)))
}

#[cfg(not(any(test, debug_assertions)))]
pub(crate) fn unless_a_test_shortens(limit: Duration) -> Duration {
    limit
}

/// What `command` prints, like [`Command::output`]. One that takes longer than
/// `limit` is killed, which is a [`ErrorKind::TimedOut`] error. It gets no input.
///
/// Only `command` itself is killed. What it started, such as the tool behind a
/// wrapper script, goes on: ending that too takes a process group of its own,
/// which Ctrl-C at the terminal would no longer reach.
pub(crate) fn output(command: &mut Command, limit: Duration) -> io::Result<Output> {
    answer(command, None, limit, None)
}

/// What to do once while a command takes long.
pub(crate) struct Slow<'a> {
    /// How long it may take before that.
    pub(crate) after: Duration,
    /// Usually tells the user what sopsy waits for.
    pub(crate) tell: &'a dyn Fn(),
}

/// Like [`output`], with `input` on the command's stdin.
pub(crate) fn answer(
    command: &mut Command,
    input: Option<&str>,
    limit: Duration,
    slow: Option<Slow>,
) -> io::Result<Output> {
    let wait = Wait::new(limit, slow);
    let mut child = command
        .stdin(input.map_or_else(Stdio::null, |_| Stdio::piped()))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(input), Some(mut stdin)) = (input.map(String::from), child.stdin.take()) {
        // A command that ends without reading its input closes the pipe. Its
        // exit status says more than the failed write.
        std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    }
    let stdout = read_aside(child.stdout.take());
    let stderr = read_aside(child.stderr.take());
    let finished = (|| {
        Ok(Output {
            stdout: received(&stdout, &wait)?,
            stderr: received(&stderr, &wait)?,
            status: ended(&mut child, &wait)?,
        })
    })();
    wait.or_kill(child, finished)
}

/// The exit status of `command`, which reads and writes what this process does.
pub(crate) fn status(
    command: &mut Command,
    limit: Duration,
    slow: Option<Slow>,
) -> io::Result<ExitStatus> {
    let wait = Wait::new(limit, slow);
    let mut child = command.spawn()?;
    let finished = ended(&mut child, &wait);
    wait.or_kill(child, finished)
}

/// The time a command has.
struct Wait<'a> {
    limit: Duration,
    started: Instant,
    slow: Cell<Option<Slow<'a>>>,
}

impl<'a> Wait<'a> {
    fn new(limit: Duration, slow: Option<Slow<'a>>) -> Self {
        Self {
            limit,
            started: Instant::now(),
            slow: Cell::new(slow),
        }
    }

    /// How long to wait before asking again; a [`ErrorKind::TimedOut`] error
    /// when the time is up. Tells the user when it is time for that.
    fn left(&self) -> io::Result<Duration> {
        let passed = self.started.elapsed();
        let left = self.limit.saturating_sub(passed);
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        let Some(slow) = self.slow.take() else {
            return Ok(left);
        };
        if passed < slow.after {
            let until_told = slow.after - passed;
            self.slow.set(Some(slow));
            return Ok(left.min(until_told));
        }
        (slow.tell)();
        Ok(left)
    }

    /// `finished`, after killing the `child` that it says did not end.
    fn or_kill<T>(&self, mut child: Child, finished: io::Result<T>) -> io::Result<T> {
        finished.map_err(|err| {
            let _ = child.kill();
            let _ = child.wait();
            match err.kind() {
                ErrorKind::TimedOut => io::Error::new(
                    ErrorKind::TimedOut,
                    format!("no answer within {} seconds", self.limit.as_secs()),
                ),
                _ => err,
            }
        })
    }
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

fn received(pipe: &Receiver<io::Result<Vec<u8>>>, wait: &Wait) -> io::Result<Vec<u8>> {
    loop {
        match pipe.recv_timeout(wait.left()?) {
            Ok(printed) => return printed,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err(ErrorKind::BrokenPipe.into()),
        }
    }
}

/// The exit status. A command that has closed its output usually ends at once.
fn ended(child: &mut Child, wait: &Wait) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        std::thread::sleep(wait.left()?.min(Duration::from_millis(5)));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A shell in a directory that always exists. Started in a working directory
    /// that another test is deleting, it writes a complaint to stderr. It has a
    /// `PATH` of its own, since another test may change this process's while it
    /// starts, and `sleep` must be found.
    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script])
            .current_dir("/")
            .env("PATH", "/usr/bin:/bin");
        command
    }

    fn run(script: &str, limit: Duration) -> io::Result<Output> {
        output(&mut shell(script), limit)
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

    #[test]
    fn input_is_passed_on_or_ignored() {
        let long = "x".repeat(200_000);
        for (script, printed) in [("wc -c | tr -d ' '", "200000\n"), ("echo done", "done\n")] {
            let result = answer(
                &mut shell(script),
                Some(&long),
                Duration::from_secs(30),
                None,
            );
            assert_eq!(String::from_utf8(result.unwrap().stdout).unwrap(), printed);
        }
    }

    #[test]
    fn a_slow_command_is_explained_once_and_a_quick_one_never() {
        // Far apart, so a busy machine cannot reach the limit before telling.
        for (script, limit, explained) in [("exec sleep 60", 2_000, 1), ("exit 0", 30_000, 0)] {
            let count = Cell::new(0);
            let tell = || count.set(count.get() + 1);
            let after = Duration::from_millis(if explained == 1 { 20 } else { 20_000 });
            let slow = Slow { after, tell: &tell };
            let limit = Duration::from_millis(limit);
            let result = status(&mut shell(script), limit, Some(slow));
            assert_eq!(result.is_err(), explained == 1);
            assert_eq!(count.get(), explained, "{script}");
        }
    }
}
