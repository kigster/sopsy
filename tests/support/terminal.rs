//! A pseudo-terminal for tests of interactive prompts: the child has it as its
//! controlling terminal, so prompts that open `/dev/tty` never reach the
//! developer's.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(20);
/// What a prompt sends to learn where the cursor is.
const CURSOR_QUERY: &str = "\x1b[6n";

pub struct Terminal {
    child: Child,
    screen: File,
    /// All output so far.
    pub output: String,
    /// How much of it [`Self::expect`] has matched.
    seen: usize,
    /// How much of it was searched for [`CURSOR_QUERY`].
    answered: usize,
}

impl Terminal {
    /// Start `command` on a new terminal of 24 rows and 200 columns.
    pub fn start(mut command: Command) -> Self {
        let size = libc::winsize {
            ws_row: 24,
            ws_col: 200,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (mut ours, mut theirs) = (0, 0);
        // SAFETY: every pointer is valid or null, and openpty fills both
        // descriptors in when it returns 0.
        let (ours, theirs) = unsafe {
            let opened = libc::openpty(
                &mut ours,
                &mut theirs,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &size as *const libc::winsize as *mut libc::winsize,
            );
            assert_eq!(opened, 0, "{}", std::io::Error::last_os_error());
            libc::fcntl(ours, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(theirs, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(ours, libc::F_SETFL, libc::O_NONBLOCK);
            (OwnedFd::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs))
        };
        command
            .env("TERM", "xterm-256color")
            .stdin(theirs.try_clone().unwrap())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs);
        // SAFETY: setsid and ioctl are async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        // `command` holds the child's side open until it is dropped.
        drop(command);
        Self {
            child,
            screen: File::from(ours),
            output: String::new(),
            seen: 0,
            answered: 0,
        }
    }

    /// Start `script` with `sh` on a new terminal, in the place and with the
    /// environment of `sopsy`. The script runs `sopsy` itself as `"$0" "$@"`.
    pub fn start_through_sh(script: &str, sopsy: &Command) -> Self {
        let mut shell = Command::new("/bin/sh");
        shell
            .args(["-c", script])
            .arg(sopsy.get_program())
            .args(sopsy.get_args())
            .current_dir(sopsy.get_current_dir().unwrap());
        for (name, value) in sopsy.get_envs() {
            match value {
                Some(value) => shell.env(name, value),
                None => shell.env_remove(name),
            };
        }
        Self::start(shell)
    }

    /// Wait until the child printed `text` after what was matched before.
    pub fn expect(&mut self, text: &str) -> &mut Self {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(at) = self.output[self.seen..].find(text) {
                self.seen += at + text.len();
                return self;
            }
            assert!(
                self.read() && Instant::now() < deadline,
                "no `{text}` in:\n{}",
                &self.output[self.seen..]
            );
        }
    }

    /// Type `keys`, once the prompt has had time to read them.
    pub fn send(&mut self, keys: &str) -> &mut Self {
        let settled = Instant::now() + Duration::from_millis(300);
        while Instant::now() < settled && self.read() {}
        self.screen.write_all(keys.as_bytes()).unwrap();
        self
    }

    /// Send the child `signal`, by its process id.
    pub fn signal(&self, signal: libc::c_int) {
        // SAFETY: kill takes no pointers, and `child` was not waited for yet.
        assert_eq!(unsafe { libc::kill(self.child.id() as _, signal) }, 0);
    }

    /// Whether the child has ended.
    pub fn has_ended(&mut self) -> bool {
        self.read();
        self.child.try_wait().unwrap().is_some()
    }

    /// Wait for the child to end.
    pub fn finish(&mut self) -> ExitStatus {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let open = self.read();
            if let Some(status) = self.child.try_wait().unwrap() {
                while self.read_now() > 0 {}
                return status;
            }
            assert!(Instant::now() < deadline, "still running:\n{}", self.output);
            if !open {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// Read what there is, waiting a moment for it. `false` once the child has
    /// closed the terminal.
    fn read(&mut self) -> bool {
        let mut poll = libc::pollfd {
            fd: self.screen.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut poll, 1, 50) } <= 0 {
            return true;
        }
        self.read_now() > 0
    }

    fn read_now(&mut self) -> usize {
        let mut buffer = [0; 4096];
        let count = match self.screen.read(&mut buffer) {
            Ok(count) => count,
            Err(err) if err.kind() == ErrorKind::WouldBlock => 0,
            // Linux reports a closed terminal as an I/O error.
            Err(_) => 0,
        };
        self.output
            .push_str(&String::from_utf8_lossy(&buffer[..count]));
        while let Some(at) = self.output[self.answered..].find(CURSOR_QUERY) {
            self.answered += at + CURSOR_QUERY.len();
            self.screen.write_all(b"\x1b[1;1R").unwrap();
        }
        count
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        // macOS keeps the child until its last output was read.
        while matches!(self.child.try_wait(), Ok(None)) {
            self.read();
        }
    }
}
