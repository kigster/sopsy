//! Showing a secret once, on a screen that is cleared afterwards.
//!
//! The terminal's alternate screen (the one `less` uses) is restored to what it
//! was before, and most terminals keep it out of their scrollback. A terminal
//! without one shows the secret on its normal screen, which is then cleared.
//! The scrollback itself is left alone, since it holds the user's earlier work.
//!
//! SIGKILL ends sopsy with the secret still on the screen: no program can
//! handle it.

use std::io::{IsTerminal, Write};

use super::Ui;
use crate::error::{Error, Result};

/// Enter the alternate screen, clear it, and go to its first row.
const OPEN: &[u8] = b"\x1b[?1049h\x1b[2J\x1b[1;1H";
/// Clear it and leave it.
const CLOSE: &[u8] = b"\x1b[2J\x1b[1;1H\x1b[?1049l";

/// The alternate screen, until this is dropped or a signal ends sopsy.
struct SecretScreen {
    #[cfg(unix)]
    _handlers: crate::signals::Handlers,
}

impl SecretScreen {
    fn open() -> Result<Self> {
        // First the handlers, so that no signal finds the secret without them.
        let screen = Self {
            #[cfg(unix)]
            _handlers: crate::signals::Handlers::install(
                &[
                    libc::SIGINT,
                    libc::SIGTERM,
                    libc::SIGHUP,
                    libc::SIGQUIT,
                    libc::SIGTSTP,
                ],
                close_and_exit,
            ),
        };
        print_unbuffered(&[OPEN])?;
        Ok(screen)
    }
}

impl Drop for SecretScreen {
    fn drop(&mut self) {
        let _ = print_unbuffered(&[CLOSE]);
    }
}

/// Ctrl-Z ends sopsy too: suspended, it would leave the shell on this screen.
#[cfg(unix)]
extern "C" fn close_and_exit(signal: libc::c_int) {
    // SAFETY: both are async-signal-safe, and `CLOSE` is valid for its length.
    unsafe {
        libc::write(libc::STDOUT_FILENO, CLOSE.as_ptr().cast(), CLOSE.len());
        libc::_exit(128 + signal);
    }
}

/// Print past the standard output's buffer, which would keep a copy.
fn print_unbuffered(parts: &[&[u8]]) -> std::io::Result<()> {
    let mut stdout = std::io::stdout();
    stdout.flush()?;
    #[cfg(unix)]
    let mut stdout = {
        use std::os::fd::AsFd;
        std::fs::File::from(stdout.as_fd().try_clone_to_owned()?)
    };
    for part in parts {
        stdout.write_all(part)?;
    }
    stdout.flush()
}

/// Drop what was typed before now: an ENTER typed ahead is no answer to a
/// question that was not on the screen yet.
fn discard_typed_ahead() {
    #[cfg(unix)]
    // SAFETY: tcflush takes no pointers. It fails harmlessly off a terminal.
    unsafe {
        libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
    }
}

impl Ui {
    /// Whether a person can both see a secret and answer: standard input must
    /// be a terminal too, since a pipe would answer for them.
    pub(crate) fn can_show_a_secret(&self) -> bool {
        #[cfg(test)]
        if self.script.is_some() {
            return true;
        }
        self.interactive && std::io::stdin().is_terminal()
    }

    /// Show `secret` between what `before` and `after` print until the user
    /// types `word` at `prompt`, then clear it all. It is cleared as well when
    /// they cancel. A word, because one stray ENTER must not count.
    pub(crate) fn show_secret_until_typed(
        &self,
        secret: &str,
        before: impl FnOnce(&Self),
        after: impl FnOnce(&Self),
        prompt: &str,
        word: &str,
    ) -> Result<()> {
        if !self.can_show_a_secret() {
            return Err(Error::NonInteractive {
                prompt: prompt.to_string(),
                flag: "an interactive terminal".into(),
            });
        }
        let _screen = SecretScreen::open()?;
        before(self);
        print_unbuffered(&[b"\n", secret.as_bytes(), b"\n\n"])?;
        after(self);
        discard_typed_ahead();
        loop {
            print!("{prompt} ");
            std::io::stdout().flush()?;
            if self.read_answer(prompt)?.trim().eq_ignore_ascii_case(word) {
                return Ok(());
            }
        }
    }

    /// One typed line. The end of the input is a cancel.
    fn read_answer(&self, _prompt: &str) -> Result<String> {
        #[cfg(test)]
        if let Some(answer) = self.scripted_answer(_prompt) {
            return Ok(super::scripted_text(_prompt, answer?, ""));
        }
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 {
            return Err(Error::Canceled);
        }
        Ok(line)
    }
}
