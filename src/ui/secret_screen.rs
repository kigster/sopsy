//! Showing a secret once, on a screen that is cleared afterwards.
//!
//! The terminal's alternate screen (the one `less` uses) is restored to what it
//! was before, and most terminals keep it out of their scrollback. A terminal
//! without one shows the secret on its normal screen, which is then cleared.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::cursor::MoveTo;
use crossterm::terminal::{Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen};

use super::Ui;
use crate::error::Result;

/// Whether a secret may be on the screen now.
static SHOWING: AtomicBool = AtomicBool::new(false);

/// The alternate screen, until this is dropped.
struct SecretScreen;

impl SecretScreen {
    fn open() -> Result<Self> {
        SHOWING.store(true, Ordering::SeqCst);
        let screen = Self;
        crossterm::execute!(
            std::io::stdout(),
            EnterAlternateScreen,
            Clear(ClearType::All),
            MoveTo(0, 0)
        )?;
        Ok(screen)
    }
}

impl Drop for SecretScreen {
    fn drop(&mut self) {
        hide();
    }
}

/// Clear the secret off the screen, if one is there. Also for a signal handler,
/// which ends the process without dropping anything. The scrollback is left
/// alone, since it holds the user's earlier work.
pub(crate) fn hide() {
    if SHOWING.swap(false, Ordering::SeqCst) {
        let _ = crossterm::execute!(
            std::io::stdout(),
            Clear(ClearType::All),
            MoveTo(0, 0),
            LeaveAlternateScreen
        );
    }
}

/// Print `secret` between blank lines, past the standard output's buffer,
/// which would keep a copy.
fn print_unbuffered(secret: &str) -> std::io::Result<()> {
    let mut stdout = std::io::stdout();
    stdout.flush()?;
    #[cfg(unix)]
    let mut stdout = {
        use std::os::fd::AsFd;
        std::fs::File::from(stdout.as_fd().try_clone_to_owned()?)
    };
    stdout.write_all(b"\n")?;
    stdout.write_all(secret.as_bytes())?;
    stdout.write_all(b"\n\n")
}

impl Ui {
    /// Show `secret` between what `before` and `after` print, wait for ENTER at
    /// `prompt`, and clear it all. It is cleared as well when the user cancels.
    pub(crate) fn show_secret_once(
        &self,
        secret: &str,
        before: impl FnOnce(&Self),
        after: impl FnOnce(&Self),
        prompt: &str,
    ) -> Result<()> {
        self.ensure_interactive(prompt, "an interactive terminal")?;
        let screen = SecretScreen::open()?;
        before(self);
        print_unbuffered(secret)?;
        after(self);
        let answer = self.press_enter(prompt);
        drop(screen);
        answer
    }
}
