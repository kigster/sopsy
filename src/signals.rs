//! Handling signals for a short while, and putting back what was there.
//!
//! SIGKILL and SIGSTOP cannot be handled by any program.

#[cfg(unix)]
pub(crate) use unix::{Handlers, Interrupts};

#[cfg(not(unix))]
pub(crate) use elsewhere::Interrupts;

#[cfg(unix)]
mod unix {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Handlers for some signals, until this is dropped.
    pub(crate) struct Handlers(Vec<(libc::c_int, libc::sigaction)>);

    impl Handlers {
        /// Run `handler` on each of `signals`. It may call only functions that
        /// are async-signal-safe: `write` and `_exit`, but neither printing nor
        /// allocating.
        pub(crate) fn install(
            signals: &[libc::c_int],
            handler: extern "C" fn(libc::c_int),
        ) -> Self {
            let mut previous = Vec::with_capacity(signals.len());
            for &signal in signals {
                // SAFETY: a zeroed sigaction is a valid one with no flags and an
                // empty mask, and both pointers are valid.
                unsafe {
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = handler as *const () as libc::sighandler_t;
                    action.sa_flags = libc::SA_RESTART;
                    let mut before: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(signal, &action, &mut before) == 0 {
                        previous.push((signal, before));
                    }
                }
            }
            Self(previous)
        }
    }

    impl Drop for Handlers {
        fn drop(&mut self) {
            for (signal, before) in &self.0 {
                // SAFETY: `before` is what sigaction itself returned.
                unsafe { libc::sigaction(*signal, before, std::ptr::null_mut()) };
            }
        }
    }

    static INTERRUPTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn remember(_signal: libc::c_int) {
        INTERRUPTED.store(true, Ordering::SeqCst);
    }

    /// While this lives, Ctrl-C and the like do not end sopsy, so that it can
    /// put back what it changed. They still end the program it is running.
    pub(crate) struct Interrupts {
        _handlers: Handlers,
    }

    impl Interrupts {
        pub(crate) fn hold() -> Self {
            INTERRUPTED.store(false, Ordering::SeqCst);
            let signals = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];
            Self {
                _handlers: Handlers::install(&signals, remember),
            }
        }

        /// Whether a signal came since [`Self::hold`]. `false` when none is held.
        pub(crate) fn seen() -> bool {
            INTERRUPTED.load(Ordering::SeqCst)
        }
    }

    impl Drop for Interrupts {
        fn drop(&mut self) {
            INTERRUPTED.store(false, Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        #[serial_test::serial]
        fn a_held_signal_is_remembered_until_the_guard_goes() {
            assert!(!Interrupts::seen());
            let held = Interrupts::hold();
            // SAFETY: the signal is handled while `held` lives.
            unsafe { libc::raise(libc::SIGQUIT) };
            assert!(Interrupts::seen());
            drop(held);
            assert!(!Interrupts::seen());
        }
    }
}

#[cfg(not(unix))]
mod elsewhere {
    pub(crate) struct Interrupts;

    impl Interrupts {
        pub(crate) fn hold() -> Self {
            Self
        }

        pub(crate) fn seen() -> bool {
            false
        }
    }
}
