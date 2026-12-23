//! Keeping a private key that sopsy holds in memory from outliving its use.
//!
//! Best effort: a buffer that grew may have left a copy behind, and nothing
//! here reaches what another process, such as `age-keygen`, held.

/// Overwrite `bytes` with zeros, in a way the compiler may not drop although
/// they are about to be freed.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, exclusive reference.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// [`wipe`] for a string, which is left empty.
pub(crate) fn wipe_string(text: &mut String) {
    wipe(&mut std::mem::take(text).into_bytes());
}

/// While this lives, a crash of sopsy writes no core dump, which would hold the
/// key. Programs sopsy starts meanwhile write none either, unless they ask to.
pub(crate) struct NoCoreDumps {
    #[cfg(unix)]
    before: Option<libc::rlimit>,
    #[cfg(target_os = "linux")]
    dumpable: libc::c_int,
}

impl NoCoreDumps {
    #[cfg(unix)]
    pub(crate) fn start() -> Self {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is valid for getrlimit to fill in.
        let known = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } == 0;
        let before = known.then_some(limit);
        if let Some(before) = before {
            // Only the soft limit, so that it can be raised again.
            set_core_limit(&libc::rlimit {
                rlim_cur: 0,
                ..before
            });
        }
        Self {
            before,
            #[cfg(target_os = "linux")]
            dumpable: forbid_dumps(),
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn start() -> Self {
        Self {}
    }
}

#[cfg(unix)]
impl Drop for NoCoreDumps {
    fn drop(&mut self) {
        if let Some(before) = &self.before {
            set_core_limit(before);
        }
        #[cfg(target_os = "linux")]
        set_dumpable(self.dumpable);
    }
}

#[cfg(unix)]
fn set_core_limit(limit: &libc::rlimit) {
    // SAFETY: `limit` is a valid reference. Lowering the soft limit, or raising
    // it back up to the hard one, is always allowed.
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, limit) };
}

/// Linux ignores the limit when a program collects the dumps, so forbid them
/// for the process too. Returns the setting to restore.
#[cfg(target_os = "linux")]
fn forbid_dumps() -> libc::c_int {
    // SAFETY: PR_GET_DUMPABLE takes no argument and touches no memory.
    let before = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    set_dumpable(0);
    before
}

#[cfg(target_os = "linux")]
fn set_dumpable(dumpable: libc::c_int) {
    // Only 0 and 1 can be set.
    if dumpable == 0 || dumpable == 1 {
        // SAFETY: PR_SET_DUMPABLE takes one integer and touches no memory.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, dumpable as libc::c_ulong, 0, 0, 0) };
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn core_limit() -> libc::rlim_t {
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: as in `NoCoreDumps::start`.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        limit.rlim_cur
    }

    #[test]
    fn wiping_leaves_only_zeros() {
        let mut bytes = *b"AGE-SECRET-KEY-1X";
        wipe(&mut bytes);
        assert_eq!(bytes, [0; 17]);
        let mut text = "AGE-SECRET-KEY-1X".to_string();
        wipe_string(&mut text);
        assert_eq!(text, "");
    }

    #[test]
    #[serial_test::serial(core_limit)]
    fn core_dumps_are_off_only_while_the_guard_lives() {
        let before = core_limit();
        let guard = NoCoreDumps::start();
        assert_eq!(core_limit(), 0);
        drop(guard);
        assert_eq!(core_limit(), before);
    }
}
