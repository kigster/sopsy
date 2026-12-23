//! The mount table on macOS: `getfsstat(2)`.

use super::{Mount, Storage};
use crate::git::path_from_bytes;

/// The mount at `point` of a file system of type `kind`. `is_local` is its
/// `MNT_LOCAL` flag, which network file systems and autofs lack. A FUSE file
/// system can set the flag although its files are on another machine.
pub(super) fn mount(point: &[u8], kind: &[u8], is_local: bool) -> Mount {
    let is_fuse = String::from_utf8_lossy(kind).contains("fuse");
    Mount {
        point: path_from_bytes(point),
        storage: match (is_local, is_fuse) {
            (false, _) => Storage::Network,
            (true, true) => Storage::Unclear,
            (true, false) => Storage::Volume,
        },
    }
}

/// The mounts the kernel knows. `MNT_NOWAIT` returns what it has cached, so no
/// file server is asked.
#[cfg(target_os = "macos")]
pub(super) fn read_mounts() -> std::io::Result<Vec<Mount>> {
    // SAFETY: with a null buffer `getfsstat` only returns the mount count.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    let count = usize::try_from(count).map_err(|_| std::io::Error::last_os_error())?;
    // Room for a few that are mounted between the two calls.
    let mut entries: Vec<libc::statfs> = Vec::with_capacity(count + 8);
    let size = entries.capacity() * size_of::<libc::statfs>();
    let size = libc::c_int::try_from(size).map_err(std::io::Error::other)?;
    // SAFETY: the buffer is valid for `size` bytes, and `getfsstat` writes at
    // most that many.
    let written = unsafe { libc::getfsstat(entries.as_mut_ptr(), size, libc::MNT_NOWAIT) };
    let written = usize::try_from(written).map_err(|_| std::io::Error::last_os_error())?;
    // SAFETY: `getfsstat` filled in the first `written` entries, which is never
    // more than fit in the buffer.
    unsafe { entries.set_len(written.min(entries.capacity())) };
    Ok(entries
        .iter()
        .map(|entry| {
            mount(
                &c_bytes(&entry.f_mntonname),
                &c_bytes(&entry.f_fstypename),
                entry.f_flags & libc::MNT_LOCAL as u32 != 0,
            )
        })
        .collect())
}

/// The bytes of a C string field, up to its NUL.
#[cfg(target_os = "macos")]
fn c_bytes(field: &[libc::c_char]) -> Vec<u8> {
    field
        .iter()
        .take_while(|&&character| character != 0)
        .map(|&character| character as u8)
        .collect()
}
