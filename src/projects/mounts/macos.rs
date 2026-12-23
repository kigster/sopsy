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
    let entries = read_whole_table(count + 8, read_entries)?;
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

/// The table that `read` returns, given room for at least `capacity` entries.
///
/// The kernel cuts a table that does not fit without saying so, and a project
/// on a mount that was cut off would look local. A table that fills its room is
/// therefore read again with more, and is an error if that keeps happening.
fn read_whole_table<Entry>(
    mut capacity: usize,
    mut read: impl FnMut(usize) -> std::io::Result<Vec<Entry>>,
) -> std::io::Result<Vec<Entry>> {
    const ATTEMPTS: usize = 4;
    for _ in 0..ATTEMPTS {
        let entries = read(capacity)?;
        if entries.len() < capacity {
            return Ok(entries);
        }
        capacity *= 2;
    }
    Err(std::io::Error::other("the mount table keeps growing"))
}

/// The first `capacity` entries of the mount table.
#[cfg(target_os = "macos")]
fn read_entries(capacity: usize) -> std::io::Result<Vec<libc::statfs>> {
    let mut entries: Vec<libc::statfs> = Vec::with_capacity(capacity);
    let size = libc::c_int::try_from(capacity * size_of::<libc::statfs>())
        .map_err(std::io::Error::other)?;
    // SAFETY: the buffer is valid for `size` bytes, and `getfsstat` writes at
    // most that many.
    let written = unsafe { libc::getfsstat(entries.as_mut_ptr(), size, libc::MNT_NOWAIT) };
    let written = usize::try_from(written).map_err(|_| std::io::Error::last_os_error())?;
    // SAFETY: `getfsstat` filled in the first `written` entries, which is never
    // more than fit in the buffer.
    unsafe { entries.set_len(written.min(capacity)) };
    Ok(entries)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Read a table of `mounts` entries, starting with room for `capacity`.
    fn read(mounts: usize, capacity: usize) -> std::io::Result<Vec<usize>> {
        read_whole_table(capacity, |room| Ok((0..mounts.min(room)).collect()))
    }

    #[test]
    fn a_table_that_may_be_cut_short_is_read_again() {
        assert_eq!(read(3, 4).unwrap().len(), 3);
        assert_eq!(read(4, 4).unwrap().len(), 4);
        assert_eq!(read(20, 4).unwrap().len(), 20);
    }

    #[test]
    fn a_table_that_never_fits_is_an_error() {
        assert!(read(usize::MAX, 4).is_err());
    }
}
