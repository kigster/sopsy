//! The mount table on Linux: `/proc/self/mountinfo`, described in
//! <https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html>.

use super::{Mount, Storage};
use crate::git::path_from_bytes;

/// File systems whose files are on another machine, or on the host of a
/// virtual one. `autofs` is a mount point waiting for one of them.
const NETWORK_TYPES: &[&str] = &[
    "9p",
    "afs",
    "autofs",
    "beegfs",
    "ceph",
    "cifs",
    "coda",
    "fuse.ceph",
    "fuse.ceph-fuse",
    "fuse.curlftpfs",
    "fuse.davfs2",
    "fuse.gcsfuse",
    "fuse.glusterfs",
    "fuse.gvfsd-fuse",
    "fuse.rclone",
    "fuse.s3fs",
    "fuse.sshfs",
    "lustre",
    "ncpfs",
    "nfs",
    "nfs4",
    "orangefs",
    "smb3",
    "smbfs",
];

/// File systems that share a virtual machine host's folders, which may in turn
/// be anywhere.
const HOST_SHARE_TYPES: &[&str] = &["prl_fs", "vboxsf", "virtiofs", "vmhgfs"];

/// The mounts `mountinfo` lists. A line that does not parse is skipped.
pub(super) fn parse_mountinfo(mountinfo: &[u8]) -> Vec<Mount> {
    mountinfo
        .split(|&byte| byte == b'\n')
        .filter_map(parse_line)
        .collect()
}

/// A line is `ID PARENT MAJOR:MINOR ROOT POINT OPTIONS [TAG…] - TYPE SOURCE …`.
fn parse_line(line: &[u8]) -> Option<Mount> {
    let mut fields = line.split(|&byte| byte == b' ');
    let point = fields.nth(4)?;
    let kind = fields.skip_while(|field| *field != b"-").nth(1)?;
    Some(Mount {
        point: path_from_bytes(&unescape(point)),
        storage: storage_of(&String::from_utf8_lossy(kind)),
    })
}

/// `fuseblk` is FUSE on a disk of this machine, such as NTFS. Any other FUSE
/// type not listed above could be anything.
fn storage_of(kind: &str) -> Storage {
    if NETWORK_TYPES.contains(&kind) {
        Storage::Network
    } else if kind == "fuse" || kind.starts_with("fuse.") || HOST_SHARE_TYPES.contains(&kind) {
        Storage::Unclear
    } else {
        Storage::Volume
    }
}

/// Undo the kernel's escapes: a space, tab, newline or backslash is written as
/// `\` and three octal digits.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, tail)) = rest.split_first() {
        match rest {
            [
                b'\\',
                high @ b'0'..=b'3',
                middle @ b'0'..=b'7',
                low @ b'0'..=b'7',
                after @ ..,
            ] => {
                plain.push((high - b'0') * 64 + (middle - b'0') * 8 + (low - b'0'));
                rest = after;
            }
            _ => {
                plain.push(first);
                rest = tail;
            }
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_escapes_are_undone_and_other_backslashes_kept() {
        assert_eq!(
            unescape(br"/a\040b\011c\012d\134e\9\04"),
            b"/a b\tc\nd\\e\\9\\04"
        );
    }
}
