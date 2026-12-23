//! What kind of storage a project is on, from the kernel's mount table.
//!
//! Reading the table never contacts a file server, so a dead network mount
//! cannot hang it, as a `stat` of a path on that mount could.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;

/// The storage a project is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Location {
    /// The volume that holds `/` or the user's home: always there.
    Local,
    /// Any other volume of this machine, internal or external, mounted here.
    Mounted(PathBuf),
    /// A file server's, mounted here.
    Network(PathBuf),
    /// It could not be told.
    Unknown,
}

/// What a file system's type says about where its files are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Storage {
    Volume,
    Network,
    Unclear,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    point: PathBuf,
    storage: Storage,
}

/// The file systems mounted now, in the order they were mounted.
#[derive(Debug, Default)]
pub(super) struct MountTable {
    mounts: Vec<Mount>,
    /// The user's home directory, without symlinks.
    home: Option<PathBuf>,
}

/// macOS shows this volume's folders under `/` (`/Users` is really
/// `/System/Volumes/Data/Users`).
const MACOS_DATA_VOLUME: &str = "/System/Volumes/Data";

impl MountTable {
    /// The kernel's mount table as it is now.
    pub(super) fn read() -> io::Result<Self> {
        Ok(Self {
            mounts: read_mounts()?,
            home: crate::keystore::home_dir().and_then(|home| home.canonicalize().ok()),
        })
    }

    /// The storage that holds `path`, which must have no symlinks in it.
    pub(super) fn location_of(&self, path: &Path) -> Location {
        let Some(mount) = self.mount_of(path) else {
            return Location::Unknown;
        };
        match mount.storage {
            Storage::Network => Location::Network(mount.point.clone()),
            _ if self.is_always_there(mount) => Location::Local,
            Storage::Volume => Location::Mounted(mount.point.clone()),
            Storage::Unclear => Location::Unknown,
        }
    }

    /// The mount that holds `path`: the longest mount point it lies under, and
    /// the newest where several share one.
    fn mount_of(&self, path: &Path) -> Option<&Mount> {
        self.mounts
            .iter()
            .filter(|mount| path.starts_with(&mount.point))
            .max_by_key(|mount| mount.point.components().count())
    }

    fn is_always_there(&self, mount: &Mount) -> bool {
        let holds_home = || {
            self.home
                .as_deref()
                .and_then(|home| self.mount_of(home))
                .is_some_and(|home_mount| home_mount.point == mount.point)
        };
        mount.point == Path::new("/") || mount.point == Path::new(MACOS_DATA_VOLUME) || holds_home()
    }
}

#[cfg(target_os = "macos")]
use macos::read_mounts;

#[cfg(target_os = "linux")]
fn read_mounts() -> io::Result<Vec<Mount>> {
    /// Many times what a machine with thousands of mounts needs.
    const SIZE_LIMIT: u64 = 16 * 1024 * 1024;
    let mountinfo = crate::regular_file::read(Path::new("/proc/self/mountinfo"), SIZE_LIMIT)?;
    Ok(linux::parse_mountinfo(&mountinfo))
}

/// Elsewhere every location is unknown.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_mounts() -> io::Result<Vec<Mount>> {
    Ok(Vec::new())
}

#[cfg(test)]
impl MountTable {
    /// A canned macOS table: `/`, the data volume, and `mounts` as
    /// `(mount point, type, whether MNT_LOCAL is set)`.
    pub(super) fn macos(mounts: &[(&str, &str, bool)]) -> Self {
        let system = [("/", "apfs", true), (MACOS_DATA_VOLUME, "apfs", true)];
        Self {
            mounts: system
                .iter()
                .chain(mounts)
                .map(|(point, kind, local)| macos::mount(point.as_bytes(), kind.as_bytes(), *local))
                .collect(),
            home: Some("/Users/ada".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mounted(point: &str) -> Location {
        Location::Mounted(point.into())
    }

    fn network(point: &str) -> Location {
        Location::Network(point.into())
    }

    fn assert_locations(table: &MountTable, expected: &[(&str, Location)]) {
        for (path, location) in expected {
            assert_eq!(&table.location_of(Path::new(path)), location, "{path}");
        }
    }

    #[test]
    fn macos_locations() {
        let table = MountTable::macos(&[
            ("/dev", "devfs", true),
            ("/Volumes/Data", "apfs", true),
            ("/Volumes/USB stick", "exfat", true),
            ("/Volumes/share", "smbfs", false),
            ("/System/Volumes/Data/home", "autofs", false),
            ("/Volumes/ssh", "macfuse", true),
        ]);
        assert_locations(
            &table,
            &[
                ("/Users/ada/project", Location::Local),
                ("/System/Volumes/Data/Users/ada/project", Location::Local),
                // An internal volume can be unmounted like an external one.
                ("/Volumes/Data/project", mounted("/Volumes/Data")),
                ("/Volumes/USB stick/project", mounted("/Volumes/USB stick")),
                ("/Volumes/share/project", network("/Volumes/share")),
                (
                    "/System/Volumes/Data/home/ada",
                    network("/System/Volumes/Data/home"),
                ),
                // Not on /Volumes/Data, whose name it only starts with.
                ("/Volumes/Data2/project", Location::Local),
                // FUSE says it is local, but it may still be sshfs.
                ("/Volumes/ssh/project", Location::Unknown),
            ],
        );
    }

    #[test]
    fn linux_locations() {
        let mountinfo = br"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:21 / /proc rw,nosuid shared:2 master:1 - proc proc rw
30 22 8:2 / /home rw,relatime shared:3 - xfs /dev/sda2 rw
31 22 8:3 / /data rw,relatime - ext4 /dev/sda3 rw
32 22 8:17 / /media/ada/USB\040stick rw,nosuid shared:4 - vfat /dev/sdb1 rw
33 22 0:50 / /mnt/nfs rw shared:5 - nfs4 server:/export rw,addr=192.0.2.1
34 22 0:51 / /mnt/share rw shared:6 - cifs //server/share rw
35 22 0:52 / /mnt/ssh rw shared:7 - fuse.sshfs ada@host: rw
36 22 0:53 / /mnt/merged rw shared:8 - fuse.mergerfs a:b rw
37 22 8:33 / /mnt/ntfs rw shared:9 - fuseblk /dev/sdc1 rw
38 22 0:54 / /mnt/auto rw shared:10 - autofs systemd-1 rw
39 38 8:49 / /mnt/auto rw shared:11 - ext4 /dev/sdd1 rw
40 22 0:55 / /mnt/idle rw shared:12 - autofs systemd-1 rw
41 22 0:56 / /mnt/c rw - 9p C:\134 rw
not a mount line
";
        let table = MountTable {
            mounts: linux::parse_mountinfo(mountinfo),
            home: Some("/home/ada".into()),
        };
        assert_eq!(table.mounts.len(), 14);
        assert_locations(
            &table,
            &[
                ("/srv/project", Location::Local),
                ("/home/ada/project", Location::Local),
                ("/data/project", mounted("/data")),
                ("/database/project", Location::Local),
                (
                    "/media/ada/USB stick/project",
                    mounted("/media/ada/USB stick"),
                ),
                ("/mnt/nfs/project", network("/mnt/nfs")),
                ("/mnt/share/project", network("/mnt/share")),
                ("/mnt/ssh/project", network("/mnt/ssh")),
                ("/mnt/merged/project", Location::Unknown),
                ("/mnt/ntfs/project", mounted("/mnt/ntfs")),
                // The disk mounted over its automount point, and an idle one.
                ("/mnt/auto/project", mounted("/mnt/auto")),
                ("/mnt/idle/project", network("/mnt/idle")),
                ("/mnt/c/project", network("/mnt/c")),
            ],
        );
    }

    #[test]
    fn a_home_on_a_file_server_is_a_network_location() {
        let mut table = MountTable::macos(&[("/Network/homes", "nfs", false)]);
        table.home = Some("/Network/homes/ada".into());
        assert_locations(
            &table,
            &[("/Network/homes/ada/project", network("/Network/homes"))],
        );
    }

    #[test]
    fn without_a_mount_table_the_location_is_unknown() {
        assert_locations(
            &MountTable::default(),
            &[("/home/ada/project", Location::Unknown)],
        );
    }

    /// The real table of the machine running the tests names the root volume.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    #[serial_test::serial]
    fn the_real_mount_table_has_a_root() {
        let table = MountTable::read().unwrap();
        assert!(
            table
                .mounts
                .iter()
                .any(|mount| mount.point == Path::new("/")),
            "{table:?}"
        );
    }
}
