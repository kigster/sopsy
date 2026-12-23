//! `projects.csv`: the projects sopsy was used in, one row each.
//!
//! The columns are `first_used` (UTC, RFC 3339), `location`, `mount_point`
//! (empty unless the location has one) and `path`. A row this version does not
//! understand is left as it is.

use std::cell::OnceCell;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::mounts::{Location, MountTable};
use super::{Listed, OutOfReach};
use crate::config::CONFIG_FILE_NAME;
use crate::git::path_from_bytes;
use crate::regular_file;
use crate::user_files::{self, Record};

const HEADER: &[&str] = &["first_used", "location", "mount_point", "path"];

/// Room for tens of thousands of projects. A longer list is left alone.
const SIZE_LIMIT: u64 = 4 * 1024 * 1024;

/// Reads the mount table. A parameter, so tests need no real mounts.
pub(super) type ReadMounts<'a> = &'a dyn Fn() -> io::Result<MountTable>;

/// Make the list `file` hold `project` and no project that is gone.
///
/// The file is read once, and written only when a row is added or removed. The
/// mount table is read, at most once, only to add a project or when another one
/// is on a mounted volume. A debug build leaves the developer's own list alone.
pub(super) fn update(file: &Path, project: &Path, read_mounts: ReadMounts) -> io::Result<()> {
    crate::real_home_guard::refuse_write(file).map_err(io::Error::other)?;
    let contents = read(file)?;
    let mounts = Mounts::new(read_mounts);
    let mut is_listed = false;
    let mut kept = Vec::with_capacity(contents.len());
    for record in user_files::records(&contents) {
        match Row::parse(&record) {
            Some(row) if row.path == project => is_listed = true,
            Some(row) if row.is_gone(&mounts) => continue,
            _ => {}
        }
        kept.extend_from_slice(record.raw);
    }
    if kept.len() != contents.len() {
        replace(file, &kept)?;
    }
    if !is_listed {
        append(file, project, &mounts)?;
    }
    Ok(())
}

/// The projects in the list `file` that are not gone, each once. Only the ones
/// within reach are touched.
pub(super) fn known(file: &Path, read_mounts: ReadMounts) -> io::Result<Vec<Listed>> {
    let contents = read(file)?;
    let mounts = Mounts::new(read_mounts);
    let mut known: Vec<Listed> = Vec::new();
    for record in user_files::records(&contents) {
        let Some(row) = Row::parse(&record) else {
            continue;
        };
        if known.iter().any(|listed| listed.path == row.path) {
            continue;
        }
        let out_of_reach = row.out_of_reach(&mounts);
        if out_of_reach.is_none() && row.lacks_config() {
            continue;
        }
        known.push(Listed {
            path: row.path,
            out_of_reach,
        });
    }
    Ok(known)
}

/// The mount table, read when first needed.
struct Mounts<'a> {
    read: ReadMounts<'a>,
    table: OnceCell<MountTable>,
}

impl<'a> Mounts<'a> {
    fn new(read: ReadMounts<'a>) -> Self {
        Self {
            read,
            table: OnceCell::new(),
        }
    }

    /// An unreadable table is an empty one: every location is unknown.
    fn location_of(&self, path: &Path) -> Location {
        self.table
            .get_or_init(|| (self.read)().unwrap_or_default())
            .location_of(path)
    }
}

/// A project in the list.
struct Row {
    location: Location,
    path: PathBuf,
}

impl Row {
    /// The project `record` lists, or `None` when it is not a valid row. A
    /// location this version does not know is [`Location::Unknown`].
    fn parse(record: &Record) -> Option<Self> {
        let [first_used, location, mount_point, path] = record.fields.as_deref()? else {
            return None;
        };
        humantime::parse_rfc3339(std::str::from_utf8(first_used).ok()?).ok()?;
        let path = path_from_bytes(path);
        let mount_point = path_from_bytes(mount_point);
        path.is_absolute().then_some(Self {
            location: match location.as_slice() {
                b"local" => Location::Local,
                b"mounted" => Location::Mounted(mount_point),
                b"network" => Location::Network(mount_point),
                _ => Location::Unknown,
            },
            path,
        })
    }

    /// Whether the project was deleted, moved or stopped using sopsy, rather
    /// than being out of reach for now.
    ///
    /// - A network path is never touched: a dead mount could hang sopsy.
    /// - A project on a mounted volume is gone only while that volume is
    ///   mounted. Its mount point may outlast it as an ordinary folder, so
    ///   the mount table decides, not the folder. It is asked first, because
    ///   a share with a dead server may be mounted there by now.
    /// - A local path is taken to be local still. If one of its folders has
    ///   since become a symlink to a share, looking may wait for that server.
    fn is_gone(&self, mounts: &Mounts) -> bool {
        self.out_of_reach(mounts).is_none() && self.lacks_config()
    }

    /// Why the project's path must not be touched now, if so.
    fn out_of_reach(&self, mounts: &Mounts) -> Option<OutOfReach> {
        match &self.location {
            Location::Local => None,
            Location::Mounted(_) => {
                (mounts.location_of(&self.path) != self.location).then_some(OutOfReach::NotMounted)
            }
            Location::Network(_) => Some(OutOfReach::Network),
            Location::Unknown => Some(OutOfReach::Unknown),
        }
    }

    /// Whether the project has no `.sopsy.yml`, or no folder at all. Any other
    /// error, such as a denied permission, proves nothing.
    fn lacks_config(&self) -> bool {
        self.path
            .join(CONFIG_FILE_NAME)
            .symlink_metadata()
            .is_err_and(|error| error.kind() == ErrorKind::NotFound)
    }
}

/// The contents of `file`, empty when it does not exist.
fn read(file: &Path) -> io::Result<Vec<u8>> {
    match regular_file::read(file, SIZE_LIMIT) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        result => result,
    }
}

fn append(file: &Path, project: &Path, mounts: &Mounts) -> io::Result<()> {
    let first_used = humantime::format_rfc3339_seconds(SystemTime::now()).to_string();
    let location = mounts.location_of(&project.canonicalize()?);
    let (name, mount_point) = match &location {
        Location::Local => ("local", Path::new("")),
        Location::Mounted(point) => ("mounted", point.as_path()),
        Location::Network(point) => ("network", point.as_path()),
        Location::Unknown => ("unknown", Path::new("")),
    };
    user_files::append_row(
        file,
        HEADER,
        &[
            first_used.as_bytes(),
            name.as_bytes(),
            mount_point.as_os_str().as_encoded_bytes(),
            project.as_os_str().as_encoded_bytes(),
        ],
    )
}

/// Replace `file`, or the file a symlink there leads to, in one step: another
/// run reads the old list or the new one. A row it adds in between is lost, and
/// comes back when that project is next used. The new file has mode 0600.
fn replace(file: &Path, contents: &[u8]) -> io::Result<()> {
    let target = file.canonicalize()?;
    let directory = target.parent().ok_or(ErrorKind::InvalidInput)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(contents)?;
    temporary.persist(&target)?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
