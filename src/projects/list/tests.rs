//! The rules for adding and dropping rows, on real folders and canned mounts.

use std::cell::Cell;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

use assert_fs::TempDir;

use super::*;

const HEADER_LINE: &str = "first_used,location,mount_point,path\n";
const DATE: &str = "2026-01-02T03:04:05Z";

/// A folder with the list and the project sopsy is "used in".
struct Sandbox {
    _dir: TempDir,
    root: PathBuf,
    current: PathBuf,
    file: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sandbox = Self {
            current: root.join("current"),
            file: root.join("projects.csv"),
            root,
            _dir: dir,
        };
        sandbox.project("current");
        sandbox
    }

    /// Create a project folder.
    fn project(&self, name: impl AsRef<Path>) -> PathBuf {
        let path = self.root.join(name);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join(CONFIG_FILE_NAME), "").unwrap();
        path
    }

    /// Write a list that holds the current project and `rows`.
    fn write_list(&self, rows: &[String]) {
        let current = row("local", "", &self.current);
        let contents = format!("{HEADER_LINE}{current}{}", rows.concat());
        std::fs::write(&self.file, contents).unwrap();
    }

    fn contents(&self) -> String {
        std::fs::read_to_string(&self.file).unwrap()
    }

    fn update_with(&self, table: impl Fn() -> MountTable) {
        update(&self.file, &self.current, &|| Ok(table())).unwrap();
    }

    /// Update the list with only the system volumes mounted.
    fn update(&self) {
        self.update_with(|| MountTable::macos(&[]));
    }

    /// Whether `line` survives an update with `mounts` mounted.
    fn keeps_with(&self, line: &str, mounts: &[(&str, &str, bool)]) -> bool {
        self.write_list(&[line.to_string()]);
        self.update_with(|| MountTable::macos(mounts));
        self.contents().contains(line)
    }

    fn keeps(&self, line: &str) -> bool {
        self.keeps_with(line, &[])
    }
}

fn row(location: &str, mount_point: &str, path: &Path) -> String {
    format!("{DATE},{location},{mount_point},{}\n", path.display())
}

fn listed_paths(file: &Path) -> Vec<PathBuf> {
    user_files::records(&std::fs::read(file).unwrap())
        .filter_map(|record| Row::parse(&record))
        .map(|row| row.path)
        .collect()
}

#[test]
fn a_project_is_added_once_with_its_location() {
    let sandbox = Sandbox::new();
    sandbox.update();
    let contents = sandbox.contents();
    let row = contents.strip_prefix(HEADER_LINE).unwrap();
    let (first_used, rest) = row.split_once(',').unwrap();
    assert!(
        humantime::parse_rfc3339(first_used).is_ok(),
        "{first_used:?}"
    );
    assert_eq!(rest, format!("local,,{}\n", sandbox.current.display()));

    sandbox.update();
    assert_eq!(sandbox.contents(), contents);
}

#[test]
fn a_volume_a_share_and_an_unknown_location_are_recorded_as_such() {
    let sandbox = Sandbox::new();
    let root = sandbox.root.to_str().unwrap().to_string();
    let add = |table: &dyn Fn() -> io::Result<MountTable>| {
        let _ = std::fs::remove_file(&sandbox.file);
        update(&sandbox.file, &sandbox.current, table).unwrap();
        let contents = sandbox.contents();
        let fields: Vec<&str> = contents.lines().nth(1).unwrap().split(',').collect();
        (fields[1].to_string(), fields[2].to_string())
    };
    assert_eq!(
        add(&|| Ok(MountTable::macos(&[(&root, "apfs", true)]))),
        ("mounted".into(), root.clone())
    );
    assert_eq!(
        add(&|| Ok(MountTable::macos(&[(&root, "smbfs", false)]))),
        ("network".into(), root.clone())
    );
    assert_eq!(
        add(&|| Err(ErrorKind::PermissionDenied.into())),
        ("unknown".into(), String::new())
    );
}

#[test]
fn paths_with_csv_syntax_and_other_bytes_are_listed_once() {
    let sandbox = Sandbox::new();
    let mut names: Vec<&[u8]> = vec![b"a,b", b"say \"hi\"", b"two\nlines"];
    // APFS refuses names that are not UTF-8.
    if cfg!(target_os = "linux") {
        names.push(b"caf\xe9");
    }
    let projects: Vec<PathBuf> = names
        .iter()
        .map(|name| sandbox.project(OsStr::from_bytes(name)))
        .collect();
    for project in projects.iter().chain(&projects) {
        update(&sandbox.file, project, &|| Ok(MountTable::macos(&[]))).unwrap();
    }
    assert_eq!(listed_paths(&sandbox.file), projects);
}

#[test]
fn a_local_project_goes_with_its_folder_or_config() {
    let sandbox = Sandbox::new();
    let emptied = sandbox.root.join("emptied");
    std::fs::create_dir(&emptied).unwrap();
    assert!(!sandbox.keeps(&row("local", "", &emptied)));
    assert!(!sandbox.keeps(&row("local", "", &sandbox.root.join("gone"))));
    assert!(!sandbox.keeps(&row("local", "", &sandbox.root.join("gone/too"))));
    assert!(sandbox.keeps(&row("local", "", &sandbox.project("other"))));
    assert_eq!(listed_paths(&sandbox.file).len(), 2);
}

#[test]
fn a_project_behind_a_denied_permission_is_kept() {
    let sandbox = Sandbox::new();
    let locked = sandbox.root.join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, PermissionsExt::from_mode(0o000)).unwrap();
    // Root may look anywhere, so there is nothing to test.
    let is_denied = std::fs::read_dir(&locked).is_err();
    let kept = sandbox.keeps(&row("local", "", &locked.join("project")));
    std::fs::set_permissions(&locked, PermissionsExt::from_mode(0o700)).unwrap();
    assert!(kept || !is_denied);
}

#[test]
fn a_project_on_a_volume_goes_only_while_the_volume_is_mounted() {
    let sandbox = Sandbox::new();
    // The mount point's folder exists throughout, as after an unmount.
    let volume = sandbox.root.join("volume");
    std::fs::create_dir(&volume).unwrap();
    let point = volume.to_str().unwrap();
    let line = row("mounted", point, &volume.join("gone"));

    assert!(sandbox.keeps(&line), "not mounted");
    let sibling = format!("{point}2");
    assert!(
        sandbox.keeps_with(&line, &[(&sibling, "apfs", true)]),
        "only a volume with a longer name is mounted"
    );
    assert!(
        sandbox.keeps_with(&line, &[(point, "smbfs", false)]),
        "a share is mounted in its place"
    );
    assert!(
        !sandbox.keeps_with(&line, &[(point, "apfs", true)]),
        "mounted"
    );
    let present = row("mounted", point, &sandbox.project("volume/present"));
    assert!(sandbox.keeps_with(&present, &[(point, "apfs", true)]));
}

/// The path may lead to a share with a dead server by now.
#[test]
fn the_mount_table_is_read_before_a_path_on_a_volume_is_touched() {
    let sandbox = Sandbox::new();
    let volume = sandbox.root.join("volume");
    let point = volume.to_str().unwrap();
    let line = row("mounted", point, &volume.join("project"));
    sandbox.write_list(std::slice::from_ref(&line));
    // Looked at any earlier, the project would seem gone.
    sandbox.update_with(|| {
        sandbox.project("volume/project");
        MountTable::macos(&[(point, "apfs", true)])
    });
    assert!(sandbox.contents().contains(&line));
}

#[test]
fn network_and_unknown_projects_are_always_kept() {
    let sandbox = Sandbox::new();
    // An unmounted share whose folder is still there.
    let share = sandbox.root.join("share");
    std::fs::create_dir(&share).unwrap();
    let point = share.to_str().unwrap();
    let gone = share.join("gone");
    let line = row("network", point, &gone);
    assert!(sandbox.keeps(&line));
    assert!(sandbox.keeps_with(&line, &[(point, "smbfs", false)]));
    assert!(sandbox.keeps(&row("unknown", "", &gone)));
    assert!(sandbox.keeps(&row("of-a-later-version", "", &gone)));
}

#[test]
fn malformed_rows_stay_when_others_go() {
    let sandbox = Sandbox::new();
    let malformed = [
        "not a row\n".to_string(),
        "\n".to_string(),
        format!("{DATE},local,,\"/never closed\n"),
        format!("{DATE},local,,relative/path\n"),
        format!("{DATE},local,/gone/two-columns-short\n"),
        "yesterday,local,,/gone/without-a-date\n".to_string(),
    ];
    let gone = row("local", "", &sandbox.root.join("gone"));
    let mut rows = malformed.to_vec();
    rows.insert(3, gone.clone());
    sandbox.write_list(&rows);
    let expected = sandbox.contents().replace(&gone, "");
    sandbox.update();
    assert_eq!(sandbox.contents(), expected);
}

#[test]
fn an_up_to_date_list_is_only_read() {
    let sandbox = Sandbox::new();
    sandbox.write_list(&[
        row("local", "", &sandbox.project("other")),
        row("network", "/net", Path::new("/net/project")),
    ]);
    let long_ago = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    let file = std::fs::File::options()
        .write(true)
        .open(&sandbox.file)
        .unwrap();
    file.set_modified(long_ago).unwrap();
    let before = std::fs::metadata(&sandbox.file).unwrap();

    let mount_table_reads = Cell::new(0);
    sandbox.update_with(|| {
        mount_table_reads.set(mount_table_reads.get() + 1);
        MountTable::default()
    });
    let after = std::fs::metadata(&sandbox.file).unwrap();
    assert_eq!(after.modified().unwrap(), long_ago);
    assert_eq!(after.ino(), before.ino());
    assert_eq!(mount_table_reads.get(), 0);
}

#[test]
fn a_symlinked_list_stays_a_link_to_a_private_file() {
    let sandbox = Sandbox::new();
    let dotfiles = sandbox.root.join("dotfiles");
    std::fs::create_dir(&dotfiles).unwrap();
    let target = dotfiles.join("list.csv");
    symlink("dotfiles/list.csv", &sandbox.file).unwrap();
    std::fs::write(&target, row("local", "", &sandbox.root.join("gone"))).unwrap();

    sandbox.update();
    assert!(sandbox.file.symlink_metadata().unwrap().is_symlink());
    assert_eq!(
        listed_paths(&target),
        std::slice::from_ref(&sandbox.current)
    );
    let mode = std::fs::metadata(&target).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(std::fs::read_dir(&dotfiles).unwrap().count(), 1);
}

#[test]
fn a_project_that_comes_back_is_added_again() {
    let sandbox = Sandbox::new();
    let moved = sandbox.project("moved");
    let table = || Ok(MountTable::macos(&[]));
    update(&sandbox.file, &moved, &table).unwrap();
    std::fs::rename(&moved, sandbox.root.join("away")).unwrap();
    sandbox.update();
    assert_eq!(
        listed_paths(&sandbox.file),
        std::slice::from_ref(&sandbox.current)
    );
    std::fs::rename(sandbox.root.join("away"), &moved).unwrap();
    update(&sandbox.file, &moved, &table).unwrap();
    assert_eq!(
        listed_paths(&sandbox.file),
        [sandbox.current.clone(), moved]
    );
}

#[test]
fn a_list_that_is_not_a_file_is_an_error() {
    let sandbox = Sandbox::new();
    std::fs::create_dir(&sandbox.file).unwrap();
    assert!(update(&sandbox.file, &sandbox.current, &MountTable::read).is_err());
}

/// The NUL makes the path impossible to create, should the guard fail.
#[test]
fn a_debug_build_leaves_the_developers_own_list_alone() {
    let sandbox = Sandbox::new();
    let file = crate::real_home_guard::developers_config_directory().join("a\0b/projects.csv");
    let error = update(&file, &sandbox.current, &MountTable::read).unwrap_err();
    assert!(error.to_string().contains("refuses to write"), "{error}");
}

/// Runs that add and drop rows at once lose at most a row, never the format.
#[test]
fn updates_at_once_leave_a_valid_list() {
    let sandbox = Sandbox::new();
    let gone: Vec<String> = (0..20)
        .map(|number| row("local", "", &sandbox.root.join(format!("gone{number}"))))
        .collect();
    sandbox.write_list(&gone);
    let projects: Vec<PathBuf> = (0..8)
        .map(|number| sandbox.project(format!("project{number}")))
        .collect();
    std::thread::scope(|scope| {
        for project in &projects {
            let file = &sandbox.file;
            scope.spawn(move || update(file, project, &|| Ok(MountTable::macos(&[]))).unwrap());
        }
    });
    let contents = std::fs::read(&sandbox.file).unwrap();
    for record in user_files::records(&contents) {
        let is_header = record.raw == HEADER_LINE.as_bytes();
        assert!(is_header || Row::parse(&record).is_some(), "{record:?}");
    }
    // The next use of each brings back any that were lost.
    for project in &projects {
        update(&sandbox.file, project, &|| Ok(MountTable::macos(&[]))).unwrap();
        assert!(listed_paths(&sandbox.file).contains(project));
    }
}

#[test]
fn known_projects_are_listed_once_and_only_reachable_ones_are_touched() {
    let sandbox = Sandbox::new();
    let volume = sandbox.project("volume/app");
    let point = sandbox.root.join("volume");
    let point = point.to_str().unwrap();
    // It would count as gone if sopsy looked.
    let missing = sandbox.root.join("missing");
    sandbox.write_list(&[
        row("local", "", &sandbox.current),
        row("local", "", &missing),
        row("mounted", point, &volume),
        row("network", "/net", Path::new("/net/app")),
        row("unknown", "", &sandbox.root.join("odd")),
        "not a row\n".to_string(),
    ]);
    let known = |mounts: &[(&str, &str, bool)]| -> Vec<(PathBuf, Option<OutOfReach>)> {
        known(&sandbox.file, &|| Ok(MountTable::macos(mounts)))
            .unwrap()
            .into_iter()
            .map(|listed| (listed.path, listed.out_of_reach))
            .collect()
    };
    let expected = |volume_reach| {
        vec![
            (sandbox.current.clone(), None),
            (volume.clone(), volume_reach),
            ("/net/app".into(), Some(OutOfReach::Network)),
            (sandbox.root.join("odd"), Some(OutOfReach::Unknown)),
        ]
    };
    assert_eq!(known(&[]), expected(Some(OutOfReach::NotMounted)));
    assert_eq!(known(&[(point, "apfs", true)]), expected(None));
}
