//! Reads a small file without ever waiting for one.

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::path::Path;

/// The contents of the regular file at `path`, or an error when it is anything
/// else or holds more than `limit` bytes.
///
/// A pipe has no end until someone writes to it, and a device may have none at
/// all. The file is therefore opened without blocking, and its type is checked
/// on the open handle, where it can no longer change.
pub(super) fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = open_without_blocking(path)?;
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut contents = Vec::new();
    file.take(limit + 1).read_to_end(&mut contents)?;
    if contents.len() as u64 > limit {
        return Err(ErrorKind::FileTooLarge.into());
    }
    Ok(contents)
}

fn open_without_blocking(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NONBLOCK | libc::O_NOCTTY,
    );
    options.open(path)
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use super::*;
    use assert_fs::TempDir;
    use std::time::Duration;

    /// The result of `work`, which must not take longer than ten seconds.
    pub(in crate::projects) fn in_time<T: Send + 'static>(
        work: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(work()));
        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("it should not wait")
    }

    pub(in crate::projects) fn make_fifo(path: &Path) {
        let status = std::process::Command::new("mkfifo").arg(path).status();
        assert!(status.unwrap().success());
    }

    #[test]
    fn a_file_is_read_up_to_the_limit() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, "12345").unwrap();
        assert_eq!(read(&path, 5).unwrap(), b"12345");
        assert_eq!(read(&path, 4).unwrap_err().kind(), ErrorKind::FileTooLarge);
        let missing = read(&dir.path().join("missing"), 5).unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn a_pipe_a_device_and_a_directory_are_refused_at_once() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo);
        for path in [fifo, "/dev/zero".into(), dir.path().into()] {
            let name = path.clone();
            let result = in_time(move || read(&path, 5));
            assert!(result.is_err(), "{}", name.display());
        }
    }
}
