//! Reads a small file without ever waiting for one.

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::path::Path;

/// The contents of the regular file at `path`, or an error when it is anything
/// else or holds more than `limit` bytes.
///
/// A pipe has no end until someone writes to it, and a device may have none at
/// all. The file is therefore opened without blocking, and its type is checked
/// again on the open handle, where it can no longer change.
pub(crate) fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = open_regular(path)?;
    let mut contents = Vec::new();
    file.take(limit + 1).read_to_end(&mut contents)?;
    if contents.len() as u64 > limit {
        return Err(ErrorKind::FileTooLarge.into());
    }
    Ok(contents)
}

/// A repository's `.sopsy.yml`, `.sopsy.sha` or `.sops.yaml` is far smaller.
const TEXT_LIMIT: u64 = 4 << 20;

/// The text of the small configuration file at `path`, under the rules of
/// [`read`].
pub(crate) fn read_text(path: &Path) -> io::Result<String> {
    String::from_utf8(read(path, TEXT_LIMIT)?)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "it is not UTF-8 text"))
}

/// Whether the regular file at `path` holds `wanted`, which must not be empty.
/// The file is read a piece at a time, so its size does not matter.
pub(crate) fn contains(path: &Path, wanted: &[u8]) -> io::Result<bool> {
    let mut file = open_regular(path)?;
    let mut piece = vec![0; 64 << 10];
    let mut seen: Vec<u8> = Vec::new();
    loop {
        let length = file.read(&mut piece)?;
        if length == 0 {
            return Ok(false);
        }
        seen.extend_from_slice(&piece[..length]);
        if seen.windows(wanted.len()).any(|window| window == wanted) {
            return Ok(true);
        }
        // Keep what may be the start of a match that the next piece ends.
        seen.drain(..seen.len().saturating_sub(wanted.len() - 1));
    }
}

/// Checks the type before opening too: to open a pipe is enough to let its
/// writer go on, and what it writes would be lost to the reader it is for.
fn open_regular(path: &Path) -> io::Result<File> {
    let require_regular = |metadata: std::fs::Metadata| {
        if metadata.is_file() {
            return Ok(());
        }
        Err(io::Error::new(
            ErrorKind::InvalidInput,
            "it is not a regular file",
        ))
    };
    require_regular(std::fs::metadata(path)?)?;
    let file = open_without_blocking(path)?;
    require_regular(file.metadata()?)?;
    Ok(file)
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
pub(crate) mod tests {
    use super::*;
    use assert_fs::TempDir;
    use std::time::Duration;

    /// The result of `work`, which must not take longer than ten seconds.
    pub(crate) fn in_time<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(work()));
        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("it should not wait")
    }

    pub(crate) fn make_fifo(path: &Path) {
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
    fn text_is_found_wherever_the_pieces_meet() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("file");
        for before in [0, 1, (64 << 10) - 2, (64 << 10) - 1, 64 << 10, 200_000] {
            let mut contents = vec![b'E'; before];
            contents.extend_from_slice(b"ENC[x");
            std::fs::write(&path, &contents).unwrap();
            assert!(contains(&path, b"ENC[").unwrap(), "{before}");
            assert!(!contains(&path, b"ENC]").unwrap(), "{before}");
        }
        std::fs::write(&path, b"\xff").unwrap();
        assert_eq!(read_text(&path).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    #[serial_test::serial]
    fn a_pipe_a_device_and_a_directory_are_refused_at_once() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo);
        for path in [fifo, "/dev/zero".into(), dir.path().into()] {
            let name = path.clone();
            let (whole, part) = in_time(move || (read(&path, 5), contains(&path, b"x")));
            assert!(whole.is_err() && part.is_err(), "{}", name.display());
        }
    }
}
