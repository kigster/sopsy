//! A small CSV reader and appender (RFC 4180) over bytes, since a path need
//! not be UTF-8.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// One record of a CSV file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Record<'a> {
    /// The record's exact bytes, line ending included. The `raw` of all
    /// records, joined, is the file.
    pub(crate) raw: &'a [u8],
    /// The unquoted fields, or `None` for a line that is not valid CSV.
    pub(crate) fields: Option<Vec<Vec<u8>>>,
}

/// Split `contents` into records. A line that is not valid CSV, such as one
/// with a quote that never closes, is a record of its own without fields, so
/// it cannot hide the lines after it.
pub(crate) fn records(contents: &[u8]) -> impl Iterator<Item = Record<'_>> {
    let mut rest = contents;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (fields, length) = match parse_record(rest) {
            Some((fields, length)) => (Some(fields), length),
            None => (None, line_length(rest)),
        };
        let (raw, remaining) = rest.split_at(length);
        rest = remaining;
        Some(Record { raw, fields })
    })
}

/// Append `row` to the CSV `file` in a single write, so rows from two runs at
/// once cannot mix. A missing or empty file first gets `header`, in the same
/// write; two runs that both create it may leave a second header line, so a
/// reader must skip header lines wherever they are.
///
/// The file is created with mode 0600, in a directory created with 0700. An
/// existing file or directory keeps its mode, and a symlink is followed. A pipe
/// or a device is refused without waiting for it, and a debug build refuses the
/// developer's own files.
pub(crate) fn append_row(file: &Path, header: &[&str], row: &[&[u8]]) -> io::Result<()> {
    prepare_directory_of(file)?;
    let mut file = open_private(file)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut line = Vec::new();
    match last_byte(&mut file)? {
        None => {
            let names: Vec<&[u8]> = header.iter().map(|name| name.as_bytes()).collect();
            encode_row(&names, &mut line);
        }
        Some(b'\n') => {}
        // A write cut short, by a full disk say: keep the new row off its line.
        Some(_) => line.push(b'\n'),
    }
    encode_row(row, &mut line);
    file.write_all(&line)
}

/// The fields of the record `input` starts with, and its length in bytes.
fn parse_record(input: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut fields = Vec::new();
    let mut position = 0;
    loop {
        let (field, length) = parse_field(&input[position..])?;
        fields.push(field);
        position += length;
        match &input[position..] {
            [b',', ..] => position += 1,
            [b'\r', b'\n', ..] => return Some((fields, position + 2)),
            [b'\n', ..] => return Some((fields, position + 1)),
            [] => return Some((fields, position)),
            _ => return None,
        }
    }
}

/// The field `input` starts with, unquoted, and its length as written.
fn parse_field(input: &[u8]) -> Option<(Vec<u8>, usize)> {
    match input.strip_prefix(b"\"") {
        Some(quoted) => parse_quoted_field(quoted).map(|(field, length)| (field, length + 1)),
        None => parse_plain_field(input),
    }
}

/// A field up to the next comma or line ending. A quote inside is invalid.
fn parse_plain_field(input: &[u8]) -> Option<(Vec<u8>, usize)> {
    let end = input
        .iter()
        .position(|byte| matches!(byte, b',' | b'\n'))
        .unwrap_or(input.len());
    let mut field = &input[..end];
    if input.get(end) == Some(&b'\n') {
        field = field.strip_suffix(b"\r").unwrap_or(field);
    }
    (!field.contains(&b'"')).then(|| (field.to_vec(), field.len()))
}

/// A field whose opening quote is already read, up to its closing quote. Its
/// length counts the closing quote.
fn parse_quoted_field(input: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut field = Vec::new();
    let mut position = 0;
    loop {
        match &input[position..] {
            [b'"', b'"', ..] => {
                field.push(b'"');
                position += 2;
            }
            [b'"', ..] => return Some((field, position + 1)),
            [byte, ..] => {
                field.push(*byte);
                position += 1;
            }
            [] => return None,
        }
    }
}

fn line_length(input: &[u8]) -> usize {
    input
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(input.len(), |newline| newline + 1)
}

fn encode_row(fields: &[&[u8]], line: &mut Vec<u8>) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            line.push(b',');
        }
        encode_field(field, line);
    }
    line.push(b'\n');
}

fn encode_field(field: &[u8], line: &mut Vec<u8>) {
    let needs_quotes = field
        .iter()
        .any(|byte| matches!(byte, b',' | b'"' | b'\n' | b'\r'));
    if !needs_quotes {
        line.extend_from_slice(field);
        return;
    }
    line.push(b'"');
    for &byte in field {
        if byte == b'"' {
            line.push(b'"');
        }
        line.push(byte);
    }
    line.push(b'"');
}

/// The last byte of `file`, `None` when it is empty.
fn last_byte(file: &mut File) -> io::Result<Option<u8>> {
    if file.metadata()?.len() == 0 {
        return Ok(None);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut byte = [0];
    file.read_exact(&mut byte)?;
    Ok(Some(byte[0]))
}

/// Make the directory of a per-user `file` ready to write: created with mode 0700,
/// or left as it is. A debug build refuses the developer's own files.
pub(crate) fn prepare_directory_of(file: &Path) -> io::Result<()> {
    crate::real_home_guard::refuse_write(file).map_err(io::Error::other)?;
    file.parent().map_or(Ok(()), create_private_directory)
}

/// Create `directory` and its parents with mode 0700. One that exists keeps its
/// mode.
pub(crate) fn create_private_directory(directory: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(directory)
}

fn open_private(file: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    options.open(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::TempDir;

    const HEADER: &[&str] = &["when", "path"];

    fn fields_of(contents: &[u8]) -> Vec<Option<Vec<Vec<u8>>>> {
        records(contents).map(|record| record.fields).collect()
    }

    fn row(fields: &[&[u8]]) -> Option<Vec<Vec<u8>>> {
        Some(fields.iter().map(|field| field.to_vec()).collect())
    }

    #[test]
    fn awkward_fields_come_back_as_written() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("list.csv");
        let awkward: &[&[u8]] = &[
            b"/plain",
            b"/a,b",
            b"/say \"hi\"",
            b"/two\nlines",
            b"/carriage\r",
            b"/caf\xe9",
            b"",
        ];
        for field in awkward {
            append_row(&file, HEADER, &[b"now", field]).unwrap();
        }
        let mut expected = vec![row(&[b"when", b"path"])];
        expected.extend(awkward.iter().map(|field| row(&[b"now", field])));
        assert_eq!(fields_of(&std::fs::read(&file).unwrap()), expected);
    }

    #[test]
    fn a_malformed_line_is_one_record_and_hides_nothing() {
        let contents = b"a,\"never closed\nb,2\nc,\"x\"y\nd,q\"q\n\r\ne,\"5\"\r\nf,6";
        assert_eq!(
            fields_of(contents),
            [
                None,
                row(&[b"b", b"2"]),
                None,
                None,
                row(&[b""]),
                row(&[b"e", b"5"]),
                row(&[b"f", b"6"]),
            ]
        );
        let rejoined: Vec<u8> = records(contents).flat_map(|r| r.raw.to_vec()).collect();
        assert_eq!(rejoined, contents);
    }

    #[test]
    fn a_row_after_a_torn_one_starts_on_its_own_line() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("list.csv");
        std::fs::write(&file, "when,path\nnow,/to").unwrap();
        append_row(&file, HEADER, &[b"now", b"/new"]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "when,path\nnow,/to\nnow,/new\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn new_files_are_private_and_existing_modes_are_kept() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("config/sopsy/list.csv");
        let directory = file.parent().unwrap();
        append_row(&file, HEADER, &[b"now", b"/a"]).unwrap();
        assert_eq!((mode(directory), mode(&file)), (0o700, 0o600));

        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o640)).unwrap();
        std::fs::set_permissions(directory, PermissionsExt::from_mode(0o750)).unwrap();
        append_row(&file, HEADER, &[b"now", b"/b"]).unwrap();
        assert_eq!((mode(directory), mode(&file)), (0o750, 0o640));
    }

    /// The NUL makes the path impossible to create, should the guard fail.
    #[test]
    fn a_debug_build_does_not_write_the_developers_own_files() {
        let file = crate::real_home_guard::developers_config_directory().join("a\0b/list.csv");
        let error = append_row(&file, HEADER, &[b"now", b"/a"]).unwrap_err();
        assert!(error.to_string().contains("refuses to write"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_pipe_and_a_device_are_refused_at_once() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        for path in [fifo, "/dev/null".into()] {
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::spawn(move || sender.send(append_row(&path, HEADER, &[b"now", b"/a"])));
            let result = receiver
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("it should not wait");
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn rows_written_at_once_stay_whole() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("list.csv");
        std::thread::scope(|scope| {
            for writer in 0..8 {
                let file = &file;
                scope.spawn(move || {
                    for number in 0..50 {
                        let field = format!("/{writer}/{number}/{}", "x".repeat(200));
                        append_row(file, HEADER, &[b"now", field.as_bytes()]).unwrap();
                    }
                });
            }
        });
        let written: std::collections::BTreeSet<_> = fields_of(&std::fs::read(&file).unwrap())
            .into_iter()
            .map(|fields| fields.expect("no torn row"))
            .filter(|fields| fields[0] == b"now")
            .collect();
        assert_eq!(written.len(), 400);
    }
}
