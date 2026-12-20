# Decisions on the `sopsy dotenv` command

Decided 2026-12-20, for release 2.3.0.

## Why

- Loading `.env.encrypted` into a shell needed text rewriting: `sed 's/^/export /'` turns a sops comment line into a bare `export` (which prints every exported variable) and breaks on values with spaces, `$` or quotes. direnv's `dotenv` parser cuts values at an unquoted `#` or `$` and prints a rejected line, secret included, on stderr.
- `sopsy run` starts the program directly, so `$NAME` in its command line never expands.

## Two subcommands, nothing more

- `sopsy dotenv decrypt [-o OUTPUT] [FILE]`: one `export NAME='value'` line per value, for `eval "$(sopsy dotenv decrypt)"`.
- `sopsy dotenv run [--pristine] [FILE] -- COMMAND`: the command line runs in `/bin/sh` with the values sourced.
- `FILE` defaults to `.env.encrypted` and is always read as dotenv. A subcommand takes it as a plain positional, so no `--flag=FILE` is needed to tell it from the command.
- Rejected: `--format shell` on `decrypt`, and `run --dotenv[=FILE]`. A namespace named for the file format keeps both shell-facing commands together and leaves `decrypt` and `run` unchanged.
- Rejected: `dotenv write` and `dotenv set`; `decrypt -w` and `set` already do that.

## Lines are built from parsed values

- The file is decrypted to JSON through sops and parsed, as `sopsy run` does; lines are never made by rewriting the decrypted text.
- Every value is single-quoted, a `'` written as `'\''`. Comments and blank lines never reach the shell.
- Values keep what sops stores: sops does not strip quotes in a dotenv value, so `KEY="a b"` keeps its quotes in the value, as in `sopsy run`.
- Refused, besides `env::BLOCKED_VARIABLES`: names a shell cannot export, and `IFS`, `CDPATH`, `PS4`, `OPTIND`, `SHELLOPTS`, `BASHOPTS`, `GLOBIGNORE`, `PPID`, `UID`, `EUID`, which change how the shell runs the command or cannot be set.

## `dotenv run` sources a temporary file

- The user chose a sourced temporary file over injecting the values into the shell's environment.
- sopsy writes the lines to a `0600` file in the temporary directory and replaces itself with `/bin/sh -c SCRIPT FILE`. The script opens the file on descriptor 3, deletes it, sources `/dev/fd/3`, closes it, and only then runs the command. A sourcing failure exits 125 before the command, with the file already deleted.
- sopsy deletes the file itself when the shell fails to start.
- The shell is always `/bin/sh`: POSIX, present on every Unix.
- The command's words are joined with spaces into one command line, so the shell expands `$NAME` in it; the command must follow `--`.

## `dotenv decrypt -o` writes like `decrypt -o`

- Through the same code (`secrets::deliver_plaintext`): mode `0600`, never through a link, and an existing file replaced only with consent (a terminal asks; `-y` agrees), after a `.bak` backup.
