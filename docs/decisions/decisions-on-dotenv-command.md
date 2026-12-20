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

## Values follow dotenv syntax

- There is no formal dotenv specification (python-dotenv: "not formally specified"). dotenv.org points to the Node `dotenv` package for how it works; dotenvx adds `${…}` expansion.
- sops stores the text after a line's first `=` verbatim, quotes included. sopsy reads that text with dotenvy's value parser, vendored in `src/dotenv_syntax/` (MIT, commit `e2da110`): quotes removed, `\"`, `\\`, `\'`, `\$`, `\n` unescaped in double quotes, single quotes literal, `# comment` after whitespace dropped.
- Vendored, not a dependency: stock dotenvy 0.15.7 expands bare `$NAME` (a stored `ab$cd` would become `ab`) and reads the whole environment. The vendored copy keeps only the value parser, with its substitution rewritten.
- Only the `${…}` forms expand, as dotenvx defines them (`${N}`, `${N:-d}`, `${N-d}`, `${N:+a}`, `${N+a}`). A bare `$` is literal. Command substitution `$(…)` never runs: an encrypted file cannot be reviewed in a pull request, and a value must not become code on every member's machine (the rule behind `env::BLOCKED_VARIABLES`).
- `${NAME}` reads earlier values in the file, then only the environment variables in `.sopsy.yml`'s `dotenv.environment` (default `HOME`, `USER`, `LOGNAME`, `SHELL`, `PWD`, `TMPDIR`, `LANG`, `TERM`, `LD_LIBRARY_PATH`). The list is committed and checksummed, so changing it is a reviewed change. A config that fails to load warns and uses the defaults.
- Compatible with values stored before: one that is not valid dotenv syntax is used exactly as stored, with a warning naming its key. `sopsy run` and `sopsy set` are unchanged.
- Every value is then written single-quoted (`'` as `'\''`); comments and blank lines never reach the shell. Warnings go to stderr, since stdout may be `eval`ed, and never contain a value.
- Refused, besides `env::BLOCKED_VARIABLES`: names a shell cannot export, and `IFS`, `CDPATH`, `PS4`, `OPTIND`, `SHELLOPTS`, `BASHOPTS`, `GLOBIGNORE`, `PPID`, `UID`, `EUID`.

## `dotenv run` sources a temporary file

- The user chose a sourced temporary file over injecting the values into the shell's environment.
- sopsy writes the lines to a `0600` file in the temporary directory and replaces itself with `/bin/sh -c SCRIPT FILE`. The script opens the file on descriptor 3, deletes it, sources `/dev/fd/3`, closes it, and only then runs the command. A sourcing failure exits 125 before the command, with the file already deleted.
- sopsy deletes the file itself when the shell fails to start.
- The shell is always `/bin/sh`: POSIX, present on every Unix.
- The command's words are joined with spaces into one command line, so the shell expands `$NAME` in it; the command must follow `--`.

## `dotenv decrypt -o` writes like `decrypt -o`

- Through the same code (`secrets::deliver_plaintext`): mode `0600`, never through a link, and an existing file replaced only with consent (a terminal asks; `-y` agrees), after a `.bak` backup.
