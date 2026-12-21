# Decisions on the `sopsy dotenv` command

Decided 2026-12-20, for release 2.3.0.

## Why

- Loading `.env.encrypted` into a shell needed text rewriting: `sed 's/^/export /'` turns a sops comment line into a bare `export` (which prints every exported variable) and breaks on values with spaces, `$` or quotes. direnv's `dotenv` parser cuts values at an unquoted `#` or `$` and prints a rejected line, secret included, on stderr.
- `sopsy run` starts the program directly, so `$NAME` in its command line never expands.

## Two subcommands, nothing more

- `sopsy dotenv decrypt [-o OUTPUT] [FILE]`: one `export NAME='value'` line per value, for `.envrc`. The documented form captures the output first, `sopsy_env="$(sopsy dotenv decrypt)" || exit 1` then `eval "$sopsy_env"`: in a bare `eval "$(…)"` the shell discards the exit status, so direnv loaded nothing yet reported success.
- `sopsy dotenv run [--with-current-env [--ignore-disallow-list]] [FILE] -- COMMAND`: the command line runs in `/bin/sh` with the values sourced.
- `FILE` defaults to `.env.encrypted` and is always read as dotenv. A subcommand takes it as a plain positional, so no `--flag=FILE` is needed to tell it from the command.
- Rejected: `--format shell` on `decrypt`, and `run --dotenv[=FILE]`. A namespace named for the file format keeps both shell-facing commands together and leaves `decrypt` and `run` unchanged.
- Rejected: `dotenv write` and `dotenv set`; `decrypt -w` and `set` already do that.

## Values follow dotenv syntax

- There is no formal dotenv specification (python-dotenv: "not formally specified"). dotenv.org points to the Node `dotenv` package for how it works; dotenvx adds `${…}` expansion.
- sops stores the text after a line's first `=` verbatim, quotes included. sopsy reads that text with dotenvy's value parser, vendored in `src/dotenv_syntax/` (MIT, commit `e2da110`): quotes removed, `\"`, `\\`, `\'`, `\$`, `\n` unescaped in double quotes, single quotes literal, `# comment` after whitespace dropped.
- Vendored, not a dependency: stock dotenvy 0.15.7 expands bare `$NAME` (a stored `ab$cd` would become `ab`) and reads the whole environment. The vendored copy keeps only the value parser, with its substitution rewritten.
- A default or alternate word may nest `${…}`, matched by brace depth and expanded only when the word is used, as dotenvx does (`${UNSET:-${HOST}}` gives `HOST`'s value). Rejected: copying the word verbatim, which turned `${HOST:-${OTHER}}` into `db}`. Nesting deeper than 8 levels is an error (the value is used as stored), which keeps a crafted value from costing quadratic time or overflowing the stack.
- Only the `${…}` forms expand, as dotenvx defines them (`${N}`, `${N:-d}`, `${N-d}`, `${N:+a}`, `${N+a}`). A bare `$` is literal. Command substitution `$(…)` never runs: an encrypted file cannot be reviewed in a pull request, and a value must not become code on every member's machine (the rule behind `env::BLOCKED_VARIABLES`).
- `${NAME}` reads earlier values in the file, then only the inherited variables on `.sopsy.yml`'s `dotenv.environment.allowlist` (see below), whatever the `run` flags: it guards against a file author, not the person running the command.
- Compatible with values stored before: one that is not valid dotenv syntax is used exactly as stored, with a warning naming its key. `sopsy run` and `sopsy set` are unchanged.
- Every value is then written single-quoted (`'` as `'\''`); comments and blank lines never reach the shell. Warnings go to stderr, since stdout may be `eval`ed, and never contain a value.
- Refused, besides `env::BLOCKED_VARIABLES`: names a shell cannot export; `IFS`, `CDPATH`, `OPTIND`, `SHELLOPTS`, `BASHOPTS`, `GLOBIGNORE`, `PPID`, `UID`, `EUID`; the prompt variables, which run code in an interactive shell (bash expands `$(…)` in them, zsh with `PROMPT_SUBST`): `PROMPT_COMMAND`, `PS0`–`PS4`, `PROMPT`, `PROMPT2`–`PROMPT4`, `RPROMPT`, `RPROMPT2`, `RPS1`, `RPS2`; `SPROMPT`, `PROMPT_EOL_MARK`; `ZDOTDIR`, `FPATH`, `MODULE_PATH`, which make zsh load startup files, functions or modules from elsewhere; `INPUTRC`, `HISTFILE`, `MAILPATH`; and `HOME`, `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, `XDG_DATA_HOME`, `XDG_DATA_DIRS`, which could point git at a `.gitconfig` committed to the repository (`commands::dotenv::SHELL_VARIABLES`).
- Also refused: names whose value another program runs as a command (`commands::dotenv::COMMAND_VARIABLES`): `GIT_*`, `PAGER`, `MANPAGER`, `LESSOPEN`, `LESSCLOSE`, `EDITOR`, `VISUAL`, `BROWSER`, `SSH_ASKPASS`, `SUDO_ASKPASS`. An `eval`ed value outlives the command that loaded it, so `GIT_CONFIG_KEY_0=core.fsmonitor` would run at the next `git status`, which git-aware prompts run at every prompt. `sopsy run` still passes them: it hands values to one command the user names. The lists are a guardrail, not a sandbox.

## Which inherited variables get through

```yaml
dotenv:
  environment:
    allowlist: [HOME, USER, LOGNAME, SHELL, PATH, PWD, TMPDIR, LANG, "LC_*", TERM, LD_LIBRARY_PATH]
    disallowlist: []
```

- Both lists sit under `dotenv.environment` in `.sopsy.yml`, committed and checksummed, so changing them is a reviewed change. `sopsy init` writes them with the defaults above; the disallowlist starts empty.
- An entry is a variable name or a prefix ending in `*` (`LC_*`, `AWS_*`). Rejected: full globs (`*_TOKEN`), which are easier to get wrong.
- A name both lists match (`AWS_REGION` allowed, `AWS_*` disallowed) makes `.sopsy.yml` fail to load (`EnvironmentLists::validate`). Rejected: letting the disallowlist win, which hides a mistake in the file.
- `dotenv run` starts `/bin/sh` with a clean environment by default: the decrypted values plus the allowlisted inherited variables. `PATH` is on the default allowlist, or the shell finds no command by name.
- `--with-current-env` passes every inherited variable except the disallowlisted ones. `--ignore-disallow-list` (only with `--with-current-env`) passes them too. Rejected: `--pristine`, now the default.
- A decrypted value always arrives, even under a disallowlisted name: the team chose to put it in the file. The lists govern only what is inherited.
- A `.sopsy.yml` that cannot be read warns and uses the default lists, except under `--with-current-env` without `--ignore-disallow-list`, which refuses: the default disallowlist is empty, so falling back would pass the variables the repository holds back.
- `sopsy run` keeps its 2.2 behaviour (whole environment, `--pristine` for none); moving it to these lists would be a breaking change.
- Both subcommands print `export NAME=…`: `eval` in direnv and the command `dotenv run` starts see only exported variables.

## `dotenv run` sources a temporary file

- The user chose a sourced temporary file over injecting the values into the shell's environment.
- sopsy writes the lines to a `0600` file in the temporary directory and replaces itself with `/bin/sh -c SCRIPT FILE`. The script opens the file on descriptor 3, deletes it, sources `/dev/fd/3`, closes it, and only then runs the command. A sourcing failure exits 125 before the command, with the file already deleted.
- sopsy deletes the file itself when the shell fails to start.
- The shell is always `/bin/sh`: POSIX, present on every Unix.
- The command's words are joined with spaces into one command line, so the shell expands `$NAME` in it; the command must follow `--`.

## `dotenv decrypt -o` writes like `decrypt -o`

- Through the same code (`secrets::deliver_plaintext`): mode `0600`, never through a link, and an existing file replaced only with consent (a terminal asks; `-y` agrees), after a `.bak` backup.
