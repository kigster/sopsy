# Decisions on outdated tools

Which versions of `sops`, `age`, `age-plugin-yubikey`, `age-plugin-se` and `op` sopsy needs, when it checks, and how it upgrades. The code is `src/tools/`; the key types themselves are in [decisions on post-quantum age keys](decisions-on-post-quantum-keys.md).

## What each kind of key needs

| Tool | Needed for | Test | If it fails |
| --- | --- | --- | --- |
| `sops` | `age1pq1…` keys | version 3.12.0 | classic X25519 key |
| `age` | making `age1pq1…` keys | version 1.3.0 | classic X25519 key |
| `age` | encrypting to `age1tag1…` / `age1tagpq1…` | `age-plugin-tag` / `age-plugin-tagpq` on `PATH` | no other key type with plugin 0.6.0: see below |
| `age-plugin-yubikey` | making or using `age1tag1…` / `age1tagpq1…` keys | version 0.6.0 | 0.5.x makes an `age1yubikey1…` key |
| `age-plugin-se` | making or using `age1tag1…` / `age1tagpq1…` keys | version 0.3.0 | an `age1se1…` key |
| `op` (`1password-cli`) | the `1password` key store | version 2.44.0 | `--store 1password` is refused |

- **The helper on `PATH` decides, not the age version.** sops never runs `age`; it looks up the helper binary. The version does not tell whether it is there: age has the helpers in its source since [1.3.0](https://github.com/FiloSottile/age/tree/v1.3.0/extra) and in its release archives since [1.3.2](https://github.com/FiloSottile/age/releases/tag/v1.3.2), and Homebrew added them in a later rebuild of 1.3.2. An older age with its helpers on `PATH` is left alone.
- When a helper is missing, sopsy recommends age 1.4.0, the first version whose Homebrew builds all have them.
- A sops release that reads tag recipients itself ([getsops/sops#2266](https://github.com/getsops/sops/pull/2266)) removes the need for the helpers. `tools::AGE_TAG_HELPERS` is the one place to change then.

## An older tool never stops a command that can work with it

- `decrypt`, `edit`, `set`, `unset` and `run` work without the helpers, checked with sops 3.13.3; only commands that wrap a data key for the recipients need them.
- Before `encrypt` and `rotate-data-key`, and before a command that decrypts with the user's own tag key, a tool that is too old is a warning. The command still runs.

## Without the helper, a re-key is refused before anything changes

sops on this machine would fail half way, so these stop first, and name the missing binary and the age version that ships it:

- `init` and `recipient rotate` with a tag key: before the PIN, the PUK or a slot is touched, and before any file is written.
- `approve`, `recipient add`, `remove`, `rotate`, `break-glass` and `ci`, and `init` with a kept `.sops.yaml`, when a recipient left in or joining the repository has a tag key. `--no-updatekeys` skips the check, since nothing is encrypted.

`join` and `recipient keygen` only warn. The machine of the member who approves the key does the encrypting, not this one, so the key may well work.

## `deps --check`

- It fails on an old tool only when `.sops.yaml` lists a recipient this machine cannot serve, and on an old `op` only when the user or the repository keeps a key in 1Password.

## `op` is optional

- `deps` and `init` install it only while the 1Password desktop app is running, which they read from the list of the user's own processes, once. Without the app, a missing `op` is not mentioned.
- Another program called `op` is reported and left alone.
- An `op` that is too old is upgraded under the same consent rules as every tool.

## Checks run only when they matter

- sops: before every command but `doctor`, `deps` and `completion` (one `sops --version`).
- age: before a post-quantum `keychain`, `1password`, break-glass or CI key is made.
- The helpers: before encrypting or re-keying, when `.sops.yaml` lists a tag recipient or one is being approved or added. Looking on `PATH` comes first and starts no process.
- `age-plugin-yubikey` and `age-plugin-se`: before a new key in that store, and before decrypting when `.sops.yaml` lists a tag key whose identity for that plugin is in the user's keys file. No other machine can check the plugin of a key's owner. `deps` and `doctor` name `age-plugin-se` only where the Enclave can make post-quantum keys. A teammate's tag key does not count: encrypting to it does not run the plugin.
- `sopsy decrypt` in any other repository starts no extra process.

## The copy on `PATH` is upgraded the way it was installed

| Copy on `PATH` | Command |
| --- | --- |
| in the package's Homebrew prefix (a formula) or `Caskroom` directory (a cask) | `brew upgrade <package>` |
| in Cargo's `bin`, and listed by `cargo install --list` as a crates.io crate | `cargo install --locked <crate>` |
| anything else | none: sopsy names the path, the version needed and the download page |

- For "anything else" the message says that sopsy cannot tell how the copy was installed. That covers a distribution package, a downloaded release, and a Cargo copy when `cargo` is not on `PATH`.
- A crate built from a local path or a git repository counts as "anything else": a crates.io build must not replace someone's own.
- A Cargo copy that hides a newer Homebrew one is still upgraded with Cargo. sopsy warns and names both paths, so the user can remove the first copy instead. sopsy never uninstalls anything.
- Cargo runs in its own directory, so a repository's `rust-toolchain.toml` does not pick the compiler.
- The version (or the helper) is checked again after the upgrade.
- An old `age-plugin-yubikey` is upgraded only once the helpers are on `PATH`. Without them, the `age1yubikey1…` keys of 0.5.x are the only ones that work, and the upgrade would take them away.

## A missing tool comes from the package manager first on `PATH`

- sopsy compares where Homebrew's `bin` (`brew --prefix`) and Cargo's (`CARGO_INSTALL_ROOT`, `CARGO_HOME`, then `~/.cargo`) are on `PATH`, symlinks resolved. The first one installs, so the copy just installed is the one that runs.
- Homebrew has every tool. Cargo is a choice only for a tool with a `crate_name` in `src/tools/catalog.rs`: today `age-plugin-yubikey`.
- Only one of them on `PATH`, or only one installed: that one, where it has the tool. Neither on `PATH`: Homebrew.
- `ykman` comes from Homebrew even when Cargo is first: its crate, `ykman-cli`, has only pre-releases. Flip `crate_name` once a stable one is out.
- After installing, sopsy checks that the new copy is the one on `PATH`, and warns when it is not.
- `init` offers the same commands.

## `deps --upgrade` brings every tool to its latest release

- The flag is the consent, with or without a terminal. `--check` with it is a usage error.
- Each copy is upgraded by the table above. One failure does not stop the others; `deps` lists them and exits non-zero.
- `--dry-run` prints every command, then fails with what the real run could not do.
- A Cargo pre-release is left alone. Cargo picks stable versions only, so it would fail or go backwards.
- It upgrades `age-plugin-yubikey` even without age's helpers on `PATH`, unlike the offers: the user asked for the latest. Existing `age1yubikey1…` keys keep working.

## `deps-manifest.csv` records, and decides nothing

- One row per tool sopsy installed or upgraded, through `tools::manifest`, in sopsy's config directory. Nothing reads it back: users change tools behind sopsy's back, so the copy on `PATH` is the only truth.
- **One rule:** a row means that sopsy ran the command and the tool changed between just before and just after it (`record_changes`). A changed version or a replaced executable proves it. The command's exit code does not: Homebrew can upgrade a tool and then fail to link it. An unreadable version proves nothing either.
- An install is recorded only for a tool that had no copy before, neither on `PATH` nor in the installer's `bin`, so a later uninstall could not remove the user's own. `brew install` can upgrade such a copy, which is then an `upgrade`.
- An installed copy that an older one hides on `PATH` is recorded where the installer put it, not as the older copy.
- Failing to write it is one warning on stderr, never a failed install. A debug build silently skips the developer's own file.

## Consent

- `-y`/`--yes` or `SOPSY_ASSUME_YES`, or a yes at a terminal (`tools::confirm`). With neither, sopsy never upgrades: a missing terminal is not consent to change the system.
- A no at the prompt carries on without the upgrade, as a run without a terminal does. Ctrl-C or Esc (`Error::Canceled`) ends the command with a non-zero exit, before it makes a key or changes a file. `init` therefore settles the type of its emergency key before it writes anything.
- The same question is asked once per run: a no holds for every later check (`Ui::confirm_unless_declined`).
- A prompt that cannot be shown is a failed upgrade, not a cancel: it is a warning, so `sopsy decrypt` still runs.
- `SOPSY_ASSUME_YES` counts as a yes whenever it is set, whatever its value: `SOPSY_ASSUME_YES=0` consents too. Unset it to be asked.
- One question at most: Homebrew runs with no terminal on stdin and with `HOMEBREW_NO_ASK=1`, since sopsy already has consent.
- The prompt names the tool, its version, the version needed, why, and the exact command. For Cargo it adds that compiling can take minutes.
- Notices and the package manager's output go to stderr, so the stdout of `sopsy decrypt` stays clean.
- A version that cannot be read is a warning and never leads to an upgrade.
- Every `--version` run goes through `tool_version::printed`, which turns off the online check of `sops --version` and waits at most 10 seconds. A tool that does not answer has an unreadable version, and is not asked again in the same run, unless an upgrade replaced it or a key depends on it.
- After 2 seconds of waiting, one line on stderr says which tool sopsy waits for, only at a terminal.
- **Silence never picks the type of a key.** Before a new `keychain`, break-glass, CI, YubiKey or Secure Enclave key, a `sops`, `age-plugin-yubikey` or `age-plugin-se` that did not answer is asked once more, since macOS can take long to check a new executable the first time. If it is still silent, no key is made and the error says to try again (`tool_version::ask_again_for_key`). `--no-pq` skips the question to sops and `age-plugin-se`, since every version of them handles a classic key.

## Tests never reach a real installer, nor wait 10 seconds

- Debug and test builds run only the `brew`, `cargo` or `op` that `SOPSY_BREW_BIN`, `SOPSY_CARGO_BIN` or `SOPSY_OP_BIN` names, never one from `PATH` (`src/installer_guard.rs`).
- `support::sopsy()`, which starts sopsy in every integration test, points both at `tests/support/refuse-installer.sh`, which fails loudly. So does `.cargo/config.toml`, for the unit tests and `cargo run`.
- Only those builds read `SOPSY_TOOL_ANSWER_SECONDS`, a shorter wait for a tool's version, so nobody can change the limit of a release.
- `tests/installer_guard.rs` proves that a run with no fakes reaches neither.

```mermaid
flowchart TD
  need([a key or a listed recipient needs a tool]) --> ok{helper on PATH,<br/>or version new enough?}
  ok -- yes --> run([carry on])
  ok -- unreadable --> warn
  ok -- no --> who{who installed the copy on PATH?}
  who -- neither --> warn[explain: path, version needed, download page]
  who -- "Homebrew or Cargo" --> consent{-y, or yes at a terminal?}
  consent -- no --> warn
  consent -- "Ctrl-C or Esc" --> cancel([stop, nothing changed])
  consent -- yes --> up[brew upgrade / cargo install --locked<br/>output to stderr]
  up -- works now --> run
  up -- failed --> warn
  warn --> other{can the command work<br/>without it?}
  other -- yes --> run
  other -- no --> stop([stop before a slot or a file is used])
```
