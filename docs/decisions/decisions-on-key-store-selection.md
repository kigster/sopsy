# Decisions on key store selection and `init`

Decided 2026-11-03, PR #25.

## `--allow-stores` replaces `--require`

- The list is an allow-list: a member's key must live in **any one** of the listed stores. `--require` read as "all of these", so it was renamed to `-A, --allow-stores`.
- `-a` stays with `--always-new-slot`; `-A` was free.
- No alias for `--require`: a clean break.
- `.sopsy.yml` writes `key_policy.allowed`. The legacy `key_policy.required` key is still read, so existing repositories keep working.

## The allow list is also the default priority

`--store auto` resolves its order, first match wins:

1. `--store <STORE>` on the command line (still checked against the allow list).
2. `SOPSY_PRIVATE_KEY_STORE_PRIORITY`, a per-developer override. It is filtered by the allow list, so it can reorder or narrow it, never widen it.
3. The repository's `key_policy.allowed`, in the order given to `init` **within each tier**: hardware stores always come before software. Added after the security review: a committed list must not steer members onto a weaker store while a stronger one is allowed.
4. Without a restriction: `enclave, yubikey, keychain`.

`1password` is never part of the order: only `--store 1password` picks it (see [decisions on vault key stores](decisions-on-vault-key-stores.md)).

Stores the machine cannot support (no Enclave on Linux, no YubiKey plugged in) are skipped at run time; the committed list is never rewritten per machine.

- `age-plugin-se` proves an Enclave on a Mac only. On Linux it is an encryption tool.
- A Mac that has an Enclave but not the plugin never moves on to a software store by itself. Where Homebrew can install the plugin, `init`, `join`, `recipient keygen` and `recipient rotate` say so at a terminal and offer to install it. After a no, the default is to stop, and the keychain is a choice named as weaker. Ctrl-C, Esc or a failed install ends the command. Without a terminal, the error gives the command, `-y` included. Elsewhere (Apple Silicon on macOS 13 to 15, Intel with a T2 chip) it says which release to install by hand, and that `--store keychain` picks the keychain on purpose. Nothing is written before that.
- A virtual Mac (`sysctl kern.hv_vmm_present`) stops as well, but sopsy does not claim that it has an Enclave. Whether one works there is known only once the plugin makes a key.
- Where the plugin must be installed by hand, a plugged-in YubiKey still wins, because that is no downgrade.
- A YubiKey without PIV, such as a Bio FIDO Edition, counts as not plugged in. The USB name decides where it can. `ykman` is asked only about a name without OTP, which a FIDO-only model and a YubiKey 5 with OTP off share.
- When nobody can tell whether a YubiKey has PIV, `auto` takes it as if it had, after a warning. Moving on could end in a software store although a hardware one is plugged in, which `auto` never does silently. A wrong guess costs an error and makes no key.
- Asking `ykman` makes the YubiKey forget the PIN it was given, so only `doctor` and the commands that make or pick a key ask: `init`, `join`, `recipient keygen` and `recipient rotate`. For a YubiKey without OTP in its USB name, that can cost one more PIN, also in `recipient rotate`, which decrypts too. `decrypt`, `encrypt`, `rotate-data-key` and `init -y` in a repository that is set up do not ask.
- A Mac without an Enclave, or too old for any release of the plugin (before macOS 13), moves on to the next store.

Rejected: a special rule that a plugged-in YubiKey always wins. It would silently override the order the admin chose; listing `yubikey` first expresses the same intent explicitly.

## No plaintext member keys

Decided 2026-12-23, issue #109. The owner's rule: "The only plaintext keys ever created should be the 'break-glass' keys."

- There is no `file` store. A member's key lives in a store that keeps it off the disk in plaintext; the `software` group is `keychain` and `1password`.
- `keystore::store_identity` writes only `AGE-PLUGIN-…` handles and refuses secret key material, so no later change can bring plaintext member keys back by accident.
- Asking for `file` is an error that names the other stores, not an unknown value.
- **Nobody is locked out.** A secret an older sopsy left in `keys.txt` keeps decrypting. `sopsy doctor` warns about it by path and line, never printing it.
- **`.sopsy.yml` files that name `file` keep loading**, with a warning from the commands that manage members and from `doctor`:
  - In a list with other stores, `file` is ignored. The others are neither widened nor narrowed.
  - A list of only `file` allows no store. It is not an empty list, which would mean no restriction: join, add, approve, keygen and rotate refuse until the owner replaces it with other stores. The advice is never to take `file` out and leave the list empty. `doctor` warns about an empty list. Decrypting, editing and break-glass keys are unaffected.
  - A member's `store: file` is kept as recorded, so it stays visible who has a plaintext key.
  - A pending request with `store: file` is not approved. It grants nothing yet, so the member joins again.
- **Migration is `sopsy recipient rotate`**, not a new command. It never edits or deletes the old secret, because other repositories and unmerged branches may need it. It says where the secret is and when removing it is safe.
- **A machine where no store works gets an error before a key is made**, with each store's reason. On headless Linux that leaves 1Password with a service account.

## Portable keys

- Only a break-glass key is written to disk, because the owner stores those files by hand. `recipient break-glass` deletes them once a person typed `stored`. A bare ENTER or anything typed ahead does not count, because the files are the only copy. It deletes only files that still hold the key it made. A private file that changed or is gone is an error, because nobody can tell which key was stored. sopsy never replaces an existing key file without `--overwrite`.
- `recipient ci` keeps the private key in memory. It goes to a command's standard input (`--pipe-to`), or onto the screen once. Never an argument, an environment variable or a file, which other programs can read.
- A public key is registered only after the private key was stored. For `--pipe-to` that means exit status 0 and all of the input read. For the screen it means that a person typed `stored` after the key was shown. Neither `SOPSY_ASSUME_YES`, a pipe, a bare ENTER nor anything typed ahead stands in for that.
- Whatever can be known to fail fails before a CI key is made, because the new key may replace a secret that works.
- The members are read again after the wait, so one that a `git pull` brought meanwhile is kept.
- Clearing the screen is best effort, and sopsy says that scrollback may still hold the key.

## `init` flag help

- `--store` on `init` applies to the admin only; members choose theirs with `sopsy join --store`.
- `init --help` groups flags into Repository options (affect everyone), Personal options (affect only you), YubiKey options, Options and Global options, and ends with Examples.
- CI never runs `init`: runners have no Enclave or YubiKey. CI gets a portable key from `sopsy recipient ci`.

## `init` installs supporting tools

- `init` runs the `sopsy deps` install step first. Interactive runs ask; `-y` installs without asking; without Homebrew it warns and carries on. `--skip-deps` turns the step off (added after review, for shared or managed machines).
- `op`, the 1Password CLI, is installed only while the 1Password app is running.
- `sopsy deps` installs the full set, including `age-plugin-yubikey` and `ykman`, on every platform. `age-plugin-se` is installed wherever Homebrew has a build of it: Linux, and Apple Silicon from macOS 26 on. `sops` needs it on Linux to encrypt to a teammate's Enclave key.

## Emergency (break-glass) key

- `-e, --generate-emergency-keys` is removed.
- Interactive `init` always creates the break-glass key; `--no-emergency-keys` opts out.
- Unattended `init` (`-y`) skips it, since nobody is there to store it offline. `sopsy recipient break-glass` creates it at any time, and `sopsy check` flags a repository without one.

## Policy edits

`.sopsy.yml` can be edited by hand. The `.sopsy.sha` checksum then fails, every command refuses to run, and `sopsy doctor` accepts the edit. This is tamper evidence, not protection; code review of `.sopsy.yml` is the real gate.

## Waiting for a YubiKey

- Interactive runs ask the user to insert a missing YubiKey and check again, rather than failing: before generating a key with `--store yubikey`, and before decrypt, edit and re-keying when every active key the user (`$USER`) has in the repository lives on a YubiKey.
- With `--store auto`, when the YubiKey comes first and is not plugged in, interactive runs offer a single keypress for the next ready store (`e` for the Secure Enclave) instead of waiting, so a member without their YubiKey is not blocked.
- `encrypt` never asks, since it needs only public keys. Unattended runs and `SOPS_AGE_KEY` skip the prompt.

## Rotating keys and plugin pass-through

- `sopsy recipient rotate [NAME]` replaces a member's key under the same name and re-keys the secrets. It is how you switch between keys on one YubiKey (or change a PIN or touch policy, which is fixed per key): the repository's recipient decides which key decrypts. Only your own key (`username` = `$USER`), never the break-glass key.
- `recipient keygen` saves hardware identity handles to `keys.txt`, like `init` and `join`.
- `--yubikey-slot` is visible now, for scripts that pick a key.
- `sopsy yubikey …` and `sopsy enclave …` pass their arguments unchanged to `age-plugin-yubikey` and `age-plugin-se`. sopsy is the UX for every tool it wraps.
