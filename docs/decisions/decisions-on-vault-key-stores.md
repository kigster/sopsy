# Decisions on vault key stores

Software vaults keep a member's age secret key encrypted at rest: the OS keyring (`keychain`) and 1Password (`1password`). The code is `src/hardware/vaults/`.

## One adapter per vault

- A vault is one module under `src/hardware/vaults/` that implements `SecretVault`, and one `VaultKind` variant. `--store`, `--allow-stores`, the `software` group, `doctor` and the index follow from the variant.

## Which keys are in a vault

Two lists of public keys say so. Neither holds a secret.

- **`sopsy-keychain.txt`, beside the keys file, lists the keychain keys.** Older versions of sopsy read and write the same file, so versions can be mixed: each sees the keys the other makes.
- **`vaults.txt`, in `~/.config/sopsy/`, lists the keys in every other vault:** `<vault> <public key> [<locator>]`. Vaults sopsy does not know are kept and ignored.
- **`SOPSY_KEYS_FILE` says which keys sopsy uses.** When it is set, both lists are the ones beside the file it names, for reading and for saving, and the one in `~/.config/sopsy/` is not used.
- **A named file that supplies no key stops sopsy** before `sops` needs a private key. It does not when the user gave a key on purpose by another route: a vault key listed beside the file, one of `sops`'s own key variables, or an encrypted file that also lists a key no keys file can hold (PGP, KMS, SSH). `sops` [always reads its own default keys file too](https://github.com/getsops/sops/blob/v3.13.3/age/keysource.go), so it would decrypt with another key and hide a typo.
- **sopsy cannot stop `sops` from also trying that default file** when the named one holds a valid key. Only another `XDG_CONFIG_HOME` or home directory for `sops` would, and the user's editor, the age plugins and `op` inherit those.
- sopsy only ever adds lines. A list is changed under a lock and replaced in one step. One that cannot be read is never written over, and a change starts again when another program wrote to the file meanwhile. There are no backups: the keys themselves stay in the vaults, and each 1Password item names its public key.
- Before a key is made, sopsy checks that it can add to the list. Otherwise the key would be left in the vault for nothing.

## Choosing 1Password

- **`auto` never picks it**, whatever the lists say. Which vault to trust is the user's decision. When nothing else works, the error names `--store 1password`.
- The `software` group allows it. `init` stays hardware-only by default.
- **Only a personal vault is accepted.** 1Password must report its type as `PERSONAL`; any other type, or none, counts as shared and needs `--allow-shared-vault`, which warns that everyone in that vault can decrypt as the member.
- The built-in vault is found by type, since its name depends on the account.

## What is checked first

In this order, before a key is made, and in `doctor`. The first failure is the one reported:

1. `op --help` names the "1Password CLI".
2. `op` is at least `one_password::MINIMUM_VERSION`.
3. The desktop app is among the user's own running processes. With `OP_SERVICE_ACCOUNT_TOKEN` set this is skipped: a headless machine has no app.

- Nothing is looked up online, and sopsy does not start the app.
- `decrypt` does not run the checks. When `sops` finds no key (exit code 128), they run to explain why.
- `doctor` adds whether `op whoami` succeeds, as information: `op` does not tell locked from signed out.

## The secret

- **Saving:** through `op`'s stdin only. sopsy reads the item back, compares it, and only then registers the public key. An error never quotes it.
- **Decrypting:** `sops` gets `SOPS_AGE_KEY_CMD='<sopsy>' vault-key`. The hidden `vault-key` prints nothing unless `SOPS_AGE_RECIPIENT` is the user's key, and otherwise starts `op read` with its own stdout, which is the pipe to `sops`. The secret never enters sopsy.
- That variable exists since sops 3.12.0. An older sops gets no command, and sopsy says why. Before 3.11 a failing command would also hide the user's hardware keys.
- A `SOPS_AGE_KEY_CMD` the user has set wins, with a notice. A `SOPS_AGE_KEY` turns every other source off.
- This holds for every vault. `sops` starts the editor of `sopsy edit` with its own environment, so a secret in `SOPS_AGE_KEY` would reach the editor and everything it starts.
- Keychain keys also work when `sops` cannot run that command, because it is too old or the user has set their own. Then sopsy reads the secret and passes it in `SOPS_AGE_KEY`.
- Items are found by ID, so names never clash. A named account (`OP_ACCOUNT`) is recorded with the key.

## Time limits

`op` may never answer, and `sops` waits for its key command without a limit.

- Calls that ask nobody (`--help`, `--version`, `whoami`) and the list of running programs get a few seconds, so `doctor` always ends.
- Calls that may wait for a person (`vault list`, `vault get`, `item create`, `read`) get 120 seconds, or `SOPSY_VAULT_TIMEOUT`. After two seconds sopsy says what it is waiting for. While `sops` runs the key command that goes to the terminal, since `sops` drops the command's stderr.
- `vault-key` stays while `op read` runs, instead of replacing itself with it, to be able to stop it: `op` ignores an alarm signal set before it starts.
- When `op item create` does not answer, the item may exist. sopsy registers nothing, names the item, and asks the user to delete it before trying again.

## 1Password as a third party

- sopsy never bundles `op`, uses no 1Password logo, and names the product only to say what it works with.
- Tests and debug builds cannot reach a real `op` (`src/installer_guard.rs`, `.cargo/config.toml`).
