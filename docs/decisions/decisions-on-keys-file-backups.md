# Decisions on the keys file and its backups

The keys file (`keys.txt`) lists a member's own age identities. A Secure Enclave key exists only as its line there, encrypted for that Mac's Enclave, so a lost line is a lost key. `sops` ignores the whole file when one line in it is malformed.

## Changing the file

- **Only valid identities are saved.** sopsy makes the checks `sops` and age make: the Bech32 text and checksum, the plugin name, the length of a secret key. It checks all the lines it adds, so a line break in a name cannot add a bad one.
- **A change is one step.** The new file is written beside the old one, synced, and renamed over it with mode 0600. When `keys.txt` is a symlink, the link stays and its target is replaced.
- **Two runs at once lose nothing.** sopsy takes a lock in the backups directory, not beside `keys.txt`, which belongs to `sops`. An editor or a plugin takes no lock, so sopsy also compares the file just before the rename and starts again when it changed.
- **Only a regular file of up to 1 MiB is read.** Reading a pipe would take the keys away from `sops`.

## Backups

- **Before every change, sopsy saves a dated copy** in `keys-backups/` in its own per-user directory. That is another directory than the one of `keys.txt` on purpose: a mistake that removes one does not remove both.
- **The copies are not encrypted.** The entries of the Secure Enclave and of a YubiKey are useless without the hardware, and an encrypted backup adds a way to lose everything: the key that opens it.
- **A plaintext `AGE-SECRET-KEY-…` line is left out of the copy**, and sopsy says so. Such a line works for anyone who reads it.
- **No backup, no change.** When the copy cannot be made, `keys.txt` stays as it is.
- **The newest 20 are kept, for each keys file.** Counting them together would let a script with its own `SOPSY_KEYS_FILE` push out the backups of the real one.
- The directory has mode 0700 and the files 0600.

## `sopsy keys restore`

- **It merges by default.** Entries that only the current file has are kept, so a restore never loses a key by accident. `--replace-existing` makes the file match the backup and lists what goes.
- **`--replace-existing` refuses to remove a plaintext private key**, since no backup has it.
- **It removes malformed lines**, and repairs one that only has spaces around it. A malformed line with a private key becomes a comment instead.
- It saves the current file first, asks at a terminal, and never prints an identity.

## Reading a damaged file

- **sopsy goes on with the valid identities.** It warns on stderr with the line numbers and passes the valid identities to `sops` in `SOPS_AGE_KEY`, as it does for keychain keys. It writes no temporary file, and does not change `keys.txt`.
- **A good file costs one read** and no extra process. `sops` gets the file itself.
- `sops` also reads its default keys file on every run. From 3.11 on, it carries on when that one is damaged. An older `sops` stops, and sopsy cannot prevent it.
- A file encrypted with a passphrase is left to `sops`, which asks for the passphrase. sopsy adds nothing to it.
