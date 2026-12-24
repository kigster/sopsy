# Decisions on the keys file and its backups

The keys file (`keys.txt`) lists a member's own age identities. A Secure Enclave key exists only as its line there, encrypted for that Mac's Enclave, so a lost line is a lost key. `sops` ignores the whole file when one line in it is malformed.

## Changing the file

- **Only valid identities are saved.** sopsy makes the checks `sops` and age make: the Bech32 text and checksum, the plugin name, the length of a secret key. It checks all the lines it adds, so a line break in a name cannot add a bad one.
- **A change is one step.** The new file is written beside the old one, synced, and renamed over it with mode 0600. When `keys.txt` is a symlink, the link stays and its target is replaced.
- **Two runs at once lose nothing.** sopsy takes a lock in the backups directory, not beside `keys.txt`, which belongs to `sops`. An editor or a plugin takes no lock, so sopsy also compares the file just before the rename and starts again when it changed.
- **sopsy checks that it can add to the file before it makes a hardware key.** Otherwise a file it refuses (encrypted, too large, a pipe, one it cannot write) would cost a YubiKey slot on every try. The check takes the steps of the save: it creates the folder, and writes an empty temporary file there. When the plugin then fails, a new folder stays behind, empty. That is harmless, and the next try uses it. A name with a line break is refused before any kind of key is made.
- **The check runs only when a new key is about to be made.** A key reused from the YubiKey may already be in a `keys.txt` that is read-only, for example a link into a dotfiles folder, and then nothing is written.
- **sopsy closes only its own folder.** A save sets mode 0700 on the folder of the default `keys.txt`, and on a folder sopsy creates. A folder that `SOPSY_KEYS_FILE` or `SOPS_AGE_KEY_FILE` names may be shared, so its mode stays. `doctor` warns when other users can write there, since they could replace the file. It looks at the folder of the keys file, also when only a list of vault keys is in it, and at the folder a linked keys file leads to. It does not look at who owns a folder, and a save says nothing.
- **The check never takes access from others.** It adds the owner's own access where it is missing (mode 000), and leaves the change to 0700 to the save. A list of vault keys, kept beside the keys file, follows both rules.
- **Only a regular file of up to 1 MiB is read.** Reading a pipe would take the keys away from `sops`.

## Backups

- **Before every change, sopsy saves a dated copy** in `keys-backups/` in its own per-user directory. That is another directory than the one of `keys.txt` on purpose: a mistake that removes one does not remove both.
- **The copies are not encrypted.** The entries of the Secure Enclave and of a YubiKey are useless without the hardware, and an encrypted backup adds a way to lose everything: the key that opens it.
- **A plaintext `AGE-SECRET-KEY-…` line is left out of the copy**, and sopsy says so. Such a line works for anyone who reads it.
- **No backup, no change.** When the copy cannot be made, `keys.txt` stays as it is.
- **The newest 20 are kept, for each keys file.** A restore also keeps the backup it restores, until the next change. Counting them together would let a script with its own `SOPSY_KEYS_FILE` push out the backups of the real one.
- The backups directory has mode 0700 and the files 0600.

- **A killed sopsy may leave a temporary file** named `.sopsy-…` beside `keys.txt` or in the backups directory. It may be a full copy, so `doctor` names it once it is over a minute old. sopsy never deletes one: it cannot prove that `keys.txt` has everything in it.

## `sopsy keys restore`

- **It merges by default.** Entries that only the current file has are kept, so a restore never loses a key by accident. `--replace-existing` makes the file match the backup and lists what goes.
- **`--replace-existing` refuses to remove a plaintext private key**, commented out or not, since no backup has it.
- **A merge loses no line.** A malformed line becomes a comment, starting with `# malformed:`, and one that only has spaces around it loses those. Comments stay: one may be a private key put out of use, which no backup has, and a malformed line may be the last trace of an Enclave key.
- **The plan names what happens to each line that changes**, and says when the backup has no good copy of a malformed key.
- **It says that a restored Secure Enclave entry works only on the Mac that made it.**
- It saves the current file first, asks at a terminal, and never prints an identity.

## Reading a damaged file

- **sopsy goes on with the valid identities.** It warns on stderr with the line numbers and passes the valid identities to `sops` in `SOPS_AGE_KEY`. It writes no temporary file, and does not change `keys.txt`.
- **`sopsy edit` refuses when one of them may be a private key.** `sops` starts the editor with its own environment, so the key would reach the editor and its plugins. Anything but a Secure Enclave or YubiKey handle counts, an `AGE-PLUGIN-PQ-1…` identity too. With handles only, nothing secret is exposed, and `edit` goes on.
- **The refusal comes first**, before a YubiKey is asked for or anything is written. It is checked again on what goes to `sops`, since the file may change in between.
- **It names the line, never what is on it, and only repairs that work:** correcting the line or commenting it out, and `sopsy keys restore` when there is a backup of the file. `sopsy doctor` repairs no keys file.
- **A good file costs no extra process.** `sops` gets the file itself, except where the order of its identities would hide the right one (see below).
- `sops` also reads its default keys file on every run. From 3.11 on, it carries on when that one is damaged. An older `sops` stops, and sopsy cannot prevent it.
- A file encrypted with a passphrase is left to `sops`, which asks for the passphrase. sopsy adds nothing to it.

## The order of identities

`sops` offers the identities one after another, and the first one its plugin cannot load ends the attempt, so the right key below it is never tried. That happens to a Secure Enclave identity of another Mac, or from before the Enclave was reset.

- **The identities for the file's recipients come first**, then those nothing says anything about, then those noted for other keys. Each group keeps its order, and none is left out.
- **A match is proven by a YubiKey handle, or else noted in the comments** of the keys file.
- **A keys file of your own is handed over in that order**, in `SOPS_AGE_KEY`, only when its own order is worse, and only when every identity in it is a Secure Enclave or YubiKey handle. Anything else may be a private key, as an `AGE-PLUGIN-PQ-1…` identity is, and the environment reaches the editor of `sopsy edit`.
- **A damaged file is handed over with all its valid identities**, private keys among them, in that order too: `sops` could not use it otherwise. Not to the `sops` of `sopsy edit` (see above).
- **`sops` always reads its default keys file**, and reads its sources in no fixed order, so sopsy cannot reorder that one. When `sops` finds no key, sopsy names the entry to move to the top.
- **sopsy does not name the default file to `sops`** in `SOPS_AGE_KEY_FILE`, which would offer every identity twice. It tells what `sops` starts where the file is, since the lists of vault keys are beside it.
- On macOS with `XDG_CONFIG_HOME` set, the file is named all the same when it is the one in `~/Library`: a `sops` older than 3.8.1 reads only that one, and only if told or if the variable is unset.
