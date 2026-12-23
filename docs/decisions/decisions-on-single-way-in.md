# Decisions on projects with one way in

A project whose every key is on one machine is lost with that machine. sopsy warns before that happens.

## The question

"If this machine died, could anyone still open this project?" It is not "how many keys are there?".

- **Keys of this machine are one way in, however many there are:** the Secure Enclave and plaintext keys in its keys file, and its keychain keys.
- **Another way in** is a break-glass key, a YubiKey, an Enclave key that is not in this keys file, a CI key, or a key of another kind `sops` supports, such as a cloud KMS key.
- A YubiKey counts even when its handle is in this keys file: it can be plugged in elsewhere.
- Each encrypted file is judged on its own, since files of one project may have different keys.
- **Recipients come from the encrypted files**, not from `.sops.yaml`, which only says what the next encryption would use. When the two differ, sopsy says so.
- When a key in the keys file has no public key noted above it, sopsy says that it cannot tell.

## Real use or a trial

The names of dotenv variables are readable without a key. A project is in real use when one of these holds; otherwise it is a trial:

- A name looks like a secret: `SECRET`, `TOKEN`, `API_KEY`, `PASSW…`, `PRIVATE`, `CREDENTIAL`, `DATABASE_URL`, `…_KEY`, `…_DSN`.
- It has more than two variables.
- It has an encrypted file that is not a dotenv file.

A project straight from `sopsy init` counts as real, because its example variables are `DATABASE_URL` and `API_KEY`. A warning too many is better than one too few.

## Where sopsy warns

- **`sopsy doctor`** checks the current project, then the others in `projects.csv`. A real project gets a red line, a trial a mild note, each with the fix. The exit code stays 0.
- It never touches a project on a network drive, on a volume that is not mounted, or in an unknown place. It says that it skipped it, and that the list holds only what sopsy has seen on this machine.
- **`sopsy check`** runs in CI, where there is no keys file, so it cannot answer the question. It only counts: it warns, without failing, when one key alone opens a file of a project in real use.
- **Folders and counts only.** The names of files and variables need `--verbose`. Values are never read into the report.
