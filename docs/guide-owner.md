# Sopsy — Owner Guide

## Secrets Management Guide (Repository Owner)

This guide is for the **owner** of a sopsy-managed repository: the first person to run `sopsy init`. You bootstrap the repo, create the break-glass key, and approve the members who join. For the member's day-to-day perspective, see the [Member guide](guide-member.md); for the full command reference, [commands.md](commands.md).

> [!NOTE]
>
> sopsy does not replace SOPS — it makes SOPS delightful. Everything below is ultimately `sops` + `age`; sopsy adds safe defaults, a CI gate, and the membership bookkeeping that humans get wrong.

### Who is the "owner"?

The owner is simply the first member — the person who runs `sopsy init`. There is **no cryptographic super-power** attached to the role: in this model every active member can decrypt, and therefore every active member can also approve new members (re-keying requires only that you can already decrypt). "Owner" is a convention recorded in `.sopsy.yml` (via `--username`), not an enforced permission.

> [!IMPORTANT]
>
> Roles in `.sopsy.yml` are **soft guardrails, not access control.** sopsy is serverless — it edits files committed to Git. Anyone with repo write access and a text editor can change `.sops.yaml`; the cryptography only guarantees that they cannot read *existing* secrets unless they were already a recipient. Enforce *who may change membership* with branch protection / CODEOWNERS on `.sops.yaml` and `.sopsy.yml` — that is where an actual authority (the server) lives.

______________________________________________________________________

## Security Model

Each member owns an individual key pair. On a Mac with a Secure Enclave (Apple Silicon, or Intel with a T2 chip) the private key is generated *inside* the [Secure Enclave](https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web) and bound to that hardware — it cannot be read, copied, or exported. Only the **public key** is ever shared or committed.

```txt
Member

Private Key  → stays on the member's laptop, inside the Secure Enclave
Public Key   → committed to the repository (safe to share)
```

```mermaid
flowchart TB
    subgraph Members["Members (each on their own Mac)"]
        a["alice (owner)<br/>🔒 Enclave private key"]
        b["bob<br/>🔒 Enclave private key"]
    end
    subgraph BG["Offline vault (admins only)"]
        g["break-glass<br/>🔒 portable age key"]
    end
    subgraph Repo["Git repository"]
        sy[".sops.yaml<br/>age: [alice, bob, break-glass]"]
        cfg[".sopsy.yml<br/>names · usernames · states · break-glass flag"]
        enc[".env.encrypted · *.encrypted"]
    end
    a -- public key --> sy
    b -- public key --> sy
    g -- public key --> sy
    sy -. recipients .-> enc
    sy --- cfg
```

> [!NOTE]
>
> sopsy keeps **two** files in sync. `.sops.yaml` is consumed by `sops` itself (the `creation_rules` / `age` recipient lists). `.sopsy.yml` is sopsy's own richer metadata: member names, the `username` of who generated each key, the lifecycle **state** (`active`/`pending`), the break-glass marker, the encrypted-file globs, the `join_request_ttl`, and the `sops` version.

______________________________________________________________________

## Bootstrapping the repository

As the owner, you run `sopsy init` **once**:

```bash
cd my-repo
sopsy init                       # generates a Secure Enclave identity for you
# or, in CI / on non-Enclave hardware (must opt out of the hardware-only default):
sopsy init -y --allow-stores any --recipient-name ci --age-public-key age1… --no-generate
```

When it generates a new identity, `init` shows the public key, pauses so you can take it in, and asks for your **name** (defaulting to your system username) — this is recorded as the key's `username` in `.sopsy.yml`, so it is obvious later who generated it. It then writes `.sops.yaml`, `.env.example`, an encrypted `.env.encrypted`, the `.gitignore` safety rules, and `.sopsy.yml`.

> [!TIP]
>
> Add `--git` to `sopsy init` and it `git add`s exactly the files it just created (`.sops.yaml`, `.env.example`, `.env.encrypted`, `.gitignore`, `.sopsy.yml`, and its `.sopsy.sha` sidecar), then prints ready-to-paste `git commit` / `git push` / `gh pr create` commands. It never runs `git add -A`, so unrelated changes stay out of your first commit.

In **interactive** mode, `init` then sets up the break-glass key right away, running the same ceremony described in the next section (pass `--no-emergency-keys` to skip it). Unattended runs (`-y`) skip it, since nobody is there to store it offline: run `sopsy recipient break-glass` afterwards. Don't put it off.

> [!TIP]
>
> Running `init` again is safe: it [keeps everything and puts back what is missing](commands.md#running-init-again), unless you pass `--overwrite`. Run `sopsy doctor` afterward to confirm the toolchain and repo are healthy.

______________________________________________________________________

## Break-glass: do this on day one

A **break-glass key** is a separate emergency `age` key pair — a *portable* key, **not** a Secure Enclave one, because it must survive the loss of any single device. It is stored offline (e.g. in 1Password) and is your recovery path if every member's Enclave device is lost.

`sopsy recipient break-glass` runs the whole ceremony for you:

```bash
sopsy recipient break-glass -o break-glass
```

This:

1. generates a portable age key pair,
1. writes `break-glass.private` and `break-glass.public` to disk,
1. tells you to copy them into 1Password (or another offline vault) and **waits**,
1. once you type `stored`, checks that the files still hold the key it made, **deletes both** and registers the key as the break-glass recipient — adding it to `.sops.yaml` and re-keying every secret.

```mermaid
flowchart TD
    gen["sopsy recipient break-glass -o break-glass"] --> files["writes break-glass.private / .public"]
    files --> copy["you copy them to 1Password (offline)"]
    copy --> enter["type stored"]
    enter --> del["local files deleted"]
    del --> reg["registered as break-glass in .sopsy.yml + .sops.yaml, secrets re-keyed"]
    lost["💥 all Enclave devices lost"] --> recover["retrieve break-glass key from the vault"]
    recover --> rekey["decrypt + re-add new member keys"]
```

> [!CAUTION]
>
> Without a break-glass key, losing the Enclave devices that hold the only recipient keys means **permanent, unrecoverable loss** of every secret. Both `sopsy doctor` and `sopsy check` warn/fail until a break-glass recipient exists, and sopsy refuses to remove the *sole* break-glass recipient.

Do the same for your personal projects, where you are the only member: `sopsy doctor` counts the projects on this machine that [only this machine can open](key-stores.md#more-than-one-way-in), and `sopsy doctor --all` lists them.

> [!IMPORTANT]
>
> The break-glass *private* key must live offline in a vault — never in the repo, never on a daily-driver machine. Only its public key is committed, exactly like any other recipient.

______________________________________________________________________

## The membership lifecycle (join → approve)

Onboarding is **member-driven**: the newcomer generates their own key and opens a pull request adding themselves as `pending`; any active member approves. This means you — the busy owner — are no longer a bottleneck, and you never have to chase anyone for a key or hand-type one.

```mermaid
sequenceDiagram
    actor New as New member
    actor Member as Any active member
    participant PR as Pull request
    participant Repo as .sopsy.yml / .sops.yaml

    New->>New: sopsy join alice   (generates Enclave key)
    New->>PR: commit pending entry + open PR
    Member->>PR: check out the PR branch
    Member->>Repo: sopsy approve alice
    Note over Member,Repo: vouch for the key, add to .sops.yaml, re-key every secret
    Member->>PR: commit re-keyed files + merge
    New->>Repo: git pull && sopsy edit .env.encrypted ✅
```

### What `approve` actually does

`sopsy approve <name…>` (pass several names to approve them together with a single re-key; with no names it walks every pending member interactively):

1. **checks the branch** — refuses, with a red alert, when the branch you are on changed any encrypted file since it left `main` (or `master`). A join request only changes `.sopsy.yml` and `.sopsy.sha`; a join branch that also swaps in, say, another repository's ciphertext as `.env.encrypted` would otherwise have you re-key that file for the newcomer;
1. **checks freshness** — refuses requests older than `join_request_ttl` (default `72h`, editable in `.sopsy.yml`) unless you pass `--allow-expired`;
1. **asks you to vouch** — shows the name + public key so you confirm, out of band, that the key really belongs to that person (the one human trust step no cryptography can remove);
1. **adds the key to `.sops.yaml`**, flips the member from `pending` to `active`, and records the provenance (`approved_at`, plus `approved_by` as `"Full Name (username)"`);
1. **runs `sops updatekeys`** on every encrypted file — this adds a wrapped copy of the data key for the new member. It does **not** re-encrypt the file bodies, and it requires *your* key to unwrap the data key first (Touch ID will prompt).

If the re-key fails (e.g. you cannot decrypt), every change is rolled back so the repo is never left inconsistent — both the config files **and** any encrypted body already re-wrapped are restored to their exact pre-command bytes.

> [!TIP]
>
> Run `sopsy approve alice --git` to stage the full membership file set it touched (`.sops.yaml`, `.sopsy.yml`, `.sopsy.sha`, and every re-keyed encrypted file) and print the commit/push commands — the same convenience is available on every `recipient add` / `remove` / `break-glass` / `ci`.

> [!WARNING]
>
> Encrypted files do **not** merge. Approve late and merge fast: if `.env.encrypted` changes on `main` between your `approve` and the merge, you'll get a sops conflict you can't hand-resolve. Rebase the PR onto latest `main` right before approving.

### Direct add (still available)

When you already hold someone's public key and don't need the PR dance, the classic path still works and does the same re-keying:

```bash
sopsy recipient add bob --age-public-key age1se1…
```

> [!TIP]
>
> `sopsy recipient list` prints the current roster (names, truncated keys, and the ★ break-glass marker) — a quick way to audit access.

______________________________________________________________________

## Offboarding a member

```bash
sopsy recipient remove alice
```

This removes alice from both config files and re-keys, so her key opens no file from now on. The data key inside the files stays the same, and she may have kept a copy: follow with a new one.

```bash
sopsy rotate-data-key
```

> [!CAUTION]
>
> Removing a recipient does **not** retroactively protect secrets she already cloned — she still holds old ciphertext and her key decrypted it. When someone leaves with access to sensitive values, **rotate the underlying secrets** (database passwords, API keys) in addition to removing the recipient.
>
> sopsy also refuses to remove the **last remaining recipient** or the **sole break-glass recipient**, to avoid stranding the repository.

______________________________________________________________________

## Generating a key without registering it

Need a key of your own before you register it, for example on a second device? `sopsy recipient keygen` makes the key in any store, saves it where `sops` finds it (for the Enclave, a handle in your `keys.txt`), and prints the public key. It does not change the repository:

```bash
sopsy recipient keygen
# forward flags to age-plugin-se after `--`:
sopsy recipient keygen -- --access-control=any-biometry-or-passcode
```

______________________________________________________________________

## Enforcing hygiene in CI

Run `sopsy check` in CI and as a pre-commit hook. It validates nine invariants (`.env` not tracked, `.env` ignored, `.sops.yaml` valid, every encrypted file covered and genuinely encrypted, no plaintext secrets tracked, break-glass present, no plaintext `.bak` backups tracked, no encrypted file a symlink) and exits non-zero on any failure — **without needing any private key**. See the [CI gate diagram](commands.md#sopsy-check) and the [CI guide with a YAML example](ci.md).

When CI must also *decrypt* (deploys, integration tests), mint it a dedicated portable key with `sopsy recipient ci`. The private half goes straight into a CI secret named `SOPS_AGE_KEY` (the variable `sops` reads identities from), for example with `--pipe-to 'gh secret set SOPS_AGE_KEY'`, and is never written to disk. Then the key is registered as a recipient.

> [!TIP]
>
> Because `check` never decrypts, it runs on a Linux CI runner just fine. The Secure Enclave is only needed to *create* keys and *edit* secrets, not to verify hygiene. Pair it with branch protection on `.sops.yaml` / `.sopsy.yml` so that membership changes always go through review — that, not a field in a file, is what actually enforces who may grant access.
