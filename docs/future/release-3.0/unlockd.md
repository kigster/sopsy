# sopsy 3.0: unlock once, work all day

> **This is a plan. Nothing here is released, and details can change.** The full specification, with its open questions, is plan 003 (`sopsy-caching-agent`) in [`.plans/`](../../../.plans). Where the two differ, the plan is right.

## The problem

Every decrypt with a Secure Enclave key asks for Touch ID. With direnv and ten worktrees open, that is a prompt every few seconds, so people go back to a plaintext `.env`, which is what sopsy is there to avoid.

A YubiKey can already stay unlocked while it is plugged in. A Secure Enclave key cannot: it asks every time, or never.

## The idea

`unlockd` is a small service that runs on your own machine. After you unlock a file once, it remembers how to open that file for a time you choose. Until then, sopsy opens the file without asking again, in every worktree that holds the same encrypted file.

It works for Secure Enclave, YubiKey, keychain and 1Password keys.

## What it remembers

An encrypted file is like a box whose key is locked in a small safe:

- **The box** is the values in `.env.encrypted`. They are encrypted with a random 32-byte key, the **data key**.
- **The safe** is a part of the same file. It holds the data key, encrypted for each member. Only a member's private key opens it, and that key stays in the Enclave or on the YubiKey.

Touch ID or a YubiKey touch only ever opens the safe. `unlockd` keeps what was inside it, the data key, so the safe does not have to be opened again.

| What | Where it is |
| --- | --- |
| The encrypted file | in the repository, as today |
| The data key | in the memory of `unlockd`, encrypted, until the time is up |
| The decrypted values | only where you asked for them, such as your shell |
| Your private key | in its key store; `unlockd` never receives it |

**`unlockd` writes no key and no secret to disk, not even encrypted.** It never sees a decrypted value or a PIN either.

It keeps the data key and not the decrypted file for two reasons:

- **It is never out of date.** sopsy always reads the current file, so a value that a teammate changed is there after a `git pull`.
- **There is less to lose.** A data key is of no use without the encrypted file.

## How a decrypt works

```mermaid
sequenceDiagram
  participant O as sops
  participant S as sopsy
  participant U as unlockd
  participant P as age and its plugin
  S->>O: decrypt, and ask me for the data key
  O->>S: open this safe
  S->>U: do you have its data key?
  alt unlockd has it
    U-->>S: data key
  else it does not, or the time is up
    S->>P: open the safe
    P->>P: Touch ID, or YubiKey PIN and touch
    P-->>S: data key
    S->>U: keep it for this long
  end
  S-->>O: data key
  O-->>S: decrypted values
```

- If `unlockd` is not running or does not answer in time, sopsy asks for the hardware, as today. No command waits for it or fails because of it.
- When several worktrees decrypt the same file at the same moment, only one of them asks.
- Each encrypted file has its own data key, so each needs its own first touch.
- Changing a value keeps the file unlocked. A new or removed member changes the safe, not the box, and does not extend the time.

## How long a file stays unlocked

You choose a time for each kind of key. A project can set its own time, or forbid caching. These limits always hold:

- **Your own limits win.** No project can keep a file unlocked for longer than you allow: 12 hours, unless you change it.
- **Never more than 24 hours.** The clock keeps running while the machine sleeps.
- **Using a file does not extend its time.**
- **`never` always wins,** whether the project or you said it.

`sopsy agent lock` forgets everything at once. So does logging out or restarting.

## It is your choice

- **It is off until you say yes.** `sopsy init` and `sopsy join` explain it and ask, and the default answer is no. `-y` does not count as a yes, and no file in a repository can install or start it.
- **A project can offer it, but not require it.** Everything else in sopsy works the same without it.

| To | Run |
| --- | --- |
| lock now | `sopsy agent lock` |
| stop using it in one project | `sopsy agent disable` |
| see what is unlocked, and for how long | `sopsy agent status` |
| remove it from your machine | `sopsy agent uninstall` |

## What it protects, and what it does not

**In memory,** each data key is encrypted with two halves. One is a random key that only `unlockd` has. The other comes from the encrypted file: sopsy sends it with each request, and `unlockd` does not keep it. So a copy of its memory alone does not reveal a data key. This encryption has nothing to do with the Secure Enclave or the YubiKey, so using it never causes a prompt.

**Other users** of the machine cannot reach it: the socket is private to you, and `unlockd` checks who connects.

It does **not** protect against:

- **A program that runs as you.** While a file is unlocked, such a program can ask `unlockd` just as sopsy does. The same is true of `ssh-agent`, and of a YubiKey that is plugged in and unlocked.
- **Somebody with both a copy of its memory and the repository.** Together they hold both halves.

If that is too much for a project, set `allow_caching: false` in its `.sopsy.yml`.

## Before it is released

1. **A prototype has to work first,** with a real Secure Enclave key and a real YubiKey: two decrypts, one touch. If `sops` cannot be made to work this way, the plan goes back to research.
2. **The macOS builds of `unlockd` have to be signed** with a Developer ID certificate and notarized by Apple.
3. **Then the service itself,** and after it the optional extras: an agent password, and a status page.
