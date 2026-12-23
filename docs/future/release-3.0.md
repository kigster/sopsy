# sopsy 3.0: unlock once, work all day

> **This is a plan. Nothing here is released, and details can change.** The full specification, with its open questions, is plan 003 (`sopsy-caching-agent`) in [`.plans/`](../../.plans). Where the two differ, the plan is right.

## The problem

Every decrypt with a Secure Enclave key asks for Touch ID. With direnv and ten worktrees open, that is dozens of prompts an hour, so people go back to a plaintext `.env`, which is what sopsy is there to avoid.

A YubiKey can already do better: with a cached PIN and touch policy `never`, it asks for the PIN once and then stays unlocked, usually until it is unplugged. With any other touch policy it still asks for touches. A Secure Enclave key asks every time, or never.

## The idea

`sopsy-agent` is a small service that runs on your own machine. After you unlock a file once, it remembers how to open that file for a time you choose. Until then, sopsy opens the file without asking again, in every worktree that holds the same encrypted file.

It works for Secure Enclave, YubiKey, keychain and 1Password keys.

Once you have said yes, the operating system starts it when you log in: **launchd on macOS** (a user agent) and **systemd on Linux** (a user service). It runs as you, never as root, and sopsy never starts it as a loose background process. Other systems are not supported.

## What it remembers

An encrypted file is like a box whose key is locked in a small safe:

- **The box** is the values in `.env.encrypted`. They are encrypted with a random 32-byte key, the **data key**.
- **The safe** is a part of the same file. It holds the data key, encrypted for each member. Only a member's private key opens it. A Secure Enclave or YubiKey key does that with the help of the hardware, and cannot be copied off it, except for the post-quantum half of a YubiKey key. A keychain or 1Password key is used once by sopsy for this, and not stored.

Touch ID, a YubiKey touch or an approval in 1Password only ever opens the safe. `sopsy-agent` keeps what was inside it, the data key, so the safe does not have to be opened again.

| What | Where it is |
| --- | --- |
| The encrypted file | in the repository, as today |
| The data key | in the memory of `sopsy-agent`, encrypted, until the time is up |
| The decrypted values | only where you asked for them, such as your shell |
| Your private key | in its key store; `sopsy-agent` never receives it |

**The plan is to keep data keys in memory only,** and never on disk. Whether anything should survive a restart is still an open question; if so, it would never be written unencrypted. `sopsy-agent` never sees a decrypted value or a PIN.

It keeps the data key and not the decrypted file for two reasons:

- **It is never out of date.** sopsy always reads the current file, so a value that a teammate changed is there after a `git pull`.
- **There is less to lose.** A data key opens one file, and only together with that file. That is a small hurdle, though: the encrypted file is in every clone and in Git history.

## How a decrypt works

```mermaid
sequenceDiagram
  participant O as sops
  participant S as sopsy
  participant U as sopsy-agent
  participant P as age and its plugin
  S->>O: decrypt, and ask me for the data key
  O->>S: open this safe
  S->>U: do you have its data key?
  alt sopsy-agent has it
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

- If `sopsy-agent` is not running or does not answer within a short time, sopsy carries on without it and asks for the hardware, as today.
- sopsy leaves `sopsy-agent` out when you supply a key yourself, for example a break-glass key in `SOPS_AGE_KEY`. A recovery never depends on it.
- When several worktrees decrypt the same file at the same moment, only one of them asks.
- Each encrypted file has its own data key, so each needs its own first touch.
- Changing a value keeps the file unlocked. When a member joins or leaves, the safe changes, not the box. The person who made the change stays unlocked, for no longer than before; everyone else is asked once more.

## How long a file stays unlocked

You choose a time for each kind of key. A project can replace it with its own time, **shorter or longer**, or forbid caching. These limits always hold:

- **Your own limits win.** No project gets past your overall maximum, which is 12 hours unless you change it, or past a limit you set for that project. A limit for one device is planned for later. The time you chose for a kind of key is not such a limit.
- **Never more than 24 hours.** The clock keeps running while the machine sleeps.
- **Using a file does not extend its time.**
- **`never` always wins,** whether the project or you said it.

`sopsy agent lock` forgets everything at once. So does logging out or restarting.

## It is your choice

- **It is off until you say yes.** Where a project allows caching, `sopsy init` and `sopsy join` explain it and ask, and the default answer is no. One yes covers all your projects on that machine, except those that forbid caching or that you switch off. `-y` does not count as a yes, and no file in a repository can install or start it.
- **A project can offer it, but not require it.** Everything else in sopsy works the same without it.

| To | Run |
| --- | --- |
| start using it, without waiting to be asked | `sopsy agent install` |
| lock now | `sopsy agent lock` |
| stop using it in one project | `sopsy agent disable` |
| use it there again | `sopsy agent enable` |
| see what is unlocked, and for how long | `sopsy agent status` |
| remove it from your machine | `sopsy agent uninstall` |

## What it protects, and what it does not

**In memory,** each data key is encrypted with two halves. One is a random key that only `sopsy-agent` has. The other comes from the encrypted file: sopsy sends it with each request, and `sopsy-agent` does not keep it. So a copy of its memory alone does not reveal a data key, except one taken at the very moment it answers a request. This encryption has nothing to do with the Secure Enclave or the YubiKey, so using it never causes a prompt.

**It does not hide.** It is called `sopsy-agent` wherever your system lists running programs, and the released macOS builds are signed. Hiding the name would protect nothing, since sopsy is open source and anyone can look it up.

**Other users** of the machine cannot reach it: the socket is private to you, and `sopsy-agent` checks who connects. An administrator can get around both.

It does **not** protect against:

- **A program that runs as you.** While a file is unlocked, such a program can ask `sopsy-agent` just as sopsy does. **It can also keep the data key it got,** and then open that file later, after the time is up and after `sopsy agent lock`. Only `sopsy rotate-data-key` ends that for new versions of the file, and secrets that may have leaked have to be changed. `ssh-agent` can be misused by such a program too, but it never hands out a key.
- **Somebody with both a copy of its memory and the repository.** Together they hold both halves.

If that is too much for a project, forbid caching in its `.sopsy.yml`:

```yaml
agent:
  allow_caching: false
```

Have every member upgrade to sopsy 2.4.0 or newer first. An older version drops this setting when it saves the file.

## Before it is released

1. **A prototype has to work first,** with a real Secure Enclave key and a real YubiKey: two decrypts, one touch. If `sops` cannot be made to work this way, the plan goes back to research.
2. **Then the service itself.** Its macOS builds have to be signed with a Developer ID certificate and notarized by Apple before 3.0 is released.

An agent password, limits for one device and a status page come after that. Whether any of them is part of 3.0 or of a later release is not decided yet.
