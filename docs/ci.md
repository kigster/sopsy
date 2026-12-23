# Using sopsy in CI

The `sopsy check` hygiene gate, and how to give a pipeline its own key to decrypt secrets. Back to the [README](../README.md).

CI touches sopsy in two very different ways, with very different key requirements:

1. **The hygiene gate** (`sopsy check`) - validates the repo on every push. Needs **no keys at all**.
1. **Decrypting secrets** (deploys, integration tests) - needs its own recipient, because hardware keys (Secure Enclave, YubiKey) are bound to a developer's device and cannot travel to a runner.

## The hygiene gate: `sopsy check` (no keys needed)

`sopsy check` inspects on-disk metadata and never decrypts, so it needs **no private key and no hardware key** - it runs perfectly on a Linux runner. Put it in every pipeline:

```yaml
name: secrets-hygiene
on: [push, pull_request]
jobs:
  check:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v4
      - run: brew install sops age age-plugin-se
      - run: cargo install sopsy
      - run: sopsy check          # non-interactive auto-detected; exits 1 on failure
```

…and in a pre-commit hook:

```bash
# .git/hooks/pre-commit
#!/bin/sh
exec sopsy check
```

## Decrypting secrets in CI: setup

One-time setup, performed by **any active member** (someone who can already decrypt):

```bash
# 1. Generate a portable age key and store its private half as ONE CI secret,
#    under the name `sops` reads identities from. sopsy sends the key to the
#    command's standard input and never writes it to disk. Then it registers
#    the key as the `ci` recipient (re-keying every secret).
sopsy recipient ci --pipe-to 'gh secret set SOPS_AGE_KEY'

#    Without a command for your CI's secret store, run `sopsy recipient ci` at
#    a terminal: it shows the key once for you to copy, and clears it when you type `stored`.
#    (GitHub UI: Settings → Secrets and variables → Actions → New repository secret)

#    The public half needs no secret: it is committed to .sopsy.yml/.sops.yaml
#    as the recipient.

# 2. Commit the registration and the re-wrapped secrets.
git add .sopsy.yml .sopsy.sha .sops.yaml '*.encrypted'
git commit -m "Add CI recipient"
```

## Decrypting secrets in CI: usage

Only jobs that actually consume secrets need the key. The runner needs just `sops` - no `age`, no `age-plugin-se`, no macOS (the CI identity is a plain portable key, so the Enclave plugin is never invoked). A job that **encrypts or re-keys** (`sopsy encrypt`, `rotate-data-key`, `approve`) also needs `age-plugin-tag` and `age-plugin-tagpq` on its `PATH` when a member has an `age1tag1…` or `age1tagpq1…` hardware key. Both are in age's release archive since 1.3.2, next to `age`; `sopsy deps --check` tells whether they are there. The usual job only decrypts:

```yaml
name: deploy
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |                       # install sops + sopsy for your platform
          SOPS_VERSION=v3.13.3       # 3.12.0+ reads post-quantum (age1pq1) keys
          curl -fsSLo /usr/local/bin/sops \
            "https://github.com/getsops/sops/releases/download/${SOPS_VERSION}/sops-${SOPS_VERSION}.linux.amd64"
          chmod +x /usr/local/bin/sops
          cargo install sopsy
      - name: Deploy with secrets
        env:
          SOPS_AGE_KEY: ${{ secrets.SOPS_AGE_KEY }}
        run: |
          # Pass the secrets to one command's environment, never to the log…
          sopsy run -- bin/deploy
          # …or materialize a plaintext file for tooling that wants one:
          sopsy decrypt .env.encrypted -o .env
```

> [!CAUTION]
>
> The CI key can decrypt **every** sopsy-managed secret, and in SOPS reading == re-granting (any recipient holds the data key). Treat a compromised runner like a lost laptop: `sopsy recipient remove ci`, re-run `sopsy recipient ci`, and rotate the underlying secret **values**. Never reuse the break-glass key for CI - offline/few-hands and online/every-run are opposite threat models.
