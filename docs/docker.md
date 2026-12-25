# sopsy in Docker

An image with the released `sopsy` binary and the tools it wraps, to try sopsy on Linux or to use it in CI without installing anything. Back to the [README](../README.md).

No image is published to a registry. Build it from the [Dockerfile](../Dockerfile), which needs no other file:

```bash
just docker-build                      # in a clone of this repository
docker build -t sopsy - < Dockerfile   # the same, without just
```

Elsewhere, pass the file's address, pinned to a commit you have read:

```bash
docker build -t sopsy https://raw.githubusercontent.com/kigster/sopsy/<commit>/Dockerfile
```

It holds `sopsy`, `sops`, `age` with its plugins, `age-plugin-se`, `age-plugin-yubikey`, `git` and `nano`, for amd64 and arm64. Every release is checked against a SHA-256 written in the Dockerfile; the Debian base image is pinned by digest, and its packages come from apt. To build another sopsy release, pass its version and both checksums:

```bash
docker build -t sopsy --build-arg SOPSY_VERSION=X.Y.Z \
  --build-arg SOPSY_SHA256_AMD64=… --build-arg SOPSY_SHA256_ARM64=… - < Dockerfile
```

## Using it on Linux

Run it in your repository, which is mounted on `/work`:

```bash
docker run --rm --init --user "$(id -u):$(id -g)" -e SOPS_AGE_KEY -v "$PWD:/work" sopsy decrypt .env.encrypted
```

With `just` and a clone of sopsy, this does the same for the directory you are in:

```bash
just -f <sopsy clone>/justfile docker-run decrypt .env.encrypted
```

Mount the root of the repository: from a subdirectory or a linked worktree, `.git` is outside the mount, and sopsy reports that it is not inside a git repository. Keep `--init`, so that Ctrl-C stops the command `sopsy run` starts.

The image's command is `sopsy`, so its arguments follow the image name. `bash`, `sh`, `sops`, `age`, `age-keygen` and `git` run as named: `docker run --rm -it --init -v "$PWD:/work" sopsy bash` opens a shell.

## The key

A container has no key store: no Secure Enclave, no keyring, and no YubiKey. Give `sops` a portable key in the `SOPS_AGE_KEY` environment variable, as `-e SOPS_AGE_KEY`, which takes the value from your shell without putting it on the command line.

- **Never pass a key as a build argument,** and never copy one into an image: it stays in the layers and the history.
- A key that `age-keygen` writes inside a container is gone with it, unless it is written to the mounted directory, where it is a plaintext file in your repository.
- **Hardware keys do not work.** A Secure Enclave stays in its Mac. A YubiKey needs USB access, which this image is not set up for. Encrypting **to** teammates' hardware keys works: the plugins are in the image.
- To start a repository here, name a public key and allow software keys: `sopsy init --age-public-key age1… --allow-stores any`.
- `sopsy deps --check` fails in the image, because `ykman` is left out: it only manages a plugged-in YubiKey.

## Who owns the files

The image runs as the user `sopsy`, UID 1000. On Linux a bind mount keeps the host's owners, so pass `--user "$(id -u):$(id -g)"`, as above. Without it, when your UID is not 1000:

- `git` refuses the repository: `sopsy check` stops with `fatal: detected dubious ownership in repository at '/work'`.
- Writing a file fails with `permission denied`.

Docker Desktop and OrbStack on a Mac translate owners, so there it works either way.

## In CI

Keep the key in your CI's secret store, as [Using sopsy in CI](ci.md#decrypting-secrets-in-ci-setup) sets it up, and pass it to the container when it runs:

```yaml
steps:
  - uses: actions/checkout@v4
  - run: docker build -t sopsy https://raw.githubusercontent.com/kigster/sopsy/<commit>/Dockerfile
  - run: docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" sopsy check   # needs no key
  - name: Decrypt
    env:
      SOPS_AGE_KEY: ${{ secrets.SOPS_AGE_KEY }}
    run: docker run --rm --user "$(id -u):$(id -g)" -e SOPS_AGE_KEY -v "$PWD:/work" sopsy decrypt .env.encrypted --output .env
```
