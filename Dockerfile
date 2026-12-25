# sopsy, pre-built, with the tools it wraps: for trying it on Linux and for CI.
#
# The build uses no files from the context:
#
#   docker build -t sopsy - < Dockerfile      # or: just docker-build
#   docker run --rm -e SOPS_AGE_KEY -v "$PWD:/work" sopsy decrypt .env.encrypted
#
# Never pass a key as a build argument: it would stay in the image.
# See docs/docker.md.

# Debian 13: the released sopsy binary needs glibc 2.39 or newer.
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

# --- Download the releases and check each against its pinned SHA-256. ---
FROM ${DEBIAN_IMAGE} AS downloads

# To install another release, set the version and both checksums. They are on
# https://github.com/kigster/sopsy/releases, in the `.tar.gz` assets' digests.
ARG SOPSY_VERSION=2.4.2
ARG SOPSY_SHA256_AMD64=13f2f882cf42cedbc2b1f7edd6699cbf1ce959936711904e02aba4b054a952c9
ARG SOPSY_SHA256_ARM64=1d7d9f1c6aed7f886edace3061bbf5a10bd56efd6e8baeb595e837f81060049c

# sops 3.12.0 and age 1.3.0 or newer read and make post-quantum keys.
ARG SOPS_VERSION=3.13.3
ARG SOPS_SHA256_AMD64=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
ARG SOPS_SHA256_ARM64=53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77

# age 1.4.0 ships `age-plugin-tag` and `age-plugin-tagpq`, which sops needs to
# encrypt to `age1tag1…` and `age1tagpq1…` hardware keys.
ARG AGE_VERSION=1.4.0
ARG AGE_SHA256_AMD64=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd
ARG AGE_SHA256_ARM64=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436

# Encrypts to a teammate's `age1se1…` Secure Enclave key.
ARG ENCLAVE_PLUGIN_VERSION=0.3.0
ARG ENCLAVE_PLUGIN_SHA256_AMD64=95b32dca4d171f949acfe6dc0004494f35c6b8056623fb53c0099e4ae15b6d49
ARG ENCLAVE_PLUGIN_SHA256_ARM64=a7ad0540137f38ddce5ed4f5b3b7ee1840ca509411c1cf95f4bede0c969be870

# Encrypts to a teammate's `age1yubikey1…` YubiKey key.
# (Not named after the tool: a secret scanner reads "KEY=<hex>" as a leak.)
ARG PIV_PLUGIN_VERSION=0.6.0
ARG PIV_PLUGIN_SHA256_AMD64=dfe9977e0f66933860b744f1ba5b486fa25bb169805a9cfd00897164e5673656
ARG PIV_PLUGIN_SHA256_ARM64=893d6faac66113ece23fc6e491baf3b74d72eb7cd8dc0e98493e800570d7bd28

RUN apt-get update \
    && apt-get install -y --no-install-recommends binutils ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN <<'INSTALL'
set -eu
case "$(dpkg --print-architecture)" in
  amd64)
    cpu=x86_64
    sopsy_sha256=$SOPSY_SHA256_AMD64
    sops_sha256=$SOPS_SHA256_AMD64
    age_sha256=$AGE_SHA256_AMD64
    enclave_sha256=$ENCLAVE_PLUGIN_SHA256_AMD64
    yubikey_sha256=$PIV_PLUGIN_SHA256_AMD64
    arch=amd64 yubikey_arch=x86_64
    ;;
  arm64)
    cpu=aarch64
    sopsy_sha256=$SOPSY_SHA256_ARM64
    sops_sha256=$SOPS_SHA256_ARM64
    age_sha256=$AGE_SHA256_ARM64
    enclave_sha256=$ENCLAVE_PLUGIN_SHA256_ARM64
    yubikey_sha256=$PIV_PLUGIN_SHA256_ARM64
    arch=arm64 yubikey_arch=arm64
    ;;
  *)
    echo "no sopsy release for $(dpkg --print-architecture): amd64 and arm64 only" >&2
    exit 1
    ;;
esac

# fetch URL SHA256 FILE: download, and stop unless the checksum matches.
fetch() {
  curl --fail --silent --show-error --location --proto '=https' --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum --check --strict -
}

github=https://github.com
mkdir -p /downloads /out
cd /downloads

fetch "$github/kigster/sopsy/releases/download/v$SOPSY_VERSION/sopsy-$cpu-unknown-linux-gnu.tar.gz" \
  "$sopsy_sha256" sopsy.tar.gz
fetch "$github/getsops/sops/releases/download/v$SOPS_VERSION/sops-v$SOPS_VERSION.linux.$arch" \
  "$sops_sha256" sops
fetch "$github/FiloSottile/age/releases/download/v$AGE_VERSION/age-v$AGE_VERSION-linux-$arch.tar.gz" \
  "$age_sha256" age.tar.gz
fetch "$github/remko/age-plugin-se/releases/download/v$ENCLAVE_PLUGIN_VERSION/age-plugin-se-v$ENCLAVE_PLUGIN_VERSION-$cpu-linux.tgz" \
  "$enclave_sha256" age-plugin-se.tgz
fetch "$github/str4d/age-plugin-yubikey/releases/download/v$PIV_PLUGIN_VERSION/age-plugin-yubikey-v$PIV_PLUGIN_VERSION-$yubikey_arch-linux.tar.gz" \
  "$yubikey_sha256" age-plugin-yubikey.tar.gz

tar -xzf sopsy.tar.gz -C /out sopsy
tar -xzf age.tar.gz --strip-components=1 -C /out \
  age/age age/age-keygen age/age-plugin-pq age/age-plugin-tag age/age-plugin-tagpq
tar -xzf age-plugin-se.tgz --strip-components=3 -C /out \
  "age-plugin-se-v$ENCLAVE_PLUGIN_VERSION-$cpu-linux/usr/bin/age-plugin-se"
tar -xzf age-plugin-yubikey.tar.gz --strip-components=1 -C /out age-plugin-yubikey/age-plugin-yubikey
cp sops /out/sops
# The release ships with debug information, most of its 150 MB.
strip /out/age-plugin-se
chmod 0755 /out/*
INSTALL

# --- The image. ---
FROM ${DEBIAN_IMAGE}

# libpcsclite1: age-plugin-yubikey links it, also just to encrypt.
# nano: an editor for `sopsy edit`.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git libpcsclite1 nano \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 --shell /bin/bash sopsy \
    && install -d -o sopsy -g sopsy /work

# Root owns the tools: some releases' archives name a UID that `--user` may give.
COPY --from=downloads --chown=0:0 /out/ /usr/local/bin/

# Runs sopsy, or a shell or one of the wrapped tools when named first.
COPY --chmod=0755 <<'ENTRYPOINT' /usr/local/bin/sopsy-entrypoint
#!/bin/sh
set -eu

# Under `--user` with a UID the image does not know, HOME is `/`. Any other HOME
# is left alone, also a read-only one: it may hold the keys.
if [ "${HOME:-/}" = / ] && [ ! -w / ] && home=$(mktemp -d 2>/dev/null); then
  export HOME="$home"
fi

case "${1-}" in
  bash | sh | sops | age | age-keygen | git) exec "$@" ;;
  *) exec sopsy "$@" ;;
esac
ENTRYPOINT

ENV EDITOR=nano
USER sopsy
WORKDIR /work
ENTRYPOINT ["sopsy-entrypoint"]
CMD ["--help"]
