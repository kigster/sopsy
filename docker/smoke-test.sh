#!/usr/bin/env bash
# Check the sopsy image: the tools it holds, and a round trip with a portable
# key that exists only while the container runs.
#
#   docker/smoke-test.sh [IMAGE]    # default: sopsy
set -euo pipefail

image=${1:-sopsy}

docker run --rm "$image" --version
docker run --rm "$image" sops --version --disable-version-check
docker run --rm "$image" age --version

# The same round trip as the image's user, and as a UID it does not know, which
# is what `--user "$(id -u):$(id -g)"` gives with a bind mount.
for user in sopsy 4242:4242; do
  echo "--- round trip as $user"
  docker run --rm -i --user "$user" "$image" bash -s <<'IN_CONTAINER'
set -euo pipefail
repository=$(mktemp -d)
export HOME=$repository/home
mkdir "$HOME" "$repository/project"
cd "$repository/project"
git init --quiet

age-keygen -o "$repository/key.txt" 2>/dev/null
public_key=$(age-keygen -y "$repository/key.txt")
sopsy init --yes --age-public-key "$public_key" --allow-stores any --no-emergency-keys --skip-deps >/dev/null
SOPS_AGE_KEY=$(grep '^AGE-SECRET-KEY-' "$repository/key.txt")
export SOPS_AGE_KEY

printf 'GREETING=hello from the container\n' >"$repository/plain"
sopsy encrypt "$repository/plain" --type dotenv --output .env.encrypted --overwrite
if grep -q 'hello from the container' .env.encrypted; then
  echo 'the encrypted file holds the plaintext' >&2
  exit 1
fi
sopsy decrypt .env.encrypted | cmp - "$repository/plain"
echo 'round trip: ok'

# Teammates' hardware keys: each needs its plugin just to encrypt to it. These
# public keys are test values, with no private half anywhere.
for recipient in \
  age1se1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2g8m3hv \
  age1yubikey1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2wzjzk2 \
  age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e; do
  sops --config /dev/null encrypt --age "$recipient" --input-type dotenv "$repository/plain" >/dev/null
  echo "encrypt to ${recipient%%1q*}: ok"
done
IN_CONTAINER
done
