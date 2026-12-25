#!/usr/bin/env bash
# Check the sopsy image: the tools it holds, round trips with portable keys that
# are thrown away, and the ways of running it that have broken before.
#
#   docker/smoke-test.sh [IMAGE]    # default: sopsy
set -euo pipefail

image=${1:-sopsy}
here=$(cd "$(dirname "$0")" && pwd)
repository=$(mktemp -d)
trap 'rm -rf "$repository"' EXIT

docker run --rm "$image" --version
docker run --rm "$image" sops --version --disable-version-check
docker run --rm "$image" age --version

# Each kind of hardware key a teammate may have needs its plugin just to encrypt
# to it. These public keys are test values, with no private half anywhere.
hardware_recipients="age1se1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2g8m3hv
age1yubikey1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2wzjzk2
age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e
$(cat "$here/tagpq-test-recipient.txt")"

# The same round trip as the image's user, and as a UID it does not know, which
# is what `--user "$(id -u):$(id -g)"` gives.
for user in sopsy 4242:4242; do
  echo "--- round trip as $user"
  # The script is an argument, not standard input: a command in it that read
  # standard input would swallow the rest of the checks.
  docker run --rm --user "$user" --env HARDWARE_RECIPIENTS="$hardware_recipients" "$image" bash -c '
    set -euo pipefail
    test -w "$HOME"
    cd "$(mktemp -d)"
    git init --quiet

    key_file=$(mktemp -d)/key.txt
    # age-keygen prints the long public key on stderr: show that only on failure.
    age-keygen -o "$key_file" 2>keygen.log || { cat keygen.log >&2; exit 1; }
    public_key=$(age-keygen -y "$key_file")
    sopsy init --yes --age-public-key "$public_key" --allow-stores any --no-emergency-keys --skip-deps >/dev/null
    SOPS_AGE_KEY=$(grep "^AGE-SECRET-KEY-" "$key_file")
    export SOPS_AGE_KEY

    printf "GREETING=hello from the container\n" >plain
    sopsy encrypt plain --type dotenv --output .env.encrypted --overwrite
    if grep -q "hello from the container" .env.encrypted; then
      echo "the encrypted file holds the plaintext" >&2
      exit 1
    fi
    sopsy decrypt .env.encrypted | cmp - plain
    echo "round trip: ok"

    for recipient in $HARDWARE_RECIPIENTS; do
      sops --config /dev/null encrypt --age "$recipient" --input-type dotenv plain >/dev/null
      echo "encrypt to ${recipient%1*}: ok" # the part before the separator
    done
  '
done

echo "--- a repository mounted from this machine, with the key in SOPS_AGE_KEY"
key=$(docker run --rm "$image" bash -c 'age-keygen 2>/tmp/keygen.log || { cat /tmp/keygen.log >&2; exit 1; }')
public_key=$(sed -n 's/^# public key: //p' <<<"$key")
SOPS_AGE_KEY=$(grep '^AGE-SECRET-KEY-' <<<"$key")
export SOPS_AGE_KEY
git init --quiet "$repository"
in_repository=(docker run --rm --init --user "$(id -u):$(id -g)" --env SOPS_AGE_KEY --volume "$repository:/work" "$image")

"${in_repository[@]}" init --yes --age-public-key "$public_key" --allow-stores any --no-emergency-keys --skip-deps >/dev/null
printf 'GREETING=hello from the host\n' >"$repository/plain"
"${in_repository[@]}" encrypt plain --type dotenv --output .env.encrypted --overwrite
"${in_repository[@]}" decrypt .env.encrypted --output decrypted
cmp "$repository/plain" "$repository/decrypted"
test -O "$repository/decrypted"
test -O "$repository/.env.encrypted"
echo 'bind mount: ok'

echo "--- with a read-only file system"
docker run --rm --read-only "$image" --version
docker run --rm --read-only --user 4242:4242 "$image" --version

echo "--- with the keys in a HOME mounted read-only"
mkdir -p "$repository/home/.config/sops/age"
printf '%s\n' "$SOPS_AGE_KEY" >"$repository/home/.config/sops/age/keys.txt"
docker run --rm --user "$(id -u):$(id -g)" --env HOME=/keys \
  --volume "$repository/home:/keys:ro" --volume "$repository:/work:ro" \
  "$image" decrypt .env.encrypted | cmp - "$repository/plain"
echo 'read-only keys: ok'
