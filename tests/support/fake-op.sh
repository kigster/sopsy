# A fake 1Password CLI. It keeps its state beside itself:
#
#   op.log       every call's arguments, one call per line
#   op.stdin     what the last `item create` read
#   version      what `--version` prints
#   help         what `--help` prints
#   locked       exists: every account command fails, as when signed out
#   vaults.json  the vaults the account shows, one object per line
#   items/<id>   one secret per item
#   forgetful    exists: items are accepted and not kept
#   hangs        a call that contains this never ends
dir=$(cd "$(dirname "$0")" && pwd)
echo "$@" >> "$dir/op.log"
if [ -e "$dir/hangs" ]; then
  case "$*" in *"$(cat "$dir/hangs")"*)
    # Opening a pipe nobody writes to waits for ever, with no `sleep` that
    # something else on the machine could stop.
    mkfifo "$dir/never.$$" && read -r _ < "$dir/never.$$";;
  esac
fi
case "$1" in
  --help) cat "$dir/help"; exit;;
  --version) cat "$dir/version"; exit;;
esac
if [ -e "$dir/locked" ]; then
  echo '[ERROR] 2026/01/01 00:00:00 account is not signed in' >&2
  exit 1
fi
if [ "$1" = --account ]; then shift 2; fi
case "$1 $2 $3" in
  "whoami "*) echo 'URL: https://ada.example.com';;
  "vault list "*) cat "$dir/vaults.json";;
  "vault get -") cat > /dev/null; cat "$dir/vaults.json";;
  "vault get "*)
    grep -e "\"id\":\"$3\"" -e "\"name\":\"$3\"" "$dir/vaults.json" || {
      echo "[ERROR] \"$3\" isn't a vault in this account" >&2
      exit 1
    };;
  "item create -")
    cat > "$dir/op.stdin"
    mkdir -p "$dir/items"
    id="item$(ls "$dir/items" | wc -l | tr -d ' ')"
    if [ -e "$dir/forgetful" ]; then : > "$dir/items/$id"; else
      sed -n 's/.*"value":"\(AGE-SECRET-KEY-[^"]*\)".*/\1/p' "$dir/op.stdin" > "$dir/items/$id"
    fi
    echo "{\"id\":\"$id\",\"title\":\"x\",\"vault\":{\"id\":\"$5\"}}";;
  "read op://"*)
    id=${2#op://*/}
    cat "$dir/items/${id%/password}";;
  *) echo "fake op: unexpected call: $*" >&2; exit 98;;
esac
