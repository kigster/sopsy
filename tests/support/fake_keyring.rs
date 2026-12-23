//! A fake OS keyring, injected through `SOPSY_KEYCHAIN_BIN`.

use std::path::{Path, PathBuf};

/// Install a fake keyring in `dir` and return its path.
///
/// It speaks both `security` (macOS) and `secret-tool` (Linux), and keeps one
/// secret per public key in `dir/keyring/`. Every call's arguments go to
/// `dir/keyring.log`, and the newest secret also to `dir/keyring.secret`, for
/// tests to look at.
pub fn install(dir: &Path) -> PathBuf {
    let bin = dir.join("fake-keyring");
    super::write_executable(
        &bin,
        format!(
            "#!/bin/sh\ndir='{dir}'\n{script}",
            dir = dir.display(),
            script = SCRIPT
        ),
    );
    bin
}

/// An item is named by a checksum of its account: a post-quantum public key is
/// too long for a file name.
const SCRIPT: &str = r#"
echo "$@" >> "$dir/keyring.log"
mkdir -p "$dir/keyring"
item() { printf '%s' "$1" | cksum | tr ' ' '-'; }
account() {
  while [ $# -gt 1 ]; do
    case "$1" in -a|account) echo "$2"; return;; esac
    shift
  done
}
save() { cat > "$dir/keyring.secret"; cp "$dir/keyring.secret" "$dir/keyring/$(item "$1")"; }
case "$1" in
  -i)
    read -r line
    printf '%s\n' "${line##* }" | save "$(account $line)";;
  store) save "$(account "$@")";;
  find-generic-password|lookup)
    found="$dir/keyring/$(item "$(account "$@")")"
    [ -s "$found" ] && cat "$found" || exit 44;;
esac
"#;
