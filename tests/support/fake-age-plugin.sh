#!/bin/sh
# A stand-in age plugin, installed as `age-plugin-se`, for tests with the real sops. It
# encrypts nothing: a stanza holds the file key as it is.
#
# Beside it, `opens/<identity>` names the recipient an identity decrypts for,
# and `broken/<identity>` marks one that cannot be loaded, as a Secure Enclave
# identity of another Mac cannot. `starts` gets a line for each decrypting run.

here=$(dirname "$0")

# The next stanza: `-> type arguments`, then base64 lines up to a short one.
read_stanza() {
    IFS=' ' read -r _ type arguments || return 1
    body=
    while IFS= read -r line; do
        body="$body$line"
        [ "${#line}" -lt 64 ] && break
    done
}

answer() {
    printf -- '-> %s\n%s\n' "$1" "$2"
    read_stanza
}

recipients=
identity=
file_key=
found=
while read_stanza; do
    case $type in
    add-recipient) recipients="$recipients $arguments" ;;
    wrap-file-key) file_key=$body ;;
    add-identity) identity=$arguments ;;
    recipient-stanza)
        if [ -f "$here/opens/$identity" ] &&
            [ "${arguments##* }" = "$(cat "$here/opens/$identity")" ]; then
            found=$body
        fi
        ;;
    done) break ;;
    esac
done

if [ "$1" = "--age-plugin=recipient-v1" ]; then
    for recipient in $recipients; do
        answer "recipient-stanza 0 fake $recipient" "$file_key"
    done
else
    echo "$identity" >>"$here/starts"
    if [ -f "$here/broken/$identity" ]; then
        # "cannot load this identity"
        answer "error identity 0" "Y2Fubm90IGxvYWQgdGhpcyBpZGVudGl0eQ"
    elif [ -n "$found" ]; then
        answer "file-key 0" "$found"
    fi
fi
printf -- '-> done\n\n'
