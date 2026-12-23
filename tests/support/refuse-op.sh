#!/bin/sh
# Stands in for the 1Password CLI in every test that sets no fake of its own.
echo "sopsy test guard: refused to run the real \`op $1\`; set SOPSY_OP_BIN to a fake" >&2
exit 97
