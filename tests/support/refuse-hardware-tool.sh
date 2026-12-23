#!/bin/sh
# Stands in for every tool that reaches a hardware key or a vault, in every test
# that sets no fake of its own. The links in refusing-tools/ give it their names.
tool=$(basename "$0")
[ -z "$SOPSY_TEST_REFUSED_LOG" ] || echo "$tool $*" >> "$SOPSY_TEST_REFUSED_LOG"
echo "REFUSED: a test tried to run a real $tool ($*); give it a fake" >&2
exit 97
