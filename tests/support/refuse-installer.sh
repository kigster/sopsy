#!/bin/sh
# Stands in for `brew` and `cargo` in every test that sets no fake of its own
# (see .cargo/config.toml).
echo "REFUSED: a test tried to run a real installer ($*); set SOPSY_BREW_BIN or SOPSY_CARGO_BIN to a fake" >&2
exit 97
