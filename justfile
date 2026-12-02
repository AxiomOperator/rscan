# Thin wrappers around scripts/dev.sh and scripts/release.sh — `just` is
# optional, every recipe is a one-liner you can run directly.

set positional-arguments
set shell := ["bash", "-euo", "pipefail", "-c"]

# how `just run` gets privileges: sudo, caps, sandbox or plain (see scripts/dev.sh)
mode := env_var_or_default("MODE", "sudo")

# list recipes
default:
    @just --list

# cargo build (debug)
build:
    scripts/dev.sh build

# fmt --check, clippy -D warnings, unit tests (as CI)
check:
    scripts/dev.sh check

# build and run netscanner, e.g. `just run scan 10.0.0.0/24 --json` (MODE=caps just run)
run *args:
    scripts/dev.sh -m {{mode}} run -- "$@"

# end-to-end tests in a private virtual network; args filter tests, e.g. `just e2e scan_v6`
e2e *args:
    scripts/dev.sh e2e -- "$@"

# release .deb (needs cargo-deb)
deb:
    scripts/dev.sh deb

# bump version, debian/changelog, commit "release vX.Y.Z", tag vX.Y.Z (no push)
release version:
    scripts/release.sh "$1"

# show what `just release` would do
release-dry-run version:
    scripts/release.sh --dry-run "$1"
