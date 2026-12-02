#!/usr/bin/env bash
# Build and run netscanner locally.
#
#   scripts/dev.sh [options] <command> [-- netscanner args...]
#
# Commands:
#   build             cargo build (debug, or --release)
#   check             cargo fmt --check, clippy -D warnings, tests (same as CI)
#   run [-- args]     build, then run netscanner (TUI when no args) using --mode
#   deb               build the release .deb (needs cargo-deb)
#   e2e [-- args]     end-to-end tests in a private virtual network
#                     (NETSCANNER_E2E=1 cargo test --test e2e); args go to the
#                     test harness, e.g. `-- scan_v6`. Linux only; see
#                     tests/e2e/netns.sh. NETSCANNER_E2E_SKIP=test1,test2 skips
#   release VERSION   bump version, debian/changelog entry, commit + tag
#                     (never pushes) — see scripts/release.sh
#
# Options:
#   -r, --release     use the release profile
#   -m, --mode MODE   how `run` gets network privileges (default: sudo)
#        sudo     sudo <binary>: full root, exports go to your home (SUDO_UID)
#        caps     copy to ~/.cache/netscanner-dev, setcap cap_net_raw,cap_net_admin
#                 (asks for sudo once per build), run as yourself — this is how
#                 the .deb installs it
#        sandbox  no sudo at all: run as a non-root user inside a private user +
#                 network namespace with the capabilities. Only loopback (lo)
#                 exists there — for smoke tests of CLI/TUI code paths
#        plain    run unprivileged (to exercise the permission-error paths)
#   -h, --help        this help
#
# Examples:
#   scripts/dev.sh run                                  # TUI with sudo
#   scripts/dev.sh -m caps run                          # TUI as you, with caps
#   scripts/dev.sh -r run -- scan 192.168.1.0/24        # release CLI scan
#   scripts/dev.sh -m sandbox run -- scan 127.0.0.1 --interface lo --json
#   scripts/dev.sh check
#   scripts/dev.sh e2e
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PROFILE=debug
MODE=sudo
COMMAND=""
ARGS=()

usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'; }
die() { echo "dev.sh: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        -r|--release) PROFILE=release; shift ;;
        -m|--mode) [[ $# -ge 2 ]] || die "--mode needs a value"; MODE="$2"; shift 2 ;;
        --mode=*) MODE="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; ARGS=("$@"); break ;;
        -*) die "unknown option $1 (see --help)" ;;
        *)
            if [[ -z "$COMMAND" ]]; then COMMAND="$1"; shift
            else ARGS=("$@"); break
            fi ;;
    esac
done
[[ -n "$COMMAND" ]] || { usage; exit 1; }

BIN="$ROOT/target/$PROFILE/netscanner"

build() {
    local flags=()
    [[ "$PROFILE" == release ]] && flags+=(--release)
    echo ">> cargo build ${flags[*]:-}"
    cargo build "${flags[@]}"
}

# File capabilities are ignored on `nosuid` mounts (this repo's drive may be
# one) and lost on every rebuild, so caps mode runs a copy from ~/.cache.
run_caps() {
    local dir="${XDG_CACHE_HOME:-$HOME/.cache}/netscanner-dev"
    local copy="$dir/netscanner"
    command -v setcap >/dev/null || die "setcap not found (install libcap / libcap2-bin)"
    mkdir -p "$dir"
    if ! cmp -s "$BIN" "$copy" || ! getcap "$copy" 2>/dev/null | grep -q cap_net_raw; then
        cp "$BIN" "$copy.tmp" && mv -f "$copy.tmp" "$copy"
        echo ">> sudo setcap cap_net_raw,cap_net_admin+ep $copy"
        sudo setcap cap_net_raw,cap_net_admin+ep "$copy"
    fi
    if findmnt -no OPTIONS -T "$copy" 2>/dev/null | tr ',' '\n' | grep -qx nosuid; then
        die "$dir is on a nosuid mount; file capabilities would be ignored"
    fi
    exec "$copy" "${ARGS[@]}"
}

# Rootless: user namespace (you are root inside it) + private network
# namespace; the binary gets the caps on a tmpfs and runs as uid 1.
run_sandbox() {
    command -v unshare >/dev/null && command -v setpriv >/dev/null \
        || die "sandbox mode needs unshare and setpriv (util-linux)"
    command -v setcap >/dev/null || die "setcap not found (install libcap / libcap2-bin)"
    echo ">> sandbox: user+net namespace, loopback only, running as uid 1"
    exec unshare --user --map-root-user --map-auto --net --mount -- \
        bash -c '
            set -e
            mount -t tmpfs tmpfs /mnt
            mkdir -p /mnt/home && chown 1:1 /mnt/home
            cp "$1" /mnt/netscanner && chmod 755 /mnt /mnt/netscanner
            setcap cap_net_raw,cap_net_admin+ep /mnt/netscanner
            ip link set lo up
            shift
            exec setpriv --reuid=1 --regid=1 --clear-groups --inh-caps=-all \
                env -i HOME=/mnt/home TERM="${TERM:-xterm}" LANG="${LANG:-C.UTF-8}" \
                PATH=/usr/sbin:/usr/bin:/sbin:/bin /mnt/netscanner "$@"
        ' sandbox "$BIN" "${ARGS[@]}"
}

case "$COMMAND" in
    build) build ;;
    check)
        echo ">> cargo fmt --check"; cargo fmt --all --check
        echo ">> cargo clippy -D warnings"; cargo clippy --all-targets -- -D warnings
        echo ">> cargo test"; cargo test
        ;;
    deb)
        PROFILE=release; build
        command -v cargo-deb >/dev/null || die "cargo-deb not found: cargo install cargo-deb"
        cargo deb --no-build
        ;;
    e2e)
        [[ "$(uname -s)" == Linux ]] || die "e2e tests are Linux-only"
        flags=()
        [[ "$PROFILE" == release ]] && flags+=(--release)
        echo ">> NETSCANNER_E2E=1 cargo test ${flags[*]:-} --test e2e -- --nocapture ${ARGS[*]:-}"
        NETSCANNER_E2E=1 exec cargo test "${flags[@]}" --test e2e -- --nocapture "${ARGS[@]}"
        ;;
    release) exec "$ROOT/scripts/release.sh" "${ARGS[@]}" ;;
    run)
        build
        case "$MODE" in
            sudo) echo ">> sudo $BIN ${ARGS[*]:-}"; exec sudo "$BIN" "${ARGS[@]}" ;;
            caps) [[ "$(uname -s)" == Linux ]] || die "caps mode is Linux-only"; run_caps ;;
            sandbox) [[ "$(uname -s)" == Linux ]] || die "sandbox mode is Linux-only"; run_sandbox ;;
            plain) exec "$BIN" "${ARGS[@]}" ;;
            *) die "unknown mode '$MODE' (sudo, caps, sandbox, plain)" ;;
        esac
        ;;
    *) die "unknown command '$COMMAND' (build, check, run, deb, e2e, release)" ;;
esac
