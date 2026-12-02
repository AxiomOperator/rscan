#!/usr/bin/env bash
# End-to-end lab for netscanner: a private virtual network, built without
# touching the host's networking.
#
#   tests/e2e/netns.sh [--shell] BINARY OUTDIR [NAME='ARGS...' ...]
#
# Builds the lab, runs `BINARY ARGS` once per NAME=ARGS pair inside the
# scanner namespace (as a non-root uid with cap_net_raw,cap_net_admin file
# capabilities on a copy of BINARY, exactly like `scripts/dev.sh -m sandbox`),
# and writes to OUTDIR:
#
#   lab.json        lab description: scanner interface + peers (ip, ipv6, mac)
#   NAME.json       stdout of the command (the JSON envelope with --json)
#   NAME.stderr     stderr of the command
#   NAME.rc         exit code of the command (124 = killed by timeout)
#   harness.log     setup trace and per-command diagnostics (neighbor tables)
#
# ARGS are split on whitespace (no quoting). ARGS may start with directives:
#   +sigint=SECS    send SIGINT (Ctrl-C) after SECS seconds instead of the
#                   normal timeout; NAME.rc is the command's own exit code
#   +linkdown=N     once stdout contains a `"type":"scan"` record (first
#                   `watch` scan summary), take peer pN's switch port down;
#                   it is brought back up after the command
# Without NAME=ARGS pairs only the lab is built and described. --shell (or
# E2E_SHELL=1) opens an interactive shell inside the scanner namespace after
# the commands, for debugging.
#
# Topology (all namespaces live inside one private user/pid/mount namespace,
# so nothing leaks and everything dies when the harness exits):
#
#   scanner netns            switch netns (br0)          peer netns
#   veth0 10.99.0.1/24  ---  sw-scan                       eth0
#         fd99::1/64         sw-p10 ------------------- p10: 10.99.0.10 fd99::10
#                            sw-p11 ------------------- p11: 10.99.0.11 fd99::11
#                            sw-p12 ------------------- p12: 10.99.0.12 fd99::12
#
#   p10: answers ping; TCP 22 sends "SSH-2.0-TestServer", TCP 8080 is HTTP
#        with "Server: e2e-test" (tests/e2e/peer_services.py)
#   p11: IPv4 ICMP echo disabled (net.ipv4.icmp_echo_ignore_all=1) — only
#        discoverable via ARP; still answers ICMPv6 echo
#   p12: ordinary host
#
# Privileges: by default an unprivileged user namespace
# (`unshare --user --map-root-user --map-auto`, needs newuidmap + /etc/subuid);
# if that is unavailable (e.g. Ubuntu 24.04's AppArmor userns restriction)
# it falls back to `sudo unshare` with the same layout. Force one with
# E2E_MODE=userns|sudo. Exit code 77 means no usable mode was found.
#
# Requires: bash, util-linux (unshare, nsenter, setpriv), iproute2, setcap
# (libcap2-bin / libcap), python3, coreutils timeout. Per-command timeout:
# E2E_CMD_TIMEOUT seconds (default 180).
set -euo pipefail

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
HERE="$(dirname "$SELF")"

die() { echo "netns.sh: $*" >&2; exit 1; }
log() { echo "[$(date +%T)] $*" >&2; }

# ---------------------------------------------------------------------------
# Inner part: runs as (namespaced) root inside the new user/net/mount/pid ns.
# ---------------------------------------------------------------------------
inner() {
    # globals (not local): the EXIT trap runs after inner() returns
    bin="$1" outdir="$2" run_uid="$3" owner="$4" mode="$5" want_shell="$6"
    shift 6

    exec 2> >(tee -a "$outdir/harness.log" >&2)
    PS4='+ [lab] '
    set -x

    # PID 1 of the private pid namespace: when we exit, the kernel kills
    # every peer and service process. The trap is belt and braces.
    pids=()
    # shellcheck disable=SC2329 # invoked by the EXIT trap
    cleanup() {
        set +x
        local p
        for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
        for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
        if [[ "$mode" == sudo && -n "$owner" ]]; then chown -R "$owner" "$outdir" || true; fi
    }
    trap cleanup EXIT

    local self_ns
    self_ns="$(readlink /proc/self/ns/net)"

    # Start a process in a fresh network namespace and print its pid.
    new_netns() {
        unshare --net -- sleep infinity &
        local pid=$! i
        for i in $(seq 100); do
            if [[ "$(readlink "/proc/$pid/ns/net" 2>/dev/null)" != "$self_ns" ]]; then
                break
            fi
            if [[ $i == 100 ]]; then die "netns holder $pid never entered its namespace"; fi
            sleep 0.05
        done
        NEW_PID=$pid
    }
    in_ns() { local pid="$1"; shift; nsenter --net="/proc/$pid/ns/net" -- "$@"; }
    # MAC of an interface (via ip(8): /sys shows the namespace that mounted it)
    link_mac() {
        in_ns "$1" ip -o link show "$2" | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p'
    }
    no_dad() {
        sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 >/dev/null
    }

    # --- scanner namespace (this one) ---------------------------------------
    no_dad
    ip link set lo up

    # --- switch namespace with a bridge -------------------------------------
    new_netns; local sw=$NEW_PID; pids+=("$sw")
    in_ns "$sw" bash -c "$(declare -f no_dad); no_dad"
    in_ns "$sw" ip link set lo up
    in_ns "$sw" ip link add br0 type bridge forward_delay 0 stp_state 0 mcast_snooping 0
    in_ns "$sw" ip link set br0 up

    ip link add veth0 type veth peer name sw-scan netns "$sw"
    in_ns "$sw" ip link set sw-scan master br0 up
    ip addr add 10.99.0.1/24 dev veth0
    ip -6 addr add fd99::1/64 dev veth0 nodad
    ip link set veth0 up

    # --- peers ---------------------------------------------------------------
    local peers_json="" n pid mac
    for n in 10 11 12; do
        new_netns; pid=$NEW_PID; pids+=("$pid")
        in_ns "$pid" bash -c "$(declare -f no_dad); no_dad"
        in_ns "$sw" ip link add "sw-p$n" type veth peer name eth0 netns "$pid"
        in_ns "$sw" ip link set "sw-p$n" master br0 up
        in_ns "$pid" ip link set lo up
        in_ns "$pid" ip addr add "10.99.0.$n/24" dev eth0
        in_ns "$pid" ip -6 addr add "fd99::$n/64" dev eth0 nodad
        in_ns "$pid" ip link set eth0 up
        mac="$(link_mac "$pid" eth0)"
        local echo_v4=true
        case "$n" in
            10)
                in_ns "$pid" python3 -I "$HERE/peer_services.py" &
                pids+=("$!")
                ;;
            11)
                in_ns "$pid" sysctl -qw net.ipv4.icmp_echo_ignore_all=1
                echo_v4=false
                ;;
        esac
        peers_json+="${peers_json:+,}
    {\"name\": \"p$n\", \"ipv4\": \"10.99.0.$n\", \"ipv6\": \"fd99::$n\", \"mac\": \"$mac\", \"icmp_echo_v4\": $echo_v4, \"pid\": $pid}"
        eval "PEER_PID_$n=$pid"
    done

    # Wait for p10's services without generating traffic from the scanner
    # namespace (that would pre-populate its neighbor cache).
    local i
    for i in $(seq 100); do
        if in_ns "$PEER_PID_10" ss -Hltn | grep -q ':22 ' &&
           in_ns "$PEER_PID_10" ss -Hltn | grep -q ':8080 '; then
            break
        fi
        if [[ $i == 100 ]]; then die "p10 services did not start (see harness.log)"; fi
        sleep 0.1
    done

    local scan_mac
    scan_mac="$(link_mac $$ veth0)"
    cat > "$outdir/lab.json" <<EOF
{
  "mode": "$mode",
  "run_uid": $run_uid,
  "scanner": {"ifname": "veth0", "mac": "$scan_mac", "ipv4": "10.99.0.1/24", "ipv6": "fd99::1/64"},
  "peers": [$peers_json
  ]
}
EOF

    # --- the binary, with file capabilities, on a private tmpfs -------------
    mount -t tmpfs -o mode=755 tmpfs /mnt
    mkdir -p /mnt/home
    chown "$run_uid:$run_uid" /mnt/home
    cp "$bin" /mnt/netscanner
    chmod 755 /mnt/netscanner
    setcap cap_net_raw,cap_net_admin+ep /mnt/netscanner

    log "lab ready ($mode mode); diagnostics:"
    ip addr show
    in_ns "$sw" bridge link show

    # --- commands -----------------------------------------------------------
    local spec name args rc sigint linkdown watcher word
    local -a timeout_args
    for spec in "$@"; do
        name="${spec%%=*}"
        args="${spec#*=}"
        [[ "$name" =~ ^[A-Za-z0-9_.-]+$ ]] || die "bad command name in '$spec'"
        # leading +directives (see the header) control how the command runs
        sigint="" linkdown=""
        while [[ "$args" == +* ]]; do
            word="${args%% *}"
            args="${args#"$word"}"
            args="${args# }"
            case "$word" in
                +sigint=*) sigint="${word#+sigint=}" ;;
                +linkdown=*) linkdown="${word#+linkdown=}" ;;
                *) die "unknown directive '$word' in '$spec'" ;;
            esac
        done
        [[ -z "$sigint" || "$sigint" =~ ^[0-9]+$ ]] || die "bad +sigint in '$spec'"
        [[ -z "$linkdown" || "$linkdown" =~ ^(10|11|12)$ ]] || die "bad +linkdown in '$spec'"
        ip neigh flush all 2>/dev/null || true
        ip -6 neigh flush all 2>/dev/null || true
        log "running: netscanner $args"
        if [[ -n "$sigint" ]]; then
            # Ctrl-C after N seconds; the exit code is the command's own
            timeout_args=(--preserve-status -s INT --kill-after=5 "$sigint")
        else
            timeout_args=(--kill-after=5 "${E2E_CMD_TIMEOUT:-180}")
        fi
        : > "$outdir/$name.json"
        watcher=""
        if [[ -n "$linkdown" ]]; then
            # take the peer's switch port down once the first scan summary
            # (a `"type":"scan"` NDJSON record) has been printed
            (
                for _ in $(seq 1200); do
                    grep -q '"type":"scan"' "$outdir/$name.json" && break
                    sleep 0.1
                done
                in_ns "$sw" ip link set "sw-p$linkdown" down
                log "$name: link sw-p$linkdown down"
            ) &
            watcher=$!
        fi
        rc=0
        # shellcheck disable=SC2086 # ARGS are intentionally word-split
        timeout "${timeout_args[@]}" \
            setpriv --reuid="$run_uid" --regid="$run_uid" --clear-groups --inh-caps=-all \
            env -i HOME=/mnt/home LANG=C.UTF-8 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
            /mnt/netscanner $args >"$outdir/$name.json" 2>"$outdir/$name.stderr" || rc=$?
        echo "$rc" > "$outdir/$name.rc"
        log "$name: exit $rc"
        if [[ -n "$watcher" ]]; then
            kill "$watcher" 2>/dev/null || true
            wait "$watcher" 2>/dev/null || true
            in_ns "$sw" ip link set "sw-p$linkdown" up
        fi
        ip neigh show
        ip -6 neigh show
    done

    if [[ "$want_shell" == 1 ]]; then
        set +x
        log "interactive lab shell (scanner netns). Run the binary as uid $run_uid with:"
        log "  setpriv --reuid=$run_uid --regid=$run_uid --clear-groups --inh-caps=-all /mnt/netscanner ..."
        log "peer namespaces: nsenter --net=/proc/<pid>/ns/net (pids in $outdir/lab.json)"
        bash -i </dev/tty >/dev/tty 2>&1 || true
    fi
}

# ---------------------------------------------------------------------------
# Outer part: pick a privilege mode and re-exec ourselves inside namespaces.
# ---------------------------------------------------------------------------
if [[ "${1:-}" == __inner ]]; then
    shift
    inner "$@"
    exit 0
fi

WANT_SHELL="${E2E_SHELL:-0}"
if [[ "${1:-}" == --shell ]]; then WANT_SHELL=1; shift; fi
if [[ "${1:-}" == -h || "${1:-}" == --help || $# -lt 2 ]]; then
    sed -n '2,/^set -euo/p' "$SELF" | sed '$d; s/^# \{0,1\}//'
    [[ $# -ge 2 ]] && exit 0 || exit 2
fi

[[ "$(uname -s)" == Linux ]] || { echo "netns.sh: Linux only" >&2; exit 77; }
for tool in unshare nsenter setpriv ip ss setcap python3 timeout; do
    command -v "$tool" >/dev/null || { echo "netns.sh: missing tool: $tool" >&2; exit 77; }
done

BIN="$(readlink -f "$1")"
OUTDIR="$2"
shift 2
[[ -x "$BIN" ]] || die "binary not found or not executable: $BIN"
mkdir -p "$OUTDIR"
OUTDIR="$(readlink -f "$OUTDIR")"
: > "$OUTDIR/harness.log"

NS_FLAGS=(--net --mount --pid --fork --mount-proc)
USERNS_FLAGS=(--user --map-root-user --map-auto)

userns_ok() {
    unshare "${USERNS_FLAGS[@]}" "${NS_FLAGS[@]}" -- \
        bash -c 'ip link add e2e-probe type dummy' >/dev/null 2>&1
}

MODE="${E2E_MODE:-}"
if [[ -z "$MODE" ]]; then
    if userns_ok; then
        MODE=userns
    elif sudo -n true 2>/dev/null; then
        MODE=sudo
    else
        echo "netns.sh: unprivileged user namespaces are unavailable and sudo needs a password." >&2
        echo "  Enable them (sysctl kernel.unprivileged_userns_clone=1;" >&2
        echo "  kernel.apparmor_restrict_unprivileged_userns=0 on Ubuntu 24.04+), install" >&2
        echo "  newuidmap (uidmap) with an /etc/subuid entry, or allow passwordless sudo." >&2
        exit 77
    fi
fi

case "$MODE" in
    userns)
        # uid 1 is mapped by --map-auto (first subordinate uid)
        exec unshare "${USERNS_FLAGS[@]}" "${NS_FLAGS[@]}" -- \
            bash "$SELF" __inner "$BIN" "$OUTDIR" 1 "" userns "$WANT_SHELL" "$@"
        ;;
    sudo)
        exec sudo -n unshare "${NS_FLAGS[@]}" -- \
            bash "$SELF" __inner "$BIN" "$OUTDIR" 65534 "$(id -u):$(id -g)" sudo "$WANT_SHELL" "$@"
        ;;
    *) die "unknown E2E_MODE '$MODE' (userns, sudo)" ;;
esac
