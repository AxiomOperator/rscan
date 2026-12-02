```
             _                                       
            | |                                      
  _ __   ___| |_ ___  ___ __ _ _ __  _ __   ___ _ __ 
 | '_ \ / _ \ __/ __|/ __/ _` | '_ \| '_ \ / _ \ '__|
 | | | |  __/ |_\__ \ (_| (_| | | | | | | |  __/ |   
 |_| |_|\___|\__|___/\___\__,_|_| |_|_| |_|\___|_|
```                                                  
***
<img src='./demo.gif' width='550px'/>

[![Arch package](https://repology.org/badge/version-for-repo/arch/netscanner.svg)](https://repology.org/project/netscanner/versions)
[![nixpkgs unstable package](https://repology.org/badge/version-for-repo/nix_unstable/netscanner.svg)](https://repology.org/project/netscanner/versions)
[![Manjaro Stable package](https://repology.org/badge/version-for-repo/manjaro_stable/netscanner.svg)](https://repology.org/project/netscanner/versions)
[![Kali Linux Rolling package](https://repology.org/badge/version-for-repo/kali_rolling/netscanner.svg)](https://repology.org/project/netscanner/versions)

`netscanner` - Network scanner & diagnostic tool.

**FEATURES:**
- [x] List HW Interfaces
- [x] Switching active Interface for scanning & packet-dumping
- [x] WiFi networks scanning
- [x] WiFi signals strength (with charts)
- [x] (IPv4) Host discovery: ARP sweep on local subnets (finds hosts that ignore ping) + ICMP, with hostname (DNS + mDNS), vendor & MAC address
- [x] (IPv6) Pinging CIDR & neighbor discovery with hostname (DNS + mDNS), vendor & MAC address
- [x] (IPv4) Packetdump (TCP, UDP, ICMP, ARP)
- [x] (IPv6) Packetdump (ICMP6, TCP, UDP)
- [x] Decoding of DNS queries/answers, TLS SNI and HTTP requests in the packet log; learned host names in Traffic
- [x] tcpdump-like capture filters and pcap export (opens in Wireshark)
- [x] start/pause packetdump
- [x] scanning open ports (TCP connect or SYN), service names, banners, HTTP server & TLS certificate names
- [x] packet logs filter
- [x] export scanned ips, ports, packets into csv
- [x] traffic counting + DNS records

## Packet capture

On the Packets tab:

| Key | Action |
|-----|--------|
| `d` | start/pause the packet dump (paused frames are not kept) |
| `i` | search the packet log (substring) |
| `b` | edit the capture filter |
| `w` | save the captured frames to `~/.netscanner/capture.<timestamp>.pcap` |
| `e` | export everything (CSV files, plus the pcap when frames were captured) |

The capture filter uses a tcpdump-like syntax, evaluated in userspace on every frame (it is not compiled to kernel BPF). It limits the packet log and the pcap buffer; traffic counting is unfiltered.

```
host 10.0.0.5            src host fe80::1         dst host 192.168.1.1
net 192.168.1.0/24       port 53                  src port 443
portrange 8000-8100      tcp | udp | icmp | icmp6 | arp | ip | ip6
tcp port 443             not arp                  (udp port 53 or tcp port 53) and host 10.0.0.1
```

Operators: `not`/`!`, `and`/`&&`, `or`/`||` (precedence in that order) and parentheses. An empty filter captures everything. The pcap buffer keeps the last 10,000 frames (at most 50 MB).

## CLI usage

Besides the interactive TUI, `netscanner` has one-shot CLI subcommands that print results to stdout — usable in scripts and easy to consume for LLM agents (add `--json` for stable, schema-versioned machine output).

```
netscanner                          # no subcommand: start the interactive TUI
netscanner interfaces [--json]      # list network interfaces
netscanner scan 192.168.1.0/24      # host discovery: ping + ARP + DNS + vendor
netscanner scan 192.168.1.1 --json  # single IP, machine-readable output
netscanner wifi [--json]            # one-shot WiFi scan
netscanner ports 192.168.1.1        # TCP connect-scan (common ports)
netscanner ports 192.168.1.1 --ports 22,80,443,8000-8100
```

Useful flags: `--interface <name>` (scan on a specific interface), `--timeout <seconds>`, `--json`.

Sample JSON output:

```json
{
  "schema_version": 1,
  "command": "scan",
  "timestamp": "2026-11-22T19:46:10.753457398+01:00",
  "duration_ms": 421,
  "error": null,
  "data": [
    { "ip": "192.168.1.1", "mac": "70:70:fc:07:85:c2", "hostname": "router.local", "vendor": "ASUSTek" }
  ]
}
```

Exit codes: `0` success, `1` scan error (with the `error` field set in JSON mode), `2` usage error.

The same scanning engine powers both the TUI and the CLI (`src/scan_core/`), so results are consistent between the two.

## *Notes*:
- Raw sockets need privileges: run with `sudo netscanner`, or (Linux) grant the binary the network capabilities once and run it as yourself:
```
sudo setcap cap_net_raw,cap_net_admin+ep "$(command -v netscanner)"
```
  The Debian package does this on install (it is no longer setuid root). With capabilities, `netscanner` never runs as root: it keeps only `CAP_NET_RAW`/`CAP_NET_ADMIN`, passing them to `iw` for the WiFi scan.
- Avoid setuid-root installs (`chmod u+s`). They still work and are hardened (environment reduced to an allowlist with a fixed `PATH`, `NETSCANNER_DATA`/`NETSCANNER_CONFIG` ignored, `iw`/`ip` run from system directories only, log/config/export files accessed with the invoking user's permissions; off Linux, file access is refused), but capabilities grant far less.
- Exports go to `~/.netscanner` of the user who started `netscanner` (the `sudo` caller when run via `sudo`). Existing files are never overwritten.

## Local development
`scripts/dev.sh` builds and runs netscanner with the privileges it needs (`scripts/dev.sh --help`):
```
scripts/dev.sh run                                   # TUI via sudo
scripts/dev.sh -m caps run                           # TUI as yourself with setcap'd copy (like the .deb)
scripts/dev.sh -m sandbox run -- scan 127.0.0.1 --interface lo --json   # rootless, loopback-only namespace
scripts/dev.sh -r run -- scan 192.168.1.0/24         # release build
scripts/dev.sh check                                 # fmt, clippy -D warnings, tests (as CI)
scripts/dev.sh deb                                   # release .deb (needs cargo-deb)
```

Every command is also a [`just`](https://github.com/casey/just) recipe (`just check`, `just e2e`, `just run scan 10.0.0.0/24`, …); `just` is optional.

### Testing
- `scripts/dev.sh check` (or `just check`): formatting, clippy and unit tests, as CI runs them.
- `scripts/dev.sh e2e` (or `just e2e`): end-to-end tests against a real virtual network. `tests/e2e/netns.sh` builds a private lab in an unprivileged user namespace (falling back to passwordless `sudo`) — a scanner namespace with `veth0` = `10.99.0.1/24`, `fd99::1/64` and three peers on a bridge (`.10` with SSH-banner/HTTP services, `.11` ignoring IPv4 ping, `.12` plain) — and runs `interfaces`, `scan` (IPv4 and IPv6), `ports` and `wifi` with `--json` as a non-root user with file capabilities. Needs Linux, util-linux, iproute2, `setcap` and python3. Pass test names to filter (`scripts/dev.sh e2e -- scan_v6`), skip tests with `NETSCANNER_E2E_SKIP=name1,name2`, or explore the lab with `tests/e2e/netns.sh --shell target/debug/netscanner /tmp/lab`. Without `NETSCANNER_E2E=1`, `cargo test` skips them.

### Releasing
`scripts/release.sh 0.7.5` (or `just release 0.7.5`; add `--dry-run` / `just release-dry-run 0.7.5` to preview) checks for a clean tree, bumps the version in `Cargo.toml`/`Cargo.lock`, prepends a `debian/changelog` entry built from the commit subjects since the last tag, commits `release v0.7.5` and creates the annotated tag `v0.7.5`. It never pushes; it prints the `git push` command. Pushing the tag runs `.github/workflows/release.yml`, which builds `netscanner-<version>-<target>.tar.gz` for x86_64/aarch64 Linux (glibc 2.28+, via cargo-zigbuild) and x86_64/aarch64 macOS, the amd64 `.deb` and `SHA256SUMS`, and publishes the GitHub release.

## Install on `Arch Linux`
```
pacman -S netscanner
```

## Install on `Alpine(edge) Linux`
```
apk add netscanner --repository=http://dl-cdn.alpinelinux.org/alpine/edge/testing/
```

## Install with `cargo`
```
cargo install netscanner
```

## Windows Installation

To use `netscanner` on Windows, you need to install [Npcap](https://npcap.com/dist/npcap-1.80.exe), otherwise you may encounter packet.dll error. Npcap is a packet capture library required for network scanning and packet analysis.

## Appreciation
`netscanner` has been made thanks to some awesome libraries that can be found in [Cargo.toml](./Cargo.toml) file.
But mostly I would like to link these two libraries that help me the most:
- Ratatui: [https://github.com/ratatui-org/ratatui](https://github.com/ratatui-org/ratatui)
- libpnet: [https://github.com/libpnet/libpnet](https://github.com/libpnet/libpnet)

> Created by: Lukas Chleba <chlebik@gmail.com>
