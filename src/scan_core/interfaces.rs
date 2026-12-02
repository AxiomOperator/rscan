//! Headless network interface discovery.
//!
//! Ported from `src/components/interfaces.rs` (TUI-only) so both the TUI and
//! the CLI share the same "active interface" filter.

use std::net::{IpAddr, Ipv6Addr};

use color_eyre::eyre::{Result, eyre};
use ipnetwork::{IpNetwork, Ipv6Network};
use pnet::datalink::{self, NetworkInterface};

use super::InterfaceEntry;

/// Global unicast IPv6: 2000::/3 (the currently routable public range).
pub(crate) fn is_global_unicast_v6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xe000) == 0x2000
}

/// Unique-local IPv6: fc00::/7 (RFC 4193 private range, fd00::/8 in practice).
pub(crate) fn is_unique_local_v6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xfe00) == 0xfc00
}

/// Link-local IPv6: fe80::/10 — only usable with a `%interface` zone.
pub(crate) fn is_unicast_link_local_v6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

/// An IPv4 address worth scanning from: anything but loopback, unspecified,
/// link-local (169.254/16), broadcast or multicast. Deliberately NOT limited
/// to the RFC 1918 private ranges — plenty of LANs use other addresses (and
/// CGNAT/VPN ranges like 100.64/10 are common).
pub(crate) fn is_usable_ipv4(ip: std::net::Ipv4Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast())
}

/// Administratively up AND operationally running (carrier present). A
/// Docker bridge with no containers is "up" but not running — capturing or
/// scanning on it sees nothing.
fn is_running(intf: &NetworkInterface) -> bool {
    if cfg!(windows) {
        return true; // no up/running flags there
    }
    intf.is_up() && intf.is_running()
}

/// True when the interface can be used for scanning and capture: running,
/// not loopback, with a usable IPv4 address ([`is_usable_ipv4`]) **or** a
/// globally usable IPv6 address (global unicast 2000::/3 or unique-local
/// fc00::/7). Link-local IPv6 alone does NOT count — every interface has a
/// fe80::/10 address.
fn is_active_interface(intf: &NetworkInterface) -> bool {
    if !is_running(intf) || intf.is_loopback() || intf.ips.is_empty() {
        return false;
    }
    intf.ips.iter().any(|ip| match ip.ip() {
        IpAddr::V4(ipv4) => is_usable_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_global_unicast_v6(ipv6) || is_unique_local_v6(ipv6),
    })
}

/// Interfaces carrying a default route, best (lowest metric) first. IPv4
/// routes rank before IPv6 ones at equal metric. Linux reads
/// `/proc/net/route` and `/proc/net/ipv6_route`; elsewhere this is empty and
/// callers fall back to interface order.
pub fn default_route_interfaces() -> Vec<String> {
    let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    parse_default_routes(&v4, &v6)
}

/// Parse the kernel routing tables (see [`default_route_interfaces`]).
fn parse_default_routes(v4: &str, v6: &str) -> Vec<String> {
    // (metric, family rank, name)
    let mut routes: Vec<(u64, u8, String)> = Vec::new();
    // /proc/net/route: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
    for line in v4.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000" {
            let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
            if flags & 0x1 == 0 {
                continue; // RTF_UP not set
            }
            routes.push((f[6].parse().unwrap_or(u64::MAX), 0, f[0].to_string()));
        }
    }
    // /proc/net/ipv6_route: dest dest_len src src_len nexthop metric refcnt use flags iface
    for line in v6.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 10 && f[0].bytes().all(|b| b == b'0') && f[1] == "00" && f[9] != "lo" {
            let flags = u32::from_str_radix(f[8], 16).unwrap_or(0);
            if flags & 0x1 == 0 || flags & 0x0200 != 0 {
                continue; // not up, or a reject route (RTF_REJECT)
            }
            let metric = u64::from_str_radix(f[5], 16).unwrap_or(u64::MAX);
            routes.push((metric, 1, f[9].to_string()));
        }
    }
    routes.sort();
    let mut names: Vec<String> = Vec::new();
    for (_, _, name) in routes {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Usable interfaces ([`is_active_interface`]) in preference order: those
/// carrying a default route (best metric first), then the rest in system
/// order. The first one is the default for scans and packet capture, in the
/// CLI and the TUI alike.
pub fn active_interfaces() -> Vec<NetworkInterface> {
    rank_interfaces(datalink::interfaces(), &default_route_interfaces())
}

fn rank_interfaces(
    interfaces: Vec<NetworkInterface>,
    defaults: &[String],
) -> Vec<NetworkInterface> {
    let mut active: Vec<NetworkInterface> =
        interfaces.into_iter().filter(is_active_interface).collect();
    // -- stable sort: default-route interfaces by rank, others keep their order
    active.sort_by_key(|i| {
        defaults
            .iter()
            .position(|d| *d == i.name)
            .unwrap_or(usize::MAX)
    });
    active
}

/// First usable IPv4 of the interface, formatted as "192.168.1.10/24".
fn primary_ipv4(intf: &NetworkInterface) -> Option<String> {
    intf.ips
        .iter()
        .filter_map(|ip| match ip {
            IpNetwork::V4(v4) => Some(v4),
            IpNetwork::V6(_) => None,
        })
        .find(|v4| is_usable_ipv4(v4.ip()))
        .map(|v4| format!("{}/{}", v4.ip(), v4.prefix()))
}

/// First usable IPv6 of the interface, formatted as "addr/prefix" and
/// picked in that order: global unicast (2000::/3), then unique-local
/// (fc00::/7), then link-local (fe80::/10) with a `%ifname` zone suffix
/// (e.g. "fe80::1%eno1/64") — link-local addresses are unusable without a
/// zone. Loopback (::1) and unspecified (::) match none of the ranges and
/// are never selected.
fn primary_ipv6(intf: &NetworkInterface) -> Option<String> {
    let first = first_v6(intf, is_global_unicast_v6)
        .or_else(|| first_v6(intf, is_unique_local_v6))
        .or_else(|| first_v6(intf, is_unicast_link_local_v6))?;
    let zone = if is_unicast_link_local_v6(first.ip()) {
        format!("%{}", intf.name)
    } else {
        String::new()
    };
    Some(format!("{}{}/{}", first.ip(), zone, first.prefix()))
}

/// First IPv6 network of the interface whose address satisfies `class`.
fn first_v6(intf: &NetworkInterface, class: fn(Ipv6Addr) -> bool) -> Option<Ipv6Network> {
    intf.ips.iter().find_map(|ip| match ip {
        IpNetwork::V6(v6) if class(v6.ip()) => Some(*v6),
        _ => None,
    })
}

impl From<&NetworkInterface> for InterfaceEntry {
    fn from(intf: &NetworkInterface) -> Self {
        Self {
            name: intf.name.clone(),
            mac: intf.mac.map(|m| m.to_string()),
            ipv4: primary_ipv4(intf),
            ipv6: primary_ipv6(intf),
            is_up: intf.is_up(),
            is_active: is_active_interface(intf),
            is_default: false,
        }
    }
}

/// List all network interfaces, sorted by name (same order as the TUI). The
/// one scans and capture use by default is marked `is_default`.
pub fn list_interfaces() -> Vec<InterfaceEntry> {
    let all = datalink::interfaces();
    let default = rank_interfaces(all.clone(), &default_route_interfaces())
        .into_iter()
        .next()
        .map(|i| i.name);
    let mut interfaces: Vec<InterfaceEntry> = all
        .iter()
        .map(|intf| InterfaceEntry {
            is_default: default.as_deref() == Some(intf.name.as_str()),
            ..intf.into()
        })
        .collect();
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    interfaces
}

/// The default interface for scans that need a datalink interface: the
/// first of [`active_interfaces`] (normally the one with the default route).
pub fn pick_default_interface() -> Result<NetworkInterface> {
    active_interfaces().into_iter().next().ok_or_else(|| {
        eyre!("No running network interface with a usable IPv4 or global IPv6 address found. Use --interface <name> to select one (see `netscanner interfaces`).")
    })
}

/// Look up an interface by name. Returns `Ok(None)` when the name doesn't
/// exist, so callers can produce their own error.
pub fn find_interface_by_name(name: &str) -> Result<Option<NetworkInterface>> {
    Ok(datalink::interfaces().into_iter().find(|i| i.name == name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnet::datalink::MacAddr;

    #[test]
    fn list_interfaces_does_not_panic() {
        let entries = list_interfaces();
        // Sorted by name
        let sorted = entries.clone();
        let mut names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        names.sort();
        for (entry, name) in sorted.iter().zip(names.iter()) {
            assert_eq!(entry.name, *name);
        }
    }

    /// Fixture interface. `NetworkInterface` is a plain struct, so tests
    /// build it directly; `flags` carries IFF_UP | IFF_RUNNING like the kernel would for a live link.
    #[cfg(unix)]
    fn fixture(name: &str, up: bool, ips: &[IpNetwork]) -> NetworkInterface {
        NetworkInterface {
            name: name.to_string(),
            description: String::new(),
            index: 2,
            mac: Some(MacAddr::new(0x70, 0x70, 0xfc, 0x07, 0x85, 0xc2)),
            ips: ips.to_vec(),
            flags: if up {
                (libc::IFF_UP | libc::IFF_RUNNING) as u32
            } else {
                0
            },
        }
    }

    #[cfg(unix)]
    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn v4_only_private_is_active_without_ipv6() {
        let intf = fixture("eth0", true, &[net("192.168.1.10/24")]);
        assert!(is_active_interface(&intf));
        assert_eq!(primary_ipv6(&intf), None);
    }

    #[cfg(unix)]
    #[test]
    fn gua_only_is_active_and_selected() {
        let intf = fixture("eth0", true, &[net("2001:db8::1/64")]);
        assert!(is_active_interface(&intf));
        assert_eq!(primary_ipv6(&intf), Some("2001:db8::1/64".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn ula_only_is_active_and_selected() {
        let intf = fixture("wg0", true, &[net("fd00::1/64")]);
        assert!(is_active_interface(&intf));
        assert_eq!(primary_ipv6(&intf), Some("fd00::1/64".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn link_local_only_is_not_active_but_reported_with_zone() {
        let intf = fixture("eno1", true, &[net("fe80::1/64")]);
        // LL alone must not become the default scan interface...
        assert!(!is_active_interface(&intf));
        // ...but it is still the interface's primary IPv6, scoped by zone
        assert_eq!(primary_ipv6(&intf), Some("fe80::1%eno1/64".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn mixed_v6_prefers_gua_then_ula_then_ll() {
        let ll_ula_gua = fixture(
            "eth0",
            true,
            &[net("fe80::1/64"), net("fd00::1/64"), net("2001:db8::1/64")],
        );
        assert!(is_active_interface(&ll_ula_gua));
        assert_eq!(
            primary_ipv6(&ll_ula_gua),
            Some("2001:db8::1/64".to_string())
        );

        let ll_ula = fixture("eth0", true, &[net("fe80::1/64"), net("fdaa::2/64")]);
        assert_eq!(primary_ipv6(&ll_ula), Some("fdaa::2/64".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn loopback_and_unspecified_v6_are_never_selected() {
        let intf = fixture("lo", true, &[net("::1/128"), net("::/128")]);
        assert!(!is_active_interface(&intf));
        assert_eq!(primary_ipv6(&intf), None);
    }

    #[cfg(unix)]
    #[test]
    fn downed_interface_is_never_active() {
        let intf = fixture(
            "eth9",
            false,
            &[net("192.168.1.10/24"), net("2001:db8::1/64")],
        );
        assert!(!is_active_interface(&intf));
    }

    #[test]
    fn default_routes_ranked_by_metric() {
        let v4 =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t016363AC\t0003\t0\t0\t600\t00000000\t0\t0\t0
enp83s0\t00000000\t0A02010C\t0003\t0\t0\t100\t00000000\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
down0\t00000000\t0A02010C\t0002\t0\t0\t1\t00000000\t0\t0\t0
";
        let v6 = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 wlan0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth9
";
        // enp83s0 (metric 100) before wlan0 (600); docker0 is not a default
        // route; down0 lacks RTF_UP; lo's reject route and eth9's non-default
        // route are ignored
        assert_eq!(parse_default_routes(v4, v6), vec!["enp83s0", "wlan0"]);
        assert!(parse_default_routes("", "").is_empty());
    }

    #[test]
    fn usable_ipv4_is_not_limited_to_private_ranges() {
        use std::net::Ipv4Addr;
        assert!(is_usable_ipv4(Ipv4Addr::new(192, 1, 1, 51)));
        assert!(is_usable_ipv4(Ipv4Addr::new(172, 99, 99, 105)));
        assert!(is_usable_ipv4(Ipv4Addr::new(100, 76, 178, 13)));
        assert!(is_usable_ipv4(Ipv4Addr::new(192, 168, 1, 2)));
        assert!(!is_usable_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_usable_ipv4(Ipv4Addr::new(169, 254, 3, 4)));
        assert!(!is_usable_ipv4(Ipv4Addr::UNSPECIFIED));
        assert!(!is_usable_ipv4(Ipv4Addr::new(224, 0, 0, 251)));
    }
}
