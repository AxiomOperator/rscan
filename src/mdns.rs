//! Reverse hostname lookup with an mDNS fallback for hosts on a local subnet.
//! Needed because the minimal nss-mdns plug-in only reverse-resolves 169.254.0.0/16.
//!
//! Lookups are batched: [`reverse_lookup_batch`] resolves a whole set of
//! addresses with one socket per (interface, address family) and a single
//! collection window, instead of one socket and one 1.5 s window per host.
//! IPv4 queries `<rev>.in-addr.arpa` via 224.0.0.251, IPv6 queries
//! `<nibbles>.ip6.arpa` via ff02::fb scoped to the interface; every target
//! is also asked by unicast (legacy unicast query: responders answer to our
//! ephemeral port).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use dns_lookup::lookup_addr;
use futures::future::join_all;
use ipnetwork::IpNetwork;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const MDNS_PORT: u16 = 5353;
/// Collection window of one mDNS lookup (single host or batch).
pub const MDNS_TIMEOUT: Duration = Duration::from_millis(1500);
const TYPE_PTR: u16 = 12;
/// Largest query packet built (stays below a 1500-byte MTU with headers).
const MAX_QUERY_PACKET: usize = 1400;
const DNS_HEADER_LEN: usize = 12;

/// Returns the best hostname for `ip`, or `None` if none is found: system
/// reverse DNS first, then mDNS for addresses on a local interface's subnet
/// (IPv4, and IPv6 global/ULA on-link or link-local when only one interface
/// has a link-local address).
pub async fn resolve_hostname(ip: IpAddr) -> Option<String> {
    if let Some(name) = system_reverse_dns(ip).await {
        return Some(name);
    }
    reverse_lookup_batch(&[ip], None, MDNS_TIMEOUT)
        .await
        .remove(&ip)
}

/// System reverse DNS (`getnameinfo`) on a blocking thread.
pub async fn system_reverse_dns(ip: IpAddr) -> Option<String> {
    tokio::task::spawn_blocking(move || lookup_addr(&ip).ok())
        .await
        .ok()
        .flatten()
        .filter(|name| !name.is_empty())
}

/// mDNS-only reverse lookup of one IPv4 address.
pub async fn mdns_reverse_lookup(ip: Ipv4Addr, wait: Duration) -> Option<String> {
    let ip = IpAddr::V4(ip);
    reverse_lookup_batch(&[ip], None, wait).await.remove(&ip)
}

/// Reverse-lookup name of `ip`: `d.c.b.a.in-addr.arpa` for IPv4, the 32
/// reversed nibbles + `ip6.arpa` for IPv6.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut name = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                name.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
                name.push('.');
                name.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
                name.push('.');
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// A local interface as seen by the batch resolver (enumerated once per
/// batch).
#[derive(Debug, Clone)]
struct LocalInterface {
    index: u32,
    nets: Vec<IpNetwork>,
}

fn local_interfaces() -> Vec<LocalInterface> {
    pnet::datalink::interfaces()
        .into_iter()
        .filter(|i| i.is_up() && !i.is_loopback())
        .map(|i| LocalInterface {
            index: i.index,
            nets: i.ips,
        })
        .collect()
}

/// Where queries for one target go out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Route {
    /// IPv4: multicast leaves via this local address.
    V4(Ipv4Addr),
    /// IPv6: multicast (and link-local unicast) scoped to this interface.
    V6(u32),
}

fn is_link_local_v6(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

/// Pick the route for `target`. mDNS is link-local, so only targets inside
/// a local interface's subnet qualify. `hint` (an interface index) wins for
/// the targets it contains and scopes IPv6 link-local targets; without a
/// hint a link-local target is only routed when exactly one interface has a
/// link-local address.
fn route_for(target: IpAddr, interfaces: &[LocalInterface], hint: Option<u32>) -> Option<Route> {
    let ordered = interfaces
        .iter()
        .filter(|i| Some(i.index) == hint)
        .chain(interfaces.iter().filter(|i| Some(i.index) != hint));
    match target {
        IpAddr::V4(v4) => ordered
            .flat_map(|i| i.nets.iter())
            .find_map(|net| match net {
                IpNetwork::V4(n) if n.contains(v4) => Some(Route::V4(n.ip())),
                _ => None,
            }),
        IpAddr::V6(v6) if is_link_local_v6(v6) => {
            if let Some(index) = hint {
                return interfaces
                    .iter()
                    .any(|i| i.index == index)
                    .then_some(Route::V6(index));
            }
            let mut with_ll = interfaces.iter().filter(|i| {
                i.nets
                    .iter()
                    .any(|n| matches!(n, IpNetwork::V6(n) if is_link_local_v6(n.ip())))
            });
            match (with_ll.next(), with_ll.next()) {
                (Some(only), None) => Some(Route::V6(only.index)),
                _ => None, // ambiguous zone
            }
        }
        IpAddr::V6(v6) => ordered
            .filter(|i| {
                i.nets.iter().any(|n| match n {
                    IpNetwork::V6(n) => n.prefix() < 128 && n.contains(v6),
                    IpNetwork::V4(_) => false,
                })
            })
            .map(|i| Route::V6(i.index))
            .next(),
    }
}

/// Append `qname` in DNS label encoding. `false` (nothing appended) for
/// names with empty or over-long labels.
fn encode_name(out: &mut Vec<u8>, qname: &str) -> bool {
    if qname
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return false;
    }
    for label in qname.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    true
}

/// Encoded size of one question (name + type + class).
fn question_len(qname: &str) -> usize {
    qname.len() + 2 + 4
}

/// A PTR query carrying one question per name (QU bit set: unicast
/// response requested). Names that cannot be encoded are skipped.
fn build_query(id: u16, qnames: &[&str]) -> Vec<u8> {
    let mut p =
        Vec::with_capacity(DNS_HEADER_LEN + qnames.iter().map(|q| question_len(q)).sum::<usize>());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // flags 0, counts patched below
    let mut count: u16 = 0;
    for qname in qnames {
        if count == u16::MAX || !encode_name(&mut p, qname) {
            continue;
        }
        p.extend_from_slice(&TYPE_PTR.to_be_bytes());
        p.extend_from_slice(&0x8001u16.to_be_bytes()); // class IN with the QU (unicast-response) bit
        count += 1;
    }
    p[4..6].copy_from_slice(&count.to_be_bytes());
    p
}

#[cfg(test)]
fn build_ptr_query(id: u16, qname: &str) -> Vec<u8> {
    build_query(id, &[qname])
}

/// Split `qnames` into as few queries as fit `max_len` bytes each.
fn pack_queries(id: u16, qnames: &[&str], max_len: usize) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut size = DNS_HEADER_LEN;
    for qname in qnames {
        let len = question_len(qname);
        if !current.is_empty() && size + len > max_len {
            packets.push(build_query(id, &current));
            current.clear();
            size = DNS_HEADER_LEN;
        }
        current.push(qname);
        size += len;
    }
    if !current.is_empty() {
        packets.push(build_query(id, &current));
    }
    packets
}

/// Every PTR record (owner name, target name) in the answer, authority or
/// additional sections of a response. Stops at the first malformed record,
/// keeping what was parsed before it.
fn parse_ptr_answers(pkt: &[u8]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    if pkt.len() < DNS_HEADER_LEN || pkt[2] & 0x80 == 0 {
        return found; // not a response
    }
    let count = |i: usize| u16::from_be_bytes([pkt[i], pkt[i + 1]]) as usize;
    let (qd, records) = (count(4), count(6) + count(8) + count(10));

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qd {
        let Some((_, next)) = read_name(pkt, pos) else {
            return found;
        };
        pos = next + 4;
    }
    for _ in 0..records {
        let Some((name, next)) = read_name(pkt, pos) else {
            break;
        };
        let Some(hdr) = pkt.get(next..next + 10) else {
            break;
        };
        let rtype = u16::from_be_bytes([hdr[0], hdr[1]]);
        let rdlen = u16::from_be_bytes([hdr[8], hdr[9]]) as usize;
        let rdata = next + 10;
        if rdata + rdlen > pkt.len() {
            break;
        }
        if rtype == TYPE_PTR
            && let Some((target, _)) = read_name(pkt, rdata)
            && !target.is_empty()
        {
            found.push((name, target));
        }
        pos = rdata + rdlen;
    }
    found
}

/// Finds a PTR record for `qname` in the answer, authority or additional sections.
#[cfg(test)]
fn parse_ptr_answer(pkt: &[u8], qname: &str) -> Option<String> {
    parse_ptr_answers(pkt)
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(qname))
        .map(|(_, target)| target)
}

/// Reads a possibly compressed name at `pos`; returns it (no trailing dot) and the
/// offset just past it in the original stream.
fn read_name(pkt: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *pkt.get(pos)? as usize;
        match len {
            0 => {
                let after = end.unwrap_or(pos + 1);
                return Some((labels.join("."), after));
            }
            l if l & 0xC0 == 0xC0 => {
                let ptr = ((l & 0x3F) << 8) | *pkt.get(pos + 1)? as usize;
                end.get_or_insert(pos + 2);
                pos = ptr;
            }
            l if l < 64 => {
                let label = pkt.get(pos + 1..pos + 1 + l)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                pos += 1 + l;
            }
            _ => return None,
        }
    }
    None // pointer loop
}

/// UDP socket for one route: multicast leaves on the route's interface
/// rather than whichever interface holds the multicast route.
fn mdns_socket(route: Route) -> std::io::Result<UdpSocket> {
    let sock = match route {
        Route::V4(local) => {
            let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            sock.set_multicast_ttl_v4(255)?;
            sock.set_multicast_if_v4(&local)?;
            sock.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
            sock
        }
        Route::V6(index) => {
            let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            sock.set_only_v6(true)?;
            sock.set_multicast_hops_v6(255)?;
            sock.set_multicast_if_v6(index)?;
            sock.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
            sock
        }
    };
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

/// Query all `targets` (all on `route`) and collect answers until `deadline`
/// or until every target is resolved.
async fn lookup_group(
    route: Route,
    targets: Vec<IpAddr>,
    deadline: Instant,
) -> Vec<(IpAddr, String)> {
    let mut resolved = Vec::new();
    let Ok(sock) = mdns_socket(route) else {
        return resolved;
    };
    let mut pending: HashMap<String, IpAddr> =
        targets.iter().map(|ip| (reverse_name(*ip), *ip)).collect();
    let id: u16 = rand::random();
    let scope = match route {
        Route::V4(_) => 0,
        Route::V6(index) => index,
    };
    let unicast_dest = |ip: IpAddr| -> SocketAddr {
        match ip {
            IpAddr::V4(v4) => SocketAddr::from((v4, MDNS_PORT)),
            IpAddr::V6(v6) => {
                let scope = if is_link_local_v6(v6) { scope } else { 0 };
                SocketAddr::V6(SocketAddrV6::new(v6, MDNS_PORT, 0, scope))
            }
        }
    };
    let group = match route {
        Route::V4(_) => SocketAddr::from((MDNS_GROUP, MDNS_PORT)),
        Route::V6(index) => SocketAddr::V6(SocketAddrV6::new(MDNS_GROUP_V6, MDNS_PORT, 0, index)),
    };

    // Any send may fail (e.g. no multicast route); one success is enough.
    let mut sent_any = false;
    {
        let qnames: Vec<&str> = pending.keys().map(String::as_str).collect();
        for packet in pack_queries(id, &qnames, MAX_QUERY_PACKET) {
            sent_any |= sock.send_to(&packet, group).await.is_ok();
        }
    }
    for (qname, ip) in &pending {
        let packet = build_query(id, &[qname.as_str()]);
        sent_any |= sock.send_to(&packet, unicast_dest(*ip)).await.is_ok();
    }
    if !sent_any {
        return resolved;
    }

    let mut buf = [0u8; 9000];
    while !pending.is_empty() {
        let Ok(Ok((len, _from))) = timeout_at(deadline, sock.recv_from(&mut buf)).await else {
            break; // window over (or socket error)
        };
        for (owner, target) in parse_ptr_answers(&buf[..len]) {
            if let Some(ip) = pending.remove(&owner.to_ascii_lowercase()) {
                resolved.push((ip, target));
            }
        }
    }
    resolved
}

/// Batched mDNS reverse lookup: resolves every address of `ips` that sits
/// on a local subnet, in one collection window of `wait`. The interface
/// list is enumerated once; queries go out over one socket per (interface,
/// family), multicast packets carry as many questions as fit the MTU.
/// `scope` (an interface index) is preferred for the targets it contains
/// and scopes IPv6 link-local targets. Addresses without an answer are
/// absent from the result.
pub async fn reverse_lookup_batch(
    ips: &[IpAddr],
    scope: Option<u32>,
    wait: Duration,
) -> HashMap<IpAddr, String> {
    if ips.is_empty() {
        return HashMap::new();
    }
    let interfaces = local_interfaces();
    let mut groups: HashMap<Route, Vec<IpAddr>> = HashMap::new();
    for ip in ips {
        if let Some(route) = route_for(*ip, &interfaces, scope) {
            let targets = groups.entry(route).or_default();
            if !targets.contains(ip) {
                targets.push(*ip);
            }
        }
    }
    if groups.is_empty() {
        return HashMap::new();
    }
    let deadline = Instant::now() + wait;
    join_all(
        groups
            .into_iter()
            .map(|(route, targets)| lookup_group(route, targets, deadline)),
    )
    .await
    .into_iter()
    .flatten()
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response packet carrying the given (owner, target) PTR answers.
    fn response(answers: &[(&str, &str)]) -> Vec<u8> {
        let mut pkt = vec![0, 0, 0x84, 0, 0, 0];
        pkt.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 0]);
        for (owner, target) in answers {
            assert!(encode_name(&mut pkt, owner));
            pkt.extend_from_slice(&[0, 12, 0x80, 1, 0, 0, 0, 120]);
            let mut rd = Vec::new();
            assert!(encode_name(&mut rd, target));
            pkt.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&rd);
        }
        pkt
    }

    #[test]
    fn parses_ptr_answer() {
        let qname = "5.1.168.192.in-addr.arpa";
        let mut pkt = build_ptr_query(0, qname);
        pkt[2] = 0x84; // response, authoritative
        pkt[4..12].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]); // QD 0, AN 1
        pkt.truncate(12);
        for l in qname.split('.') {
            pkt.push(l.len() as u8);
            pkt.extend_from_slice(l.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0, 12, 0x80, 1, 0, 0, 0, 120]);
        let rd = [&[7u8][..], b"printer", &[5], b"local", &[0]].concat();
        pkt.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rd);
        assert_eq!(
            parse_ptr_answer(&pkt, qname).as_deref(),
            Some("printer.local")
        );
        assert_eq!(parse_ptr_answer(&pkt, "6.1.168.192.in-addr.arpa"), None);
    }

    #[test]
    fn follows_compression_pointer() {
        // name "a.local" at 12, then pointer to it at 21
        let mut pkt = vec![0u8; 12];
        pkt.extend_from_slice(&[1, b'a', 5, b'l', b'o', b'c', b'a', b'l', 0]);
        pkt.extend_from_slice(&[0xC0, 12]);
        assert_eq!(read_name(&pkt, 21), Some(("a.local".into(), 23)));
    }

    #[test]
    fn pointer_loop_is_rejected() {
        let mut pkt = vec![0u8; 12];
        pkt.extend_from_slice(&[0xC0, 12]); // points at itself
        assert_eq!(read_name(&pkt, 12), None);
    }

    #[test]
    fn ip6_arpa_name() {
        let ip: IpAddr = "2001:db8::567:89ab".parse().unwrap();
        assert_eq!(
            reverse_name(ip),
            "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        let ll: IpAddr = "fe80::1".parse().unwrap();
        let name = reverse_name(ll);
        assert!(name.starts_with("1.0.0.0."));
        assert!(name.ends_with("0.8.e.f.ip6.arpa"));
        assert_eq!(name.split('.').count(), 34);
        assert_eq!(
            reverse_name("192.168.1.5".parse().unwrap()),
            "5.1.168.192.in-addr.arpa"
        );
    }

    #[test]
    fn multi_question_query_and_packing() {
        let names = ["1.0.0.10.in-addr.arpa", "2.0.0.10.in-addr.arpa"];
        let q = build_query(7, &names);
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 2);
        assert_eq!(
            q.len(),
            DNS_HEADER_LEN + names.iter().map(|n| question_len(n)).sum::<usize>()
        );
        // invalid names are skipped, the count stays consistent
        let q = build_query(7, &["ok.local", "bad..name"]);
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1);

        // ip6.arpa questions are 78 bytes: 1400 bytes hold 17 of them
        let v6: Vec<String> = (1..=40u16)
            .map(|i| reverse_name(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i))))
            .collect();
        let refs: Vec<&str> = v6.iter().map(String::as_str).collect();
        let packets = pack_queries(1, &refs, MAX_QUERY_PACKET);
        assert!(packets.iter().all(|p| p.len() <= MAX_QUERY_PACKET));
        let total: usize = packets
            .iter()
            .map(|p| u16::from_be_bytes([p[4], p[5]]) as usize)
            .sum();
        assert_eq!(total, 40);
        assert_eq!(packets.len(), 3);
        assert!(pack_queries(1, &[], MAX_QUERY_PACKET).is_empty());
    }

    #[test]
    fn parses_multiple_answers() {
        let pkt = response(&[
            ("1.0.0.10.in-addr.arpa", "alpha.local"),
            ("2.0.0.10.in-addr.arpa", "beta.local"),
        ]);
        assert_eq!(
            parse_ptr_answers(&pkt),
            vec![
                (
                    "1.0.0.10.in-addr.arpa".to_string(),
                    "alpha.local".to_string()
                ),
                (
                    "2.0.0.10.in-addr.arpa".to_string(),
                    "beta.local".to_string()
                ),
            ]
        );
        // a truncated tail keeps the answers parsed before it, never panics
        for len in 0..pkt.len() {
            let _ = parse_ptr_answers(&pkt[..len]);
        }
        let first_only = &pkt[..pkt.len() - 3];
        assert_eq!(parse_ptr_answers(first_only).len(), 1);
        // queries (QR bit clear) are ignored
        assert!(parse_ptr_answers(&build_query(0, &["x.local"])).is_empty());
    }

    #[test]
    fn routes_targets_to_interfaces() {
        let ifaces = vec![
            LocalInterface {
                index: 2,
                nets: vec![
                    "192.168.1.10/24".parse().unwrap(),
                    "fe80::1/64".parse().unwrap(),
                    "2001:db8:1::10/64".parse().unwrap(),
                ],
            },
            LocalInterface {
                index: 3,
                nets: vec!["10.0.0.2/24".parse().unwrap()],
            },
        ];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            route_for(ip("192.168.1.77"), &ifaces, None),
            Some(Route::V4("192.168.1.10".parse().unwrap()))
        );
        assert_eq!(
            route_for(ip("10.0.0.9"), &ifaces, None),
            Some(Route::V4("10.0.0.2".parse().unwrap()))
        );
        assert_eq!(route_for(ip("8.8.8.8"), &ifaces, None), None);
        assert_eq!(
            route_for(ip("2001:db8:1::99"), &ifaces, None),
            Some(Route::V6(2))
        );
        // a single interface with a link-local address is unambiguous
        assert_eq!(route_for(ip("fe80::42"), &ifaces, None), Some(Route::V6(2)));
        // the hint scopes link-local targets
        assert_eq!(
            route_for(ip("fe80::42"), &ifaces, Some(3)),
            Some(Route::V6(3))
        );
        assert_eq!(route_for(ip("fe80::42"), &ifaces, Some(9)), None);
        let two_ll = vec![
            ifaces[0].clone(),
            LocalInterface {
                index: 4,
                nets: vec!["fe80::2/64".parse().unwrap()],
            },
        ];
        assert_eq!(route_for(ip("fe80::42"), &two_ll, None), None);
    }
}
