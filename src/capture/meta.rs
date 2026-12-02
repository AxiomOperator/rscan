//! Minimal, allocation-free header parsing of a captured frame: just the
//! fields the capture filter needs (addresses, protocol, ports). Every read
//! is bounds-checked; malformed or truncated frames yield partial metadata.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Link-layer framing of captured frames (also the pcap link type).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    /// Ethernet II frames (`LINKTYPE_ETHERNET`, 1).
    Ethernet,
    /// Raw IPv4/IPv6 packets without a link header (`LINKTYPE_RAW`, 101),
    /// e.g. point-to-point interfaces such as WireGuard, tun or ppp.
    RawIp,
}

impl LinkType {
    /// The libpcap `LINKTYPE_*` value.
    pub fn pcap_value(self) -> u32 {
        match self {
            LinkType::Ethernet => 1,
            LinkType::RawIp => 101,
        }
    }
}

/// Network-layer protocol of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L3 {
    Ipv4,
    Ipv6,
    Arp,
    Other,
}

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

/// Header fields of one frame, as seen by the capture filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameMeta {
    pub l3: L3,
    /// IP source, or the ARP sender protocol address.
    pub src: Option<IpAddr>,
    /// IP destination, or the ARP target protocol address.
    pub dst: Option<IpAddr>,
    /// Transport protocol number (after IPv6 extension headers).
    pub proto: Option<u8>,
    /// Transport ports (TCP/UDP only, first fragment only).
    pub sport: Option<u16>,
    pub dport: Option<u16>,
}

impl FrameMeta {
    const EMPTY: FrameMeta = FrameMeta {
        l3: L3::Other,
        src: None,
        dst: None,
        proto: None,
        sport: None,
        dport: None,
    };

    /// Parses a frame of the given link type.
    pub fn parse(link: LinkType, frame: &[u8]) -> FrameMeta {
        match link {
            LinkType::Ethernet => Self::parse_ethernet(frame),
            LinkType::RawIp => Self::parse_ip(frame),
        }
    }

    /// Parses an Ethernet II frame (one 802.1Q VLAN tag is skipped).
    pub fn parse_ethernet(frame: &[u8]) -> FrameMeta {
        let Some(mut ethertype) = be16(frame, 12) else {
            return Self::EMPTY;
        };
        let mut offset = 14;
        if ethertype == 0x8100 {
            let Some(inner) = be16(frame, 16) else {
                return Self::EMPTY;
            };
            ethertype = inner;
            offset = 18;
        }
        let payload = frame.get(offset..).unwrap_or(&[]);
        match ethertype {
            0x0800 => Self::parse_ipv4(payload),
            0x86dd => Self::parse_ipv6(payload),
            0x0806 => Self::parse_arp(payload),
            _ => Self::EMPTY,
        }
    }

    /// Parses a raw IP packet by its version nibble.
    pub fn parse_ip(packet: &[u8]) -> FrameMeta {
        match packet.first().map(|b| b >> 4) {
            Some(4) => Self::parse_ipv4(packet),
            Some(6) => Self::parse_ipv6(packet),
            _ => Self::EMPTY,
        }
    }

    fn parse_ipv4(p: &[u8]) -> FrameMeta {
        let mut meta = FrameMeta {
            l3: L3::Ipv4,
            ..Self::EMPTY
        };
        let Some(&vihl) = p.first() else {
            return meta;
        };
        let ihl = usize::from(vihl & 0x0f) * 4;
        if ihl < 20 || p.len() < 20 {
            return meta;
        }
        meta.proto = p.get(9).copied();
        meta.src = ipv4_at(p, 12).map(IpAddr::V4);
        meta.dst = ipv4_at(p, 16).map(IpAddr::V4);
        // -- ports only in the first fragment
        let frag_offset = be16(p, 6).map(|f| f & 0x1fff).unwrap_or(0);
        if frag_offset == 0
            && let Some(l4) = p.get(ihl..)
        {
            meta.set_ports(l4);
        }
        meta
    }

    fn parse_ipv6(p: &[u8]) -> FrameMeta {
        let mut meta = FrameMeta {
            l3: L3::Ipv6,
            ..Self::EMPTY
        };
        if p.len() < 40 {
            return meta;
        }
        meta.src = ipv6_at(p, 8).map(IpAddr::V6);
        meta.dst = ipv6_at(p, 24).map(IpAddr::V6);
        let (proto, offset, first_fragment) = walk_ipv6_ext(p);
        meta.proto = proto;
        if first_fragment && let Some(l4) = offset.and_then(|o| p.get(o..)) {
            meta.set_ports(l4);
        }
        meta
    }

    fn parse_arp(p: &[u8]) -> FrameMeta {
        let mut meta = FrameMeta {
            l3: L3::Arp,
            ..Self::EMPTY
        };
        // -- Ethernet/IPv4 ARP only: hlen 6, plen 4
        if p.get(4) == Some(&6) && p.get(5) == Some(&4) {
            meta.src = ipv4_at(p, 14).map(IpAddr::V4);
            meta.dst = ipv4_at(p, 24).map(IpAddr::V4);
        }
        meta
    }

    fn set_ports(&mut self, l4: &[u8]) {
        if matches!(self.proto, Some(PROTO_TCP | PROTO_UDP)) {
            self.sport = be16(l4, 0);
            self.dport = be16(l4, 2);
        }
    }
}

/// Walks the IPv6 extension header chain (bounded). Returns the upper-layer
/// protocol, its offset, and whether this is the first (or only) fragment.
pub fn walk_ipv6_ext(p: &[u8]) -> (Option<u8>, Option<usize>, bool) {
    let mut next = match p.get(6) {
        Some(&n) => n,
        None => return (None, None, false),
    };
    let mut offset = 40;
    let mut first_fragment = true;
    for _ in 0..8 {
        match next {
            // -- hop-by-hop, routing, destination options
            0 | 43 | 60 => {
                let (Some(&n), Some(&len)) = (p.get(offset), p.get(offset + 1)) else {
                    return (None, None, false);
                };
                next = n;
                offset += (usize::from(len) + 1) * 8;
            }
            // -- fragment header
            44 => {
                let (Some(&n), Some(frag)) = (p.get(offset), be16(p, offset + 2)) else {
                    return (None, None, false);
                };
                if frag & 0xfff8 != 0 {
                    first_fragment = false;
                }
                next = n;
                offset += 8;
            }
            proto => return (Some(proto), Some(offset), first_fragment),
        }
    }
    (None, None, false)
}

pub fn be16(p: &[u8], at: usize) -> Option<u16> {
    let b = p.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn ipv4_at(p: &[u8], at: usize) -> Option<Ipv4Addr> {
    let b: [u8; 4] = p.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(b))
}

fn ipv6_at(p: &[u8], at: usize) -> Option<Ipv6Addr> {
    let b: [u8; 16] = p.get(at..at + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(b))
}

/// Hand-built packets shared by the capture unit tests.
#[cfg(test)]
pub mod test_packets {
    use std::net::{Ipv4Addr, Ipv6Addr};

    pub fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(payload);
        p
    }

    pub fn ipv6(next: u8, src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        p.extend_from_slice(&[next, 64]);
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(payload);
        p
    }

    /// TCP or UDP header (8 bytes is enough for ports) followed by `data`.
    pub fn l4(sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(data);
        p
    }

    /// A full 20-byte TCP header followed by `data`.
    pub fn tcp(sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend_from_slice(data);
        p
    }

    pub fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0xff; 6];
        p.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&ethertype.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    pub fn arp(sender: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0, 1, 8, 0, 6, 4, 0, 1];
        p.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&sender.octets());
        p.extend_from_slice(&[0; 6]);
        p.extend_from_slice(&target.octets());
        ethernet(0x0806, &p)
    }
}

#[cfg(test)]
mod tests {
    use super::test_packets::*;
    use super::*;

    #[test]
    fn parses_ethernet_ipv4_udp() {
        let ip = ipv4(PROTO_UDP, [10, 0, 0, 1], [10, 0, 0, 2], &l4(5353, 53, b"x"));
        let m = FrameMeta::parse(LinkType::Ethernet, &ethernet(0x0800, &ip));
        assert_eq!(m.l3, L3::Ipv4);
        assert_eq!(m.src, Some(IpAddr::from([10, 0, 0, 1])));
        assert_eq!(m.dst, Some(IpAddr::from([10, 0, 0, 2])));
        assert_eq!(m.proto, Some(PROTO_UDP));
        assert_eq!((m.sport, m.dport), (Some(5353), Some(53)));
        // -- same packet on a raw-IP link
        assert_eq!(FrameMeta::parse(LinkType::RawIp, &ip), m);
    }

    #[test]
    fn parses_ipv6_with_extension_header() {
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let dst: Ipv6Addr = "fe80::2".parse().unwrap();
        // -- hop-by-hop (8 bytes) -> TCP
        let mut payload = vec![PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&tcp(1234, 443, b""));
        let m = FrameMeta::parse(LinkType::RawIp, &ipv6(0, src, dst, &payload));
        assert_eq!(m.l3, L3::Ipv6);
        assert_eq!(m.proto, Some(PROTO_TCP));
        assert_eq!((m.sport, m.dport), (Some(1234), Some(443)));
    }

    #[test]
    fn non_first_fragment_has_no_ports() {
        let mut ip = ipv4(PROTO_UDP, [1, 1, 1, 1], [2, 2, 2, 2], &l4(1, 2, b""));
        ip[6..8].copy_from_slice(&0x0010u16.to_be_bytes());
        let m = FrameMeta::parse(LinkType::RawIp, &ip);
        assert_eq!(m.proto, Some(PROTO_UDP));
        assert_eq!(m.sport, None);
    }

    #[test]
    fn parses_arp_and_vlan() {
        let m = FrameMeta::parse(
            LinkType::Ethernet,
            &arp(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 9)),
        );
        assert_eq!(m.l3, L3::Arp);
        assert_eq!(m.dst, Some(IpAddr::from([10, 0, 0, 9])));

        let ip = ipv4(PROTO_TCP, [1, 1, 1, 1], [2, 2, 2, 2], &tcp(80, 81, b""));
        let mut vlan = vec![0u8; 12];
        vlan.extend_from_slice(&[0x81, 0x00, 0, 5, 0x08, 0x00]);
        vlan.extend_from_slice(&ip);
        let m = FrameMeta::parse(LinkType::Ethernet, &vlan);
        assert_eq!(m.dport, Some(81));
    }

    #[test]
    fn truncated_frames_never_panic() {
        let src: Ipv6Addr = "::1".parse().unwrap();
        let samples = [
            ethernet(0x0800, &ipv4(PROTO_TCP, [1; 4], [2; 4], &tcp(1, 2, b"abc"))),
            ethernet(
                0x86dd,
                &ipv6(44, src, src, &[PROTO_UDP, 0, 0, 0, 0, 0, 0, 0]),
            ),
            arp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
        ];
        for s in &samples {
            for len in 0..=s.len() {
                let _ = FrameMeta::parse(LinkType::Ethernet, &s[..len]);
                let _ = FrameMeta::parse(LinkType::RawIp, &s[..len]);
            }
        }
        // -- IHL smaller than 20 / extension chain loop
        let mut bad = ipv4(PROTO_TCP, [1; 4], [2; 4], &[]);
        bad[0] = 0x41;
        assert_eq!(FrameMeta::parse(LinkType::RawIp, &bad).src, None);
        let looped = ipv6(0, src, src, &[0u8; 128]);
        assert_eq!(FrameMeta::parse(LinkType::RawIp, &looped).proto, None);
    }
}
