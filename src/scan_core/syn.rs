//! TCP SYN ("half-open") port scan over a raw IPv4 socket.
//!
//! A SYN is sent to every port from one random source port with one random
//! initial sequence number. A SYN-ACK acknowledging that sequence means
//! *open*, a RST means *closed*, silence means *filtered* (retried once).
//! The handshake is never completed: no local socket owns the source port,
//! so the kernel answers each SYN-ACK with a RST by itself.
//!
//! Linux only (`socket(AF_INET, SOCK_RAW, IPPROTO_TCP)` needs root or
//! `CAP_NET_RAW`; the kernel builds the IP header, we build the TCP header
//! and its checksum). IPv4 only: [`super::ports::scan_ports`] falls back to
//! the connect scan for IPv6 targets.
//!
//! The packet builder and reply parser are platform independent and unit
//! tested; the socket loop has an `#[ignore]` test that needs CAP_NET_RAW:
//!
//! ```text
//! cargo test --no-run   # prints "Executable unittests src/main.rs (<path>)"
//! unshare -r -n sh -c 'ip link set lo up && <path> syn_scan_loopback --ignored'
//! ```
//!
//! (`unshare -r -n`: a user + network namespace where the test runs as
//! uid 0 with CAP_NET_RAW over its own loopback, no real root needed.)

use std::net::Ipv4Addr;

/// IP protocol number of TCP.
const IPPROTO_TCP: u8 = 6;

/// TCP header flags.
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// Length of the SYN segment we send: 20-byte header + MSS option.
pub const SYN_LEN: usize = 24;

/// Retries for ports that did not answer in the first round.
pub const SYN_RETRIES: usize = 1;

/// Pause between bursts of `burst` SYNs (the rate limit): with the default
/// burst of 64 that is at most 3200 packets per second.
pub const BURST_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);

/// Internet checksum of the TCP pseudo-header (RFC 793 §3.1) plus `segment`
/// (whose checksum field must be zero, or the result is 0 when verifying a
/// segment that carries its checksum).
pub fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut add = |bytes: &[u8]| {
        for chunk in bytes.chunks(2) {
            sum += match chunk {
                [hi, lo] => u16::from_be_bytes([*hi, *lo]) as u32,
                [hi] => (*hi as u32) << 8,
                _ => 0,
            };
        }
    };
    add(&src.octets());
    add(&dst.octets());
    add(&[0, IPPROTO_TCP]);
    add(&(segment.len() as u16).to_be_bytes());
    add(segment);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a TCP SYN segment (no IP header) with an MSS option and a valid
/// checksum for the `src` -> `dst` pseudo-header.
pub fn build_syn(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
) -> [u8; SYN_LEN] {
    let mut seg = [0u8; SYN_LEN];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    // ack number 0
    seg[12] = ((SYN_LEN / 4) as u8) << 4; // data offset in 32-bit words
    seg[13] = SYN;
    seg[14..16].copy_from_slice(&1024u16.to_be_bytes()); // window
    // checksum [16..18] filled below, urgent pointer 0
    seg[20..24].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS 1460
    let checksum = tcp_checksum(src, dst, &seg);
    seg[16..18].copy_from_slice(&checksum.to_be_bytes());
    seg
}

/// Port state learned from one reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynReply {
    /// SYN-ACK: the port is listening.
    Open,
    /// RST: nothing listens on the port.
    Closed,
}

/// Parse a packet read from a raw IPPROTO_TCP socket (IPv4 header
/// included). Returns `(target port, state)` when it is a reply from
/// `target` to `our_port` acknowledging `seq` (i.e. `ack == seq + 1`).
pub fn parse_reply(
    packet: &[u8],
    target: Ipv4Addr,
    our_port: u16,
    seq: u32,
) -> Option<(u16, SynReply)> {
    let first = *packet.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = ((first & 0x0f) as usize) * 4;
    if ihl < 20 {
        return None;
    }
    let ip = packet.get(..ihl)?;
    if ip[9] != IPPROTO_TCP {
        return None;
    }
    // -- non-first fragments carry no TCP header
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff != 0 {
        return None;
    }
    if Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]) != target {
        return None;
    }
    let tcp = packet.get(ihl..ihl + 20)?;
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if dst_port != our_port {
        return None;
    }
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];
    let acks_our_syn = flags & ACK != 0 && ack == seq.wrapping_add(1);
    if flags & (SYN | ACK | RST | FIN) == SYN | ACK && acks_our_syn {
        Some((src_port, SynReply::Open))
    } else if flags & RST != 0 && (flags & ACK == 0 || acks_our_syn) {
        Some((src_port, SynReply::Closed))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub use imp::syn_scan;

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::HashMap;
    use std::io::{self, ErrorKind, Read};
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::time::Duration;

    use color_eyre::eyre::{Result, eyre};
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use tokio::io::unix::AsyncFd;
    use tokio::sync::mpsc::UnboundedSender;
    use tokio::time::Instant;

    use super::{BURST_INTERVAL, SYN_RETRIES, SynReply, build_syn, parse_reply};

    /// Open the raw socket; `PermissionDenied` gets an actionable message
    /// (the error kind is preserved so callers can fall back to connect).
    fn open_raw_socket() -> io::Result<Socket> {
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP)).map_err(|e| {
            if e.kind() == ErrorKind::PermissionDenied {
                io::Error::new(
                    ErrorKind::PermissionDenied,
                    "TCP SYN scan needs raw sockets (run as root or grant CAP_NET_RAW); \
                     use the connect scan instead",
                )
            } else {
                e
            }
        })?;
        socket.set_nonblocking(true)?;
        // -- room for a burst of replies between drains; best effort
        let _ = socket.set_recv_buffer_size(4 << 20);
        Ok(socket)
    }

    /// Local address the kernel would use to reach `target` (UDP connect
    /// sends nothing).
    fn source_addr(target: Ipv4Addr) -> io::Result<Ipv4Addr> {
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        udp.connect((target, 9))?;
        match udp.local_addr()?.ip() {
            std::net::IpAddr::V4(v4) => Ok(v4),
            std::net::IpAddr::V6(_) => Err(io::Error::other("no IPv4 source address")),
        }
    }

    struct Scan<'a> {
        fd: AsyncFd<Socket>,
        target: Ipv4Addr,
        src_port: u16,
        seq: u32,
        results: HashMap<u16, SynReply>,
        wanted: &'a [u16],
        on_open: Option<UnboundedSender<u16>>,
    }

    impl Scan<'_> {
        fn handle(&mut self, packet: &[u8]) {
            let Some((port, state)) = parse_reply(packet, self.target, self.src_port, self.seq)
            else {
                return;
            };
            if !self.wanted.contains(&port) || self.results.contains_key(&port) {
                return;
            }
            self.results.insert(port, state);
            if state == SynReply::Open
                && let Some(tx) = &self.on_open
            {
                let _ = tx.send(port);
            }
        }

        /// Read every packet already queued, without waiting.
        fn drain(&mut self) -> io::Result<()> {
            let mut buf = [0u8; 2048];
            loop {
                match self.fd.get_ref().read(&mut buf) {
                    Ok(n) => self.handle(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        }

        /// Collect replies until `deadline` or until every port answered.
        async fn wait(&mut self, deadline: Instant) -> io::Result<()> {
            while self.results.len() < self.wanted.len() {
                let Ok(guard) = tokio::time::timeout_at(deadline, self.fd.readable()).await else {
                    return Ok(());
                };
                let mut guard = guard?;
                guard.clear_ready();
                drop(guard);
                self.drain()?;
            }
            Ok(())
        }

        fn send(&self, dst_port: u16, src: Ipv4Addr) -> io::Result<()> {
            let segment = build_syn(src, self.target, self.src_port, dst_port, self.seq);
            let addr = SockAddr::from(SocketAddrV4::new(self.target, 0));
            self.fd.get_ref().send_to(&segment, &addr).map(|_| ())
        }
    }

    /// SYN-scan `ports` on `target`; returns the open ports sorted.
    ///
    /// `burst` SYNs are sent every [`BURST_INTERVAL`]; unanswered ports are
    /// retried [`SYN_RETRIES`] times, each round waiting `timeout` for late
    /// replies. Open ports are also streamed to `on_open` as they answer.
    ///
    /// Errors: `PermissionDenied` (wrapped in the report; see
    /// [`super::super::ports::is_permission_denied`]) without CAP_NET_RAW,
    /// or the first send error if no SYN could be sent at all.
    pub async fn syn_scan(
        target: Ipv4Addr,
        ports: &[u16],
        burst: usize,
        timeout: Duration,
        on_open: Option<UnboundedSender<u16>>,
    ) -> Result<Vec<u16>> {
        let socket = open_raw_socket()?;
        let src = source_addr(target)?;
        let mut wanted = ports.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        let mut scan = Scan {
            fd: AsyncFd::new(socket)?,
            target,
            src_port: rand::random::<u16>() % 20_000 + 40_000,
            seq: rand::random(),
            results: HashMap::new(),
            wanted: &wanted,
            on_open,
        };
        let burst = burst.max(1);

        let mut sent_any = false;
        let mut last_err: Option<io::Error> = None;
        for _round in 0..=SYN_RETRIES {
            let pending: Vec<u16> = wanted
                .iter()
                .copied()
                .filter(|p| !scan.results.contains_key(p))
                .collect();
            if pending.is_empty() {
                break;
            }
            for chunk in pending.chunks(burst) {
                for port in chunk {
                    match scan.send(*port, src) {
                        Ok(()) => sent_any = true,
                        // -- full send queue (ENOBUFS / EAGAIN): the port is
                        // retried in the next round
                        Err(e) => last_err = Some(e),
                    }
                }
                scan.drain()?;
                tokio::time::sleep(BURST_INTERVAL).await;
            }
            scan.wait(Instant::now() + timeout).await?;
            if !sent_any {
                break;
            }
        }
        if !sent_any {
            return Err(match last_err {
                Some(e) => eyre!("SYN scan: could not send any probe: {e}"),
                None => eyre!("SYN scan: nothing to send"),
            });
        }

        let mut open: Vec<u16> = scan
            .results
            .iter()
            .filter(|(_, state)| **state == SynReply::Open)
            .map(|(port, _)| *port)
            .collect();
        open.sort_unstable();
        Ok(open)
    }
}

/// Non-Linux stub: always `Unsupported`, callers fall back to connect.
#[cfg(not(target_os = "linux"))]
pub async fn syn_scan(
    _target: Ipv4Addr,
    _ports: &[u16],
    _burst: usize,
    _timeout: std::time::Duration,
    _on_open: Option<tokio::sync::mpsc::UnboundedSender<u16>>,
) -> color_eyre::eyre::Result<Vec<u16>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TCP SYN scan is only supported on Linux",
    )
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const DST: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    /// IPv4 header + TCP header for a reply from DST:sport to SRC:dport.
    fn reply(sport: u16, dport: u16, flags: u8, ack: u32) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&DST.octets());
        p[16..20].copy_from_slice(&SRC.octets());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&777u32.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p
    }

    #[test]
    fn syn_packet_layout_and_checksum() {
        let seg = build_syn(SRC, DST, 45000, 443, 0xdead_beef);
        assert_eq!(u16::from_be_bytes([seg[0], seg[1]]), 45000);
        assert_eq!(u16::from_be_bytes([seg[2], seg[3]]), 443);
        assert_eq!(
            u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]),
            0xdead_beef
        );
        assert_eq!(seg[12] >> 4, 6);
        assert_eq!(seg[13], SYN);
        // a segment carrying a correct checksum verifies to 0
        assert_eq!(tcp_checksum(SRC, DST, &seg), 0);
        // wrong pseudo-header does not verify
        assert_ne!(tcp_checksum(SRC, Ipv4Addr::new(192, 168, 1, 2), &seg), 0);
    }

    #[test]
    fn checksum_matches_known_vector() {
        // SYN 10.0.0.1:1234 -> 10.0.0.2:80, seq 1, no options, window 1024:
        // computed independently (sum of 16-bit words, one's complement).
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let mut seg = [0u8; 20];
        seg[0..2].copy_from_slice(&1234u16.to_be_bytes());
        seg[2..4].copy_from_slice(&80u16.to_be_bytes());
        seg[4..8].copy_from_slice(&1u32.to_be_bytes());
        seg[12] = 0x50;
        seg[13] = SYN;
        seg[14..16].copy_from_slice(&1024u16.to_be_bytes());
        // words: 0a00 0001 0a00 0002 0006 0014 | 04d2 0050 0000 0001 0000
        // 0000 5002 0400 0000 0000 => sum = 0x6d42 -> !sum = 0x92bd
        assert_eq!(tcp_checksum(src, dst, &seg), 0x92bd);
        // odd-length segment pads the last byte: 0x140a + 0xff00 = 0x1130a
        // -> fold 0x130b -> !sum = 0xecf4
        assert_eq!(tcp_checksum(src, dst, &[0xff]), 0xecf4);
    }

    #[test]
    fn parses_syn_ack_and_rst() {
        let seq = 1000;
        assert_eq!(
            parse_reply(&reply(22, 45000, SYN | ACK, seq + 1), DST, 45000, seq),
            Some((22, SynReply::Open))
        );
        assert_eq!(
            parse_reply(&reply(23, 45000, RST | ACK, seq + 1), DST, 45000, seq),
            Some((23, SynReply::Closed))
        );
        // wrong ack, wrong port, wrong source, plain SYN (our own probe)
        assert_eq!(
            parse_reply(&reply(22, 45000, SYN | ACK, 5), DST, 45000, seq),
            None
        );
        assert_eq!(
            parse_reply(&reply(22, 45001, SYN | ACK, seq + 1), DST, 45000, seq),
            None
        );
        assert_eq!(
            parse_reply(&reply(22, 45000, SYN | ACK, seq + 1), SRC, 45000, seq),
            None
        );
        assert_eq!(
            parse_reply(&reply(22, 45000, SYN, 0), DST, 45000, seq),
            None
        );
        // seq wraps around
        assert_eq!(
            parse_reply(&reply(80, 45000, SYN | ACK, 0), DST, 45000, u32::MAX),
            Some((80, SynReply::Open))
        );
    }

    #[test]
    fn malformed_replies_never_panic() {
        let good = reply(22, 45000, SYN | ACK, 1);
        for len in 0..good.len() {
            assert_eq!(parse_reply(&good[..len], DST, 45000, 0), None);
        }
        for i in 0..good.len() {
            for x in [0x00, 0xff, 0x4f, 0x46] {
                let mut p = good.clone();
                p[i] = x;
                let _ = parse_reply(&p, DST, 45000, 0);
            }
        }
        // IP options (ihl 6) shift the TCP header
        let mut with_opts = good[..20].to_vec();
        with_opts[0] = 0x46;
        with_opts.extend_from_slice(&[1, 1, 1, 0]);
        with_opts.extend_from_slice(&good[20..]);
        assert_eq!(
            parse_reply(&with_opts, DST, 45000, 0),
            Some((22, SynReply::Open))
        );
    }

    /// Needs CAP_NET_RAW; see the module docs for running it rootless in a
    /// user + network namespace.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs CAP_NET_RAW (run in `unshare -r -n` with lo up)"]
    async fn syn_scan_loopback() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let found = syn_scan(
            Ipv4Addr::LOCALHOST,
            &[open, closed],
            64,
            std::time::Duration::from_millis(500),
            Some(tx),
        )
        .await
        .unwrap();
        assert_eq!(found, vec![open]);
        assert_eq!(rx.recv().await, Some(open));
        drop(listener);
    }
}
