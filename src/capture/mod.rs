//! Packet-capture helpers used by the packet dump: frame metadata, the
//! userspace capture filter, application-layer decoders (DNS, TLS SNI, HTTP)
//! and pcap export.
//!
//! Everything here operates on untrusted bytes from the network: parsers are
//! bounds-checked, iteration counts are capped and no input can panic.

pub mod dns;
pub mod filter;
pub mod http;
pub mod meta;
pub mod names;
pub mod pcap;
pub mod tls;

use std::net::IpAddr;

/// Transport protocol of a payload handed to [`decode_app`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

/// Decoded application-layer summary of one packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppInfo {
    /// One-line summary shown in the packet log, e.g. `DNS Q A example.com`.
    pub summary: String,
    /// Host → name associations learned from this packet (DNS answers,
    /// TLS SNI, HTTP Host).
    pub names: Vec<(IpAddr, String)>,
}

const DNS_PORTS: [u16; 3] = [53, 5353, 5355];

/// Decodes the application payload of a TCP/UDP packet, if it is DNS
/// (ports 53, 5353 mDNS, 5355 LLMNR), a TLS ClientHello carrying SNI, or a
/// plaintext HTTP request. Decode cost is bounded by the parsers' caps.
pub fn decode_app(
    transport: Transport,
    destination: IpAddr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Option<AppInfo> {
    if payload.is_empty() {
        return None;
    }
    let dns_port = DNS_PORTS.contains(&sport) || DNS_PORTS.contains(&dport);
    match transport {
        Transport::Udp if dns_port => dns::decode(payload),
        Transport::Udp => None,
        Transport::Tcp => {
            if dns_port && let Some(info) = dns::decode_tcp(payload) {
                return Some(info);
            }
            if let Some(sni) = tls::client_hello_sni(payload) {
                return Some(AppInfo {
                    summary: format!("TLS SNI {sni}"),
                    names: vec![(destination, sni)],
                });
            }
            let req = http::parse_request(payload)?;
            let mut summary = format!("HTTP {} {}", req.method, req.target);
            let mut names = Vec::new();
            if let Some(host) = req.host {
                summary.push_str(" Host: ");
                summary.push_str(&host);
                // -- learn the name, not "1.2.3.4" or "name:8080"
                let bare = host.rsplit_once(':').map_or(host.as_str(), |(h, _)| h);
                if bare.parse::<IpAddr>().is_err() && !bare.contains(['[', ']']) {
                    names.push((destination, bare.to_string()));
                }
            }
            Some(AppInfo { summary, names })
        }
    }
}

/// Makes network-supplied text safe to show in the terminal: control and
/// bidi/zero-width characters are replaced and the length is capped.
pub fn sanitize(text: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_chars));
    for (i, c) in text.chars().enumerate() {
        if i >= max_chars {
            out.push('…');
            break;
        }
        let bad = c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
        out.push(if bad { '?' } else { c });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_control_and_caps() {
        assert_eq!(sanitize("a\x1b[2Jb", 50), "a?[2Jb");
        assert_eq!(sanitize("evil\u{202e}gpj", 50), "evil?gpj");
        assert_eq!(sanitize("abcdef", 3), "abc…");
        assert_eq!(sanitize("Drucker Büro", 50), "Drucker Büro");
    }

    #[test]
    fn http_host_is_learned_without_port() {
        let dst = IpAddr::from([93, 184, 216, 34]);
        let req = b"GET /index.html HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        let info = decode_app(Transport::Tcp, dst, 50000, 8080, req).unwrap();
        assert_eq!(info.summary, "HTTP GET /index.html Host: example.com:8080");
        assert_eq!(info.names, vec![(dst, "example.com".to_string())]);
        let req = b"GET / HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n";
        let info = decode_app(Transport::Tcp, dst, 50000, 80, req).unwrap();
        assert!(info.names.is_empty());
        // -- plain UDP to a random port: nothing
        assert!(decode_app(Transport::Udp, dst, 1, 2, b"hello").is_none());
        assert!(decode_app(Transport::Tcp, dst, 1, 2, b"").is_none());
    }
}
