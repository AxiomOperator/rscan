//! Summaries of DNS / mDNS / LLMNR messages for the packet log.
//!
//! Hardened like `crate::mdns`: every read is bounds-checked, compression
//! pointers are followed with a hop limit, names are capped at 255 bytes and
//! record counts are capped, so a hostile packet costs bounded work.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{AppInfo, sanitize};

/// Questions / answers examined per message.
const MAX_QUESTIONS: usize = 8;
const MAX_ANSWERS: usize = 32;
/// Records shown in a response summary.
const MAX_SHOWN: usize = 6;
/// Longest name (RFC 1035 wire limit).
const MAX_NAME_LEN: usize = 255;
/// Shown name length.
const MAX_NAME_CHARS: usize = 96;

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;

fn type_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        41 => "OPT".into(),
        47 => "NSEC".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        t => format!("TYPE{t}"),
    }
}

fn rcode_name(rcode: u16) -> String {
    match rcode {
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        r => format!("RCODE{r}"),
    }
}

fn be16(p: &[u8], at: usize) -> Option<u16> {
    let b = p.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

/// Reads a possibly compressed name at `pos`; returns it (no trailing dot,
/// "." for the root) and the offset just past it in the original stream.
pub fn read_name(pkt: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name: Vec<u8> = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = usize::from(*pkt.get(pos)?);
        match len {
            0 => {
                let after = end.unwrap_or(pos + 1);
                if name.is_empty() {
                    return Some((".".into(), after));
                }
                return Some((String::from_utf8_lossy(&name).into_owned(), after));
            }
            l if l & 0xC0 == 0xC0 => {
                let ptr = ((l & 0x3F) << 8) | usize::from(*pkt.get(pos + 1)?);
                end.get_or_insert(pos + 2);
                pos = ptr;
            }
            l if l < 64 => {
                let label = pkt.get(pos + 1..pos + 1 + l)?;
                if !name.is_empty() {
                    name.push(b'.');
                }
                name.extend_from_slice(label);
                if name.len() > MAX_NAME_LEN {
                    return None;
                }
                pos += 1 + l;
            }
            _ => return None, // -- reserved label types
        }
    }
    None // -- pointer loop
}

/// DNS over TCP: a 2-byte length prefix per message.
pub fn decode_tcp(payload: &[u8]) -> Option<AppInfo> {
    let len = usize::from(be16(payload, 0)?);
    let msg = payload.get(2..)?;
    decode(&msg[..len.min(msg.len())])
}

/// Decodes one DNS message.
pub fn decode(msg: &[u8]) -> Option<AppInfo> {
    if msg.len() < 12 {
        return None;
    }
    let flags = be16(msg, 2)?;
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xF;
    let rcode = flags & 0xF;
    let qdcount = usize::from(be16(msg, 4)?);
    let ancount = usize::from(be16(msg, 6)?);
    let kind = if is_response { "R" } else { "Q" };
    if opcode != 0 {
        return Some(AppInfo {
            summary: format!("DNS {kind} opcode {opcode}"),
            names: Vec::new(),
        });
    }

    // -- questions
    let mut pos = 12;
    let mut questions: Vec<(String, u16)> = Vec::new();
    let mut questions_ok = true;
    for _ in 0..qdcount.min(MAX_QUESTIONS) {
        let Some((name, next)) = read_name(msg, pos) else {
            questions_ok = false;
            break;
        };
        let Some(qtype) = be16(msg, next) else {
            questions_ok = false;
            break;
        };
        questions.push((sanitize(&name, MAX_NAME_CHARS), qtype));
        pos = next + 4;
    }

    if !is_response {
        let (name, qtype) = questions.first()?;
        let mut summary = format!("DNS Q {} {}", type_name(*qtype), name);
        if qdcount > 1 {
            summary.push_str(&format!(" (+{} more)", qdcount - 1));
        }
        return Some(AppInfo {
            summary,
            names: Vec::new(),
        });
    }

    // -- answers (only when all questions were skipped successfully)
    let mut records: Vec<String> = Vec::new();
    let mut names: Vec<(IpAddr, String)> = Vec::new();
    let mut first_owner: Option<String> = None;
    let qname = questions.first().map(|(n, _)| n.clone());
    if questions_ok && qdcount <= MAX_QUESTIONS {
        for _ in 0..ancount.min(MAX_ANSWERS) {
            let Some((owner, next)) = read_name(msg, pos) else {
                break;
            };
            let Some(hdr) = msg.get(next..next + 10) else {
                break;
            };
            let rtype = u16::from_be_bytes([hdr[0], hdr[1]]);
            let rdlen = usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
            let rdata_at = next + 10;
            let Some(rdata) = msg.get(rdata_at..rdata_at + rdlen) else {
                break;
            };
            let owner = sanitize(&owner, MAX_NAME_CHARS);
            first_owner.get_or_insert_with(|| owner.clone());
            let learned_as = || qname.clone().unwrap_or_else(|| owner.clone());
            let value = match rtype {
                TYPE_A => <[u8; 4]>::try_from(rdata).ok().map(|b| {
                    let ip = IpAddr::V4(Ipv4Addr::from(b));
                    names.push((ip, learned_as()));
                    ip.to_string()
                }),
                TYPE_AAAA => <[u8; 16]>::try_from(rdata).ok().map(|b| {
                    let ip = IpAddr::V6(Ipv6Addr::from(b));
                    names.push((ip, learned_as()));
                    ip.to_string()
                }),
                TYPE_CNAME | TYPE_PTR => read_name(msg, rdata_at)
                    .filter(|(_, end)| *end <= rdata_at + rdlen)
                    .map(|(n, _)| sanitize(&n, MAX_NAME_CHARS)),
                TYPE_SRV => be16(rdata, 4).and_then(|port| {
                    read_name(msg, rdata_at + 6)
                        .map(|(n, _)| format!("{}:{port}", sanitize(&n, MAX_NAME_CHARS)))
                }),
                _ => None,
            };
            let mut rec = type_name(rtype);
            if let Some(v) = value {
                rec.push(' ');
                rec.push_str(&v);
            }
            // -- mDNS answers have no question: show their owner names
            if qname.is_none() && first_owner.as_deref() != Some(owner.as_str()) {
                rec = format!("{owner} {rec}");
            }
            records.push(rec);
            pos = rdata_at + rdlen;
        }
    }

    let subject = qname.or(first_owner).unwrap_or_else(|| "?".into());
    let mut summary = format!("DNS R {subject}");
    if rcode != 0 {
        summary.push(' ');
        summary.push_str(&rcode_name(rcode));
    }
    if records.is_empty() && rcode == 0 {
        summary.push_str(" (no answers)");
    }
    for rec in records.iter().take(MAX_SHOWN) {
        summary.push(' ');
        summary.push_str(rec);
    }
    let shown = records.len().min(MAX_SHOWN);
    if shown > 0 && ancount > shown {
        summary.push_str(&format!(" (+{} more)", ancount - shown));
    }
    Some(AppInfo { summary, names })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    pub fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        p.extend_from_slice(&encode_name(name));
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&[0, 1]);
        p
    }

    /// Response to `name` with a CNAME (compressed owner) and two A records.
    pub fn response(name: &str) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        p.extend_from_slice(&encode_name(name));
        p.extend_from_slice(&[0, 1, 0, 1]);
        // -- CNAME: owner = pointer to the question name (offset 12)
        let cname = encode_name("edge.cdn.net");
        p.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        p.extend_from_slice(&(cname.len() as u16).to_be_bytes());
        let cname_at = p.len();
        p.extend_from_slice(&cname);
        for ip in [[1, 2, 3, 4], [5, 6, 7, 8]] {
            p.extend_from_slice(&[0xC0, cname_at as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            p.extend_from_slice(&ip);
        }
        p
    }

    #[test]
    fn decodes_query() {
        let info = decode(&query("example.com", 1)).unwrap();
        assert_eq!(info.summary, "DNS Q A example.com");
        assert!(info.names.is_empty());
        assert_eq!(
            decode(&query("example.com", 28)).unwrap().summary,
            "DNS Q AAAA example.com"
        );
    }

    #[test]
    fn decodes_response_with_compression() {
        let info = decode(&response("www.example.com")).unwrap();
        assert_eq!(
            info.summary,
            "DNS R www.example.com CNAME edge.cdn.net A 1.2.3.4 A 5.6.7.8"
        );
        assert_eq!(
            info.names,
            vec![
                (IpAddr::from([1, 2, 3, 4]), "www.example.com".to_string()),
                (IpAddr::from([5, 6, 7, 8]), "www.example.com".to_string()),
            ]
        );
    }

    #[test]
    fn decodes_tcp_framing_and_nxdomain() {
        let mut msg = query("nope.example", 1);
        msg[2] = 0x81;
        msg[3] = 0x83; // -- response, NXDOMAIN
        let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&msg);
        assert_eq!(
            decode_tcp(&framed).unwrap().summary,
            "DNS R nope.example NXDOMAIN"
        );
    }

    #[test]
    fn decodes_mdns_answer_without_question() {
        let mut p = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend_from_slice(&encode_name("printer.local"));
        p.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 5]);
        let info = decode(&p).unwrap();
        assert_eq!(info.summary, "DNS R printer.local A 192.168.1.5");
        assert_eq!(
            info.names,
            vec![(IpAddr::from([192, 168, 1, 5]), "printer.local".into())]
        );
    }

    #[test]
    fn pointer_loops_and_truncation_are_safe() {
        // -- self-referencing pointer
        let mut p = vec![0, 0, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12];
        assert!(read_name(&p, 12).is_none());
        assert!(decode(&p).is_none());
        // -- pointer past the end
        p[13] = 200;
        assert!(decode(&p).is_none());
        // -- over-long name (many 63-byte labels)
        let long: Vec<u8> = (0..6)
            .flat_map(|_| {
                let mut l = vec![63u8];
                l.extend_from_slice(&[b'a'; 63]);
                l
            })
            .chain([0])
            .collect();
        assert!(read_name(&long, 0).is_none());
        // -- every truncation of valid messages
        for msg in [query("example.com", 1), response("www.example.com")] {
            for len in 0..=msg.len() {
                let _ = decode(&msg[..len]);
                let _ = decode_tcp(&msg[..len]);
            }
        }
        // -- huge counts with no data
        let bogus = [
            0, 0, 0x81, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert!(decode(&bogus).is_some());
        // -- control characters in labels are neutralized
        let info = decode(&query("a\x1b[31m.example", 1)).unwrap();
        assert!(!info.summary.contains('\x1b'));
    }
}
