//! tcpdump-like capture filter expressions, evaluated in userspace.
//!
//! This is NOT a kernel BPF filter: every frame is still received from the
//! interface; the expression is checked in the capture thread before a frame
//! is decoded into the packet log or kept for pcap export.
//!
//! Grammar (precedence `not` > `and` > `or`, all left-associative):
//!
//! ```text
//! expr      := and_expr (("or" | "||") and_expr)*
//! and_expr  := not_expr (("and" | "&&") not_expr)*
//! not_expr  := ("not" | "!") not_expr | "(" expr ")" | primitive
//! primitive := [src|dst] host ADDR | src ADDR | dst ADDR
//!            | [src|dst] net CIDR
//!            | [src|dst] port N | [src|dst] portrange A-B
//!            | tcp | udp | icmp | icmp6 | arp | ip | ip6
//!            | (tcp|udp) <port primitive>     -- e.g. "tcp port 443"
//! ```

use std::fmt;
use std::net::IpAddr;

use ipnetwork::IpNetwork;

use super::meta::{FrameMeta, L3, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};

/// Longest accepted expression, in bytes.
const MAX_EXPR_LEN: usize = 1024;
/// Deepest nesting of parentheses and `not`.
const MAX_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Src,
    Dst,
    /// Either source or destination.
    Any,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Icmp6,
    Arp,
    Ip,
    Ip6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prim {
    Host(Dir, IpAddr),
    Net(Dir, IpNetwork),
    Port(Dir, u16),
    PortRange(Dir, u16, u16),
    Proto(Proto),
}

/// Filter AST. `And`/`Or` hold two or more operands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Prim(Prim),
}

/// A parse error with the byte offset of the offending token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub pos: usize,
    pub msg: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "col {}: {}", self.pos + 1, self.msg)
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Word(String),
    LParen,
    RParen,
    And,
    Or,
    Not,
}

impl Tok {
    fn describe(&self) -> String {
        match self {
            Tok::Word(w) => format!("'{w}'"),
            Tok::LParen => "'('".into(),
            Tok::RParen => "')'".into(),
            Tok::And => "'and'".into(),
            Tok::Or => "'or'".into(),
            Tok::Not => "'not'".into(),
        }
    }
}

fn err<T>(pos: usize, msg: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError {
        pos,
        msg: msg.into(),
    })
}

fn tokenize(input: &str) -> Result<Vec<(usize, Tok)>, ParseError> {
    let mut toks = Vec::new();
    let mut chars = input.char_indices().peekable();
    while let Some((pos, c)) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            '(' => toks.push((pos, Tok::LParen)),
            ')' => toks.push((pos, Tok::RParen)),
            '!' => toks.push((pos, Tok::Not)),
            '&' | '|' => {
                if chars.next_if(|&(_, n)| n == c).is_none() {
                    return err(pos, format!("expected '{c}{c}'"));
                }
                toks.push((pos, if c == '&' { Tok::And } else { Tok::Or }));
            }
            _ => {
                let mut end = pos + c.len_utf8();
                while let Some(&(p, n)) = chars.peek() {
                    if n.is_whitespace() || "()!&|".contains(n) {
                        break;
                    }
                    end = p + n.len_utf8();
                    chars.next();
                }
                let word = &input[pos..end];
                let tok = match word.to_ascii_lowercase().as_str() {
                    "and" => Tok::And,
                    "or" => Tok::Or,
                    "not" => Tok::Not,
                    _ => Tok::Word(word.to_string()),
                };
                toks.push((pos, tok));
            }
        }
    }
    Ok(toks)
}

struct Parser {
    toks: Vec<(usize, Tok)>,
    at: usize,
    end: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.at).map(|(_, t)| t)
    }

    fn pos(&self) -> usize {
        self.toks.get(self.at).map_or(self.end, |(p, _)| *p)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.toks.get(self.at).map(|(_, t)| t.clone());
        if tok.is_some() {
            self.at += 1;
        }
        tok
    }

    fn peek_word(&self) -> Option<String> {
        match self.peek() {
            Some(Tok::Word(w)) => Some(w.to_ascii_lowercase()),
            _ => None,
        }
    }

    fn expr(&mut self) -> Result<Expr, ParseError> {
        let mut terms = vec![self.and_expr()?];
        while self.peek() == Some(&Tok::Or) {
            self.next();
            terms.push(self.and_expr()?);
        }
        Ok(if terms.len() == 1 {
            terms.remove(0)
        } else {
            Expr::Or(terms)
        })
    }

    fn and_expr(&mut self) -> Result<Expr, ParseError> {
        let mut terms = vec![self.not_expr()?];
        while self.peek() == Some(&Tok::And) {
            self.next();
            terms.push(self.not_expr()?);
        }
        Ok(if terms.len() == 1 {
            terms.remove(0)
        } else {
            Expr::And(terms)
        })
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return err(self.pos(), "expression nested too deeply");
        }
        Ok(())
    }

    fn not_expr(&mut self) -> Result<Expr, ParseError> {
        match self.peek() {
            Some(Tok::Not) => {
                self.next();
                self.enter()?;
                let inner = self.not_expr()?;
                self.depth -= 1;
                Ok(Expr::Not(Box::new(inner)))
            }
            Some(Tok::LParen) => {
                let open = self.pos();
                self.next();
                self.enter()?;
                if self.peek() == Some(&Tok::RParen) {
                    return err(self.pos(), "empty parentheses");
                }
                let inner = self.expr()?;
                self.depth -= 1;
                match self.next() {
                    Some(Tok::RParen) => Ok(inner),
                    _ => err(open, "unbalanced '(': missing ')'"),
                }
            }
            Some(Tok::Word(_)) => self.primitive(),
            Some(tok) => {
                let msg = format!("expected a filter primitive, found {}", tok.describe());
                err(self.pos(), msg)
            }
            None => err(self.end, "unexpected end of expression"),
        }
    }

    fn primitive(&mut self) -> Result<Expr, ParseError> {
        let start = self.pos();
        let Some(word) = self.peek_word() else {
            return err(start, "expected a filter primitive");
        };
        let proto = match word.as_str() {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            "icmp" => Some(Proto::Icmp),
            "icmp6" | "icmpv6" => Some(Proto::Icmp6),
            "arp" => Some(Proto::Arp),
            "ip" => Some(Proto::Ip),
            "ip6" => Some(Proto::Ip6),
            _ => None,
        };
        if let Some(proto) = proto {
            self.next();
            let prim = Expr::Prim(Prim::Proto(proto));
            // -- "tcp port 80" / "udp dst portrange 1-2": protocol-qualified port
            if matches!(proto, Proto::Tcp | Proto::Udp) && self.at_port_primitive() {
                let port = self.qualified()?;
                return Ok(Expr::And(vec![prim, port]));
            }
            return Ok(prim);
        }
        self.qualified()
    }

    /// Whether the next tokens start a port primitive (`[src|dst] port|portrange`).
    fn at_port_primitive(&self) -> bool {
        let word = |i: usize| match self.toks.get(self.at + i) {
            Some((_, Tok::Word(w))) => Some(w.to_ascii_lowercase()),
            _ => None,
        };
        let is_port = |w: Option<String>| matches!(w.as_deref(), Some("port" | "portrange"));
        match word(0).as_deref() {
            Some("src" | "dst") => is_port(word(1)),
            w => is_port(w.map(str::to_string)),
        }
    }

    /// `[src|dst] (host|net|port|portrange) VALUE`, or `src|dst ADDR`.
    fn qualified(&mut self) -> Result<Expr, ParseError> {
        let start = self.pos();
        let mut word = self.peek_word().unwrap_or_default();
        let dir = match word.as_str() {
            "src" => Dir::Src,
            "dst" => Dir::Dst,
            _ => Dir::Any,
        };
        if dir != Dir::Any {
            self.next();
            match self.peek_word() {
                Some(w) => word = w,
                None => {
                    return err(
                        self.pos(),
                        format!("expected host, net or port after '{}'", dir_name(dir)),
                    );
                }
            }
        }
        match word.as_str() {
            "host" | "net" | "port" | "portrange" => {
                self.next();
            }
            _ if dir != Dir::Any => {
                // -- "src 10.0.0.1" is short for "src host 10.0.0.1"
                let (pos, value) = self.value("an address")?;
                return parse_host(&value, pos).map(|ip| Expr::Prim(Prim::Host(dir, ip)));
            }
            _ => {
                return err(
                    start,
                    format!(
                        "unknown primitive '{}' (expected host, net, port, portrange, tcp, udp, icmp, icmp6, arp, ip or ip6)",
                        self.toks
                            .get(self.at)
                            .map_or(String::new(), |(_, t)| match t {
                                Tok::Word(w) => w.clone(),
                                t => t.describe(),
                            })
                    ),
                );
            }
        }
        let prim = match word.as_str() {
            "host" => {
                let (pos, value) = self.value("an IPv4 or IPv6 address")?;
                Prim::Host(dir, parse_host(&value, pos)?)
            }
            "net" => {
                let (pos, value) = self.value("a network in CIDR notation")?;
                Prim::Net(dir, parse_net(&value, pos)?)
            }
            "port" => {
                let (pos, value) = self.value("a port number")?;
                Prim::Port(dir, parse_port(&value, pos)?)
            }
            _ => {
                let (pos, value) = self.value("a port range like 1000-2000")?;
                let Some((a, b)) = value.split_once('-') else {
                    return err(pos, format!("invalid port range '{value}' (expected A-B)"));
                };
                let a = parse_port(a, pos)?;
                let b = parse_port(b, pos)?;
                if a > b {
                    return err(pos, format!("invalid port range '{value}': start > end"));
                }
                Prim::PortRange(dir, a, b)
            }
        };
        Ok(Expr::Prim(prim))
    }

    fn value(&mut self, what: &str) -> Result<(usize, String), ParseError> {
        let pos = self.pos();
        match self.next() {
            Some(Tok::Word(w)) => Ok((pos, w)),
            Some(t) => err(pos, format!("expected {what}, found {}", t.describe())),
            None => err(pos, format!("expected {what}")),
        }
    }
}

fn dir_name(dir: Dir) -> &'static str {
    match dir {
        Dir::Src => "src",
        Dir::Dst => "dst",
        Dir::Any => "",
    }
}

fn parse_host(value: &str, pos: usize) -> Result<IpAddr, ParseError> {
    value.parse().or_else(|_| {
        err(
            pos,
            format!("invalid IP address '{value}' (hostnames are not resolved)"),
        )
    })
}

fn parse_net(value: &str, pos: usize) -> Result<IpNetwork, ParseError> {
    if !value.contains('/') {
        // -- a bare address is a host-length network
        return parse_host(value, pos).map(IpNetwork::from);
    }
    let net: IpNetwork = value.parse().or_else(|_| {
        err(
            pos,
            format!("invalid network '{value}' (expected CIDR like 10.0.0.0/8)"),
        )
    })?;
    // -- normalize host bits away, as tcpdump's mask would
    IpNetwork::new(net.network(), net.prefix())
        .or_else(|_| err(pos, format!("invalid network '{value}'")))
}

fn parse_port(value: &str, pos: usize) -> Result<u16, ParseError> {
    value
        .parse()
        .or_else(|_| err(pos, format!("invalid port '{value}' (expected 0-65535)")))
}

impl Expr {
    /// Parses a filter expression. An empty (or all-whitespace) string is an
    /// error: callers treat "no filter" separately.
    pub fn parse(input: &str) -> Result<Expr, ParseError> {
        if input.len() > MAX_EXPR_LEN {
            return err(
                MAX_EXPR_LEN,
                format!("expression longer than {MAX_EXPR_LEN} bytes"),
            );
        }
        let toks = tokenize(input)?;
        if toks.is_empty() {
            return err(0, "empty expression");
        }
        let mut parser = Parser {
            toks,
            at: 0,
            end: input.len(),
            depth: 0,
        };
        let expr = parser.expr()?;
        if let Some((pos, tok)) = parser.toks.get(parser.at) {
            let msg = match tok {
                Tok::RParen => "unbalanced ')'".to_string(),
                t => format!("unexpected {} (missing 'and'/'or'?)", t.describe()),
            };
            return err(*pos, msg);
        }
        Ok(expr)
    }

    /// Whether a frame with these header fields passes the filter.
    pub fn matches(&self, m: &FrameMeta) -> bool {
        match self {
            Expr::And(terms) => terms.iter().all(|t| t.matches(m)),
            Expr::Or(terms) => terms.iter().any(|t| t.matches(m)),
            Expr::Not(inner) => !inner.matches(m),
            Expr::Prim(p) => p.matches(m),
        }
    }
}

fn by_dir<T: Copy>(dir: Dir, src: Option<T>, dst: Option<T>, test: impl Fn(T) -> bool) -> bool {
    let src_ok = || src.is_some_and(&test);
    let dst_ok = || dst.is_some_and(&test);
    match dir {
        Dir::Src => src_ok(),
        Dir::Dst => dst_ok(),
        Dir::Any => src_ok() || dst_ok(),
    }
}

impl Prim {
    fn matches(&self, m: &FrameMeta) -> bool {
        match self {
            Prim::Host(dir, ip) => by_dir(*dir, m.src, m.dst, |a| a == *ip),
            Prim::Net(dir, net) => by_dir(*dir, m.src, m.dst, |a| net.contains(a)),
            Prim::Port(dir, port) => by_dir(*dir, m.sport, m.dport, |p| p == *port),
            Prim::PortRange(dir, lo, hi) => {
                by_dir(*dir, m.sport, m.dport, |p| (*lo..=*hi).contains(&p))
            }
            Prim::Proto(proto) => {
                let is_ip = matches!(m.l3, L3::Ipv4 | L3::Ipv6);
                match proto {
                    Proto::Tcp => is_ip && m.proto == Some(PROTO_TCP),
                    Proto::Udp => is_ip && m.proto == Some(PROTO_UDP),
                    Proto::Icmp => m.l3 == L3::Ipv4 && m.proto == Some(PROTO_ICMP),
                    Proto::Icmp6 => m.l3 == L3::Ipv6 && m.proto == Some(PROTO_ICMPV6),
                    Proto::Arp => m.l3 == L3::Arp,
                    Proto::Ip => m.l3 == L3::Ipv4,
                    Proto::Ip6 => m.l3 == L3::Ipv6,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::meta::{LinkType, test_packets::*};
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn p(s: &str) -> Expr {
        Expr::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn host(ip: &str) -> Expr {
        Expr::Prim(Prim::Host(Dir::Any, ip.parse().unwrap()))
    }

    fn proto(p: Proto) -> Expr {
        Expr::Prim(Prim::Proto(p))
    }

    #[test]
    fn parses_primitives() {
        assert_eq!(p("host 10.0.0.1"), host("10.0.0.1"));
        assert_eq!(p("host fe80::1"), host("fe80::1"));
        assert_eq!(
            p("src host 1.2.3.4"),
            Expr::Prim(Prim::Host(Dir::Src, "1.2.3.4".parse().unwrap()))
        );
        assert_eq!(
            p("dst 1.2.3.4"),
            Expr::Prim(Prim::Host(Dir::Dst, "1.2.3.4".parse().unwrap()))
        );
        assert_eq!(
            p("net 10.1.2.3/8"),
            Expr::Prim(Prim::Net(Dir::Any, "10.0.0.0/8".parse().unwrap()))
        );
        assert_eq!(p("port 53"), Expr::Prim(Prim::Port(Dir::Any, 53)));
        assert_eq!(p("dst port 443"), Expr::Prim(Prim::Port(Dir::Dst, 443)));
        assert_eq!(
            p("src portrange 1000-2000"),
            Expr::Prim(Prim::PortRange(Dir::Src, 1000, 2000))
        );
        for (s, pr) in [
            ("tcp", Proto::Tcp),
            ("UDP", Proto::Udp),
            ("icmp", Proto::Icmp),
            ("icmp6", Proto::Icmp6),
            ("arp", Proto::Arp),
            ("ip", Proto::Ip),
            ("ip6", Proto::Ip6),
        ] {
            assert_eq!(p(s), proto(pr));
        }
        assert_eq!(
            p("tcp dst port 443"),
            Expr::And(vec![
                proto(Proto::Tcp),
                Expr::Prim(Prim::Port(Dir::Dst, 443))
            ])
        );
    }

    #[test]
    fn precedence_not_and_or() {
        // -- a or b and c  ==  a or (b and c)
        assert_eq!(
            p("tcp or udp and arp"),
            Expr::Or(vec![
                proto(Proto::Tcp),
                Expr::And(vec![proto(Proto::Udp), proto(Proto::Arp)])
            ])
        );
        // -- not a and b  ==  (not a) and b
        assert_eq!(
            p("not tcp and udp"),
            Expr::And(vec![
                Expr::Not(Box::new(proto(Proto::Tcp))),
                proto(Proto::Udp)
            ])
        );
        // -- ! binds tighter than ||
        assert_eq!(
            p("!tcp || udp"),
            Expr::Or(vec![
                Expr::Not(Box::new(proto(Proto::Tcp))),
                proto(Proto::Udp)
            ])
        );
        // -- parentheses override
        assert_eq!(
            p("(tcp or udp) && arp"),
            Expr::And(vec![
                Expr::Or(vec![proto(Proto::Tcp), proto(Proto::Udp)]),
                proto(Proto::Arp)
            ])
        );
        assert_eq!(
            p("not (tcp or udp)"),
            Expr::Not(Box::new(Expr::Or(vec![
                proto(Proto::Tcp),
                proto(Proto::Udp)
            ])))
        );
        assert_eq!(
            p("not not tcp"),
            Expr::Not(Box::new(Expr::Not(Box::new(proto(Proto::Tcp)))))
        );
        // -- chains are flattened
        assert_eq!(
            p("tcp and udp and arp"),
            Expr::And(vec![
                proto(Proto::Tcp),
                proto(Proto::Udp),
                proto(Proto::Arp)
            ])
        );
    }

    #[test]
    fn parse_errors_are_reported() {
        let e = |s: &str| Expr::parse(s).unwrap_err();
        assert_eq!(e("").msg, "empty expression");
        assert_eq!(e("   ").msg, "empty expression");
        assert!(e("host").msg.contains("expected an IPv4 or IPv6 address"));
        assert!(e("host example.com").msg.contains("invalid IP address"));
        assert!(e("port 70000").msg.contains("invalid port"));
        assert!(e("portrange 5-1").msg.contains("start > end"));
        assert!(e("portrange 5").msg.contains("expected A-B"));
        assert!(e("net 10.0.0.0/33").msg.contains("invalid network"));
        assert!(e("(tcp").msg.contains("missing ')'"));
        assert!(e("tcp)").msg.contains("unbalanced ')'"));
        assert!(e("()").msg.contains("empty parentheses"));
        assert!(e("tcp and").msg.contains("unexpected end"));
        assert!(e("or tcp").msg.contains("found 'or'"));
        assert!(e("tcp udp").msg.contains("missing 'and'/'or'"));
        assert!(e("bogus").msg.contains("unknown primitive 'bogus'"));
        assert!(e("tcp & udp").msg.contains("expected '&&'"));
        assert!(e("src").msg.contains("after 'src'"));
        assert_eq!(e("tcp )").pos, 4);
        assert_eq!(e("tcp )").to_string(), "col 5: unbalanced ')'");
        let deep = format!("{}tcp{}", "(".repeat(100), ")".repeat(100));
        assert!(e(&deep).msg.contains("nested too deeply"));
        assert!(e(&"!".repeat(100)).msg.contains("nested too deeply"));
        assert!(e(&"tcp or ".repeat(300)).msg.contains("longer than"));
        // -- non-ASCII input is handled at char boundaries
        assert!(e("hÖst 1.2.3.4").msg.contains("unknown primitive"));
    }

    fn v4(proto_n: u8, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> FrameMeta {
        let ip = ipv4(proto_n, src, dst, &l4(sport, dport, b""));
        FrameMeta::parse(LinkType::Ethernet, &ethernet(0x0800, &ip))
    }

    #[test]
    fn evaluates_against_packets() {
        let dns = v4(17, [192, 168, 1, 10], [8, 8, 8, 8], 40000, 53);
        let https = v4(6, [192, 168, 1, 10], [1, 1, 1, 1], 50000, 443);
        let ping = FrameMeta::parse(
            LinkType::RawIp,
            &ipv4(1, [10, 0, 0, 1], [10, 0, 0, 2], &[8, 0, 0, 0, 0, 1, 0, 1]),
        );
        let src6: Ipv6Addr = "fe80::1".parse().unwrap();
        let dst6: Ipv6Addr = "ff02::fb".parse().unwrap();
        let mdns6 = FrameMeta::parse(LinkType::RawIp, &ipv6(17, src6, dst6, &l4(5353, 5353, b"")));
        let ping6 = FrameMeta::parse(LinkType::RawIp, &ipv6(58, src6, dst6, &[128, 0, 0, 0]));
        let arp_m = FrameMeta::parse(
            LinkType::Ethernet,
            &arp(
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 10),
            ),
        );

        let check = |expr: &str, yes: &[&FrameMeta], no: &[&FrameMeta]| {
            let f = p(expr);
            for m in yes {
                assert!(f.matches(m), "{expr} should match {m:?}");
            }
            for m in no {
                assert!(!f.matches(m), "{expr} should not match {m:?}");
            }
        };
        let all = [&dns, &https, &ping, &mdns6, &ping6, &arp_m];
        check("udp", &[&dns, &mdns6], &[&https, &ping, &ping6, &arp_m]);
        check("tcp", &[&https], &[&dns, &ping, &arp_m]);
        check("icmp", &[&ping], &[&ping6, &dns]);
        check("icmp6", &[&ping6], &[&ping, &mdns6]);
        check("arp", &[&arp_m], &[&dns, &ping6]);
        check("ip", &[&dns, &https, &ping], &[&mdns6, &arp_m]);
        check("ip6", &[&mdns6, &ping6], &[&dns, &arp_m]);
        check("port 53", &[&dns], &[&https, &ping, &arp_m]);
        check("src port 53", &[], &all);
        check("dst port 53", &[&dns], &[&https]);
        check("portrange 400-500", &[&https], &[&dns]);
        check("udp port 5353", &[&mdns6], &[&dns]);
        check(
            "host 192.168.1.10",
            &[&dns, &https, &arp_m],
            &[&ping, &mdns6],
        );
        check("src host 192.168.1.10", &[&dns, &https], &[&arp_m]);
        check("dst host 192.168.1.10", &[&arp_m], &[&dns]);
        check(
            "net 192.168.0.0/16",
            &[&dns, &https, &arp_m],
            &[&ping, &mdns6],
        );
        check("dst net 8.0.0.0/8", &[&dns], &[&https]);
        check("host ff02::fb", &[&mdns6, &ping6], &[&dns]);
        check("net fe80::/10", &[&mdns6, &ping6], &[&dns, &ping]);
        check("not port 53 and udp", &[&mdns6], &[&dns, &https]);
        check("tcp or icmp and host 10.0.0.1", &[&https, &ping], &[&dns]);
        check(
            "!(tcp || udp)",
            &[&ping, &ping6, &arp_m],
            &[&dns, &https, &mdns6],
        );
        check(
            "(udp or tcp) and not dst host 1.1.1.1",
            &[&dns, &mdns6],
            &[&https, &ping],
        );
    }
}
