//! Service detection on open TCP ports.
//!
//! Three cheap probes, each bounded by a timeout and a byte budget:
//!
//! - **passive banner**: connect and read what the server says first (SSH
//!   `SSH-2.0-...`, SMTP/FTP/POP3/IMAP greetings, the MySQL handshake);
//! - **HTTP**: send `HEAD / HTTP/1.0` and keep the status line and the
//!   `Server:` header (HTTP-ish ports, or when the passive read got nothing);
//! - **TLS**: send a hand-built ClientHello (no TLS library) offering only
//!   TLS 1.2 and older, so the server answers with a *plaintext* Certificate
//!   message; the leaf certificate's subject CN and SAN DNS/IP names are
//!   pulled out of the DER with a small defensive parser. A server that
//!   refuses TLS <= 1.2 is asked again with a TLS 1.3 ClientHello, and only
//!   the negotiated version is reported (TLS 1.3 encrypts the certificate).
//!
//! Everything read from the network is untrusted: parsers never index
//! without a bounds check, and text is passed through [`sanitize_banner`]
//! (control characters stripped, length capped) before it is shown or
//! serialized.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::OnceLock;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use port_desc::{PortDescription, TransportProtocol};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// Default per-probe timeout for service detection.
pub const DEFAULT_DETECT_TIMEOUT: Duration = Duration::from_millis(1500);

/// Ports probed concurrently by [`detect_services`].
pub const DETECT_CONCURRENCY: usize = 16;

/// Byte budget for a passive banner read.
pub const BANNER_MAX_BYTES: usize = 512;

/// Byte budget for an HTTP response head (status line + headers).
const HTTP_MAX_BYTES: usize = 4096;

/// Byte budget for the TLS server flight (ServerHello + Certificate chain).
const TLS_MAX_BYTES: usize = 64 * 1024;

/// Maximum characters kept from any banner / name after sanitizing.
pub const DISPLAY_MAX_CHARS: usize = 160;

/// Maximum certificate names kept (CN + SANs).
const MAX_TLS_NAMES: usize = 32;

/// Ports where the server waits for the client to speak HTTP first.
const HTTP_PORTS: &[u16] = &[
    80, 81, 591, 2080, 3000, 5000, 5601, 7080, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 9200,
];

/// Ports where TLS is spoken from the first byte.
const TLS_PORTS: &[u16] = &[
    443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 2376, 3269, 4443, 5061, 5986, 6443,
    8443, 9443,
];

/// Detected service information for one open TCP port.
///
/// JSON shape (all fields always present except as noted):
/// `{"port":22,"service":"ssh","banner":"SSH-2.0-OpenSSH_9.6","tls_names":[],"http_server":null}`
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PortService {
    /// TCP port number.
    pub port: u16,
    /// Well-known (IANA) service name for the port, e.g. `"ssh"`; when IANA
    /// has none, a name guessed from the probe (`"ssh"`, `"http"`, `"tls"`).
    pub service: Option<String>,
    /// Sanitized first banner line (passive read), the HTTP status line, or
    /// the negotiated TLS version (`"TLSv1.2"`) for TLS ports.
    pub banner: Option<String>,
    /// TLS leaf certificate names: subject CN first, then SAN DNS names and
    /// IP addresses (deduplicated). Empty unless a TLS <= 1.2 handshake
    /// revealed the certificate.
    pub tls_names: Vec<String>,
    /// Value of the HTTP `Server:` response header, if any.
    pub http_server: Option<String>,
}

impl PortService {
    /// Compact one-line description without port and service name, e.g.
    /// `"OpenSSH_9.6"`, `"nginx/1.24.0"`, `"TLSv1.2 CN=router.lan +2"`.
    /// Empty when nothing was detected.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(server) = &self.http_server {
            parts.push(server.clone());
        } else if let Some(banner) = &self.banner {
            // "SSH-2.0-OpenSSH_9.6 Ubuntu" -> "OpenSSH_9.6 Ubuntu"
            let shown = banner
                .strip_prefix("SSH-")
                .and_then(|rest| rest.split_once('-'))
                .map(|(_, software)| software)
                .unwrap_or(banner);
            parts.push(shown.to_string());
        }
        if let Some((first, rest)) = self.tls_names.split_first() {
            let mut names = format!("CN={first}");
            if !rest.is_empty() {
                names.push_str(&format!(" +{}", rest.len()));
            }
            parts.push(names);
        }
        parts.join(" ")
    }
}

/// IANA service name database, parsed once on first use.
fn port_db() -> Option<&'static PortDescription> {
    static DB: OnceLock<Option<PortDescription>> = OnceLock::new();
    DB.get_or_init(|| PortDescription::default().ok()).as_ref()
}

/// Well-known IANA service name for a TCP port (`22` -> `"ssh"`), `None`
/// when the port has no registered name. The database is parsed lazily on
/// the first call (~1 MB CSV embedded in the `port-desc` crate).
pub fn service_name(port: u16) -> Option<String> {
    let name = port_db()?.get_port_service_name(port, TransportProtocol::Tcp);
    (!name.is_empty()).then(|| name.to_string())
}

/// Turn untrusted bytes into a single display-safe line: invalid UTF-8 and
/// control characters are dropped, whitespace runs collapse to one space,
/// and the result is capped at [`DISPLAY_MAX_CHARS`] characters. `None` if
/// nothing printable remains.
pub fn sanitize_banner(raw: &[u8]) -> Option<String> {
    sanitize_str(&String::from_utf8_lossy(raw))
}

fn sanitize_str(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut count = 0usize;
    let mut pending_space = false;
    for c in text.chars() {
        if c.is_whitespace() || c.is_control() {
            pending_space = !out.is_empty();
            continue;
        }
        if c == char::REPLACEMENT_CHARACTER || is_format_char(c) {
            continue;
        }
        if pending_space {
            if count + 1 >= DISPLAY_MAX_CHARS {
                break;
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= DISPLAY_MAX_CHARS {
            break;
        }
        out.push(c);
        count += 1;
    }
    (!out.is_empty()).then_some(out)
}

/// Bidi overrides and zero-width characters: invisible, but able to
/// reorder or hide text in a terminal.
fn is_format_char(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// Banner text from a passive read: the MySQL server version from a
/// handshake packet, otherwise the first non-empty line.
fn banner_from_bytes(bytes: &[u8]) -> Option<String> {
    if let Some(version) = mysql_version(bytes) {
        return sanitize_str(&format!("MySQL {version}"));
    }
    bytes.split(|b| *b == b'\n').find_map(sanitize_banner)
}

/// Server version from a MySQL/MariaDB initial handshake packet
/// (3-byte length, sequence 0, protocol version 10, NUL-terminated version).
fn mysql_version(bytes: &[u8]) -> Option<String> {
    let header = bytes.get(..5)?;
    if header[3] != 0 || header[4] != 10 {
        return None;
    }
    let rest = &bytes[5..];
    let end = rest.iter().position(|b| *b == 0)?;
    let version = rest.get(..end)?;
    if version.is_empty() || !version.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(String::from_utf8_lossy(version).into_owned())
}

/// Parsed head of an HTTP response.
#[derive(Debug, PartialEq, Eq)]
struct HttpHead {
    status: String,
    server: Option<String>,
}

fn parse_http_head(bytes: &[u8]) -> Option<HttpHead> {
    if !bytes.starts_with(b"HTTP/") {
        return None;
    }
    let mut lines = bytes.split(|b| *b == b'\n');
    let status = sanitize_banner(lines.next()?)?;
    let mut server = None;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.len() > 7 && line[..7].eq_ignore_ascii_case(b"server:") {
            server = sanitize_banner(&line[7..]);
        }
    }
    Some(HttpHead { status, server })
}

/// Guess a service name from what the probes saw, for ports IANA has no
/// name for.
fn guess_service(svc: &PortService, tls: bool) -> Option<String> {
    let banner = svc.banner.as_deref().unwrap_or("");
    let name = if banner.starts_with("SSH-") {
        "ssh"
    } else if banner.starts_with("HTTP/") {
        "http"
    } else if banner.starts_with("MySQL ") {
        "mysql"
    } else if tls {
        "tls"
    } else {
        return None;
    };
    Some(name.to_string())
}

fn socket_addr(ip: IpAddr, port: u16, scope_id: Option<u32>) -> SocketAddr {
    match (ip, scope_id) {
        (IpAddr::V6(v6), Some(scope)) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope)),
        _ => SocketAddr::new(ip, port),
    }
}

async fn connect(addr: SocketAddr, timeout: Duration) -> Option<TcpStream> {
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Some(stream),
        _ => None,
    }
}

/// Read until `done(&buf)`, EOF, `max` bytes or `timeout`, whichever first.
async fn read_until(
    stream: &mut TcpStream,
    timeout: Duration,
    max: usize,
    done: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < max {
        let want = (max - buf.len()).min(chunk.len());
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk[..want])).await {
            Ok(Ok(n)) if n > 0 => {
                buf.extend_from_slice(&chunk[..n]);
                if done(&buf) {
                    break;
                }
            }
            _ => break, // EOF, error or deadline
        }
    }
    buf
}

/// Passive read: the server's unsolicited greeting, if any.
async fn passive_probe(addr: SocketAddr, timeout: Duration) -> Option<Vec<u8>> {
    let mut stream = connect(addr, timeout).await?;
    let data = read_until(&mut stream, timeout, BANNER_MAX_BYTES, |buf| {
        buf.contains(&b'\n') || mysql_version(buf).is_some()
    })
    .await;
    (!data.is_empty()).then_some(data)
}

/// `HEAD / HTTP/1.0` probe; returns whatever the server answered.
async fn http_probe(addr: SocketAddr, timeout: Duration) -> Option<Vec<u8>> {
    let mut stream = connect(addr, timeout).await?;
    let host = match addr.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let request = format!(
        "HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: netscanner\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(timeout, stream.write_all(request.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let data = read_until(&mut stream, timeout, HTTP_MAX_BYTES, |buf| {
        buf.windows(4).any(|w| w == b"\r\n\r\n")
    })
    .await;
    (!data.is_empty()).then_some(data)
}

/// Probe one open port. Never fails: undetectable ports just carry the
/// IANA name.
pub async fn detect_service(
    ip: IpAddr,
    scope_id: Option<u32>,
    port: u16,
    timeout: Duration,
) -> PortService {
    let mut svc = PortService {
        port,
        service: service_name(port),
        ..Default::default()
    };
    let addr = socket_addr(ip, port, scope_id);
    // -- hard cap for all probes of one port together
    let overall = timeout.saturating_mul(4);
    let mut tls_seen = false;
    let _ = tokio::time::timeout(overall, async {
        if TLS_PORTS.contains(&port)
            && let Some(info) = tls_probe(addr, timeout).await
        {
            tls_seen = true;
            info.apply(&mut svc);
            return;
        }
        if !HTTP_PORTS.contains(&port)
            && let Some(data) = passive_probe(addr, timeout).await
        {
            svc.banner = banner_from_bytes(&data);
            if svc.banner.is_some() {
                return;
            }
        }
        let mut try_tls = !TLS_PORTS.contains(&port);
        if let Some(data) = http_probe(addr, timeout).await {
            if let Some(head) = parse_http_head(&data) {
                svc.banner = Some(head.status);
                svc.http_server = head.server;
                return;
            }
            // -- a TLS alert (content type 21) means the port speaks TLS
            try_tls &= data.first() == Some(&21);
            if !try_tls && svc.banner.is_none() {
                svc.banner = banner_from_bytes(&data);
            }
        }
        if try_tls
            && svc.banner.is_none()
            && let Some(info) = tls_probe(addr, timeout).await
        {
            tls_seen = true;
            info.apply(&mut svc);
        }
    })
    .await;
    if svc.service.is_none() {
        svc.service = guess_service(&svc, tls_seen);
    }
    svc
}

/// Probe all `open_ports` on `ip` with at most [`DETECT_CONCURRENCY`]
/// connections at once; results are sorted by port.
pub async fn detect_services(
    ip: IpAddr,
    scope_id: Option<u32>,
    open_ports: &[u16],
    timeout: Duration,
) -> Vec<PortService> {
    let mut found: Vec<PortService> = stream::iter(open_ports.to_vec())
        .map(|port| detect_service(ip, scope_id, port, timeout))
        .buffer_unordered(DETECT_CONCURRENCY)
        .collect()
        .await;
    found.sort_by_key(|svc| svc.port);
    found
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

const TLS_HANDSHAKE: u8 = 22;
const TLS_ALERT: u8 = 21;
const TLS_CHANGE_CIPHER_SPEC: u8 = 20;
const TLS_APPLICATION_DATA: u8 = 23;

const HS_SERVER_HELLO: u8 = 2;
const HS_CERTIFICATE: u8 = 11;
const HS_SERVER_HELLO_DONE: u8 = 14;

/// What the server's first flight revealed.
#[derive(Debug, Default, PartialEq, Eq)]
struct TlsInfo {
    /// Negotiated protocol version (0x0303 = TLS 1.2).
    version: Option<u16>,
    /// Leaf certificate names (CN first).
    names: Vec<String>,
    /// Alert description, if the server answered with an alert.
    alert: Option<u8>,
}

impl TlsInfo {
    fn apply(self, svc: &mut PortService) {
        svc.banner = self.version.map(tls_version_name);
        svc.tls_names = self.names;
    }
}

fn tls_version_name(version: u16) -> String {
    match version {
        0x0300 => "SSLv3".to_string(),
        0x0301 => "TLSv1.0".to_string(),
        0x0302 => "TLSv1.1".to_string(),
        0x0303 => "TLSv1.2".to_string(),
        0x0304 => "TLSv1.3".to_string(),
        other => format!("TLS 0x{other:04x}"),
    }
}

fn push_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn push_u24(buf: &mut Vec<u8>, value: usize) {
    let value = value as u32;
    buf.extend_from_slice(&value.to_be_bytes()[1..]);
}

fn push_extension(buf: &mut Vec<u8>, kind: u16, data: &[u8]) {
    push_u16(buf, kind);
    push_u16(buf, data.len() as u16);
    buf.extend_from_slice(data);
}

/// A ClientHello record. `tls13 == false` offers TLS 1.0-1.2 only (so the
/// Certificate comes back in plaintext); `tls13 == true` offers only
/// TLS 1.3 (with a random X25519 key share), used to learn the version of
/// servers that refuse <= 1.2.
fn build_client_hello(tls13: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(256);
    push_u16(&mut body, 0x0303); // legacy_version TLS 1.2
    body.extend_from_slice(&rand::random::<[u8; 32]>());
    if tls13 {
        // -- 32-byte legacy session id (middlebox compatibility mode)
        body.push(32);
        body.extend_from_slice(&rand::random::<[u8; 32]>());
    } else {
        body.push(0);
    }

    let suites: &[u16] = if tls13 {
        &[0x1301, 0x1302, 0x1303]
    } else {
        &[
            0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0xc013, 0xc014, 0xc009, 0xc00a, 0x009c,
            0x009d, 0x002f, 0x0035, 0x000a, 0x00ff,
        ]
    };
    push_u16(&mut body, (suites.len() * 2) as u16);
    for suite in suites {
        push_u16(&mut body, *suite);
    }
    body.extend_from_slice(&[1, 0]); // compression: null only

    let mut ext = Vec::with_capacity(128);
    // supported_groups: x25519, secp256r1, secp384r1
    push_extension(
        &mut ext,
        0x000a,
        &[0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    );
    // ec_point_formats: uncompressed
    push_extension(&mut ext, 0x000b, &[1, 0]);
    // signature_algorithms
    let sigalgs: &[u16] = &[
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0201,
        0x0203,
    ];
    let mut data = Vec::new();
    push_u16(&mut data, (sigalgs.len() * 2) as u16);
    for alg in sigalgs {
        push_u16(&mut data, *alg);
    }
    push_extension(&mut ext, 0x000d, &data);
    if tls13 {
        // supported_versions: TLS 1.3
        push_extension(&mut ext, 0x002b, &[2, 0x03, 0x04]);
        // key_share: one x25519 share (any 32 bytes are a valid point)
        let mut share = Vec::with_capacity(38);
        push_u16(&mut share, 36);
        push_u16(&mut share, 0x001d);
        push_u16(&mut share, 32);
        share.extend_from_slice(&rand::random::<[u8; 32]>());
        push_extension(&mut ext, 0x0033, &share);
    } else {
        // renegotiation_info (empty)
        push_extension(&mut ext, 0xff01, &[0]);
    }
    push_u16(&mut body, ext.len() as u16);
    body.extend_from_slice(&ext);

    let mut handshake = Vec::with_capacity(body.len() + 4);
    handshake.push(1); // ClientHello
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(handshake.len() + 5);
    record.push(TLS_HANDSHAKE);
    push_u16(&mut record, 0x0301); // record version TLS 1.0 for compatibility
    push_u16(&mut record, handshake.len() as u16);
    record.extend_from_slice(&handshake);
    record
}

/// Parse the server's first flight. Returns the information gathered so
/// far and whether it is complete (no point in reading more).
fn parse_server_flight(data: &[u8]) -> (TlsInfo, bool) {
    let mut info = TlsInfo::default();
    let mut handshake = Vec::new();
    let mut rest = data;
    let mut saw_record = false;
    while rest.len() >= 5 {
        let kind = rest[0];
        let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if rest[1] != 3 || len > 18432 {
            // -- not a TLS record (or garbage): stop here
            return (info, true);
        }
        let Some(payload) = rest.get(5..5 + len) else {
            break; // incomplete record
        };
        saw_record = true;
        match kind {
            TLS_HANDSHAKE => handshake.extend_from_slice(payload),
            TLS_ALERT => {
                info.alert = payload.get(1).copied();
                return (info, true);
            }
            TLS_CHANGE_CIPHER_SPEC | TLS_APPLICATION_DATA => {
                // -- TLS 1.3: everything after ServerHello is encrypted
                let done =
                    parse_handshake_messages(&handshake, &mut info) || info.version.is_some();
                return (info, done);
            }
            _ => return (info, true),
        }
        rest = &rest[5 + len..];
    }
    if !saw_record && !rest.is_empty() && rest[0] != TLS_HANDSHAKE && rest[0] != TLS_ALERT {
        return (info, true); // not TLS at all
    }
    let done = parse_handshake_messages(&handshake, &mut info);
    (info, done)
}

/// Walk handshake messages; true once nothing more useful will follow.
fn parse_handshake_messages(mut data: &[u8], info: &mut TlsInfo) -> bool {
    while data.len() >= 4 {
        let kind = data[0];
        let len = u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize;
        let Some(body) = data.get(4..4 + len) else {
            return false; // message continues in a later record
        };
        match kind {
            HS_SERVER_HELLO => {
                info.version = parse_server_hello_version(body);
                if info.version == Some(0x0304) {
                    return true;
                }
            }
            HS_CERTIFICATE => {
                info.names = parse_certificate_message(body);
                return true;
            }
            HS_SERVER_HELLO_DONE => return true,
            _ => {}
        }
        data = &data[4 + len..];
    }
    false
}

/// Negotiated version from a ServerHello body, honouring the TLS 1.3
/// `supported_versions` extension.
fn parse_server_hello_version(body: &[u8]) -> Option<u16> {
    let legacy = u16::from_be_bytes([*body.first()?, *body.get(1)?]);
    let sid_len = *body.get(34)? as usize;
    // version(2) random(32) sid_len(1) sid cipher(2) compression(1)
    let ext_start = 35 + sid_len + 3;
    let Some(ext_len_bytes) = body.get(ext_start..ext_start + 2) else {
        return Some(legacy);
    };
    let ext_len = u16::from_be_bytes([ext_len_bytes[0], ext_len_bytes[1]]) as usize;
    let mut exts = body.get(ext_start + 2..ext_start + 2 + ext_len)?;
    while exts.len() >= 4 {
        let kind = u16::from_be_bytes([exts[0], exts[1]]);
        let len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        let ext = exts.get(4..4 + len)?;
        if kind == 0x002b && ext.len() == 2 {
            return Some(u16::from_be_bytes([ext[0], ext[1]]));
        }
        exts = &exts[4 + len..];
    }
    Some(legacy)
}

/// Names from the first (leaf) certificate of a TLS 1.2 Certificate message.
fn parse_certificate_message(body: &[u8]) -> Vec<String> {
    let Some(list) = body.get(3..) else {
        return Vec::new();
    };
    let Some(len_bytes) = list.get(..3) else {
        return Vec::new();
    };
    let cert_len = u32::from_be_bytes([0, len_bytes[0], len_bytes[1], len_bytes[2]]) as usize;
    match list.get(3..3 + cert_len) {
        Some(der) => certificate_names(der),
        None => Vec::new(),
    }
}

/// Connect, send a ClientHello and read the server flight.
async fn tls_handshake(addr: SocketAddr, timeout: Duration, tls13: bool) -> Option<TlsInfo> {
    let mut stream = connect(addr, timeout).await?;
    let hello = build_client_hello(tls13);
    tokio::time::timeout(timeout, stream.write_all(&hello))
        .await
        .ok()?
        .ok()?;
    let data = read_until(&mut stream, timeout, TLS_MAX_BYTES, |buf| {
        parse_server_flight(buf).1
    })
    .await;
    if data.is_empty() {
        return None;
    }
    let (info, _) = parse_server_flight(&data);
    (info.version.is_some() || info.alert.is_some()).then_some(info)
}

/// TLS probe: TLS <= 1.2 first (plaintext certificate), then TLS 1.3 to
/// learn the version of servers that refused. `None` if the port does not
/// speak TLS.
async fn tls_probe(addr: SocketAddr, timeout: Duration) -> Option<TlsInfo> {
    let first = tls_handshake(addr, timeout, false).await?;
    if first.version.is_some() {
        return Some(first);
    }
    // -- alert only (e.g. protocol_version): try TLS 1.3
    match tls_handshake(addr, timeout, true).await {
        Some(info) if info.version.is_some() => Some(info),
        _ => Some(first), // speaks TLS, version unknown
    }
}

// ---------------------------------------------------------------------------
// Minimal DER (X.509) parsing
// ---------------------------------------------------------------------------

/// One DER TLV: `(tag, content, rest)`. Rejects high-tag-number form,
/// indefinite lengths and lengths that overrun the buffer.
fn der_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = rest.get(..n)?;
        let len = bytes.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, &rest[n..])
    };
    let content = rest.get(..len)?;
    Some((tag, content, &rest[len..]))
}

/// Expect a TLV with `tag`; returns `(content, rest)`.
fn der_expect(buf: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (t, content, rest) = der_tlv(buf)?;
    (t == tag).then_some((content, rest))
}

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// Subject CN followed by SAN DNS names / IPs of a DER certificate,
/// deduplicated and sanitized. Empty on any parse failure.
pub(crate) fn certificate_names(der: &[u8]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let Some((cn, san)) = parse_certificate(der) else {
        return names;
    };
    for name in cn.into_iter().chain(san) {
        if names.len() >= MAX_TLS_NAMES {
            break;
        }
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

fn parse_certificate(der: &[u8]) -> Option<(Option<String>, Vec<String>)> {
    let (cert, _) = der_expect(der, 0x30)?;
    let (tbs, _) = der_expect(cert, 0x30)?;
    let mut cur = tbs;
    // [0] EXPLICIT version (optional)
    let (tag, _, rest) = der_tlv(cur)?;
    if tag == 0xa0 {
        cur = rest;
    }
    let (_, cur) = der_expect(cur, 0x02)?; // serialNumber
    let (_, cur) = der_expect(cur, 0x30)?; // signature AlgorithmIdentifier
    let (_, cur) = der_expect(cur, 0x30)?; // issuer
    let (_, cur) = der_expect(cur, 0x30)?; // validity
    let (subject, cur) = der_expect(cur, 0x30)?;
    let (_, mut cur) = der_expect(cur, 0x30)?; // subjectPublicKeyInfo

    let cn = name_common_name(subject);
    let mut san = Vec::new();
    // issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    while let Some((tag, content, rest)) = der_tlv(cur) {
        if tag == 0xa3 {
            san = extensions_san(content).unwrap_or_default();
            break;
        }
        cur = rest;
    }
    Some((cn, san))
}

/// Last CN attribute of an X.501 Name (the most specific one).
fn name_common_name(mut name: &[u8]) -> Option<String> {
    let mut cn = None;
    while let Some((set, rest)) = der_expect(name, 0x31) {
        name = rest;
        let mut attrs = set;
        while let Some((attr, rest)) = der_expect(attrs, 0x30) {
            attrs = rest;
            let Some((oid, value)) = der_expect(attr, 0x06) else {
                continue;
            };
            if oid == OID_COMMON_NAME
                && let Some((tag, content, _)) = der_tlv(value)
                && let Some(text) = der_string(tag, content)
            {
                cn = Some(text);
            }
        }
    }
    cn
}

/// Decode a DER string type (UTF8/Printable/IA5/T61/BMP) for display.
fn der_string(tag: u8, content: &[u8]) -> Option<String> {
    match tag {
        0x0c | 0x13 | 0x16 | 0x14 => sanitize_banner(content),
        0x1e => {
            // BMPString: UTF-16BE
            let units: Vec<u16> = content
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            sanitize_str(&String::from_utf16_lossy(&units))
        }
        _ => None,
    }
}

/// SAN dNSName / iPAddress entries from the `[3]` extensions wrapper.
fn extensions_san(wrapper: &[u8]) -> Option<Vec<String>> {
    let (mut exts, _) = der_expect(wrapper, 0x30)?;
    while let Some((ext, rest)) = der_expect(exts, 0x30) {
        exts = rest;
        let Some((oid, mut body)) = der_expect(ext, 0x06) else {
            continue;
        };
        if oid != OID_SUBJECT_ALT_NAME {
            continue;
        }
        // optional critical BOOLEAN
        if let Some((tag, _, rest)) = der_tlv(body)
            && tag == 0x01
        {
            body = rest;
        }
        let (octets, _) = der_expect(body, 0x04)?;
        let (mut general_names, _) = der_expect(octets, 0x30)?;
        let mut names = Vec::new();
        while let Some((tag, content, rest)) = der_tlv(general_names) {
            general_names = rest;
            match tag {
                0x82 => names.extend(sanitize_banner(content)),
                0x87 => match content.len() {
                    4 => names.push(
                        std::net::Ipv4Addr::new(content[0], content[1], content[2], content[3])
                            .to_string(),
                    ),
                    16 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(content);
                        names.push(std::net::Ipv6Addr::from(octets).to_string());
                    }
                    _ => {}
                },
                _ => {}
            }
            if names.len() >= MAX_TLS_NAMES {
                break;
            }
        }
        return Some(names);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    // -- DER helpers to build test certificates
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
        out.extend_from_slice(content);
        out
    }

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    fn name(cn: &str) -> Vec<u8> {
        let o = tlv(0x06, &[0x55, 0x04, 0x0a]);
        let org = tlv(0x31, &tlv(0x30, &cat(&[o, tlv(0x0c, b"Example Org")])));
        let c = tlv(0x06, OID_COMMON_NAME);
        let cn = tlv(0x31, &tlv(0x30, &cat(&[c, tlv(0x0c, cn.as_bytes())])));
        tlv(0x30, &cat(&[org, cn]))
    }

    fn test_cert(cn: &str, dns: &[&str], ip: Option<[u8; 4]>) -> Vec<u8> {
        let alg = tlv(
            0x30,
            &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        );
        let validity = tlv(
            0x30,
            &cat(&[tlv(0x17, b"240101000000Z"), tlv(0x17, b"340101000000Z")]),
        );
        let spki = tlv(0x30, &cat(&[alg.clone(), tlv(0x03, &[0, 4, 1, 2, 3])]));
        let mut gn = Vec::new();
        for d in dns {
            gn.extend(tlv(0x82, d.as_bytes()));
        }
        if let Some(ip) = ip {
            gn.extend(tlv(0x87, &ip));
        }
        let san_ext = tlv(
            0x30,
            &cat(&[
                tlv(0x06, OID_SUBJECT_ALT_NAME),
                tlv(0x01, &[0]),
                tlv(0x04, &tlv(0x30, &gn)),
            ]),
        );
        let bc_ext = tlv(
            0x30,
            &cat(&[tlv(0x06, &[0x55, 0x1d, 0x13]), tlv(0x04, &tlv(0x30, &[]))]),
        );
        let exts = tlv(0xa3, &tlv(0x30, &cat(&[bc_ext, san_ext])));
        let tbs = tlv(
            0x30,
            &cat(&[
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[0x01, 0x23]),
                alg.clone(),
                name("Issuer CA"),
                validity,
                name(cn),
                spki,
                exts,
            ]),
        );
        tlv(0x30, &cat(&[tbs, alg, tlv(0x03, &[0, 0xaa, 0xbb])]))
    }

    fn server_flight(cert: &[u8], version: u16) -> Vec<u8> {
        // ServerHello
        let mut sh = Vec::new();
        push_u16(&mut sh, version);
        sh.extend_from_slice(&[7u8; 32]);
        sh.push(0); // sid
        push_u16(&mut sh, 0xc02f);
        sh.push(0);
        push_u16(&mut sh, 0); // no extensions
        let mut hs = vec![HS_SERVER_HELLO];
        push_u24(&mut hs, sh.len());
        hs.extend_from_slice(&sh);
        // Certificate
        let mut certs = Vec::new();
        push_u24(&mut certs, cert.len());
        certs.extend_from_slice(cert);
        let mut body = Vec::new();
        push_u24(&mut body, certs.len());
        body.extend_from_slice(&certs);
        hs.push(HS_CERTIFICATE);
        push_u24(&mut hs, body.len());
        hs.extend_from_slice(&body);
        hs.extend_from_slice(&[HS_SERVER_HELLO_DONE, 0, 0, 0]);
        // split the handshake across two records to exercise reassembly
        let (a, b) = hs.split_at(hs.len() / 2);
        let mut out = Vec::new();
        for part in [a, b] {
            out.push(TLS_HANDSHAKE);
            push_u16(&mut out, 0x0303);
            push_u16(&mut out, part.len() as u16);
            out.extend_from_slice(part);
        }
        out
    }

    #[test]
    fn extracts_cn_and_san_from_der() {
        let cert = test_cert(
            "router.lan",
            &["router.lan", "www.router.lan"],
            Some([10, 0, 0, 1]),
        );
        assert_eq!(
            certificate_names(&cert),
            vec!["router.lan", "www.router.lan", "10.0.0.1"]
        );
    }

    #[test]
    fn truncated_and_corrupted_der_never_panics() {
        let cert = test_cert("a.example", &["b.example"], Some([1, 2, 3, 4]));
        for len in 0..cert.len() {
            let _ = certificate_names(&cert[..len]);
        }
        // flip every byte (deterministic "fuzz")
        for i in 0..cert.len() {
            for x in [0x00, 0xff, 0x80, 0x1f, 0x84] {
                let mut c = cert.clone();
                c[i] = x;
                let _ = certificate_names(&c);
            }
        }
        // overlong / indefinite / huge lengths
        assert!(der_tlv(&[0x30, 0x80]).is_none());
        assert!(der_tlv(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_none());
        assert!(der_tlv(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(der_tlv(&[0x1f, 0x01, 0x00]).is_none());
    }

    #[test]
    fn parses_tls12_server_flight() {
        let cert = test_cert("router.lan", &["router.lan", "alt.lan"], None);
        let flight = server_flight(&cert, 0x0303);
        let (info, done) = parse_server_flight(&flight);
        assert!(done);
        assert_eq!(info.version, Some(0x0303));
        assert_eq!(info.names, vec!["router.lan", "alt.lan"]);

        // every truncation is "need more" or a partial result, never a panic
        for len in 0..flight.len() {
            let _ = parse_server_flight(&flight[..len]);
        }
        let (partial, done) = parse_server_flight(&flight[..flight.len() - 10]);
        assert!(!done);
        assert!(partial.names.is_empty());
        for i in 0..flight.len() {
            let mut f = flight.clone();
            f[i] ^= 0xff;
            let _ = parse_server_flight(&f);
        }
    }

    #[test]
    fn parses_tls13_server_hello_and_alerts() {
        // ServerHello with supported_versions = 0x0304, then CCS
        let mut sh = Vec::new();
        push_u16(&mut sh, 0x0303);
        sh.extend_from_slice(&[1u8; 32]);
        sh.push(0);
        push_u16(&mut sh, 0x1301);
        sh.push(0);
        push_u16(&mut sh, 6);
        sh.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut hs = vec![HS_SERVER_HELLO];
        push_u24(&mut hs, sh.len());
        hs.extend_from_slice(&sh);
        let mut flight = vec![TLS_HANDSHAKE, 3, 3];
        push_u16(&mut flight, hs.len() as u16);
        flight.extend_from_slice(&hs);
        let (info, done) = parse_server_flight(&flight);
        assert!(done);
        assert_eq!(info.version, Some(0x0304));

        let alert = [TLS_ALERT, 3, 3, 0, 2, 2, 70];
        let (info, done) = parse_server_flight(&alert);
        assert!(done);
        assert_eq!(info.alert, Some(70));
        assert_eq!(info.version, None);

        // plain text is "done, nothing found"
        let (info, done) = parse_server_flight(b"SSH-2.0-OpenSSH_9.6\r\n");
        assert!(done);
        assert_eq!(info, TlsInfo::default());
    }

    #[test]
    fn client_hello_is_well_formed() {
        for tls13 in [false, true] {
            let hello = build_client_hello(tls13);
            assert_eq!(hello[0], TLS_HANDSHAKE);
            let rec_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
            assert_eq!(rec_len, hello.len() - 5);
            assert_eq!(hello[5], 1);
            let hs_len = u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize;
            assert_eq!(hs_len, hello.len() - 9);
            // extensions length matches the tail
            let body = &hello[9..];
            let sid = body[34] as usize;
            let mut i = 35 + sid;
            let suites = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
            i += 2 + suites;
            let comp = body[i] as usize;
            i += 1 + comp;
            let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
            assert_eq!(ext_len, body.len() - i - 2);
            let has_sv = body.windows(2).any(|w| w == [0x00, 0x2b]);
            assert_eq!(has_sv, tls13);
        }
    }

    #[test]
    fn sanitizes_banners() {
        assert_eq!(
            sanitize_banner(b"SSH-2.0-OpenSSH_9.6\r\n").as_deref(),
            Some("SSH-2.0-OpenSSH_9.6")
        );
        assert_eq!(
            sanitize_banner(b"\x1b[31mred\x07\x00  text\t\x9b").as_deref(),
            Some("[31mred text")
        );
        assert_eq!(sanitize_banner(b"\x00\x01\x02\r\n"), None);
        assert_eq!(
            sanitize_banner("a\u{202e}b".as_bytes()).as_deref(),
            Some("ab")
        );
        let long = vec![b'x'; 10_000];
        assert_eq!(
            sanitize_banner(&long).map(|s| s.chars().count()),
            Some(DISPLAY_MAX_CHARS)
        );
    }

    #[test]
    fn mysql_greeting_and_http_head() {
        let mut greeting = vec![0x4a, 0, 0, 0, 10];
        greeting.extend_from_slice(b"8.0.36-0ubuntu0.22.04.1\0");
        greeting.extend_from_slice(&[1, 2, 3, 4, 0xff, 0x00]);
        assert_eq!(
            banner_from_bytes(&greeting).as_deref(),
            Some("MySQL 8.0.36-0ubuntu0.22.04.1")
        );
        assert_eq!(mysql_version(&greeting[..7]), None);

        let head = parse_http_head(
            b"HTTP/1.1 301 Moved\r\nDate: x\r\nSERVER: nginx/1.24.0\r\n\r\nServer: body",
        )
        .unwrap();
        assert_eq!(head.status, "HTTP/1.1 301 Moved");
        assert_eq!(head.server.as_deref(), Some("nginx/1.24.0"));
        assert!(parse_http_head(b"SSH-2.0-x").is_none());
    }

    #[test]
    fn summary_is_compact() {
        let svc = PortService {
            port: 22,
            service: Some("ssh".into()),
            banner: Some("SSH-2.0-OpenSSH_9.6".into()),
            ..Default::default()
        };
        assert_eq!(svc.summary(), "OpenSSH_9.6");
        let svc = PortService {
            port: 443,
            service: Some("https".into()),
            banner: Some("TLSv1.2".into()),
            tls_names: vec!["router.lan".into(), "alt".into()],
            http_server: None,
        };
        assert_eq!(svc.summary(), "TLSv1.2 CN=router.lan +1");
        assert_eq!(service_name(22).as_deref(), Some("ssh"));
        assert_eq!(service_name(443).as_deref(), Some("https"));
    }

    async fn serve_once<F, Fut>(f: F) -> u16
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            // serve a few connections (probes may connect more than once)
            let mut f = Some(f);
            while let Ok((sock, _)) = listener.accept().await {
                match f.take() {
                    Some(f) => f(sock).await,
                    None => drop(sock),
                }
            }
        });
        port
    }

    const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const T: Duration = Duration::from_millis(500);

    #[tokio::test]
    async fn detects_passive_banner() {
        let port = serve_once(|mut s| async move {
            let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let svc = detect_service(LOCAL, None, port, T).await;
        assert_eq!(svc.banner.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
        assert_eq!(svc.summary(), "OpenSSH_9.6");
    }

    #[tokio::test]
    async fn detects_http_after_silent_passive_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = s.read(&mut buf).await
                        && buf[..n].starts_with(b"HEAD / HTTP/1.0\r\nHost: 127.0.0.1\r\n")
                    {
                        let _ = s
                            .write_all(b"HTTP/1.0 200 OK\r\nServer: test-httpd/1.0\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        let svc = detect_service(LOCAL, None, port, T).await;
        assert_eq!(svc.banner.as_deref(), Some("HTTP/1.0 200 OK"));
        assert_eq!(svc.http_server.as_deref(), Some("test-httpd/1.0"));
        assert_eq!(svc.summary(), "test-httpd/1.0");
    }

    #[tokio::test]
    async fn detects_tls_certificate_names() {
        let cert = test_cert("router.lan", &["router.lan", "r.lan"], None);
        let flight = server_flight(&cert, 0x0303);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let flight = flight.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    // passive read sees nothing; HTTP gets an alert; hello gets the flight
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        if buf[0] == TLS_HANDSHAKE {
                            let _ = s.write_all(&flight).await;
                        } else {
                            let _ = s.write_all(&[TLS_ALERT, 3, 3, 0, 2, 2, 10]).await;
                        }
                    }
                });
            }
        });
        let svc = detect_service(LOCAL, None, port, T).await;
        assert_eq!(svc.banner.as_deref(), Some("TLSv1.2"));
        assert_eq!(svc.tls_names, vec!["router.lan", "r.lan"]);
        assert_eq!(svc.summary(), "TLSv1.2 CN=router.lan +1");
    }

    #[tokio::test]
    async fn silent_port_keeps_only_iana_name() {
        let port = serve_once(|_s| async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
        })
        .await;
        let svcs = detect_services(LOCAL, None, &[port], Duration::from_millis(200)).await;
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].banner, None);
        assert!(svcs[0].tls_names.is_empty());
    }
}
