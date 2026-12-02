//! Plaintext HTTP/1.x request line and `Host` header extraction.

use super::sanitize;

/// Bytes of a segment examined for the request line and headers.
const MAX_SCAN: usize = 2048;
const MAX_TARGET_CHARS: usize = 96;
const MAX_HOST_CHARS: usize = 96;

const METHODS: [&str; 9] = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: &'static str,
    pub target: String,
    pub host: Option<String>,
}

/// Parses `METHOD target HTTP/1.x` at the start of `payload` and the `Host`
/// header if it is within the first [`MAX_SCAN`] bytes.
pub fn parse_request(payload: &[u8]) -> Option<Request> {
    let window = &payload[..payload.len().min(MAX_SCAN)];
    let method = METHODS
        .iter()
        .copied()
        .find(|m| window.starts_with(m.as_bytes()) && window.get(m.len()) == Some(&b' '))?;
    let line_end = window
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(window.len());
    let line = std::str::from_utf8(&window[..line_end]).ok()?;
    let rest = line.get(method.len() + 1..)?;
    let (target, version) = rest.rsplit_once(' ')?;
    if !version.starts_with("HTTP/1.") || target.is_empty() {
        return None;
    }
    let host = window
        .get(line_end + 2..)
        .unwrap_or(&[])
        .split(|&b| b == b'\n')
        .take_while(|l| !l.is_empty() && *l != b"\r")
        .find_map(|l| {
            let l = std::str::from_utf8(l).ok()?.trim_end_matches('\r');
            let (name, value) = l.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("host")
                .then(|| sanitize(value.trim(), MAX_HOST_CHARS))
        })
        .filter(|h| !h.is_empty());
    Some(Request {
        method,
        target: sanitize(target, MAX_TARGET_CHARS),
        host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_line_and_host() {
        let r =
            parse_request(b"GET /a?b=c HTTP/1.1\r\nUser-Agent: x\r\nhost: Example.com\r\n\r\nbody")
                .unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.target, "/a?b=c");
        assert_eq!(r.host.as_deref(), Some("Example.com"));
        let r = parse_request(b"POST /x HTTP/1.0\r\n\r\n").unwrap();
        assert_eq!(r.host, None);
    }

    #[test]
    fn rejects_non_http() {
        assert!(parse_request(b"GETX / HTTP/1.1\r\n").is_none());
        assert!(parse_request(b"GET / SPDY/3\r\n").is_none());
        assert!(parse_request(b"HTTP/1.1 200 OK\r\n").is_none());
        assert!(parse_request(&[0x16, 0x03, 0x01]).is_none());
        assert!(parse_request(b"GET \xff\xfe HTTP/1.1\r\n").is_none());
    }

    #[test]
    fn truncated_requests_never_panic() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for len in 0..=req.len() {
            let _ = parse_request(&req[..len]);
        }
        // -- body bytes after a long line do not matter
        let mut big = b"GET /".to_vec();
        big.extend(std::iter::repeat_n(b'a', 10_000));
        assert!(parse_request(&big).is_none());
    }
}
