//! TLS ClientHello Server Name Indication extraction.
//!
//! Only the bytes present in one TCP segment are examined (no reassembly);
//! the SNI extension usually fits in the first segment. Every read is
//! bounds-checked and the extension walk is capped.

/// Extensions examined before giving up.
const MAX_EXTENSIONS: usize = 64;

struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.buf.get(self.at..end)?;
        self.at = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.at)
    }
}

/// Returns the SNI host name of a TLS ClientHello at the start of `payload`
/// (`0x16 0x03 xx` handshake record, handshake type 1), if present and valid.
pub fn client_hello_sni(payload: &[u8]) -> Option<String> {
    let mut rec = Cursor::new(payload);
    if rec.u8()? != 0x16 || rec.u8()? != 0x03 || rec.u8()? > 0x04 {
        return None;
    }
    let rec_len = rec.u16()?;
    // -- the record may continue in later segments: parse what is here
    let body = &payload[5..payload.len().min(5 + rec_len)];
    let mut c = Cursor::new(body);
    if c.u8()? != 1 {
        return None; // -- not a ClientHello
    }
    c.take(3)?; // -- handshake length
    c.take(2)?; // -- client_version
    c.take(32)?; // -- random
    let sid_len = usize::from(c.u8()?);
    if sid_len > 32 {
        return None;
    }
    c.take(sid_len)?;
    let suites_len = c.u16()?;
    c.take(suites_len)?;
    let comp_len = usize::from(c.u8()?);
    c.take(comp_len)?;
    let ext_total = c.u16()?;
    let ext_block = c.take(ext_total.min(c.remaining()))?;
    let mut ext = Cursor::new(ext_block);
    for _ in 0..MAX_EXTENSIONS {
        let ext_type = ext.u16()?;
        let ext_len = ext.u16()?;
        let data = ext.take(ext_len)?;
        if ext_type != 0 {
            continue;
        }
        // -- server_name extension: ServerNameList
        let mut list = Cursor::new(data);
        let list_len = list.u16()?;
        let entries = list.take(list_len.min(list.remaining()))?;
        let mut e = Cursor::new(entries);
        while e.remaining() >= 3 {
            let name_type = e.u8()?;
            let len = e.u16()?;
            let name = e.take(len)?;
            if name_type == 0 {
                return valid_hostname(name);
            }
        }
        return None;
    }
    None
}

/// Accepts only plausible DNS host names (LDH plus '_' and '.').
fn valid_hostname(name: &[u8]) -> Option<String> {
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    if !name
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return None;
    }
    let name = std::str::from_utf8(name).ok()?;
    Some(name.trim_end_matches('.').to_ascii_lowercase())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A TLS 1.2-framed ClientHello with an SNI extension preceded by
    /// another extension.
    pub fn client_hello(sni: &str) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        let entry_len = 3 + sni.len();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());

        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]); // extended_master_secret
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[7; 32]);
        hello.push(32);
        hello.extend_from_slice(&[9; 32]);
        hello.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02]);
        hello.extend_from_slice(&[1, 0]);
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);

        let mut hs = vec![1];
        hs.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&hello);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_sni() {
        assert_eq!(
            client_hello_sni(&client_hello("Example.COM")).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn rejects_other_records_and_bad_names() {
        let mut not_hello = client_hello("example.com");
        not_hello[5] = 2; // -- ServerHello
        assert!(client_hello_sni(&not_hello).is_none());
        let mut app_data = client_hello("example.com");
        app_data[0] = 0x17;
        assert!(client_hello_sni(&app_data).is_none());
        assert!(client_hello_sni(&client_hello("bad name\x1b")).is_none());
        assert!(client_hello_sni(b"GET / HTTP/1.1\r\n").is_none());
    }

    #[test]
    fn truncated_and_corrupt_hellos_never_panic() {
        let hello = client_hello("www.example.org");
        for len in 0..hello.len() {
            assert!(client_hello_sni(&hello[..len]).is_none(), "len {len}");
        }
        // -- corrupt every length byte position with extreme values
        for i in 0..hello.len() {
            for v in [0x00, 0xff] {
                let mut h = hello.clone();
                h[i] = v;
                let _ = client_hello_sni(&h);
            }
        }
    }
}
