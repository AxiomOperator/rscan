//! Bounded ring of captured frames and a classic libpcap file writer
//! (magic 0xa1b2c3d4, version 2.4, microsecond timestamps, little-endian).

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::meta::LinkType;

/// Largest stored frame; longer frames are truncated (orig_len keeps the
/// real length).
pub const SNAPLEN: u32 = 65535;
/// Ring bounds: whichever is reached first evicts the oldest frames.
pub const MAX_FRAMES: usize = 10_000;
pub const MAX_BYTES: usize = 50 * 1024 * 1024;

const PCAP_MAGIC: u32 = 0xa1b2_c3d4;

/// One captured frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Capture time since the Unix epoch.
    pub ts: Duration,
    /// Captured bytes (at most [`SNAPLEN`]).
    pub data: Vec<u8>,
    /// Length of the frame on the wire.
    pub orig_len: u32,
}

impl Frame {
    pub fn new(ts: SystemTime, bytes: &[u8]) -> Self {
        let snap = bytes.len().min(SNAPLEN as usize);
        Frame {
            ts: ts.duration_since(UNIX_EPOCH).unwrap_or_default(),
            data: bytes[..snap].to_vec(),
            orig_len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        }
    }
}

/// Last captured frames of one capture session (a single link type).
#[derive(Debug)]
pub struct FrameRing {
    link: LinkType,
    frames: VecDeque<Frame>,
    bytes: usize,
    max_frames: usize,
    max_bytes: usize,
}

impl Default for FrameRing {
    fn default() -> Self {
        Self::new(LinkType::Ethernet)
    }
}

impl FrameRing {
    pub fn new(link: LinkType) -> Self {
        Self::with_limits(link, MAX_FRAMES, MAX_BYTES)
    }

    pub fn with_limits(link: LinkType, max_frames: usize, max_bytes: usize) -> Self {
        Self {
            link,
            frames: VecDeque::new(),
            bytes: 0,
            max_frames,
            max_bytes,
        }
    }

    /// Drops every frame and switches to a new link type (new capture session).
    pub fn reset(&mut self, link: LinkType) {
        self.link = link;
        self.frames.clear();
        self.bytes = 0;
    }

    pub fn link(&self) -> LinkType {
        self.link
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn push(&mut self, frame: Frame) {
        self.bytes += frame.data.len();
        self.frames.push_back(frame);
        while self.frames.len() > self.max_frames
            || (self.bytes > self.max_bytes && self.frames.len() > 1)
        {
            match self.frames.pop_front() {
                Some(old) => self.bytes -= old.data.len(),
                None => break,
            }
        }
    }

    /// Copy of the stored frames, oldest first.
    pub fn snapshot(&self) -> Vec<Frame> {
        self.frames.iter().cloned().collect()
    }
}

/// Writes a classic pcap stream: global header then one record per frame.
pub fn write_pcap<'a, W: Write>(
    mut w: W,
    link: LinkType,
    frames: impl IntoIterator<Item = &'a Frame>,
) -> io::Result<()> {
    w.write_all(&PCAP_MAGIC.to_le_bytes())?;
    w.write_all(&2u16.to_le_bytes())?; // version major
    w.write_all(&4u16.to_le_bytes())?; // version minor
    w.write_all(&0i32.to_le_bytes())?; // thiszone (UTC)
    w.write_all(&0u32.to_le_bytes())?; // sigfigs
    w.write_all(&SNAPLEN.to_le_bytes())?;
    w.write_all(&link.pcap_value().to_le_bytes())?;
    for f in frames {
        let secs = u32::try_from(f.ts.as_secs()).unwrap_or(u32::MAX);
        let incl = f.data.len().min(SNAPLEN as usize);
        w.write_all(&secs.to_le_bytes())?;
        w.write_all(&f.ts.subsec_micros().to_le_bytes())?;
        w.write_all(&(incl as u32).to_le_bytes())?;
        w.write_all(&f.orig_len.max(incl as u32).to_le_bytes())?;
        w.write_all(&f.data[..incl])?;
    }
    w.flush()
}

/// Create `<dir>/capture.<timestamp>.pcap` without replacing an existing
/// file or following a symlink; a numeric suffix keeps two saves in the same
/// second apart.
fn create_unique(dir: &Path, timestamp: &str) -> io::Result<(PathBuf, File)> {
    for attempt in 0..100 {
        let name = match attempt {
            0 => format!("capture.{timestamp}.pcap"),
            n => format!("capture.{timestamp}-{n}.pcap"),
        };
        let path = dir.join(name);
        match crate::privs::write_options(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("too many captures named capture.{timestamp}*"),
    ))
}

/// Writes `frames` to `~/.netscanner/capture.<timestamp>.pcap` as the
/// invoking user (never as root on behalf of a setuid caller).
pub fn save_capture(link: LinkType, frames: &[Frame], timestamp: &str) -> io::Result<PathBuf> {
    let home = crate::privs::user_home_dir().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "cannot determine the home directory",
        )
    })?;
    let dir = home.join(".netscanner");
    crate::privs::as_invoking_user(move || {
        std::fs::create_dir_all(&dir)?;
        let (path, file) = create_unique(&dir, timestamp)?;
        write_pcap(BufWriter::new(file), link, frames)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        Ok(path)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le32(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    /// Minimal reader: returns (linktype, snaplen, records).
    /// (ts_sec, ts_usec, orig_len, data)
    type Record = (u32, u32, u32, Vec<u8>);

    fn read_pcap(b: &[u8]) -> (u32, u32, Vec<Record>) {
        assert_eq!(&b[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(u16::from_le_bytes([b[4], b[5]]), 2);
        assert_eq!(u16::from_le_bytes([b[6], b[7]]), 4);
        assert_eq!(le32(b, 8), 0);
        assert_eq!(le32(b, 12), 0);
        let (snap, link) = (le32(b, 16), le32(b, 20));
        let mut at = 24;
        let mut records = Vec::new();
        while at < b.len() {
            let (sec, usec, incl, orig) = (
                le32(b, at),
                le32(b, at + 4),
                le32(b, at + 8),
                le32(b, at + 12),
            );
            at += 16;
            let data = b[at..at + incl as usize].to_vec();
            at += incl as usize;
            assert!(usec < 1_000_000);
            records.push((sec, usec, orig, data));
        }
        assert_eq!(at, b.len());
        (link, snap, records)
    }

    #[test]
    fn writer_round_trips_frames() {
        let t0 = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789);
        let frames = vec![
            Frame::new(t0, &[1, 2, 3]),
            Frame::new(t0 + Duration::from_micros(10), &[]),
            Frame::new(t0, &vec![0xab; 70_000]),
        ];
        let mut out = Vec::new();
        write_pcap(&mut out, LinkType::Ethernet, &frames).unwrap();
        let (link, snap, records) = read_pcap(&out);
        assert_eq!((link, snap), (1, 65535));
        assert_eq!(records.len(), 3);
        assert_eq!(records[0], (1_700_000_000, 123_456, 3, vec![1, 2, 3]));
        assert_eq!(records[1].1, 123_466);
        assert!(records[1].3.is_empty());
        // -- truncated to snaplen, original length kept
        assert_eq!(records[2].2, 70_000);
        assert_eq!(records[2].3.len(), 65_535);

        let mut raw = Vec::new();
        write_pcap(&mut raw, LinkType::RawIp, &[]).unwrap();
        assert_eq!(raw.len(), 24);
        assert_eq!(read_pcap(&raw).0, 101);
    }

    #[test]
    fn ring_is_bounded_by_frames_and_bytes() {
        let now = SystemTime::now();
        let mut ring = FrameRing::with_limits(LinkType::Ethernet, 3, 100);
        for i in 0..5u8 {
            ring.push(Frame::new(now, &[i; 10]));
        }
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.snapshot()[0].data[0], 2);
        ring.push(Frame::new(now, &[9; 95]));
        // -- byte cap: only the newest (oversized) frames survive
        assert!(ring.snapshot().iter().map(|f| f.data.len()).sum::<usize>() <= 105);
        assert_eq!(ring.snapshot().last().unwrap().data[0], 9);
        ring.reset(LinkType::RawIp);
        assert!(ring.is_empty());
        assert_eq!(ring.link(), LinkType::RawIp);
    }

    #[test]
    fn save_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("netscanner-pcap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, fa) = create_unique(&dir, "ts").unwrap();
        write_pcap(BufWriter::new(fa), LinkType::Ethernet, &[]).unwrap();
        let (b, _) = create_unique(&dir, "ts").unwrap();
        assert_ne!(a, b);
        assert!(b.to_string_lossy().ends_with("capture.ts-1.pcap"));
        assert_eq!(std::fs::read(&a).unwrap().len(), 24);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
