//! MAC vendor (OUI) lookup from the embedded IEEE registry in `assets/oui.csv`.
//!
//! Parsed in memory once per process. The registry assigns 24-bit (MA-L),
//! 28-bit (MA-M) and 36-bit (MA-S) prefixes; a lookup prefers the longest.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Prefix lengths in bits, longest first.
const PREFIX_BITS: [u32; 3] = [36, 28, 24];

/// Vendor database: (prefix length in bits, prefix value) -> company name.
#[derive(Debug, Default)]
pub struct OuiDb {
    prefixes: HashMap<(u32, u64), String>,
}

impl OuiDb {
    /// Parse a registry CSV with the columns `oui`, `companyName` and
    /// `assignmentBlockSize` (other columns are ignored). Malformed rows are
    /// skipped.
    pub fn from_csv(csv_text: &str) -> Result<Self, csv::Error> {
        let mut reader = csv::Reader::from_reader(csv_text.as_bytes());
        let headers = reader.headers()?.clone();
        let column = |name: &str| headers.iter().position(|h| h == name);
        let (Some(oui_col), Some(name_col)) = (column("oui"), column("companyName")) else {
            return Ok(Self::default());
        };
        let block_col = column("assignmentBlockSize");

        let mut prefixes = HashMap::new();
        for record in reader.records() {
            let record = record?;
            let (Some(oui), Some(name)) = (record.get(oui_col), record.get(name_col)) else {
                continue;
            };
            let block = block_col.and_then(|c| record.get(c)).unwrap_or("");
            if let Some(key) = parse_prefix(oui, block) {
                prefixes
                    .entry(key)
                    .or_insert_with(|| name.trim().to_string());
            }
        }
        Ok(Self { prefixes })
    }

    /// Vendor of `mac` ("aa:bb:cc:dd:ee:ff" or with '-' separators).
    pub fn lookup(&self, mac: &str) -> Option<&str> {
        let mac = parse_mac(mac)?;
        PREFIX_BITS.iter().find_map(|&bits| {
            self.prefixes
                .get(&(bits, mac >> (48 - bits)))
                .map(String::as_str)
        })
    }

    pub fn len(&self) -> usize {
        self.prefixes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }
}

/// `(bits, value)` key of a registry prefix such as "00:1B:C5" (MA-L) or
/// "00:1B:C5:00:10" (MA-S, padded to whole bytes in the CSV).
fn parse_prefix(oui: &str, block: &str) -> Option<(u32, u64)> {
    let oui = oui.trim();
    if !oui
        .chars()
        .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '-')
    {
        return None;
    }
    let hex: String = oui.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.is_empty() || hex.len() > 12 {
        return None;
    }
    let hex_bits = hex.len() as u32 * 4;
    let bits = match block {
        "MA-L" => 24,
        "MA-M" => 28,
        "MA-S" => 36,
        _ => hex_bits,
    };
    if !PREFIX_BITS.contains(&bits) || bits > hex_bits {
        return None;
    }
    let value = u64::from_str_radix(&hex, 16).ok()?;
    Some((bits, value >> (hex_bits - bits)))
}

/// 48-bit value of a MAC address string.
fn parse_mac(mac: &str) -> Option<u64> {
    let mut value = 0u64;
    let mut octets = 0;
    for part in mac.split([':', '-']) {
        value = (value << 8) | u64::from(u8::from_str_radix(part, 16).ok()?);
        octets += 1;
    }
    (octets == 6).then_some(value)
}

/// The embedded vendor database, parsed on first use. `None` if the embedded
/// CSV cannot be parsed (vendor columns then stay empty).
pub fn database() -> Option<&'static OuiDb> {
    static DB: OnceLock<Option<OuiDb>> = OnceLock::new();
    DB.get_or_init(|| {
        OuiDb::from_csv(include_str!("../../assets/oui.csv"))
            .ok()
            .filter(|db| !db.is_empty())
    })
    .as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
oui,isPrivate,companyName,companyAddress,countryCode,assignmentBlockSize,dateCreated,dateUpdated
00:1B:C5,0,IEEE Registration Authority,,,MA-L,2026-07-05,2026-07-05
00:1B:C5:00:10,0,\"OpenRB.com, Direct SIA\",,,MA-S,2026-07-05,2026-07-05
70:B3:D5:A0,0,Some MA-M Vendor,,,MA-M,2026-07-05,2026-07-05
70:70:FC,0,ASUSTek,,,MA-L,2026-07-05,2026-07-05
";

    #[test]
    fn longest_prefix_wins() {
        let db = OuiDb::from_csv(FIXTURE).unwrap();
        assert_eq!(
            db.lookup("00:1b:c5:00:10:42"),
            Some("OpenRB.com, Direct SIA")
        );
        assert_eq!(
            db.lookup("00:1b:c5:00:20:42"),
            Some("IEEE Registration Authority")
        );
        assert_eq!(db.lookup("70:b3:d5:a0:12:34"), Some("Some MA-M Vendor"));
        assert_eq!(db.lookup("70-70-fc-07-85-c2"), Some("ASUSTek"));
        assert_eq!(db.lookup("11:22:33:44:55:66"), None);
        assert_eq!(db.lookup("not a mac"), None);
    }

    #[test]
    fn embedded_database_loads() {
        let db = database().expect("embedded OUI database");
        assert!(db.len() > 10_000);
    }
}
