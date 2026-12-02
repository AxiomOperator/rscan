//! Bounded host → names table, filled from observed DNS answers, TLS SNI and
//! HTTP Host headers (passive: no lookups are made).

use std::collections::HashMap;
use std::net::IpAddr;

use chrono::{DateTime, Local};

/// Hosts remembered; the least recently updated one is evicted when full.
pub const MAX_HOSTS: usize = 4096;
/// Distinct names kept per host (most recent first).
pub const MAX_NAMES_PER_HOST: usize = 4;

#[derive(Clone, Debug)]
pub struct NameEntry {
    /// Most recent first.
    pub names: Vec<String>,
    pub last_seen: DateTime<Local>,
    seq: u64,
}

#[derive(Clone, Debug)]
pub struct NameTable {
    map: HashMap<IpAddr, NameEntry>,
    seq: u64,
    max_hosts: usize,
}

impl Default for NameTable {
    fn default() -> Self {
        Self::new(MAX_HOSTS)
    }
}

impl NameTable {
    pub fn new(max_hosts: usize) -> Self {
        Self {
            map: HashMap::new(),
            seq: 0,
            max_hosts: max_hosts.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Records `name` for `ip`. Returns whether the host's primary (most
    /// recent) name changed.
    pub fn insert(&mut self, ip: IpAddr, name: &str) -> bool {
        if name.is_empty() {
            return false;
        }
        self.seq += 1;
        if !self.map.contains_key(&ip) && self.map.len() >= self.max_hosts {
            let oldest = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(ip, _)| *ip);
            if let Some(oldest) = oldest {
                self.map.remove(&oldest);
            }
        }
        let entry = self.map.entry(ip).or_insert_with(|| NameEntry {
            names: Vec::new(),
            last_seen: Local::now(),
            seq: 0,
        });
        entry.seq = self.seq;
        entry.last_seen = Local::now();
        let changed = entry.names.first().map(String::as_str) != Some(name);
        entry.names.retain(|n| n != name);
        entry.names.insert(0, name.to_string());
        entry.names.truncate(MAX_NAMES_PER_HOST);
        changed
    }

    /// The most recently learned name of `ip`.
    pub fn get(&self, ip: &IpAddr) -> Option<&str> {
        self.map
            .get(ip)
            .and_then(|e| e.names.first())
            .map(String::as_str)
    }

    /// All hosts, most recently updated first.
    pub fn rows(&self) -> Vec<(IpAddr, &NameEntry)> {
        let mut rows: Vec<(IpAddr, &NameEntry)> = self.map.iter().map(|(ip, e)| (*ip, e)).collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.1.seq));
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_recent_names_and_evicts_oldest_host() {
        let mut t = NameTable::new(2);
        let a = IpAddr::from([1, 1, 1, 1]);
        let b = IpAddr::from([2, 2, 2, 2]);
        let c = IpAddr::from([3, 3, 3, 3]);
        assert!(t.insert(a, "one.one.one.one"));
        assert!(!t.insert(a, "one.one.one.one"));
        assert!(t.insert(a, "cloudflare-dns.com"));
        assert_eq!(t.get(&a), Some("cloudflare-dns.com"));
        for i in 0..10 {
            t.insert(a, &format!("n{i}"));
        }
        assert_eq!(t.rows()[0].1.names.len(), MAX_NAMES_PER_HOST);
        t.insert(b, "b");
        t.insert(c, "c"); // -- evicts a (least recently updated)
        assert_eq!(t.len(), 2);
        assert_eq!(t.get(&a), None);
        assert_eq!(t.rows()[0].0, c);
        assert!(!t.insert(c, ""));
    }
}
