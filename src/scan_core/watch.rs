//! Watch mode: a persistent host table updated by repeated discovery scans.
//!
//! Pure state logic for `netscanner watch` — no I/O, no clock. The CLI runs
//! a scan, then feeds the result to [`Watcher::apply_scan`] together with
//! the current time and prints the returned [`WatchEvent`]s.
//!
//! Rules:
//! - `joined`: an IP that is not in the table, or that had `left`, is seen.
//!   `first_seen` is kept across a leave/rejoin (and across restarts when
//!   the table is persisted with [`Watcher::to_state`]).
//! - `left`: a present host was not seen for `missing` consecutive scans
//!   (default [`DEFAULT_MISSING`]). Each scan that sees it resets the count.
//! - `changed`: the MAC or hostname of a known host changed. An empty value
//!   in a scan (MAC not resolved, reverse DNS failed) is not a change; it
//!   only fills a field that was empty before, silently.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::HostEntry;

/// Version of the persisted state file format ([`WatchState`]).
pub const STATE_VERSION: u32 = 1;

/// Default number of consecutive missed scans before a host `left`.
pub const DEFAULT_MISSING: u32 = 2;

/// One host in the watch table (also the persisted form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedHost {
    pub ip: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub vendor: String,
    /// RFC 3339 time of the first scan that saw this IP.
    pub first_seen: String,
    /// RFC 3339 time of the last scan that saw this IP.
    pub last_seen: String,
    /// Currently considered up (false after `left`).
    #[serde(default = "default_present")]
    pub present: bool,
    /// Consecutive scans that did not see the host.
    #[serde(default)]
    pub missed: u32,
}

fn default_present() -> bool {
    true
}

/// Persisted host table (`--state FILE`):
/// `{"version":1,"hosts":[{"ip":..,"mac":..,"hostname":..,"vendor":..,
/// "first_seen":..,"last_seen":..,"present":true,"missed":0}]}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchState {
    pub version: u32,
    pub hosts: Vec<WatchedHost>,
}

/// Which field of a host changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangedField {
    Mac,
    Hostname,
}

impl ChangedField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mac => "mac",
            Self::Hostname => "hostname",
        }
    }
}

/// A change in the host table, as printed by `netscanner watch`
/// (NDJSON: one object per line, tagged with `type`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WatchEvent {
    /// A new (or returning) host.
    Joined {
        time: String,
        ip: String,
        mac: String,
        hostname: String,
        vendor: String,
        first_seen: String,
    },
    /// A host missed `missing` consecutive scans.
    Left {
        time: String,
        ip: String,
        mac: String,
        hostname: String,
        vendor: String,
        first_seen: String,
        last_seen: String,
    },
    /// The MAC or hostname of a known host changed.
    Changed {
        time: String,
        ip: String,
        field: ChangedField,
        old: String,
        new: String,
    },
}

/// The watch host table.
#[derive(Debug, Clone)]
pub struct Watcher {
    hosts: BTreeMap<String, WatchedHost>,
    missing: u32,
}

impl Watcher {
    /// Empty table; `missing` is clamped to at least 1.
    pub fn new(missing: u32) -> Self {
        Self {
            hosts: BTreeMap::new(),
            missing: missing.max(1),
        }
    }

    /// Table restored from a persisted state. Errors on an unknown version.
    pub fn from_state(state: WatchState, missing: u32) -> Result<Self, String> {
        if state.version != STATE_VERSION {
            return Err(format!(
                "unsupported watch state version {} (expected {STATE_VERSION})",
                state.version
            ));
        }
        let mut watcher = Self::new(missing);
        for host in state.hosts {
            watcher.hosts.insert(host.ip.clone(), host);
        }
        Ok(watcher)
    }

    /// Snapshot for persisting; hosts sorted by IP.
    pub fn to_state(&self) -> WatchState {
        WatchState {
            version: STATE_VERSION,
            hosts: self.sorted().into_iter().cloned().collect(),
        }
    }

    /// All hosts (present or not), sorted by IP.
    pub fn sorted(&self) -> Vec<&WatchedHost> {
        let mut hosts: Vec<&WatchedHost> = self.hosts.values().collect();
        hosts.sort_by(|a, b| ip_order(&a.ip, &b.ip));
        hosts
    }

    /// Hosts currently considered up.
    pub fn present_count(&self) -> usize {
        self.hosts.values().filter(|h| h.present).count()
    }

    /// Hosts in the table (present or not).
    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// Merge one complete scan result taken at `now` (RFC 3339) and return
    /// the resulting events: `joined`/`changed` in IP order, then `left` in
    /// IP order.
    pub fn apply_scan(&mut self, scan: &[HostEntry], now: &str) -> Vec<WatchEvent> {
        let mut scan: Vec<&HostEntry> = scan.iter().collect();
        scan.sort_by(|a, b| ip_order(&a.ip, &b.ip));

        let mut events = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for entry in scan {
            if !seen.insert(entry.ip.as_str()) {
                continue;
            }
            let Some(host) = self.hosts.get_mut(&entry.ip) else {
                let host = WatchedHost {
                    ip: entry.ip.clone(),
                    mac: entry.mac.clone(),
                    hostname: entry.hostname.clone(),
                    vendor: entry.vendor.clone(),
                    first_seen: now.to_string(),
                    last_seen: now.to_string(),
                    present: true,
                    missed: 0,
                };
                events.push(joined(&host, now));
                self.hosts.insert(entry.ip.clone(), host);
                continue;
            };

            let rejoined = !host.present;
            let mut changes = Vec::new();
            if !entry.mac.is_empty() && !entry.mac.eq_ignore_ascii_case(&host.mac) {
                if !host.mac.is_empty() {
                    changes.push((ChangedField::Mac, host.mac.clone(), entry.mac.clone()));
                }
                host.mac = entry.mac.clone();
                // the vendor belongs to the MAC
                host.vendor = entry.vendor.clone();
            } else if host.vendor.is_empty() && !entry.vendor.is_empty() {
                host.vendor = entry.vendor.clone();
            }
            if !entry.hostname.is_empty() && entry.hostname != host.hostname {
                if !host.hostname.is_empty() {
                    changes.push((
                        ChangedField::Hostname,
                        host.hostname.clone(),
                        entry.hostname.clone(),
                    ));
                }
                host.hostname = entry.hostname.clone();
            }
            host.last_seen = now.to_string();
            host.present = true;
            host.missed = 0;

            if rejoined {
                events.push(joined(host, now));
            }
            events.extend(
                changes
                    .into_iter()
                    .map(|(field, old, new)| WatchEvent::Changed {
                        time: now.to_string(),
                        ip: host.ip.clone(),
                        field,
                        old,
                        new,
                    }),
            );
        }

        let mut unseen: Vec<&mut WatchedHost> = self
            .hosts
            .values_mut()
            .filter(|h| !seen.contains(h.ip.as_str()))
            .collect();
        unseen.sort_by(|a, b| ip_order(&a.ip, &b.ip));
        for host in unseen {
            host.missed = host.missed.saturating_add(1);
            if host.present && host.missed >= self.missing {
                host.present = false;
                events.push(WatchEvent::Left {
                    time: now.to_string(),
                    ip: host.ip.clone(),
                    mac: host.mac.clone(),
                    hostname: host.hostname.clone(),
                    vendor: host.vendor.clone(),
                    first_seen: host.first_seen.clone(),
                    last_seen: host.last_seen.clone(),
                });
            }
        }
        events
    }
}

fn joined(host: &WatchedHost, now: &str) -> WatchEvent {
    WatchEvent::Joined {
        time: now.to_string(),
        ip: host.ip.clone(),
        mac: host.mac.clone(),
        hostname: host.hostname.clone(),
        vendor: host.vendor.clone(),
        first_seen: host.first_seen.clone(),
    }
}

/// Numeric IP order (IPv4 before IPv6); unparsable strings sort last, by text.
fn ip_order(a: &str, b: &str) -> std::cmp::Ordering {
    let key = |s: &str| (s.parse::<IpAddr>().map_err(|_| ()), s.to_string());
    match (key(a), key(b)) {
        ((Ok(x), _), (Ok(y), _)) => x.cmp(&y),
        ((Ok(_), _), (Err(_), _)) => std::cmp::Ordering::Less,
        ((Err(_), _), (Ok(_), _)) => std::cmp::Ordering::Greater,
        ((Err(_), x), (Err(_), y)) => x.cmp(&y),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(ip: &str, mac: &str, hostname: &str) -> HostEntry {
        HostEntry {
            ip: ip.to_string(),
            mac: mac.to_string(),
            hostname: hostname.to_string(),
            vendor: String::new(),
        }
    }

    fn kinds(events: &[WatchEvent]) -> Vec<(String, String)> {
        events
            .iter()
            .map(|e| match e {
                WatchEvent::Joined { ip, .. } => ("joined".into(), ip.clone()),
                WatchEvent::Left { ip, .. } => ("left".into(), ip.clone()),
                WatchEvent::Changed { ip, field, .. } => {
                    (format!("changed:{}", field.as_str()), ip.clone())
                }
            })
            .collect()
    }

    fn pair(kind: &str, ip: &str) -> (String, String) {
        (kind.to_string(), ip.to_string())
    }

    #[test]
    fn first_scan_joins_everything_in_ip_order() {
        let mut w = Watcher::new(2);
        let events = w.apply_scan(
            &[
                host("10.0.0.10", "aa", ""),
                host("10.0.0.2", "bb", ""),
                host("10.0.0.2", "bb", ""), // duplicate is ignored
            ],
            "t1",
        );
        assert_eq!(
            kinds(&events),
            vec![pair("joined", "10.0.0.2"), pair("joined", "10.0.0.10")]
        );
        assert_eq!(w.present_count(), 2);
        // nothing new on an identical rescan
        let events = w.apply_scan(
            &[host("10.0.0.2", "bb", ""), host("10.0.0.10", "aa", "")],
            "t2",
        );
        assert!(events.is_empty());
        let s = w.to_state();
        assert_eq!(s.hosts[0].first_seen, "t1");
        assert_eq!(s.hosts[0].last_seen, "t2");
    }

    #[test]
    fn left_after_missing_threshold() {
        let mut w = Watcher::new(2);
        w.apply_scan(
            &[host("10.0.0.1", "aa", ""), host("10.0.0.2", "bb", "")],
            "t1",
        );
        // one miss: not yet gone
        assert!(w.apply_scan(&[host("10.0.0.1", "aa", "")], "t2").is_empty());
        assert_eq!(w.present_count(), 2);
        // second consecutive miss: left
        let events = w.apply_scan(&[host("10.0.0.1", "aa", "")], "t3");
        assert_eq!(kinds(&events), vec![pair("left", "10.0.0.2")]);
        match &events[0] {
            WatchEvent::Left {
                last_seen,
                first_seen,
                mac,
                ..
            } => {
                assert_eq!(last_seen, "t1");
                assert_eq!(first_seen, "t1");
                assert_eq!(mac, "bb");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(w.present_count(), 1);
        assert_eq!(w.len(), 2);
        // further misses do not repeat the event
        assert!(w.apply_scan(&[host("10.0.0.1", "aa", "")], "t4").is_empty());
    }

    #[test]
    fn a_sighting_resets_the_miss_count() {
        let mut w = Watcher::new(2);
        w.apply_scan(&[host("10.0.0.1", "aa", "")], "t1");
        assert!(w.apply_scan(&[], "t2").is_empty());
        assert!(w.apply_scan(&[host("10.0.0.1", "aa", "")], "t3").is_empty());
        assert!(w.apply_scan(&[], "t4").is_empty());
        assert_eq!(
            kinds(&w.apply_scan(&[], "t5")),
            vec![pair("left", "10.0.0.1")]
        );
    }

    #[test]
    fn missing_threshold_of_one_and_zero_clamp() {
        for missing in [0, 1] {
            let mut w = Watcher::new(missing);
            w.apply_scan(&[host("10.0.0.1", "aa", "")], "t1");
            assert_eq!(
                kinds(&w.apply_scan(&[], "t2")),
                vec![pair("left", "10.0.0.1")]
            );
        }
    }

    #[test]
    fn rejoin_keeps_first_seen() {
        let mut w = Watcher::new(1);
        w.apply_scan(&[host("10.0.0.1", "aa", "")], "t1");
        w.apply_scan(&[], "t2");
        let events = w.apply_scan(&[host("10.0.0.1", "aa", "")], "t3");
        assert_eq!(kinds(&events), vec![pair("joined", "10.0.0.1")]);
        match &events[0] {
            WatchEvent::Joined {
                first_seen, time, ..
            } => {
                assert_eq!(first_seen, "t1");
                assert_eq!(time, "t3");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn mac_and_hostname_changes() {
        let mut w = Watcher::new(2);
        w.apply_scan(&[host("10.0.0.1", "aa:aa", "one")], "t1");
        let mut changed = host("10.0.0.1", "bb:bb", "uno");
        changed.vendor = "Acme".into();
        let events = w.apply_scan(&[changed], "t2");
        assert_eq!(
            events,
            vec![
                WatchEvent::Changed {
                    time: "t2".into(),
                    ip: "10.0.0.1".into(),
                    field: ChangedField::Mac,
                    old: "aa:aa".into(),
                    new: "bb:bb".into(),
                },
                WatchEvent::Changed {
                    time: "t2".into(),
                    ip: "10.0.0.1".into(),
                    field: ChangedField::Hostname,
                    old: "one".into(),
                    new: "uno".into(),
                },
            ]
        );
        assert_eq!(w.to_state().hosts[0].vendor, "Acme");
        // MAC case differences are not a change
        assert!(
            w.apply_scan(&[host("10.0.0.1", "BB:BB", "uno")], "t3")
                .is_empty()
        );
    }

    #[test]
    fn empty_fields_fill_silently_and_never_clear() {
        let mut w = Watcher::new(2);
        w.apply_scan(&[host("10.0.0.1", "", "")], "t1");
        // first MAC/hostname resolution is not a change
        assert!(
            w.apply_scan(&[host("10.0.0.1", "aa", "box")], "t2")
                .is_empty()
        );
        // a scan that failed to resolve them does not clear them
        assert!(w.apply_scan(&[host("10.0.0.1", "", "")], "t3").is_empty());
        let s = w.to_state();
        assert_eq!(s.hosts[0].mac, "aa");
        assert_eq!(s.hosts[0].hostname, "box");
    }

    #[test]
    fn state_round_trip() {
        let mut w = Watcher::new(1);
        w.apply_scan(
            &[
                host("10.0.0.2", "aa", "a"),
                host("fd00::1", "bb", ""),
                host("10.0.0.1", "cc", ""),
            ],
            "t1",
        );
        w.apply_scan(
            &[host("10.0.0.1", "cc", ""), host("fd00::1", "bb", "")],
            "t2",
        );
        let state = w.to_state();
        let ips: Vec<&str> = state.hosts.iter().map(|h| h.ip.as_str()).collect();
        assert_eq!(ips, vec!["10.0.0.1", "10.0.0.2", "fd00::1"]);
        assert!(!state.hosts[1].present);

        let json = serde_json::to_string(&state).unwrap();
        let back: WatchState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, state);

        let mut restored = Watcher::from_state(back, 1).unwrap();
        assert_eq!(restored.to_state(), state);
        // a host that was present in the saved table is not re-announced
        let events = restored.apply_scan(
            &[
                host("10.0.0.1", "cc", ""),
                host("10.0.0.2", "aa", "a"),
                host("fd00::1", "bb", ""),
            ],
            "t3",
        );
        // only the host that had left joins again, with its original first_seen
        assert_eq!(kinds(&events), vec![pair("joined", "10.0.0.2")]);
        assert_eq!(restored.to_state().hosts[0].first_seen, "t1");
    }

    #[test]
    fn state_defaults_and_version_check() {
        let minimal =
            r#"{"version":1,"hosts":[{"ip":"10.0.0.1","first_seen":"a","last_seen":"b"}]}"#;
        let state: WatchState = serde_json::from_str(minimal).unwrap();
        assert!(state.hosts[0].present);
        assert_eq!(state.hosts[0].missed, 0);
        assert!(Watcher::from_state(state, 2).is_ok());

        let future = WatchState {
            version: 99,
            hosts: vec![],
        };
        assert!(Watcher::from_state(future, 2).is_err());
    }

    #[test]
    fn events_serialize_with_type_tag() {
        let event = WatchEvent::Changed {
            time: "t".into(),
            ip: "10.0.0.1".into(),
            field: ChangedField::Mac,
            old: "a".into(),
            new: "b".into(),
        };
        let v = serde_json::to_value(&event).unwrap();
        assert_eq!(v["type"], "changed");
        assert_eq!(v["field"], "mac");
        let mut w = Watcher::new(1);
        let joined = w.apply_scan(&[host("10.0.0.1", "aa", "")], "t");
        let v = serde_json::to_value(&joined[0]).unwrap();
        assert_eq!(v["type"], "joined");
        assert_eq!(v["first_seen"], "t");
    }
}
