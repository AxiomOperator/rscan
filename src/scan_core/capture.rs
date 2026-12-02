//! Passive datalink capture of (ip -> mac) observations.
//!
//! [`FrameListener`] reads every frame of an interface on a blocking thread
//! and feeds it to a parser (ARP replies for IPv4, NS/NA for IPv6). The
//! thread stops when [`FrameListener::stop`] is awaited **or when the
//! listener is dropped** — dropping a scan future therefore never leaks a
//! capture thread.

use std::collections::{BTreeMap, HashSet};
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use color_eyre::eyre::{Result, eyre};
use pnet::datalink::{Channel, NetworkInterface};
use pnet::packet::Packet;
use pnet::packet::arp::{ArpOperations, ArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::util::MacAddr;

/// Shared capture map (ip -> last observed MAC).
pub type CaptureMap<K> = Arc<Mutex<BTreeMap<K, MacAddr>>>;

/// Lock a mutex, recovering the data if a panicking thread poisoned it.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Background capture of (ip, mac) pairs on one interface.
///
/// Stops on [`Self::stop`] or on drop (the thread notices the stop flag
/// within the 200 ms read timeout).
pub struct FrameListener<K> {
    interface_name: String,
    stop_flag: Arc<AtomicBool>,
    map: CaptureMap<K>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

/// Captures ARP replies (IPv4). Used by the v4 discovery flow and the TUI.
pub type ArpListener = FrameListener<Ipv4Addr>;

/// Captures NDP Neighbor Solicitations/Advertisements (IPv6).
pub type NdListener = FrameListener<Ipv6Addr>;

/// The (sender ip, sender mac) of an ARP *reply* frame; `None` for anything
/// else (requests, other ethertypes, truncated frames).
pub fn parse_arp_reply(frame: &[u8]) -> Option<(Ipv4Addr, MacAddr)> {
    let ethernet = EthernetPacket::new(frame)?;
    if ethernet.get_ethertype() != EtherTypes::Arp {
        return None;
    }
    let arp = ArpPacket::new(ethernet.payload())?;
    if arp.get_operation() != ArpOperations::Reply {
        return None;
    }
    Some((arp.get_sender_proto_addr(), arp.get_sender_hw_addr()))
}

impl<K> FrameListener<K>
where
    K: Ord + Copy + Hash + Send + 'static,
{
    /// Open a read-only datalink channel on `interface` and start capturing
    /// with `parse`. Must be called from a tokio context.
    pub fn start_with(
        interface: &NetworkInterface,
        parse: fn(&[u8]) -> Option<(K, MacAddr)>,
    ) -> Result<Self> {
        let config = pnet::datalink::Config {
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let mut rx = match pnet::datalink::channel(interface, config) {
            Ok(Channel::Ethernet(_tx, rx)) => rx, // we only read
            Ok(_) => return Err(eyre!("Unknown or unsupported datalink channel type")),
            Err(e) => return Err(eyre!("Unable to create datalink channel: {e}")),
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let map: CaptureMap<K> = Arc::new(Mutex::new(BTreeMap::new()));

        let stop_clone = stop_flag.clone();
        let map_clone = map.clone();
        let handle = tokio::task::spawn_blocking(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                // read errors are mostly read timeouts: re-check the flag
                if let Ok(frame) = rx.next()
                    && let Some((ip, mac)) = parse(frame)
                {
                    lock(&map_clone).insert(ip, mac);
                }
            }
        });

        Ok(Self {
            interface_name: interface.name.clone(),
            stop_flag,
            map,
            handle: Some(handle),
        })
    }

    /// MAC observed for `ip`, if any frame has been captured so far.
    pub fn get(&self, ip: K) -> Option<MacAddr> {
        lock(&self.map).get(&ip).copied()
    }

    /// Snapshot of all captured (ip, mac) pairs.
    pub fn snapshot(&self) -> BTreeMap<K, MacAddr> {
        lock(&self.map).clone()
    }

    /// Captured pairs whose ip is not in `seen` yet; adds them to `seen`.
    /// Cheap incremental merge for polling loops.
    pub fn take_new(&self, seen: &mut HashSet<K>) -> Vec<(K, MacAddr)> {
        lock(&self.map)
            .iter()
            .filter(|(ip, _)| seen.insert(**ip))
            .map(|(ip, mac)| (*ip, *mac))
            .collect()
    }

    /// The shared capture map (for blocking helpers that need to know which
    /// addresses already answered).
    pub fn shared_map(&self) -> CaptureMap<K> {
        self.map.clone()
    }

    /// Signal the listener to stop and wait for its thread to finish.
    pub async fn stop(mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }

    pub fn interface_name(&self) -> &str {
        &self.interface_name
    }
}

impl<K> Drop for FrameListener<K> {
    fn drop(&mut self) {
        // the capture thread exits at its next read timeout
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

impl FrameListener<Ipv4Addr> {
    /// Start capturing ARP replies on `interface`.
    pub fn start(interface: &NetworkInterface) -> Result<Self> {
        Self::start_with(interface, parse_arp_reply)
    }
}

#[cfg(target_os = "linux")]
impl FrameListener<Ipv6Addr> {
    /// Start capturing NDP NS/NA on `interface` (Linux only).
    pub fn start_nd(interface: &NetworkInterface) -> Result<Self> {
        Self::start_with(interface, crate::scan_core::ndp::parse_nd_frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnet::packet::arp::{ArpHardwareTypes, MutableArpPacket};
    use pnet::packet::ethernet::MutableEthernetPacket;

    fn arp_frame(op: pnet::packet::arp::ArpOperation, ethertype: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 42];
        {
            let mut eth = MutableEthernetPacket::new(&mut buf).unwrap();
            eth.set_ethertype(if ethertype {
                EtherTypes::Arp
            } else {
                EtherTypes::Ipv4
            });
        }
        let mut arp = MutableArpPacket::new(&mut buf[14..]).unwrap();
        arp.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp.set_protocol_type(EtherTypes::Ipv4);
        arp.set_hw_addr_len(6);
        arp.set_proto_addr_len(4);
        arp.set_operation(op);
        arp.set_sender_hw_addr(MacAddr::new(1, 2, 3, 4, 5, 6));
        arp.set_sender_proto_addr(Ipv4Addr::new(192, 168, 1, 7));
        buf
    }

    #[test]
    fn parses_only_arp_replies() {
        assert_eq!(
            parse_arp_reply(&arp_frame(ArpOperations::Reply, true)),
            Some((
                Ipv4Addr::new(192, 168, 1, 7),
                MacAddr::new(1, 2, 3, 4, 5, 6)
            ))
        );
        assert_eq!(
            parse_arp_reply(&arp_frame(ArpOperations::Request, true)),
            None
        );
        assert_eq!(
            parse_arp_reply(&arp_frame(ArpOperations::Reply, false)),
            None
        );
        // truncated frames never panic
        let frame = arp_frame(ArpOperations::Reply, true);
        for len in 0..frame.len() {
            let _ = parse_arp_reply(&frame[..len]);
        }
    }
}
