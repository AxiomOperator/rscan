//! Headless host discovery (ARP sweep + ping sweep + reverse DNS/mDNS + OUI
//! vendor).
//!
//! Extracted from `src/components/discovery.rs` (TUI-only). The CLI uses
//! the full [`scan_hosts`] orchestration; the TUI consumes
//! [`scan_hosts_with_events`], which streams the same scan as
//! [`DiscoveryEvent`]s. Both share the same implementations.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use color_eyre::eyre::{Result, eyre};
use futures::future::{BoxFuture, join_all};
use pnet::datalink::{Channel, DataLinkSender, NetworkInterface};
use pnet::packet::{
    MutablePacket,
    arp::{ArpHardwareTypes, ArpOperations, MutableArpPacket},
    ethernet::{EtherTypes, MutableEthernetPacket},
};
use pnet::util::MacAddr;
use rand::random;
use surge_ping::{Client, Config, ICMP, IcmpPacket, PingIdentifier, PingSequence};
use tokio::sync::Semaphore;

use super::HostEntry;
use super::arp;
#[cfg(target_os = "linux")]
use super::capture::NdListener;
use super::capture::{CaptureMap, lock};
#[cfg(target_os = "linux")]
use crate::scan_core::ndp;
#[cfg(target_os = "linux")]
use crate::scan_core::ping6;
use crate::utils::get_ips_from_cidr;

/// Default concurrency for the ping sweep (same as the TUI).
pub const POOL_SIZE: usize = 32;

pub use super::capture::ArpListener;

pub use super::oui::OuiDb;

/// The OUI vendor database (embedded registry, parsed once per process).
/// `None` if it cannot be loaded (vendor columns then stay empty).
pub fn load_oui() -> Option<&'static OuiDb> {
    super::oui::database()
}

/// Look up the vendor company name for a MAC address.
pub fn vendor_for_mac(oui: &OuiDb, mac: &str) -> Option<String> {
    oui.lookup(mac).map(str::to_string)
}

/// Unified reverse hostname resolution without blocking the async runtime:
/// system reverse DNS first, then an mDNS PTR fallback for targets on a
/// local interface's subnet (see [`crate::mdns`]). For many hosts at once
/// prefer [`crate::mdns::reverse_lookup_batch`] (one window for all).
pub async fn resolve_hostname(ip: IpAddr) -> Option<String> {
    crate::mdns::resolve_hostname(ip).await
}

// ---------------------------------------------------------------------------
// Ping sweep
// ---------------------------------------------------------------------------

/// Event emitted per IP during a ping sweep.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PingEvent {
    /// The host answered the ICMP ping.
    Alive(IpAddr),
    /// The ping for this IP timed out or failed (IPv4 sweep only; sent
    /// just before its `Done`).
    NoReply(IpAddr),
    /// The ping for one IP finished (alive or not). Exactly one per IP.
    Done,
}

/// Message of the raw-ICMPv6 privilege abort: sweeping/scanning aborts
/// with this error when the raw socket reports PermissionDenied, instead
/// of reporting every host dead. Shared by the CLI orchestration and the
/// TUI inline scan error so both show the same wording.
pub const RAW_ICMPV6_ROOT_REQUIRED: &str =
    "ICMPv6 raw socket requires root privileges (run netscanner with sudo)";

/// The abort error carried for a raw-socket PermissionDenied: an
/// `std::io::Error` (kind PermissionDenied) wrapped into an eyre report,
/// so [`is_root_required_abort`] can recognize it downstream (TUI).
#[cfg(target_os = "linux")]
fn root_required_abort_error() -> color_eyre::eyre::Report {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        RAW_ICMPV6_ROOT_REQUIRED,
    )
    .into()
}

/// Whether an error from [`ping_sweep_v6`] is the raw-socket privilege
/// abort ([`RAW_ICMPV6_ROOT_REQUIRED`]) — used by the TUI to surface it as
/// an inline scan error instead of the degraded empty result.
pub fn is_root_required_abort(err: &color_eyre::eyre::Report) -> bool {
    err.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// ICMP ping-sweep a CIDR range with bounded concurrency ([`POOL_SIZE`]).
///
/// Calls `on_event` for every result; returns the number of alive hosts.
pub async fn ping_sweep<F>(cidr: &Ipv4Cidr, timeout: Duration, on_event: F) -> Result<u64>
where
    F: Fn(PingEvent) + Send + Sync + 'static,
{
    ping_sweep_with_concurrency(cidr, timeout, POOL_SIZE, on_event).await
}

/// [`ping_sweep`] with `concurrency` pings in flight (at least 1).
pub async fn ping_sweep_with_concurrency<F>(
    cidr: &Ipv4Cidr,
    timeout: Duration,
    concurrency: usize,
    on_event: F,
) -> Result<u64>
where
    F: Fn(PingEvent) + Send + Sync + 'static,
{
    // -- same enumeration cap as IPv6: a /8 would otherwise allocate a
    // future per address (16M) and exhaust memory
    let ips: Vec<Ipv4Addr> = get_ips_from_cidr(IpCidr::V4(*cidr))?
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    // -- one ICMP socket for the whole sweep (replies are matched per
    // pinger by identifier), instead of one per address
    let client = Client::new(&Config::default())
        .map_err(|e| eyre!("Cannot create ICMP ping client: {e}"))?;
    let semaphore = Arc::new(Semaphore::new(concurrency.max(1)));
    let alive_count = Arc::new(AtomicU64::new(0));

    let tasks: Vec<_> = ips
        .into_iter()
        .map(|ip| {
            let semaphore = semaphore.clone();
            let alive_count = alive_count.clone();
            let client = client.clone();
            let on_event = &on_event;
            async move {
                // the semaphore is never closed, so acquire cannot fail
                let Ok(_permit) = semaphore.acquire().await else {
                    on_event(PingEvent::Done);
                    return;
                };
                let payload = [0; 56];
                let mut pinger = client
                    .pinger(IpAddr::V4(ip), PingIdentifier(random()))
                    .await;
                pinger.timeout(timeout);

                if let Ok((IcmpPacket::V4(packet), _dur)) =
                    pinger.ping(PingSequence(2), &payload).await
                {
                    on_event(PingEvent::Alive(IpAddr::V4(packet.get_real_dest())));
                    alive_count.fetch_add(1, Ordering::Relaxed);
                } else {
                    on_event(PingEvent::NoReply(IpAddr::V4(ip)));
                }
                on_event(PingEvent::Done);
            }
        })
        .collect();

    let _ = join_all(tasks).await;
    Ok(alive_count.load(Ordering::Relaxed))
}

/// Prefix length at or beyond which an IPv6 CIDR is enumerated address by
/// address. Interpretation pinned during implementation: enumeration iff
/// the CIDR holds <= 256 hosts (prefix >= 120, including /128); prefixes
/// /0-/119 always use neighbor discovery in [`scan_hosts_v6`] instead.
pub const V6_ENUM_MAX_PREFIX: u8 = 120;

/// Raw scoped ping used for link-local/multicast targets ([`ping6::ping6`]);
/// a type alias so offline tests can inject failures.
type RawScopedPing = fn(u32, Ipv6Addr, Duration) -> std::io::Result<bool>;

/// ICMPv6 ping-sweep an IPv6 CIDR range with bounded concurrency.
///
/// Global/ULA/loopback targets go through a single shared `surge_ping`
/// `ICMP::V6` client; link-local (and multicast) targets go through the
/// raw scoped socket in [`crate::scan_core::ping6`] (Linux only — other
/// platforms skip scoped targets) because `surge_ping`
/// takes a plain `IpAddr` and cannot express the zone a link-local target
/// needs (see `examples/ipv6_ping.rs`).
pub async fn ping_sweep_v6<F>(
    cidr: &Ipv6Cidr,
    interface: &NetworkInterface,
    timeout: Duration,
    on_event: F,
) -> Result<u64>
where
    F: Fn(PingEvent) + Send + Sync + 'static,
{
    ping_sweep_v6_with(
        cidr,
        interface,
        timeout,
        POOL_SIZE,
        on_event,
        default_raw_ping(),
    )
    .await
}

/// The platform's raw scoped ping ([`ping6::ping6`] on Linux).
fn default_raw_ping() -> RawScopedPing {
    cfg_select! {
        target_os = "linux" => ping6::ping6,
        _ => |_, _, _| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
    }
}

/// Like [`ping_sweep_v6`] with the concurrency and the raw scoped ping
/// injectable (offline tests of the error propagation).
async fn ping_sweep_v6_with<F>(
    cidr: &Ipv6Cidr,
    interface: &NetworkInterface,
    timeout: Duration,
    concurrency: usize,
    on_event: F,
    raw_ping: RawScopedPing,
) -> Result<u64>
where
    F: Fn(PingEvent) + Send + Sync + 'static,
{
    #[cfg(not(target_os = "linux"))]
    let _ = raw_ping; // the raw path is Linux-only
    let ips: Vec<Ipv6Addr> = get_ips_from_cidr(IpCidr::V6(*cidr))?
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        })
        .collect();
    #[cfg(target_os = "linux")]
    let interface_index = interface.index;
    let client = Client::new(&Config::builder().kind(ICMP::V6).build())
        .map_err(|e| eyre!("Cannot create ICMPv6 ping client: {e}"))?;
    let semaphore = Arc::new(Semaphore::new(concurrency.max(1)));
    let alive_count = Arc::new(AtomicU64::new(0));
    // First raw-socket PermissionDenied, if any: the sweep aborts with the
    // clear root-required error instead of reporting every host dead.
    #[cfg(target_os = "linux")]
    let permission_denied: Arc<Mutex<Option<std::io::Error>>> = Arc::new(Mutex::new(None));

    let tasks: Vec<_> = ips
        .into_iter()
        .map(|ip| {
            let semaphore = semaphore.clone();
            let alive_count = alive_count.clone();
            let on_event = &on_event;
            let client = client.clone();
            #[cfg(target_os = "linux")]
            let permission_denied = permission_denied.clone();
            async move {
                let Ok(_permit) = semaphore.acquire().await else {
                    on_event(PingEvent::Done);
                    return;
                };

                // fail fast: once the raw socket told us we lack
                // privileges, skip the remaining targets (abort below)
                #[cfg(target_os = "linux")]
                if permission_denied.lock().unwrap().is_some() {
                    on_event(PingEvent::Done);
                    return;
                }

                let responder: Option<IpAddr> = if ip.is_unicast_link_local() || ip.is_multicast() {
                    // scoped raw ping — surge_ping cannot express the zone; raw
                    // ICMPv6 sockets are Linux-only, other platforms skip these
                    // targets
                    #[cfg(target_os = "linux")]
                    {
                        let index = interface_index;
                        match tokio::task::spawn_blocking(move || raw_ping(index, ip, timeout))
                            .await
                        {
                            Ok(Ok(true)) => Some(IpAddr::V6(ip)),
                            Ok(Ok(false)) => None,
                            Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                                let mut pending = permission_denied.lock().unwrap();
                                if pending.is_none() {
                                    *pending = Some(e);
                                }
                                None
                            }
                            // other io errors (e.g. network unreachable for
                            // one target) and join errors stay tolerated:
                            // treated as no-reply so one bad target does not
                            // kill the sweep
                            _ => None,
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        None
                    }
                } else {
                    let payload = [0; 56];
                    let mut pinger = client
                        .pinger(IpAddr::V6(ip), PingIdentifier(random()))
                        .await;
                    pinger.timeout(timeout);
                    match pinger.ping(PingSequence(2), &payload).await {
                        Ok((IcmpPacket::V6(packet), _dur)) => {
                            Some(IpAddr::V6(packet.get_real_dest()))
                        }
                        Ok(_) | Err(_) => None,
                    }
                };

                if let Some(addr) = responder {
                    on_event(PingEvent::Alive(addr));
                    alive_count.fetch_add(1, Ordering::Relaxed);
                }
                on_event(PingEvent::Done);
            }
        })
        .collect();

    let _ = join_all(tasks).await;

    // abort on the raw-socket privilege failure instead of finishing the
    // sweep with every host reported dead
    #[cfg(target_os = "linux")]
    if permission_denied.lock().unwrap().take().is_some() {
        return Err(root_required_abort_error());
    }
    Ok(alive_count.load(Ordering::Relaxed))
}

// ---------------------------------------------------------------------------
// ARP
// ---------------------------------------------------------------------------

/// Datalink senders reused across ARP requests, keyed by interface name:
/// opening a raw channel per request costs a socket (and its receive buffer)
/// for every probe.
static ARP_SENDERS: LazyLock<Mutex<HashMap<String, Box<dyn DataLinkSender>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Build the Ethernet frame of an ARP request for `target_ip`, sourced from
/// the interface's MAC and the IPv4 address whose network contains the
/// target (the first IPv4 address otherwise). `None` when the interface has
/// no MAC or no IPv4 address.
fn build_arp_request(interface: &NetworkInterface, target_ip: Ipv4Addr) -> Option<[u8; 42]> {
    let interface_mac = interface.mac?;
    let v4_nets = || {
        interface.ips.iter().filter_map(|net| match net {
            ipnetwork::IpNetwork::V4(n) => Some(n),
            ipnetwork::IpNetwork::V6(_) => None,
        })
    };
    let source_ip = v4_nets()
        .find(|n| n.contains(target_ip))
        .or_else(|| v4_nets().next())?
        .ip();

    let mut ethernet_buffer = [0u8; 42];
    let mut ethernet_packet = MutableEthernetPacket::new(&mut ethernet_buffer)?;
    ethernet_packet.set_destination(MacAddr::broadcast());
    ethernet_packet.set_source(interface_mac);
    ethernet_packet.set_ethertype(EtherTypes::Arp);

    let mut arp_buffer = [0u8; 28];
    let mut arp_packet = MutableArpPacket::new(&mut arp_buffer)?;
    arp_packet.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp_packet.set_protocol_type(EtherTypes::Ipv4);
    arp_packet.set_hw_addr_len(6);
    arp_packet.set_proto_addr_len(4);
    arp_packet.set_operation(ArpOperations::Request);
    arp_packet.set_sender_hw_addr(interface_mac);
    arp_packet.set_sender_proto_addr(source_ip);
    arp_packet.set_target_hw_addr(MacAddr::zero());
    arp_packet.set_target_proto_addr(target_ip);

    ethernet_packet.set_payload(arp_packet.packet_mut());
    Some(ethernet_buffer)
}

/// Send a single raw ARP request for `target_ip` on the given interface.
/// This is a blocking I/O operation — call it from a blocking thread. The
/// datalink sender is opened once per interface and reused.
pub fn send_arp_request(active_interface: &NetworkInterface, target_ip: Ipv4Addr) {
    let Some(frame) = build_arp_request(active_interface, target_ip) else {
        return;
    };
    let mut senders = ARP_SENDERS.lock().unwrap_or_else(|e| e.into_inner());
    if !senders.contains_key(&active_interface.name) {
        match pnet::datalink::channel(active_interface, Default::default()) {
            Ok(Channel::Ethernet(tx, _rx)) => {
                senders.insert(active_interface.name.clone(), tx);
            }
            Ok(_) | Err(_) => return,
        }
    }
    let failed = match senders.get_mut(&active_interface.name) {
        Some(sender) => !matches!(sender.send_to(&frame, None), Some(Ok(()))),
        None => false,
    };
    if failed {
        // the interface may be gone or reconfigured: reopen on the next request
        senders.remove(&active_interface.name);
    }
}

/// Read (ip, mac) pairs from the kernel ARP cache (`/proc/net/arp` on
/// Linux). Returns an empty vec when unavailable.
pub fn read_arp_cache() -> Vec<(String, String)> {
    let Ok(content) = std::fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        // Format: IP address HW type Flags HW address Mask Device
        entries.push((parts[0].to_string(), parts[3].to_string()));
    }
    entries
}

/// Parse the output of `ip -6 neigh show` into (ip, mac) pairs, keeping
/// only entries learned on `interface` (the cache is system-wide).
/// Entries without a link-layer address (e.g. FAILED/INCOMPLETE) are
/// skipped. Link-local addresses may carry a `%zone` on the address
/// itself — kept out of the parsed IP.
fn parse_ipv6_neighbor_cache(content: &str, interface: &str) -> Vec<(Ipv6Addr, String)> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let mut tokens = line.split_whitespace();
        let Some(ip_str) = tokens.next() else {
            continue;
        };
        let ip_str = ip_str.split('%').next().unwrap_or(ip_str);
        let Ok(ip) = ip_str.parse::<Ipv6Addr>() else {
            continue;
        };

        let mut mac = None;
        let mut on_interface = false;
        while let Some(token) = tokens.next() {
            match token {
                // `dev <ifname>` always precedes `lladdr` in iproute2 output
                "dev" => on_interface = tokens.next().is_some_and(|d| d == interface),
                "lladdr" if on_interface => {
                    mac = tokens.next().map(|m| m.to_string());
                    break;
                }
                _ => {}
            }
        }
        if let Some(mac) = mac {
            entries.push((ip, mac));
        }
    }
    entries
}

/// Read the kernel IPv6 neighbor cache (`ip -6 neigh show`, Linux only).
/// Only entries on `interface` are returned — the cache is system-wide and
/// unrelated interfaces would otherwise poison the scan. Returns an empty
/// vec when unavailable or on other OSes.
pub fn read_ipv6_neighbor_cache(interface: &str) -> Vec<(Ipv6Addr, String)> {
    #[cfg(target_os = "linux")]
    {
        // absolute path + fixed environment: this runs as root, possibly
        // setuid, so the caller's PATH must not choose the program
        let Ok(output) = crate::privs::system_command("ip")
            .and_then(|mut command| command.args(["-6", "neigh", "show"]).output())
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        parse_ipv6_neighbor_cache(&String::from_utf8_lossy(&output.stdout), interface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = interface;
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// Full headless orchestration (used by the CLI and the TUI)
// ---------------------------------------------------------------------------

/// Default number of ICMP pings in flight during [`scan_hosts`].
pub const DEFAULT_CONCURRENCY: usize = 256;
/// Default ARP request rate during [`scan_hosts`] (packets per second).
pub const DEFAULT_ARP_RATE_PPS: u32 = 1000;
/// How often captured ARP/NDP replies are merged into the host table.
const MERGE_TICK: Duration = Duration::from_millis(100);
/// The settle phase ends early once no new ARP/NDP reply arrived for this
/// long after the last retry round (bounded by `settle_time`).
const SETTLE_QUIET: Duration = Duration::from_secs(1);
/// Retry rounds of IPv6 neighbor solicitations for alive hosts without MAC.
#[cfg(target_os = "linux")]
const ND_RETRY_ROUNDS: u32 = 2;
/// Pause before each IPv6 solicitation retry round.
#[cfg(target_os = "linux")]
const ND_ROUND_GAP: Duration = Duration::from_millis(700);

/// How IPv4 hosts are probed by [`scan_hosts`] / [`scan_hosts_with_events`].
/// IPv6 scans ignore it (ICMPv6 + NDP).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum DiscoveryMethod {
    /// ARP + ICMP when the range is on-link for the interface (it has an
    /// IPv4 network overlapping the range) and the interface can ARP; ICMP
    /// only otherwise (routed ranges). Also degrades to ICMP only (MACs
    /// from the kernel ARP cache) when the ARP capture cannot be opened.
    #[default]
    Auto,
    /// ARP sweep only, forced even when the range does not look on-link.
    /// Errors when the interface cannot ARP (loopback, tun, no IPv4).
    Arp,
    /// ICMP ping sweep only; alive on-link hosts are still ARP-resolved for
    /// their MAC.
    Icmp,
    /// ARP sweep and ICMP sweep, ARP forced as with [`Self::Arp`].
    Both,
}

impl DiscoveryMethod {
    /// Lower-case name, as accepted by [`std::str::FromStr`].
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Arp => "arp",
            Self::Icmp => "icmp",
            Self::Both => "both",
        }
    }
}

impl std::fmt::Display for DiscoveryMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for DiscoveryMethod {
    type Err = color_eyre::eyre::Report;

    /// Parses `auto`, `arp`, `icmp` or `both` (case-insensitive).
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "arp" => Ok(Self::Arp),
            "icmp" | "ping" => Ok(Self::Icmp),
            "both" | "arp+icmp" => Ok(Self::Both),
            other => Err(eyre!(
                "unknown discovery method '{other}' (expected auto, arp, icmp or both)"
            )),
        }
    }
}

/// Options for [`scan_hosts`] / [`scan_hosts_with_events`]. Build with
/// struct-update syntax over `Default::default()`.
#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    /// Per-ping timeout. Default: 2s (same as the TUI).
    pub ping_timeout: Duration,
    /// Upper bound of the settle phase after probing, waiting for late
    /// ARP/NDP replies. Ends early once replies stop for ~1s; skipped when
    /// no ARP/NDP is in use. Default: 5s.
    pub settle_time: Duration,
    /// IPv4 probing method. Default: [`DiscoveryMethod::Auto`].
    pub method: DiscoveryMethod,
    /// ICMP pings in flight at once (clamped to at least 1). Default: 256.
    pub concurrency: usize,
    /// ARP requests per second (`0` = unpaced). Default: 1000.
    pub arp_rate_pps: u32,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            ping_timeout: Duration::from_secs(2),
            settle_time: Duration::from_secs(5),
            method: DiscoveryMethod::Auto,
            concurrency: DEFAULT_CONCURRENCY,
            arp_rate_pps: DEFAULT_ARP_RATE_PPS,
        }
    }
}

/// Streaming event of [`scan_hosts_with_events`].
///
/// Consumers should **upsert hosts by `ip`**: the same host is reported
/// again (with the full current entry) every time one of its fields gets
/// filled. Fields are fill-only during a scan — a non-empty `mac`,
/// `hostname` or `vendor` is never cleared or overwritten.
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    /// A host appeared or one of its fields (mac/hostname/vendor) changed.
    /// Carries the full current entry.
    Host(HostEntry),
    /// Progress of the probing phase. Units are probes, not hosts (an
    /// ARP+ICMP scan of 256 addresses has `total` 512); `done` reaches
    /// `total` when probing ends. Throttled to ~200 events per scan, the
    /// first one is `done: 0`.
    Progress { done: u64, total: u64 },
    /// Probing finished; the settle phase (late ARP/NDP replies, batched
    /// mDNS, bounded reverse-DNS wait) is running. Emitted exactly once on
    /// success. Host events may still follow.
    Settling,
    /// IPv4: this address did not answer its ping and has not answered ARP
    /// so far — a gap in the range. A later [`DiscoveryEvent::Host`] for
    /// the same address (a late ARP reply) supersedes it. Addresses only
    /// probed by ARP get no such event: whatever has not replied by
    /// [`DiscoveryEvent::Settling`] is silent.
    NoReply(IpAddr),
}

/// Callback receiving [`DiscoveryEvent`]s.
type EventSink = Arc<dyn Fn(DiscoveryEvent) + Send + Sync>;

/// Throttled probe progress reporting.
struct Progress {
    done: AtomicU64,
    total: u64,
    step: u64,
    emit: EventSink,
}

impl Progress {
    /// Progress events emitted per scan (roughly).
    const EVENTS: u64 = 200;

    fn new(total: u64, emit: EventSink) -> Self {
        Self {
            done: AtomicU64::new(0),
            total,
            step: (total / Self::EVENTS).max(1),
            emit,
        }
    }

    fn start(&self) {
        (self.emit)(DiscoveryEvent::Progress {
            done: 0,
            total: self.total,
        });
    }

    /// One probe finished.
    fn tick(&self) {
        let done = self.done.fetch_add(1, Ordering::Relaxed) + 1;
        if done <= self.total && (done.is_multiple_of(self.step) || done == self.total) {
            (self.emit)(DiscoveryEvent::Progress {
                done,
                total: self.total,
            });
        }
    }
}

/// Per-scan host table: fill-only upserts, emitting a
/// [`DiscoveryEvent::Host`] for every change. Events are emitted while the
/// table lock is held, so per-host events arrive in order; the callback
/// must therefore be cheap and must not block (e.g. send on a channel).
struct HostTable<K> {
    hosts: Mutex<BTreeMap<K, HostEntry>>,
    emit: EventSink,
    oui: Option<&'static OuiDb>,
}

impl<K> HostTable<K>
where
    K: Ord + Copy + Into<IpAddr>,
{
    fn new(emit: EventSink, oui: Option<&'static OuiDb>) -> Self {
        Self {
            hosts: Mutex::new(BTreeMap::new()),
            emit,
            oui,
        }
    }

    /// Insert `ip` if unknown and fill its empty `mac` (plus vendor) and
    /// `hostname` from the given values. Emits one Host event when
    /// anything changed. Returns whether the host was newly inserted.
    fn upsert(&self, ip: K, mac: Option<&str>, hostname: Option<&str>) -> bool {
        let mut hosts = lock(&self.hosts);
        let mut inserted = false;
        let entry = hosts.entry(ip).or_insert_with(|| {
            inserted = true;
            HostEntry {
                ip: ip.into().to_string(),
                mac: String::new(),
                hostname: String::new(),
                vendor: String::new(),
            }
        });
        let mut changed = inserted;
        // an all-zero MAC (loopback, incomplete cache entry) is no MAC
        if let Some(mac) = mac.filter(|m| !m.is_empty() && *m != "00:00:00:00:00:00")
            && entry.mac.is_empty()
        {
            entry.mac = mac.to_string();
            if entry.vendor.is_empty()
                && let Some(vendor) = self.oui.and_then(|oui| vendor_for_mac(oui, mac))
            {
                entry.vendor = vendor;
            }
            changed = true;
        }
        if let Some(hostname) = hostname.filter(|h| !h.is_empty())
            && entry.hostname.is_empty()
        {
            entry.hostname = hostname.to_string();
            changed = true;
        }
        if changed {
            (self.emit)(DiscoveryEvent::Host(entry.clone()));
        }
        inserted
    }

    /// Fill the MAC of a known host only (never inserts).
    fn fill_mac(&self, ip: K, mac: &str) {
        if lock(&self.hosts).contains_key(&ip) {
            self.upsert(ip, Some(mac), None);
        }
    }

    /// Keys of the hosts matching `pred`.
    fn contains(&self, ip: &K) -> bool {
        lock(&self.hosts).contains_key(ip)
    }

    fn keys_where(&self, pred: impl Fn(&HostEntry) -> bool) -> Vec<K> {
        lock(&self.hosts)
            .iter()
            .filter(|(_, entry)| pred(entry))
            .map(|(ip, _)| *ip)
            .collect()
    }

    /// All entries, sorted by IP.
    fn entries(&self) -> Vec<HostEntry> {
        lock(&self.hosts).values().cloned().collect()
    }
}

/// Reverse-DNS resolution seam: resolves `ip` to a hostname, `None` when
/// resolution fails. Production flows pass [`real_hostname_resolver`]
/// (system reverse DNS on a blocking thread); tests inject a stub so the
/// DNS kick is observable without touching a live network.
type HostnameResolver = Arc<dyn Fn(IpAddr) -> BoxFuture<'static, Option<String>> + Send + Sync>;

/// Batched mDNS seam: resolves a set of addresses at once (one window).
type MdnsBatchResolver =
    Arc<dyn Fn(Vec<IpAddr>) -> BoxFuture<'static, HashMap<IpAddr, String>> + Send + Sync>;

/// Production [`HostnameResolver`]: system reverse DNS only — mDNS runs
/// batched at the end of probing ([`real_mdns_resolver`]).
fn real_hostname_resolver() -> HostnameResolver {
    Arc::new(|ip: IpAddr| -> BoxFuture<'static, Option<String>> {
        Box::pin(crate::mdns::system_reverse_dns(ip))
    })
}

/// Production [`MdnsBatchResolver`], scoped to the scanned interface.
fn real_mdns_resolver(interface_index: u32) -> MdnsBatchResolver {
    Arc::new(
        move |ips: Vec<IpAddr>| -> BoxFuture<'static, HashMap<IpAddr, String>> {
            Box::pin(async move {
                crate::mdns::reverse_lookup_batch(
                    &ips,
                    Some(interface_index),
                    crate::mdns::MDNS_TIMEOUT,
                )
                .await
            })
        },
    )
}

/// Name-resolution tasks still running for a scan, so the result can wait
/// for them (bounded) instead of dropping late hostnames. Every task is
/// aborted when the set is dropped (scan cancelled) or the wait times out.
#[derive(Default)]
struct DnsJobs(Mutex<Vec<tokio::task::JoinHandle<()>>>);

/// Aborts a task when dropped (a no-op once it has finished).
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl DnsJobs {
    fn push(&self, job: tokio::task::JoinHandle<()>) {
        lock(&self.0).push(job);
    }

    /// Wait until every job (including jobs pushed meanwhile) has finished
    /// or `limit` has elapsed; jobs still running then are aborted.
    async fn wait(&self, limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let Some(job) = lock(&self.0).pop() else {
                return;
            };
            let _abort = AbortOnDrop(job.abort_handle());
            if tokio::time::timeout_at(deadline, job).await.is_err() {
                break;
            }
        }
        self.abort_all();
    }

    fn abort_all(&self) {
        for job in lock(&self.0).drain(..) {
            job.abort();
        }
    }
}

impl Drop for DnsJobs {
    fn drop(&mut self) {
        self.abort_all();
    }
}

/// Upper bound on waiting for name lookups after the settle phase (system
/// reverse DNS per host, the mDNS batch window is 1.5s).
const DNS_GRACE: Duration = Duration::from_secs(5);

/// Shared state of one scan: host table plus the name-resolution seams.
struct ScanCtx<K> {
    table: Arc<HostTable<K>>,
    resolve: HostnameResolver,
    mdns: MdnsBatchResolver,
    jobs: Arc<DnsJobs>,
}

impl<K> Clone for ScanCtx<K> {
    fn clone(&self) -> Self {
        Self {
            table: self.table.clone(),
            resolve: self.resolve.clone(),
            mdns: self.mdns.clone(),
            jobs: self.jobs.clone(),
        }
    }
}

impl<K> ScanCtx<K>
where
    K: Ord + Copy + Into<IpAddr> + Send + Sync + 'static,
{
    fn new(emit: EventSink, resolve: HostnameResolver, mdns: MdnsBatchResolver) -> Self {
        Self {
            table: Arc::new(HostTable::new(emit, load_oui())),
            resolve,
            mdns,
            jobs: Arc::new(DnsJobs::default()),
        }
    }

    /// A live host was observed (optionally with its MAC): upsert it and
    /// kick off its reverse-DNS lookup when it is new. Returns whether it
    /// is new. Must be called from a tokio context.
    fn observe(&self, ip: K, mac: Option<&str>) -> bool {
        let inserted = self.table.upsert(ip, mac, None);
        if inserted {
            let table = self.table.clone();
            let lookup = (self.resolve)(ip.into());
            self.jobs.push(tokio::spawn(async move {
                if let Some(hostname) = lookup.await {
                    table.upsert(ip, None, Some(&hostname));
                }
            }));
        }
        inserted
    }

    /// Resolve `ips` in one mDNS batch (a background job awaited by
    /// [`DnsJobs::wait`]); answers fill empty hostnames only.
    fn kick_mdns(&self, ips: &[K]) {
        if ips.is_empty() {
            return;
        }
        let by_ip: HashMap<IpAddr, K> = ips.iter().map(|k| ((*k).into(), *k)).collect();
        let lookup = (self.mdns)(by_ip.keys().copied().collect());
        let table = self.table.clone();
        self.jobs.push(tokio::spawn(async move {
            for (ip, name) in lookup.await {
                if let Some(key) = by_ip.get(&ip) {
                    table.upsert(*key, None, Some(&name));
                }
            }
        }));
    }

    /// Unnamed hosts not in `exclude`.
    fn unnamed_except(&self, exclude: &[K]) -> Vec<K> {
        self.table
            .keys_where(|e| e.hostname.is_empty())
            .into_iter()
            .filter(|ip| !exclude.contains(ip))
            .collect()
    }
}

/// Sets a stop flag when dropped: background blocking threads of a scan
/// (ARP rounds, ND retries) poll it and exit when the scan is cancelled.
struct StopOnDrop(Arc<AtomicBool>);

impl StopOnDrop {
    fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    fn flag(&self) -> Arc<AtomicBool> {
        self.0.clone()
    }
}

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Drive `fut` to completion, calling `on_tick` every [`MERGE_TICK`].
async fn with_ticks<T>(fut: impl Future<Output = T>, mut on_tick: impl FnMut()) -> T {
    tokio::pin!(fut);
    let mut tick = tokio::time::interval(MERGE_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            out = &mut fut => return out,
            _ = tick.tick() => on_tick(),
        }
    }
}

/// Settle phase: merge every [`MERGE_TICK`] (via `merge`, which returns
/// whether anything new arrived) until nothing new arrived for `quiet`
/// ([`SETTLE_QUIET`] in scans), at most `limit` from now.
async fn settle(limit: Duration, quiet: Duration, mut merge: impl FnMut() -> bool) {
    let start = Instant::now();
    let mut quiet_since = start;
    loop {
        tokio::time::sleep(MERGE_TICK).await;
        if merge() {
            quiet_since = Instant::now();
        }
        if quiet_since.elapsed() >= quiet || start.elapsed() >= limit {
            return;
        }
    }
}

/// Full host-discovery scan of a CIDR range (v4 or v6). Dispatches to the
/// version-specific flow; both return hosts sorted by IP. Equivalent to
/// [`scan_hosts_with_events`] with a no-op callback.
pub async fn scan_hosts(
    cidr: &IpCidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
) -> Result<Vec<HostEntry>> {
    scan_hosts_with_events(cidr, interface, options, |_| {}).await
}

/// Full host-discovery scan streaming [`DiscoveryEvent`]s while it runs.
///
/// Returns the final host list (sorted by IP), identical to the state a
/// consumer obtains by upserting every `Host` event by `ip`.
///
/// `on_event` is called from tokio worker threads (and while internal locks
/// are held, to keep per-host ordering): keep it cheap and non-blocking,
/// e.g. forward into an unbounded channel. It must not call back into the
/// scan.
///
/// **Cancellation**: dropping the returned future cancels the scan (the
/// TUI does so when the user switches interfaces). All background work
/// stops with it: the ARP/NDP capture threads exit at their next read
/// timeout (<= 200 ms), the ARP/ND retry threads stop before their next
/// packet, and pending reverse-DNS/mDNS tasks are aborted, so they never
/// upsert or emit afterwards (a `getnameinfo` call already running on a
/// blocking thread completes, but its result is discarded). The future is
/// `Send`: it can be `tokio::spawn`ed and cancelled with
/// `JoinHandle::abort`.
pub async fn scan_hosts_with_events<F>(
    cidr: &IpCidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
    on_event: F,
) -> Result<Vec<HostEntry>>
where
    F: Fn(DiscoveryEvent) + Send + Sync + 'static,
{
    let emit: EventSink = Arc::new(on_event);
    match cidr {
        IpCidr::V4(cidr) => scan_v4(cidr, interface, options, emit).await,
        IpCidr::V6(cidr) => scan_v6(cidr, interface, options, emit).await,
    }
}

/// Full host-discovery scan of an IPv4 range (see [`scan_v4`]).
pub async fn scan_hosts_v4(
    cidr: &Ipv4Cidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
) -> Result<Vec<HostEntry>> {
    scan_v4(cidr, interface, options, Arc::new(|_| {})).await
}

/// Spawn the blocking ARP sweep in rounds over `targets`.
fn spawn_arp_rounds(
    interface: &NetworkInterface,
    targets: Vec<Ipv4Addr>,
    rate_pps: u32,
    replied: CaptureMap<Ipv4Addr>,
    stop: Arc<AtomicBool>,
    progress: Option<Arc<Progress>>,
) -> tokio::task::JoinHandle<()> {
    let interface = interface.clone();
    tokio::task::spawn_blocking(move || {
        let on_sent = move || {
            if let Some(progress) = &progress {
                progress.tick();
            }
        };
        arp::run_arp_rounds(
            &interface,
            &targets,
            arp::ArpRounds {
                rate_pps,
                extra_rounds: arp::ARP_EXTRA_ROUNDS,
                gap: arp::ARP_ROUND_GAP,
            },
            &replied,
            &stop,
            &on_sent,
        );
    })
}

/// Merge newly captured ARP replies inside `cidr` into the scan. Returns
/// whether any new reply arrived.
fn merge_arp(
    listener: Option<&ArpListener>,
    cidr: &Ipv4Cidr,
    ctx: &ScanCtx<Ipv4Addr>,
    seen: &mut HashSet<Ipv4Addr>,
) -> bool {
    let Some(listener) = listener else {
        return false;
    };
    let mut any = false;
    for (ip, mac) in listener.take_new(seen) {
        if cidr.contains(&ip) {
            ctx.observe(ip, Some(&mac.to_string()));
            any = true;
        }
    }
    any
}

/// IPv4 discovery, ARP-first on local subnets:
///
/// 1. plan the probes ([`arp::plan_v4`]): ARP sweep of every address
///    (rate-limited, retried in rounds for addresses that have not
///    replied) when the range is on-link, ICMP sweep always (unless
///    [`DiscoveryMethod::Arp`]); a host is alive if it answered either;
/// 2. settle: wait for late ARP replies until quiet for ~1s (bounded by
///    `settle_time`), batched mDNS for hosts still unnamed;
/// 3. bounded wait for reverse-DNS/mDNS, then MACs still missing are
///    filled from the kernel ARP cache (and the interface's own MAC for
///    its own address). Vendors come from the MAC OUI.
async fn scan_v4(
    cidr: &Ipv4Cidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
    emit: EventSink,
) -> Result<Vec<HostEntry>> {
    let start = Instant::now();
    // -- refuse oversized ranges before opening any raw socket
    crate::utils::check_cidr_cap(IpCidr::V4(*cidr))?;
    let on_link = arp::ipv4_on_link(&interface.ips, cidr);
    let mut plan = arp::plan_v4(options.method, on_link, arp::arp_capable(interface))?;

    let listener = if plan.uses_arp() {
        match ArpListener::start(interface) {
            Ok(listener) => Some(listener),
            Err(e)
                if matches!(
                    options.method,
                    DiscoveryMethod::Auto | DiscoveryMethod::Icmp
                ) =>
            {
                log::warn!(
                    "ARP capture unavailable on {} ({e}); ICMP only",
                    interface.name
                );
                plan = arp::V4Plan::icmp_only();
                None
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    log::debug!(
        "scan_hosts_v4: {cidr} on {} (on-link {on_link}): {plan:?}",
        interface.name
    );

    let ctx: ScanCtx<Ipv4Addr> = ScanCtx::new(
        emit.clone(),
        real_hostname_resolver(),
        real_mdns_resolver(interface.index),
    );
    let stop = StopOnDrop::new();

    let addresses = cidr.iter().count() as u64;
    let total = if plan.arp_sweep { addresses } else { 0 } + if plan.icmp { addresses } else { 0 };
    let progress = Arc::new(Progress::new(total, emit.clone()));
    progress.start();

    // -- the interface's own addresses never answer our ARP requests
    let own = arp::own_addresses_in(interface, cidr);
    let own_mac = interface
        .mac
        .filter(|mac| *mac != MacAddr::zero())
        .map(|mac| mac.to_string());
    if plan.arp_sweep {
        for ip in &own {
            ctx.observe(*ip, own_mac.as_deref());
        }
    }

    // -- probing: ARP rounds (blocking thread) and ICMP sweep in parallel,
    // captured ARP replies merged every tick
    let arp_job = match (&listener, plan.arp_sweep) {
        (Some(listener), true) => Some(spawn_arp_rounds(
            interface,
            cidr.iter().map(|c| c.address()).collect(),
            options.arp_rate_pps,
            listener.shared_map(),
            stop.flag(),
            Some(progress.clone()),
        )),
        _ => None,
    };
    let icmp_ctx = ctx.clone();
    let icmp_progress = progress.clone();
    let icmp = async {
        if !plan.icmp {
            return Ok(());
        }
        ping_sweep_with_concurrency(
            cidr,
            options.ping_timeout,
            options.concurrency,
            move |event| match event {
                PingEvent::Alive(IpAddr::V4(ip)) => {
                    icmp_ctx.observe(ip, None);
                }
                // -- a gap, unless ARP already found the host
                PingEvent::NoReply(IpAddr::V4(ip)) if !icmp_ctx.table.contains(&ip) => {
                    (icmp_ctx.table.emit)(DiscoveryEvent::NoReply(IpAddr::V4(ip)));
                }
                PingEvent::Alive(IpAddr::V6(_)) | PingEvent::NoReply(_) => {}
                PingEvent::Done => icmp_progress.tick(),
            },
        )
        .await
        .map(|_| ())
    };
    let arp = async {
        if let Some(job) = arp_job {
            let _ = job.await;
        }
    };

    let mut seen = HashSet::new();
    let icmp_result = with_ticks(
        async {
            let ((), icmp_result) = tokio::join!(arp, icmp);
            icmp_result
        },
        || {
            merge_arp(listener.as_ref(), cidr, &ctx, &mut seen);
        },
    )
    .await;
    if let Err(e) = icmp_result {
        if !plan.arp_sweep {
            return Err(e);
        }
        log::warn!("ICMP sweep failed ({e}); continuing with ARP results");
    }
    merge_arp(listener.as_ref(), cidr, &ctx, &mut seen);

    // -- ICMP-only plan on an on-link range: ARP the alive hosts for MACs
    if plan.arp_resolve_alive
        && let Some(listener) = &listener
    {
        let targets = ctx.table.keys_where(|e| e.mac.is_empty());
        let job = spawn_arp_rounds(
            interface,
            targets,
            options.arp_rate_pps,
            listener.shared_map(),
            stop.flag(),
            None,
        );
        with_ticks(job, || {
            merge_arp(Some(listener), cidr, &ctx, &mut seen);
        })
        .await
        .ok();
    }

    // -- settle: late ARP replies (until quiet), mDNS batch for the hosts
    // still unnamed at the end of probing
    emit(DiscoveryEvent::Settling);
    let first_batch = ctx.unnamed_except(&[]);
    ctx.kick_mdns(&first_batch);
    if listener.is_some() {
        settle(options.settle_time, SETTLE_QUIET, || {
            merge_arp(listener.as_ref(), cidr, &ctx, &mut seen)
        })
        .await;
    }
    ctx.kick_mdns(&ctx.unnamed_except(&first_batch));
    ctx.jobs.wait(DNS_GRACE).await;

    // -- final MAC fill: listener, own MAC, kernel ARP cache
    merge_arp(listener.as_ref(), cidr, &ctx, &mut seen);
    let missing = ctx.table.keys_where(|e| e.mac.is_empty());
    if !missing.is_empty() {
        let arp_cache = read_arp_cache();
        for ip in missing {
            if own.contains(&ip) {
                if let Some(mac) = &own_mac {
                    ctx.table.fill_mac(ip, mac);
                }
            } else if let Some((_, mac)) = arp_cache
                .iter()
                .find(|(cache_ip, _)| cache_ip.parse::<Ipv4Addr>().is_ok_and(|c| c == ip))
            {
                ctx.table.fill_mac(ip, mac);
            }
        }
    }
    if let Some(listener) = listener {
        listener.stop().await;
    }

    let result = ctx.table.entries();
    log::debug!(
        "scan_hosts_v4: {} hosts in {} ms",
        result.len(),
        start.elapsed().as_millis()
    );
    Ok(result)
}

/// Merge an (ip, mac) snapshot into the v6 scan: fills missing MACs of
/// known hosts and registers hosts only seen via NDP so far (kicking off
/// their reverse-DNS resolution through the [`HostnameResolver`] seam).
/// Returns whether a new host was registered. Linux only — the NDP
/// capture is the only source of such snapshots.
#[cfg(target_os = "linux")]
fn merge_nd_snapshot(
    ctx: &ScanCtx<Ipv6Addr>,
    snapshot: impl IntoIterator<Item = (Ipv6Addr, MacAddr)>,
) -> bool {
    let mut any_new = false;
    for (ip, mac) in snapshot {
        any_new |= ctx.observe(ip, Some(&mac.to_string()));
    }
    any_new
}

/// Final merge of the v6 scan: apply the capture's NS/NA snapshot —
/// filling missing MACs AND inserting hosts first seen via NDP during the
/// settle window — then fill MACs still missing from the kernel neighbor
/// cache, which never registers hosts. Returns the merged entries.
#[cfg(target_os = "linux")]
fn finalize_v6_result(
    ctx: &ScanCtx<Ipv6Addr>,
    nd_snapshot: BTreeMap<Ipv6Addr, MacAddr>,
    neighbor_cache: &[(Ipv6Addr, String)],
) -> Vec<HostEntry> {
    merge_nd_snapshot(ctx, nd_snapshot);
    for ip in ctx.table.keys_where(|e| e.mac.is_empty()) {
        if let Some((_, mac)) = neighbor_cache.iter().find(|(cache_ip, _)| *cache_ip == ip) {
            ctx.table.fill_mac(ip, mac);
        }
    }
    ctx.table.entries()
}

/// Full host-discovery scan of an IPv6 range (see [`scan_v6`]).
pub async fn scan_hosts_v6(
    cidr: &Ipv6Cidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
) -> Result<Vec<HostEntry>> {
    scan_v6(cidr, interface, options, Arc::new(|_| {})).await
}

/// Blocking ND retry rounds: before each round (after a gap) solicit the
/// `targets` that have no captured MAC yet. Stops early on `stop`.
#[cfg(target_os = "linux")]
fn nd_retry_rounds(
    interface: &NetworkInterface,
    targets: &[Ipv6Addr],
    captured: &CaptureMap<Ipv6Addr>,
    stop: &AtomicBool,
) {
    for _ in 0..ND_RETRY_ROUNDS {
        let deadline = Instant::now() + ND_ROUND_GAP;
        while Instant::now() < deadline {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let pending: Vec<Ipv6Addr> = {
            let map = lock(captured);
            targets
                .iter()
                .copied()
                .filter(|ip| !map.contains_key(ip))
                .collect()
        };
        if pending.is_empty() {
            return;
        }
        for ip in pending {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if let Some(source) = ndp::pick_source_v6(interface, ip) {
                ndp::send_nd_solicitation(interface, ip, source);
            }
        }
    }
}

/// Full host-discovery scan of an IPv6 range. Strategy scales with the
/// prefix length (plan D2):
///
/// - prefix >= [`V6_ENUM_MAX_PREFIX`] (at most 256 hosts): enumerate and
///   ICMPv6-ping every address (see [`ping_sweep_v6`]);
/// - shorter prefixes: neighbor-discovery mode — ICMPv6 multicast echo to
///   ff02::1 (all nodes) and ff02::2 (all routers) scoped to the
///   interface (Linux only), merged with passively captured NS/NA and the
///   kernel IPv6 neighbor cache ([`read_ipv6_neighbor_cache`]); off-Linux
///   the neighbor-cache read is the only source and returns empty.
///
/// MAC resolution mirrors the v4 flow (plan D3): an NDP capture (Linux
/// only) records NS/NA in both modes, every alive host is ND-solicited
/// (retried in rounds while it has no MAC), and the kernel neighbor cache
/// is the fallback. Hostnames: system reverse DNS per host plus one batched
/// mDNS (ip6.arpa) lookup for hosts still unnamed. Vendors come from the
/// MAC OUI.
async fn scan_v6(
    cidr: &Ipv6Cidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
    emit: EventSink,
) -> Result<Vec<HostEntry>> {
    let start = Instant::now();
    let ctx: ScanCtx<Ipv6Addr> = ScanCtx::new(
        emit.clone(),
        real_hostname_resolver(),
        real_mdns_resolver(interface.index),
    );
    #[cfg(target_os = "linux")]
    let stop = StopOnDrop::new();

    // -- NS/NA capture on the datalink channel (Linux only), running
    // alongside the sweep in both modes
    #[cfg(target_os = "linux")]
    let listener = NdListener::start_nd(interface)?;
    #[cfg(target_os = "linux")]
    let mut seen: HashSet<Ipv6Addr> = HashSet::new();
    // merge newly captured NS/NA (returns whether a new host appeared)
    #[cfg(target_os = "linux")]
    let mut merge_nd =
        |ctx: &ScanCtx<Ipv6Addr>| merge_nd_snapshot(ctx, listener.take_new(&mut seen));

    if cidr.network_length() >= V6_ENUM_MAX_PREFIX {
        // -- small range: unicast ping every address and ND-solicit each
        // alive host once (retried in rounds during the settle phase)
        let total = 1u64 << (128 - u32::from(cidr.network_length()));
        let progress = Arc::new(Progress::new(total, emit.clone()));
        progress.start();
        let sweep_ctx = ctx.clone();
        #[cfg(target_os = "linux")]
        let interface_for_sweep = interface.clone();
        let sweep = ping_sweep_v6_with(
            cidr,
            interface,
            options.ping_timeout,
            options.concurrency,
            move |event| match event {
                PingEvent::Alive(IpAddr::V6(ip)) => {
                    sweep_ctx.observe(ip, None);
                    #[cfg(target_os = "linux")]
                    if let Some(source) = ndp::pick_source_v6(&interface_for_sweep, ip) {
                        let intf = interface_for_sweep.clone();
                        tokio::task::spawn_blocking(move || {
                            ndp::send_nd_solicitation(&intf, ip, source)
                        });
                    }
                }
                PingEvent::Alive(IpAddr::V4(_)) | PingEvent::NoReply(_) => {}
                PingEvent::Done => progress.tick(),
            },
            default_raw_ping(),
        );
        #[cfg(target_os = "linux")]
        with_ticks(sweep, || {
            merge_nd(&ctx);
        })
        .await?;
        #[cfg(not(target_os = "linux"))]
        sweep.await?;
    } else {
        // -- large range: ICMPv6 multicast echo scoped to the interface.
        // Raw ICMPv6 multicast ping is Linux-only; off-Linux this mode
        // keeps only the neighbor cache read below (which returns empty
        // there).
        let progress = Progress::new(1, emit.clone());
        progress.start();
        #[cfg(target_os = "linux")]
        {
            let interface_index = interface.index;
            let window = options.ping_timeout;
            let echo =
                tokio::task::spawn_blocking(move || ping6::multicast_echo(interface_index, window));
            let echo_hosts = match with_ticks(echo, || {
                merge_nd(&ctx);
            })
            .await
            .map_err(|e| eyre!("Multicast ping task failed: {e}"))?
            {
                Ok(found) => found,
                // abort with the clear root-required error, consistent
                // with the NDP capture error path (`?`) above
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(root_required_abort_error());
                }
                // other setup failures keep the tolerant behavior: the
                // scan continues with NS/NA capture and the kernel
                // neighbor cache as sources
                Err(e) => {
                    log::warn!("ICMPv6 multicast echo setup failed: {e}");
                    Vec::new()
                }
            };
            for ip in echo_hosts {
                ctx.observe(ip, None);
            }
        }
        progress.tick();
    }
    // -- hook: merge passively captured NS/NA into the host map. Peers
    // resolving our source address (e.g. while answering the multicast
    // echo) emit solicitations carrying their MAC — hosts that never
    // answer pings are discovered this way.
    #[cfg(target_os = "linux")]
    merge_nd(&ctx);

    // -- settle: ND retry rounds for hosts without MAC, then wait until
    // NS/NA go quiet (bounded); mDNS batch for hosts unnamed so far
    emit(DiscoveryEvent::Settling);
    let first_batch = ctx.unnamed_except(&[]);
    ctx.kick_mdns(&first_batch);
    #[cfg(target_os = "linux")]
    {
        let targets = ctx.table.keys_where(|e| e.mac.is_empty());
        if !targets.is_empty() {
            let interface = interface.clone();
            let captured = listener.shared_map();
            let stop_flag = stop.flag();
            let retries = tokio::task::spawn_blocking(move || {
                nd_retry_rounds(&interface, &targets, &captured, &stop_flag)
            });
            let _ = with_ticks(retries, || {
                merge_nd(&ctx);
            })
            .await;
        }
        settle(options.settle_time, SETTLE_QUIET, || merge_nd(&ctx)).await;
    }
    ctx.kick_mdns(&ctx.unnamed_except(&first_batch));
    ctx.jobs.wait(DNS_GRACE).await;

    // -- final merge. NS/NA captured during the settle window (freshest
    // source) fills missing MACs and also INSERTS hosts first seen via
    // NDP during that window, otherwise late discoveries would be dropped.
    // The kernel IPv6 neighbor cache (system-wide, filtered to the scanned
    // interface at read time) is the fallback and only fills MACs of known
    // hosts.
    #[cfg(target_os = "linux")]
    let result = {
        let result = finalize_v6_result(
            &ctx,
            listener.snapshot(),
            &read_ipv6_neighbor_cache(&interface.name),
        );
        listener.stop().await;
        result
    };
    #[cfg(not(target_os = "linux"))]
    let result = ctx.table.entries();

    log::debug!(
        "scan_hosts_v6: {} hosts in {} ms",
        result.len(),
        start.elapsed().as_millis()
    );
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture shaped like `ip -6 neigh show` output (iproute2).
    const NEIGH_FIXTURE: &str = "\
fe80::b348:5c85:a976:156 dev eno1 lladdr 70:70:fc:07:85:c2 REACHABLE
fe80::1 dev eno1 lladdr 70:70:fc:07:85:c2 router STALE
2001:db8::1 dev eno1  FAILED
ff02::2 dev eno1 lladdr 33:33:00:00:00:02 PERMANENT
fe80::2%eno1 dev eno1 lladdr 00:11:22:33:44:55 STALE
::1 dev lo lladdr 00:00:00:00:00:00 PERMANENT
fe80::3 dev wlan0 lladdr aa:bb:cc:dd:ee:ff STALE
invalid-line-not-an-address dev eno1 lladdr 11:22:33:44:55:66";

    #[tokio::test]
    async fn ping_sweep_refuses_oversized_v4_range() {
        let cidr: Ipv4Cidr = "10.0.0.0/8".parse().unwrap();
        let err = ping_sweep(&cidr, Duration::from_millis(1), |_| {})
            .await
            .expect_err("a /8 must be refused, not enumerated");
        assert!(err.to_string().contains("enumeration cap"), "{err}");
    }

    #[test]
    fn neighbor_cache_parser_fixture() {
        let entries = parse_ipv6_neighbor_cache(NEIGH_FIXTURE, "eno1");
        let lookup = |ip: &str| {
            entries
                .iter()
                .find(|(e, _)| e == &ip.parse::<Ipv6Addr>().unwrap())
                .map(|(_, mac)| mac.clone())
        };
        assert_eq!(
            lookup("fe80::b348:5c85:a976:156").as_deref(),
            Some("70:70:fc:07:85:c2")
        );
        // router flag after lladdr is tolerated
        assert_eq!(lookup("fe80::1").as_deref(), Some("70:70:fc:07:85:c2"));
        // FAILED entry has no lladdr — skipped
        assert!(lookup("2001:db8::1").is_none());
        assert_eq!(lookup("ff02::2").as_deref(), Some("33:33:00:00:00:02"));
        // %zone stripped from the address itself
        assert_eq!(lookup("fe80::2").as_deref(), Some("00:11:22:33:44:55"));
        // entries on other interfaces are excluded — the cache is system-wide
        assert!(lookup("::1").is_none());
        assert!(lookup("fe80::3").is_none());
        // unparseable lines skipped
        assert_eq!(entries.len(), 4);

        // the interface filter is the caller's choice
        let lo_entries = parse_ipv6_neighbor_cache(NEIGH_FIXTURE, "lo");
        assert_eq!(
            lo_entries,
            vec![("::1".parse().unwrap(), "00:00:00:00:00:00".to_string())]
        );
    }

    /// Minimal interface for the raw-ping seam tests (only the index is
    /// used by the scoped path).
    #[cfg(target_os = "linux")]
    fn seam_interface() -> NetworkInterface {
        NetworkInterface {
            name: "seam0".to_string(),
            description: String::new(),
            index: 1,
            mac: None,
            ips: vec![],
            flags: 0,
        }
    }

    /// Offline proof of the error propagation: a raw scoped ping failing
    /// with PermissionDenied aborts the whole sweep with the clear
    /// root-required error (instead of reporting every host dead), and
    /// every pinged target still receives exactly one Done event.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ping_sweep_v6_aborts_on_raw_permission_denied() {
        let interface = seam_interface();
        let cidr: Ipv6Cidr = "fe80::/126".parse().unwrap(); // 4 link-local targets

        let done_events = Arc::new(AtomicU64::new(0));
        let done_counter = done_events.clone();
        let on_event = move |event: PingEvent| {
            if let PingEvent::Done = event {
                done_counter.fetch_add(1, Ordering::Relaxed);
            }
        };
        let raw_ping: RawScopedPing =
            |_, _, _| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));

        let result = ping_sweep_v6_with(
            &cidr,
            &interface,
            Duration::from_millis(5),
            POOL_SIZE,
            on_event,
            raw_ping,
        )
        .await;

        let err = result.expect_err("sweep must abort on PermissionDenied");
        assert!(is_root_required_abort(&err), "not the abort error: {err}");
        assert_eq!(err.to_string(), RAW_ICMPV6_ROOT_REQUIRED);
        assert_eq!(done_events.load(Ordering::Relaxed), 4);
    }

    /// The tolerance contract: other raw-ping io errors (network
    /// unreachable, ...) are treated as no-reply and do NOT abort the
    /// sweep; successful replies map to alive counts through the same seam.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ping_sweep_v6_tolerates_other_raw_errors() {
        let interface = seam_interface();
        let cidr: Ipv6Cidr = "fe80::/126".parse().unwrap();

        let done_events = Arc::new(AtomicU64::new(0));
        let done_counter = done_events.clone();
        let on_event = move |event: PingEvent| {
            if let PingEvent::Done = event {
                done_counter.fetch_add(1, Ordering::Relaxed);
            }
        };
        // tolerate: every target errors, but none with PermissionDenied
        let raw_ping: RawScopedPing =
            |_, _, _| Err(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable));
        let alive = ping_sweep_v6_with(
            &cidr,
            &interface,
            Duration::from_millis(5),
            POOL_SIZE,
            on_event,
            raw_ping,
        )
        .await
        .expect("non-permission raw errors must not abort the sweep");
        assert_eq!(alive, 0);
        assert_eq!(done_events.load(Ordering::Relaxed), 4);

        // sanity through the same seam: exactly one target answers
        let done_events = Arc::new(AtomicU64::new(0));
        let done_counter = done_events.clone();
        let on_event = move |event: PingEvent| {
            if let PingEvent::Done = event {
                done_counter.fetch_add(1, Ordering::Relaxed);
            }
        };
        let raw_ping: RawScopedPing = |_, ip, _| Ok(ip.octets()[15] == 3);
        let alive = ping_sweep_v6_with(
            &cidr,
            &interface,
            Duration::from_millis(5),
            POOL_SIZE,
            on_event,
            raw_ping,
        )
        .await
        .unwrap();
        assert_eq!(alive, 1);
        assert_eq!(done_events.load(Ordering::Relaxed), 4);
    }

    /// The abort error stays recognizable downstream: it is an eyre-wrapped
    /// io::Error of kind PermissionDenied, while unrelated errors (e.g. the
    /// surge client failure) are not mistaken for it.
    #[cfg(target_os = "linux")]
    #[test]
    fn root_required_abort_is_recognizable() {
        assert!(is_root_required_abort(&root_required_abort_error()));
        assert!(!is_root_required_abort(&eyre!(
            "Cannot create ICMPv6 ping client: boom"
        )));
    }

    /// Stub [`HostnameResolver`]: records every kicked IP, resolves
    /// nothing — the DNS kick is observable without a live network.
    fn recording_resolver(kicked: &Arc<Mutex<Vec<IpAddr>>>) -> HostnameResolver {
        let kicked = kicked.clone();
        Arc::new(move |ip: IpAddr| -> BoxFuture<'static, Option<String>> {
            kicked.lock().unwrap().push(ip);
            Box::pin(async move { None::<String> })
        })
    }

    /// Stub [`MdnsBatchResolver`] answering from a fixed table.
    fn table_mdns(answers: &[(&str, &str)]) -> MdnsBatchResolver {
        let answers: HashMap<IpAddr, String> = answers
            .iter()
            .map(|(ip, name)| (ip.parse().unwrap(), name.to_string()))
            .collect();
        Arc::new(
            move |ips: Vec<IpAddr>| -> BoxFuture<'static, HashMap<IpAddr, String>> {
                let found = ips
                    .iter()
                    .filter_map(|ip| answers.get(ip).map(|n| (*ip, n.clone())))
                    .collect();
                Box::pin(async move { found })
            },
        )
    }

    /// Event sink recording every event.
    fn recording_sink() -> (EventSink, Arc<Mutex<Vec<DiscoveryEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink_events = events.clone();
        let sink: EventSink = Arc::new(move |e| sink_events.lock().unwrap().push(e));
        (sink, events)
    }

    /// Scan context wired to stubs: recording DNS, fixed mDNS answers,
    /// recording event sink.
    fn stub_ctx<K>(
        kicked: &Arc<Mutex<Vec<IpAddr>>>,
        mdns: &[(&str, &str)],
    ) -> (ScanCtx<K>, Arc<Mutex<Vec<DiscoveryEvent>>>)
    where
        K: Ord + Copy + Into<IpAddr> + Send + Sync + 'static,
    {
        let (sink, events) = recording_sink();
        (
            ScanCtx::new(sink, recording_resolver(kicked), table_mdns(mdns)),
            events,
        )
    }

    fn host_events(events: &Arc<Mutex<Vec<DiscoveryEvent>>>) -> Vec<HostEntry> {
        events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                DiscoveryEvent::Host(h) => Some(h.clone()),
                _ => None,
            })
            .collect()
    }

    /// Bounded wait (no real sleeps) until the spawned reverse-DNS task
    /// has performed its first resolver call(s).
    async fn until_kicked(kicked: &Arc<Mutex<Vec<IpAddr>>>, expected: usize) {
        for _ in 0..100 {
            if kicked.lock().unwrap().len() >= expected {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("resolver was not kicked {expected} time(s)");
    }

    /// Upsert semantics consumers rely on: one Host event per change with
    /// the full entry, fill-only fields, no event without a change.
    #[tokio::test]
    async fn upsert_emits_full_entry_per_change_and_is_fill_only() {
        let (sink, events) = recording_sink();
        let table: HostTable<Ipv4Addr> = HostTable::new(sink, None);
        let ip = Ipv4Addr::new(192, 168, 1, 7);

        assert!(table.upsert(ip, None, None)); // new host
        assert!(!table.upsert(ip, None, None)); // nothing changed: no event
        assert!(!table.upsert(ip, Some("aa:bb:cc:dd:ee:ff"), None));
        assert!(!table.upsert(ip, Some("11:11:11:11:11:11"), None)); // not overwritten
        assert!(!table.upsert(ip, None, Some("nas.local")));
        assert!(!table.upsert(ip, None, Some("other.local"))); // not overwritten
        assert!(!table.upsert(ip, Some(""), Some(""))); // empty values ignored
        let other = Ipv4Addr::new(192, 168, 1, 9);
        table.upsert(other, Some("00:00:00:00:00:00"), None);
        assert_eq!(table.entries()[1].mac, "", "zero MAC is no MAC");

        let hosts: Vec<HostEntry> = host_events(&events)
            .into_iter()
            .filter(|h| h.ip == "192.168.1.7")
            .collect();
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0].mac, "");
        assert_eq!(hosts[1].mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(hosts[1].hostname, "");
        // later events carry the full current entry
        assert_eq!(hosts[2].mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(hosts[2].hostname, "nas.local");

        // fill_mac never inserts
        table.fill_mac(Ipv4Addr::new(192, 168, 1, 8), "aa:aa:aa:aa:aa:aa");
        assert_eq!(table.entries().len(), 2);
        assert_eq!(host_events(&events).len(), 4);
    }

    /// The vendor is filled together with the MAC (in the same event).
    #[tokio::test]
    async fn upsert_fills_vendor_with_mac() {
        let Some(oui) = load_oui() else {
            return; // registry unavailable in this build
        };
        let (sink, events) = recording_sink();
        let table: HostTable<Ipv4Addr> = HostTable::new(sink, Some(oui));
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        // 00:00:0c is Cisco's first OUI
        table.upsert(ip, Some("00:00:0c:12:34:56"), None);
        let hosts = host_events(&events);
        assert_eq!(hosts.len(), 1);
        assert_eq!(
            hosts[0].vendor,
            vendor_for_mac(oui, "00:00:0c:12:34:56").unwrap_or_default()
        );
    }

    /// observe() kicks reverse DNS only for new hosts; the mDNS batch fills
    /// unnamed hosts only and ignores answers for unknown addresses.
    #[tokio::test]
    async fn observe_kicks_dns_once_and_mdns_batch_fills_names() {
        let kicked = Arc::new(Mutex::new(Vec::<IpAddr>::new()));
        let (ctx, events) = stub_ctx::<Ipv4Addr>(
            &kicked,
            &[("10.0.0.1", "alpha.local"), ("10.0.0.2", "beta.local")],
        );
        let a = Ipv4Addr::new(10, 0, 0, 1);
        let b = Ipv4Addr::new(10, 0, 0, 2);
        assert!(ctx.observe(a, None));
        assert!(!ctx.observe(a, Some("aa:bb:cc:dd:ee:01")));
        assert!(ctx.observe(b, None));
        ctx.table.upsert(b, None, Some("dns-name.example"));
        until_kicked(&kicked, 2).await;

        let unnamed = ctx.unnamed_except(&[]);
        assert_eq!(unnamed, vec![a]);
        ctx.kick_mdns(&unnamed);
        ctx.kick_mdns(&[]); // no-op
        ctx.jobs.wait(Duration::from_secs(5)).await;

        assert_eq!(
            kicked.lock().unwrap().as_slice(),
            &[IpAddr::V4(a), IpAddr::V4(b)]
        );
        let entries = ctx.table.entries();
        assert_eq!(entries[0].hostname, "alpha.local");
        assert_eq!(entries[0].mac, "aa:bb:cc:dd:ee:01");
        // DNS name kept, mDNS answer for b was never requested
        assert_eq!(entries[1].hostname, "dns-name.example");
        // a consumer upserting events by ip ends with the same table
        let mut upserted: BTreeMap<String, HostEntry> = BTreeMap::new();
        for host in host_events(&events) {
            upserted.insert(host.ip.clone(), host);
        }
        let from_events: Vec<HostEntry> = upserted.into_values().collect();
        assert_eq!(format!("{from_events:?}"), format!("{entries:?}"));
    }

    /// Progress is throttled, starts at 0 and always ends with done == total.
    #[test]
    fn progress_is_throttled_and_completes() {
        let (sink, events) = recording_sink();
        let progress = Progress::new(1000, sink);
        progress.start();
        for _ in 0..1000 {
            progress.tick();
        }
        progress.tick(); // overshoot is ignored
        let seen: Vec<(u64, u64)> = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                DiscoveryEvent::Progress { done, total } => Some((*done, *total)),
                _ => None,
            })
            .collect();
        assert_eq!(seen.first(), Some(&(0, 1000)));
        assert_eq!(seen.last(), Some(&(1000, 1000)));
        assert!(
            seen.len() <= Progress::EVENTS as usize + 2,
            "{}",
            seen.len()
        );
        assert!(seen.windows(2).all(|w| w[0].0 < w[1].0));
    }

    /// Cancellation: dropping the job set aborts pending lookups, so they
    /// never write (or emit) after the scan is gone.
    #[tokio::test]
    async fn dropping_dns_jobs_aborts_them() {
        let jobs = DnsJobs::default();
        let finished = Arc::new(AtomicBool::new(false));
        let flag = finished.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            flag.store(true, Ordering::Relaxed);
        });
        let abort = handle.abort_handle();
        jobs.push(handle);
        drop(jobs);
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
        assert!(!finished.load(Ordering::Relaxed));
    }

    /// The bounded wait aborts lookups exceeding the limit.
    #[tokio::test]
    async fn dns_wait_is_bounded() {
        let jobs = DnsJobs::default();
        let handle = tokio::spawn(tokio::time::sleep(Duration::from_secs(60)));
        let abort = handle.abort_handle();
        jobs.push(handle);
        jobs.push(tokio::spawn(async {}));
        let started = Instant::now();
        jobs.wait(Duration::from_millis(100)).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
    }

    /// The settle phase ends once quiet, bounded by the limit.
    #[tokio::test]
    async fn settle_ends_when_quiet_or_at_limit() {
        let quiet = Duration::from_millis(250);
        let started = Instant::now();
        settle(Duration::from_secs(5), quiet, || false).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= quiet && elapsed < Duration::from_secs(2),
            "{elapsed:?}"
        );

        let started = Instant::now();
        settle(Duration::from_millis(400), quiet, || true).await; // never quiet
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(400) && elapsed < Duration::from_secs(3),
            "{elapsed:?}"
        );
    }

    #[test]
    fn discovery_method_parse_and_defaults() {
        for method in [
            DiscoveryMethod::Auto,
            DiscoveryMethod::Arp,
            DiscoveryMethod::Icmp,
            DiscoveryMethod::Both,
        ] {
            assert_eq!(
                method.to_string().parse::<DiscoveryMethod>().unwrap(),
                method
            );
        }
        assert_eq!(
            "ARP".parse::<DiscoveryMethod>().unwrap(),
            DiscoveryMethod::Arp
        );
        assert!("tcp".parse::<DiscoveryMethod>().is_err());
        let options = DiscoveryOptions {
            ping_timeout: Duration::from_secs(1),
            ..Default::default()
        };
        assert_eq!(options.method, DiscoveryMethod::Auto);
        assert_eq!(options.concurrency, DEFAULT_CONCURRENCY);
        assert_eq!(options.arp_rate_pps, DEFAULT_ARP_RATE_PPS);
    }

    /// The streaming scan future is `Send` (the TUI spawns and aborts it).
    #[test]
    fn scan_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        let cidr: IpCidr = "127.0.0.1/32".parse().unwrap();
        let interface = NetworkInterface {
            name: "lo".into(),
            description: String::new(),
            index: 1,
            mac: None,
            ips: vec![],
            flags: 0,
        };
        let options = DiscoveryOptions::default();
        let future = scan_hosts_with_events(&cidr, &interface, &options, |_| {});
        assert_send(&future);
    }

    /// An oversized range is refused before any socket is opened.
    #[tokio::test]
    async fn scan_refuses_oversized_v4_range() {
        let cidr: IpCidr = "10.0.0.0/8".parse().unwrap();
        let interface = NetworkInterface {
            name: "none0".into(),
            description: String::new(),
            index: 0,
            mac: None,
            ips: vec![],
            flags: 0,
        };
        let err = scan_hosts(&cidr, &interface, &DiscoveryOptions::default())
            .await
            .expect_err("a /8 must be refused");
        assert!(err.to_string().contains("enumeration cap"), "{err}");
    }

    /// The ARP request is sourced from the interface address on the
    /// target's subnet.
    #[test]
    fn arp_request_source_matches_target_subnet() {
        let interface = NetworkInterface {
            name: "eth0".into(),
            description: String::new(),
            index: 2,
            mac: Some(MacAddr::new(2, 0, 0, 0, 0, 1)),
            ips: vec![
                "10.1.0.1/16".parse().unwrap(),
                "192.168.1.10/24".parse().unwrap(),
            ],
            flags: 0,
        };
        let frame = build_arp_request(&interface, Ipv4Addr::new(192, 168, 1, 77)).unwrap();
        // ARP sender protocol address: ethernet header 14 + offset 14
        assert_eq!(&frame[28..32], &[192, 168, 1, 10]);
        assert_eq!(&frame[38..42], &[192, 168, 1, 77]);
        let frame = build_arp_request(&interface, Ipv4Addr::new(172, 16, 0, 1)).unwrap();
        assert_eq!(&frame[28..32], &[10, 1, 0, 1]);
    }

    /// Direct unit test for `merge_nd_snapshot`: inserts an NDP-only host
    /// with its MAC, fills an empty MAC of a known host, never overwrites
    /// an existing non-empty MAC, and kicks reverse DNS exactly for the
    /// newly inserted host.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn merge_nd_snapshot_inserts_fills_and_kicks_dns() {
        let known_with_mac: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let known_no_mac: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let ndp_only: Ipv6Addr = "fe80::4242".parse().unwrap();

        let kicked = Arc::new(Mutex::new(Vec::<IpAddr>::new()));
        let (ctx, events) = stub_ctx::<Ipv6Addr>(&kicked, &[]);
        ctx.table.upsert(
            known_with_mac,
            Some("aa:aa:aa:aa:aa:aa"),
            Some("existing.example"),
        );
        ctx.table.upsert(known_no_mac, None, None);
        events.lock().unwrap().clear();

        let snapshot = BTreeMap::from([
            (
                known_no_mac,
                MacAddr::new(0x11, 0x22, 0x33, 0x44, 0x55, 0x66),
            ),
            (ndp_only, MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)),
            // must NOT clobber the existing MAC of known_with_mac
            (
                known_with_mac,
                MacAddr::new(0xde, 0xad, 0xbe, 0xef, 0x00, 0x01),
            ),
        ]);

        assert!(merge_nd_snapshot(&ctx, snapshot));

        // (a) NDP-only host inserted with its MAC
        // (b) empty MAC of a known host filled
        // (c) existing non-empty MAC not overwritten
        {
            let guard = lock(&ctx.table.hosts);
            assert_eq!(guard[&ndp_only].mac, "aa:bb:cc:dd:ee:ff");
            assert_eq!(guard[&known_no_mac].mac, "11:22:33:44:55:66");
            assert_eq!(guard[&known_with_mac].mac, "aa:aa:aa:aa:aa:aa");
            assert_eq!(guard[&known_with_mac].hostname, "existing.example");
        }
        // one event per changed host, none for the unchanged one
        let mut changed: Vec<String> = host_events(&events).into_iter().map(|h| h.ip).collect();
        changed.sort();
        assert_eq!(
            changed,
            vec!["2001:db8::2".to_string(), "fe80::4242".to_string()]
        );

        // (d) reverse DNS kicked exactly for the newly inserted host
        until_kicked(&kicked, 1).await;
        assert_eq!(kicked.lock().unwrap().as_slice(), &[IpAddr::V6(ndp_only)]);
    }

    /// The late-discovery insert path of the final merge: hosts whose
    /// first NS/NA arrived during the settle window (absent from the map
    /// the sweep built) must appear in the result with their MAC, not be
    /// dropped. The kernel neighbor cache fills MACs of known hosts but
    /// must not register cache-only addresses.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn finalize_v6_result_inserts_late_ndp_hosts() {
        let sweep_host: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let cache_host: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let late_host: Ipv6Addr = "fe80::4242".parse().unwrap();
        let cache_only: Ipv6Addr = "2001:db8::3".parse().unwrap();

        let kicked = Arc::new(Mutex::new(Vec::<IpAddr>::new()));
        let (ctx, _events) = stub_ctx::<Ipv6Addr>(&kicked, &[]);
        ctx.table.upsert(sweep_host, None, None);
        ctx.table.upsert(cache_host, None, None);

        let nd_snapshot = BTreeMap::from([
            (sweep_host, MacAddr::new(0x11, 0x22, 0x33, 0x44, 0x55, 0x66)),
            (late_host, MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)),
        ]);
        let neighbor_cache = vec![
            (cache_host, "22:22:22:22:22:22".to_string()),
            (cache_only, "33:33:33:33:33:33".to_string()),
        ];

        let result = finalize_v6_result(&ctx, nd_snapshot, &neighbor_cache);

        // late NDP-only host inserted into the result with its MAC
        let late = result
            .iter()
            .find(|e| e.ip == late_host.to_string())
            .expect("late NDP host must not be dropped");
        assert_eq!(late.mac, "aa:bb:cc:dd:ee:ff");
        // known hosts: MAC filled from the snapshot, respectively the
        // kernel cache (which must not register the cache-only address)
        assert_eq!(
            result
                .iter()
                .find(|e| e.ip == sweep_host.to_string())
                .unwrap()
                .mac,
            "11:22:33:44:55:66"
        );
        assert_eq!(
            result
                .iter()
                .find(|e| e.ip == cache_host.to_string())
                .unwrap()
                .mac,
            "22:22:22:22:22:22"
        );
        assert!(result.iter().all(|e| e.ip != cache_only.to_string()));

        // reverse DNS kicked for the inserted late host only
        until_kicked(&kicked, 1).await;
        assert_eq!(kicked.lock().unwrap().as_slice(), &[IpAddr::V6(late_host)]);
    }

    /// Live test: surge_ping 0.8 ICMP::V6 against ::1. Works unprivileged
    /// here (net.ipv4.ping_group_range = 0 2147483647). Run with:
    ///   cargo test --bin netscanner live_ping_v6_loopback -- --ignored
    #[tokio::test]
    #[ignore]
    async fn live_ping_v6_loopback() {
        let config = Config::builder().kind(ICMP::V6).build();
        let client = Client::new(&config).expect("cannot create v6 client");
        let mut pinger = client
            .pinger(IpAddr::V6(Ipv6Addr::LOCALHOST), PingIdentifier(random()))
            .await;
        pinger.timeout(Duration::from_secs(2));
        let (_packet, dur) = pinger
            .ping(PingSequence(1), &[0; 56])
            .await
            .expect("::1 should answer");
        assert!(dur < Duration::from_secs(1));
    }
}
