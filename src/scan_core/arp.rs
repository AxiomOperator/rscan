//! ARP-first IPv4 discovery helpers: on-link detection, method planning
//! and the rate-limited ARP sweep in rounds.
//!
//! ARP only reaches hosts on the interface's own broadcast domain, so the
//! sweep is used for ranges that are *on-link* (overlap one of the
//! interface's IPv4 networks); routed ranges fall back to ICMP.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cidr::Ipv4Cidr;
use color_eyre::eyre::{Result, eyre};
use ipnetwork::IpNetwork;
use pnet::datalink::NetworkInterface;
use pnet::util::MacAddr;

use super::capture::lock;
use super::discovery::{DiscoveryMethod, send_arp_request};

/// Extra ARP rounds (after the first) for addresses that have not replied.
pub const ARP_EXTRA_ROUNDS: u32 = 2;
/// Pause between ARP rounds, so replies to the previous round can arrive.
pub const ARP_ROUND_GAP: Duration = Duration::from_millis(500);

/// Whether `cidr` overlaps one of the interface's IPv4 networks (CIDRs are
/// either nested or disjoint, so overlap == one contains the other's base).
/// Host routes (`/32`, e.g. cloud VMs or point-to-point links) do not make
/// anything on-link.
pub fn ipv4_on_link(networks: &[IpNetwork], cidr: &Ipv4Cidr) -> bool {
    networks.iter().any(|net| match net {
        IpNetwork::V4(n) if n.prefix() < 32 => {
            cidr.contains(&n.network()) || n.contains(cidr.first_address())
        }
        _ => false,
    })
}

/// Whether ARP can be sent on `interface`: an Ethernet-like interface with
/// a real MAC and an IPv4 source address (loopback, tun/wireguard and
/// other point-to-point links cannot ARP).
pub fn arp_capable(interface: &NetworkInterface) -> bool {
    !interface.is_loopback()
        && !interface.is_point_to_point()
        && interface.mac.is_some_and(|mac| mac != MacAddr::zero())
        && interface.ips.iter().any(|ip| ip.is_ipv4())
}

/// What an IPv4 discovery scan does, derived from [`DiscoveryMethod`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V4Plan {
    /// ARP-sweep every address of the range (any ARP reply = alive).
    pub arp_sweep: bool,
    /// ICMP-ping every address of the range.
    pub icmp: bool,
    /// After an ICMP-only sweep, ARP the hosts that answered to learn their
    /// MACs (on-link ranges only).
    pub arp_resolve_alive: bool,
}

impl V4Plan {
    /// Whether the scan needs the ARP reply listener.
    pub fn uses_arp(&self) -> bool {
        self.arp_sweep || self.arp_resolve_alive
    }

    /// The degraded plan when the ARP listener cannot start (no privileges
    /// for a datalink channel): ICMP only, MACs from the kernel ARP cache.
    pub fn icmp_only() -> Self {
        Self {
            arp_sweep: false,
            icmp: true,
            arp_resolve_alive: false,
        }
    }
}

/// Choose the probes for a method. `Auto` uses ARP+ICMP when the range is
/// on-link and ARP is possible, ICMP otherwise. `Arp`/`Both` force the ARP
/// sweep even when on-link detection says no (a second subnet on the same
/// L2 segment still answers), but error when the interface cannot ARP.
pub fn plan_v4(method: DiscoveryMethod, on_link: bool, arp_capable: bool) -> Result<V4Plan> {
    let arp_possible = on_link && arp_capable;
    match method {
        DiscoveryMethod::Auto => Ok(V4Plan {
            arp_sweep: arp_possible,
            icmp: true,
            arp_resolve_alive: false,
        }),
        DiscoveryMethod::Icmp => Ok(V4Plan {
            arp_sweep: false,
            icmp: true,
            arp_resolve_alive: arp_possible,
        }),
        DiscoveryMethod::Arp | DiscoveryMethod::Both if !arp_capable => Err(eyre!(
            "ARP discovery needs an Ethernet-like interface with a MAC and an IPv4 address"
        )),
        DiscoveryMethod::Arp => Ok(V4Plan {
            arp_sweep: true,
            icmp: false,
            arp_resolve_alive: false,
        }),
        DiscoveryMethod::Both => Ok(V4Plan {
            arp_sweep: true,
            icmp: true,
            arp_resolve_alive: false,
        }),
    }
}

/// The interface's own IPv4 addresses inside `cidr` (they never answer
/// their own ARP requests, so the sweep registers them explicitly).
pub fn own_addresses_in(interface: &NetworkInterface, cidr: &Ipv4Cidr) -> Vec<Ipv4Addr> {
    interface
        .ips
        .iter()
        .filter_map(|net| match net.ip() {
            IpAddr::V4(v4) if cidr.contains(&v4) => Some(v4),
            _ => None,
        })
        .collect()
}

/// Offset of the `index`-th packet from the start of a round at
/// `rate_pps` packets per second (`0` = unpaced).
pub fn pacing_offset(index: usize, rate_pps: u32) -> Duration {
    if rate_pps == 0 {
        return Duration::ZERO;
    }
    Duration::from_secs_f64(index as f64 / f64::from(rate_pps))
}

/// Targets of the next retry round: those that have not replied yet.
pub fn pending_targets(
    targets: &[Ipv4Addr],
    replied: &BTreeMap<Ipv4Addr, MacAddr>,
) -> Vec<Ipv4Addr> {
    targets
        .iter()
        .copied()
        .filter(|ip| !replied.contains_key(ip))
        .collect()
}

/// Round configuration for [`run_arp_rounds`].
#[derive(Debug, Clone, Copy)]
pub struct ArpRounds {
    /// Packets per second (`0` = unpaced).
    pub rate_pps: u32,
    /// Retry rounds after the first one.
    pub extra_rounds: u32,
    /// Pause between rounds.
    pub gap: Duration,
}

/// Sleep for `duration` in short slices, returning `false` early when
/// `stop` is set.
fn sleep_unless_stopped(duration: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(50)));
    }
}

/// Blocking ARP sweep in rounds: round one requests every target, each
/// retry round only those absent from `replied` (the listener's capture
/// map). Paced at `rounds.rate_pps`; returns early when `stop` is set.
/// `on_first_round_sent` is called once per target of the first round
/// (progress reporting). Run it on a blocking thread.
pub fn run_arp_rounds(
    interface: &NetworkInterface,
    targets: &[Ipv4Addr],
    rounds: ArpRounds,
    replied: &Mutex<BTreeMap<Ipv4Addr, MacAddr>>,
    stop: &AtomicBool,
    on_first_round_sent: &(dyn Fn() + Send + Sync),
) {
    let mut pending = targets.to_vec();
    for round in 0..=rounds.extra_rounds {
        if round > 0 {
            if !sleep_unless_stopped(rounds.gap, stop) {
                return;
            }
            pending = pending_targets(&pending, &lock(replied));
        }
        if pending.is_empty() {
            return;
        }
        let round_start = Instant::now();
        for (i, ip) in pending.iter().enumerate() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let due = round_start + pacing_offset(i, rounds.rate_pps);
            let now = Instant::now();
            if due > now {
                std::thread::sleep(due - now);
            }
            send_arp_request(interface, *ip);
            if round == 0 {
                on_first_round_sent();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(list: &[&str]) -> Vec<IpNetwork> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn cidr(s: &str) -> Ipv4Cidr {
        s.parse().unwrap()
    }

    #[test]
    fn on_link_detection() {
        let ifnets = nets(&["192.168.1.10/24", "fe80::1/64"]);
        assert!(ipv4_on_link(&ifnets, &cidr("192.168.1.0/24")));
        // narrower range inside the subnet
        assert!(ipv4_on_link(&ifnets, &cidr("192.168.1.128/25")));
        assert!(ipv4_on_link(&ifnets, &cidr("192.168.1.42/32")));
        // wider range containing the subnet
        assert!(ipv4_on_link(&ifnets, &cidr("192.168.0.0/16")));
        // disjoint / routed
        assert!(!ipv4_on_link(&ifnets, &cidr("192.168.2.0/24")));
        assert!(!ipv4_on_link(&ifnets, &cidr("10.0.0.0/8")));
        // host routes make nothing on-link
        assert!(!ipv4_on_link(&nets(&["10.0.0.5/32"]), &cidr("10.0.0.0/24")));
        assert!(!ipv4_on_link(&[], &cidr("10.0.0.0/24")));
    }

    #[test]
    fn method_selection() {
        let plan = |m, on, cap| plan_v4(m, on, cap).unwrap();
        // Auto: ARP+ICMP on-link, ICMP otherwise
        assert_eq!(
            plan(DiscoveryMethod::Auto, true, true),
            V4Plan {
                arp_sweep: true,
                icmp: true,
                arp_resolve_alive: false
            }
        );
        assert_eq!(
            plan(DiscoveryMethod::Auto, false, true),
            V4Plan::icmp_only()
        );
        assert_eq!(
            plan(DiscoveryMethod::Auto, true, false),
            V4Plan::icmp_only()
        );
        // Icmp: still resolves MACs of alive on-link hosts
        let icmp = plan(DiscoveryMethod::Icmp, true, true);
        assert!(icmp.icmp && !icmp.arp_sweep && icmp.arp_resolve_alive);
        assert_eq!(
            plan(DiscoveryMethod::Icmp, false, true),
            V4Plan::icmp_only()
        );
        // Arp/Both are forced even off-link, but need an ARP-capable link
        let arp = plan(DiscoveryMethod::Arp, false, true);
        assert!(arp.arp_sweep && !arp.icmp);
        let both = plan(DiscoveryMethod::Both, false, true);
        assert!(both.arp_sweep && both.icmp);
        assert!(plan_v4(DiscoveryMethod::Arp, true, false).is_err());
        assert!(plan_v4(DiscoveryMethod::Both, true, false).is_err());
        assert!(plan(DiscoveryMethod::Auto, true, true).uses_arp());
        assert!(!V4Plan::icmp_only().uses_arp());
    }

    #[test]
    fn pacing_and_retry_targets() {
        assert_eq!(pacing_offset(0, 1000), Duration::ZERO);
        assert_eq!(pacing_offset(500, 1000), Duration::from_millis(500));
        assert_eq!(pacing_offset(256, 0), Duration::ZERO);

        let targets: Vec<Ipv4Addr> = (1..=4).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect();
        let replied = BTreeMap::from([
            (Ipv4Addr::new(10, 0, 0, 2), MacAddr::zero()),
            (Ipv4Addr::new(10, 0, 0, 9), MacAddr::zero()),
        ]);
        assert_eq!(
            pending_targets(&targets, &replied),
            vec![
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 3),
                Ipv4Addr::new(10, 0, 0, 4)
            ]
        );
    }

    #[test]
    fn rounds_stop_immediately_when_cancelled() {
        let interface = NetworkInterface {
            name: "none0".into(),
            description: String::new(),
            index: 0,
            mac: None, // build_arp_request bails out: nothing is sent
            ips: vec![],
            flags: 0,
        };
        let stop = AtomicBool::new(true);
        let sent = std::sync::atomic::AtomicUsize::new(0);
        let started = Instant::now();
        run_arp_rounds(
            &interface,
            &[Ipv4Addr::new(10, 0, 0, 1)],
            ArpRounds {
                rate_pps: 1,
                extra_rounds: 2,
                gap: Duration::from_secs(5),
            },
            &Mutex::new(BTreeMap::new()),
            &stop,
            &|| {
                sent.fetch_add(1, Ordering::Relaxed);
            },
        );
        assert_eq!(sent.load(Ordering::Relaxed), 0);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn own_addresses_filtered_to_range() {
        let interface = NetworkInterface {
            name: "eth0".into(),
            description: String::new(),
            index: 2,
            mac: Some(MacAddr::new(2, 0, 0, 0, 0, 1)),
            ips: nets(&["192.168.1.10/24", "10.1.0.1/16", "fe80::1/64"]),
            flags: 0,
        };
        assert_eq!(
            own_addresses_in(&interface, &cidr("192.168.1.0/24")),
            vec![Ipv4Addr::new(192, 168, 1, 10)]
        );
        assert!(arp_capable(&interface));
        let lo = NetworkInterface {
            mac: Some(MacAddr::zero()),
            ..interface
        };
        assert!(!arp_capable(&lo));
    }
}
