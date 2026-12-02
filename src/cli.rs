use std::collections::HashMap;
use std::future::Future;
use std::io::{IsTerminal, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use cidr::IpCidr;
use clap::builder::{PossibleValuesParser, RangedU64ValueParser, TypedValueParser};
use clap::{Args, Parser, Subcommand, ValueEnum};
use color_eyre::eyre::{Result, eyre};
use dns_lookup::lookup_host;
use pnet::datalink::NetworkInterface;
use serde::Serialize;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use crate::cli_output::{self, Format, Output, PortsResult, Record};
use crate::scan_core::{
    HostEntry, PortEntry,
    discovery::{
        DEFAULT_ARP_RATE_PPS, DEFAULT_CONCURRENCY, DiscoveryEvent, DiscoveryMethod,
        DiscoveryOptions, resolve_hostname, scan_hosts_with_events,
    },
    interfaces::{
        find_interface_by_name, is_unicast_link_local_v6, list_interfaces, pick_default_interface,
    },
    ports::{
        DEFAULT_DETECT_TIMEOUT, DEFAULT_TIMEOUT, POOL_SIZE, PortScanOptions, ScanTechnique,
        all_ports, detect_services, is_permission_denied, scan_ports,
    },
    watch::{DEFAULT_MISSING, WatchEvent, WatchState, Watcher},
    wifi::scan_wifi,
};
use crate::utils::version;

#[derive(Parser, Debug)]
#[command(
    author,
    version = version(),
    about,
    long_about = "Terminal Network scanner & diagnostic tool with a modern TUI.\n\n\
Run without a subcommand to start the interactive TUI, or use a subcommand for \
one-shot, scriptable scans that print results to stdout — designed to be easy \
to consume for humans and LLM agents alike (use --json or --format ndjson|csv \
for stable machine output)."
)]
pub struct Cli {
    #[arg(
        short,
        long,
        value_name = "FLOAT",
        hide = true,
        help = "Tick rate, i.e. number of ticks per second (TUI only)",
        default_value_t = 1.0
    )]
    pub tick_rate: f64,

    #[arg(
        short,
        long,
        value_name = "FLOAT",
        hide = true,
        help = "Frame rate, i.e. number of frames per second (TUI only)",
        default_value_t = 10.0
    )]
    pub frame_rate: f64,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Output options shared by the one-shot subcommands.
#[derive(Args, Debug, Clone, Default)]
pub struct OutputArgs {
    /// Output format
    #[arg(long, value_enum, value_name = "FORMAT", help_heading = "Output")]
    pub format: Option<Format>,

    /// Output results as JSON (alias for --format json)
    #[arg(long, conflicts_with = "format", help_heading = "Output")]
    pub json: bool,

    /// Write results to FILE instead of stdout (never follows a symlink)
    #[arg(short, long, value_name = "FILE", help_heading = "Output")]
    pub output: Option<PathBuf>,
}

impl OutputArgs {
    pub fn format(&self) -> Format {
        if self.json {
            Format::Json
        } else {
            self.format.unwrap_or_default()
        }
    }

    fn open(&self, command: &'static str) -> Output {
        Output::open(command, self.format(), self.output.as_deref())
    }
}

/// Host-discovery tuning shared by `scan` and `watch`.
#[derive(Args, Debug, Clone)]
pub struct DiscoveryArgs {
    /// IPv4 probing method: auto (ARP+ICMP on-link, ICMP for routed ranges),
    /// arp, icmp or both. IPv6 always uses ICMPv6 + neighbor discovery
    #[arg(
        long,
        value_name = "METHOD",
        default_value = "auto",
        value_parser = PossibleValuesParser::new(["auto", "arp", "icmp", "both"])
            .map(|s| s.parse::<DiscoveryMethod>().unwrap_or_default()),
        help_heading = "Discovery"
    )]
    pub method: DiscoveryMethod,

    /// ICMP pings in flight at once
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_CONCURRENCY,
        value_parser = RangedU64ValueParser::<usize>::new().range(1..),
        help_heading = "Discovery"
    )]
    pub concurrency: usize,

    /// ARP requests per second
    #[arg(
        long = "arp-rate",
        value_name = "PPS",
        default_value_t = DEFAULT_ARP_RATE_PPS,
        value_parser = clap::value_parser!(u32).range(1..),
        help_heading = "Discovery"
    )]
    pub arp_rate: u32,
}

impl DiscoveryArgs {
    fn options(&self, timeout_secs: u64) -> DiscoveryOptions {
        DiscoveryOptions {
            ping_timeout: Duration::from_secs(timeout_secs),
            method: self.method,
            concurrency: self.concurrency,
            arp_rate_pps: self.arp_rate,
            ..Default::default()
        }
    }
}

/// Output formats of `watch`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum WatchFormat {
    /// Timestamped human-readable lines (default)
    #[default]
    Table,
    /// Newline-delimited JSON events
    Ndjson,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Discover live hosts on one or more networks (ARP/ping sweep + reverse DNS + vendor lookup)
    #[command(
        long_about = "Discover live hosts on one or more networks.\n\nOn-link IPv4 ranges are swept with ARP and ICMP (--method), routed\nranges with ICMP; MAC addresses, hostnames (reverse DNS / mDNS) and\nhardware vendors (OUI) are resolved for each live host. Requires root,\nCAP_NET_RAW or a setuid binary for raw sockets.\n\nIPv6 ranges up to /120 are pinged address by address; larger ranges\nfall back to neighbor discovery (multicast ping to ff02::1/ff02::2 plus\nthe kernel neighbor cache). Link-local targets take a %interface zone,\ne.g. fe80::1%eno1.\n\nSeveral targets are scanned one after another and merged into one\nhost list (de-duplicated, sorted by IP).\n\nExamples:\n  netscanner scan 192.168.1.0/24\n  netscanner scan 192.168.1.1 --json\n  netscanner scan 10.0.0.0/24 10.0.1.0/24 --format csv -o hosts.csv\n  netscanner scan 192.168.1.0/24 --format ndjson     # stream hosts as found\n  netscanner scan 192.168.1.0/24 --method arp --arp-rate 200\n  netscanner scan 2001:db8::/120 --json\n  netscanner scan fe80::1%eno1 --interface eno1\n  netscanner scan 10.0.0.0/24 --interface eth1 --timeout 3"
    )]
    Scan {
        /// CIDR ranges or single IPs to scan, e.g. 192.168.1.0/24 or 192.168.1.1
        #[arg(required = true, value_name = "TARGET")]
        targets: Vec<String>,

        /// Network interface to use (default: first active interface with a private IPv4)
        #[arg(
            short,
            long,
            value_name = "NAME",
            help = "Network interface to scan on"
        )]
        interface: Option<String>,

        /// Per-ping timeout in seconds
        #[arg(
            short = 'T',
            long,
            value_name = "SECONDS",
            default_value_t = 2,
            value_parser = clap::value_parser!(u64).range(1..),
            help = "Per-ping timeout in seconds"
        )]
        timeout: u64,

        #[command(flatten)]
        discovery: DiscoveryArgs,

        #[command(flatten)]
        output: OutputArgs,
    },

    /// Scan for nearby WiFi networks
    #[command(
        long_about = "Scan for nearby WiFi networks using the system's WiFi stack (iw/nmcli on Linux).\n\nExamples:\n  netscanner wifi\n  netscanner wifi --json"
    )]
    Wifi {
        #[command(flatten)]
        output: OutputArgs,
    },

    /// TCP port-scan one or more hosts
    #[command(
        long_about = "TCP port-scan one or more hosts.\n\nBy default the top ~1000 common ports are connect-scanned with 64\nconcurrent connections and a 2 second timeout per port. --syn sends\nhalf-open SYN probes instead (IPv4, Linux, root or CAP_NET_RAW; falls\nback to a connect scan with a warning when not permitted). --services\nprobes each open port for its banner, HTTP Server header and TLS\ncertificate names.\n\nLink-local IPv6 targets take a %interface zone, e.g. fe80::1%eno1.\n\nExamples:\n  netscanner ports 192.168.1.1\n  netscanner ports 192.168.1.1 --ports 22,80,443,8000-8100 --json\n  netscanner ports 192.168.1.1 --ports all --syn\n  netscanner ports 192.168.1.1 192.168.1.2 --services --format csv\n  netscanner ports fe80::1%eno1 --json"
    )]
    Ports {
        /// IP addresses or hostnames of the target hosts
        #[arg(required = true, value_name = "TARGET")]
        targets: Vec<String>,

        /// Ports to scan: comma-separated ports and ranges, or `all` (default: common ports)
        #[arg(
            short,
            long,
            value_name = "SPEC",
            help = "Ports to scan, e.g. 22,80,443,8000-8100 or all (default: common ports)"
        )]
        ports: Option<String>,

        /// Per-port connect timeout in seconds
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = 2,
            value_parser = clap::value_parser!(u64).range(1..),
            help = "Per-port timeout in seconds (SYN scan: wait for late replies)"
        )]
        timeout: u64,

        /// Half-open SYN scan (IPv4; needs root or CAP_NET_RAW, else falls back to connect)
        #[arg(long)]
        syn: bool,

        /// Detect services on open ports (banner, HTTP Server header, TLS names)
        #[arg(long)]
        services: bool,

        /// Concurrent connections (SYN scan: SYNs per burst)
        #[arg(
            long,
            value_name = "N",
            default_value_t = POOL_SIZE,
            value_parser = RangedU64ValueParser::<usize>::new().range(1..)
        )]
        concurrency: usize,

        #[command(flatten)]
        output: OutputArgs,
    },

    /// List network interfaces
    #[command(
        long_about = "List network interfaces and their addresses.\n\nThe interface marked active is used by default for `netscanner scan`.\n\nExamples:\n  netscanner interfaces\n  netscanner interfaces --json"
    )]
    Interfaces {
        #[command(flatten)]
        output: OutputArgs,
    },

    /// Rescan networks periodically and report hosts that join, leave or change
    #[command(
        long_about = "Rescan one or more networks periodically and report changes.\n\nKeeps a host table with first/last-seen times. After every scan it\nreports `joined` (new or returning IP), `left` (not seen for --missing\nconsecutive scans), `changed` (MAC or hostname changed) and a scan\nsummary. --state FILE keeps the table across restarts. Stops on\nCtrl-C / SIGTERM (or after --count scans).\n\nExamples:\n  netscanner watch 192.168.1.0/24\n  netscanner watch 192.168.1.0/24 --interval 300 --format ndjson -o events.ndjson\n  netscanner watch 10.0.0.0/24 --state ~/.cache/lan-hosts.json --missing 3"
    )]
    Watch {
        /// CIDR ranges or single IPs to watch
        #[arg(required = true, value_name = "TARGET")]
        targets: Vec<String>,

        /// Network interface to use (default: first active interface with a private IPv4)
        #[arg(short, long, value_name = "NAME")]
        interface: Option<String>,

        /// Per-ping timeout in seconds
        #[arg(
            short = 'T',
            long,
            value_name = "SECONDS",
            default_value_t = 2,
            value_parser = clap::value_parser!(u64).range(1..)
        )]
        timeout: u64,

        #[command(flatten)]
        discovery: DiscoveryArgs,

        /// Seconds between scan starts (a slower scan starts the next one right away)
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = 60,
            value_parser = clap::value_parser!(u64).range(1..)
        )]
        interval: u64,

        /// Consecutive missed scans before a host is reported as `left`
        #[arg(
            long,
            value_name = "N",
            default_value_t = DEFAULT_MISSING,
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        missing: u32,

        /// Stop after N scans (default: run until interrupted)
        #[arg(
            long,
            value_name = "N",
            value_parser = clap::value_parser!(u64).range(1..)
        )]
        count: Option<u64>,

        /// Load the host table from FILE at start and save it after every scan
        #[arg(long, value_name = "FILE")]
        state: Option<PathBuf>,

        /// Output format
        #[arg(long, value_enum, default_value_t = WatchFormat::Table, help_heading = "Output")]
        format: WatchFormat,

        /// Write events to FILE instead of stdout (never follows a symlink)
        #[arg(short, long, value_name = "FILE", help_heading = "Output")]
        output: Option<PathBuf>,
    },
}

/// Execute a CLI subcommand (everything except the TUI).
///
/// Exit codes: 0 success, 1 scan/runtime error (reported in the selected
/// format), 2 usage error (from clap).
pub async fn run(command: Command) -> Result<()> {
    use crate::cli_output::*;

    match command {
        Command::Scan {
            targets,
            interface,
            timeout,
            discovery,
            output,
        } => {
            let mut out = output.open("scan");
            cmd_scan(
                &mut out,
                &targets,
                interface.as_deref(),
                &discovery.options(timeout),
            )
            .await;
            out.finish();
        }
        Command::Wifi { output } => {
            let mut out = output.open("wifi");
            match scan_wifi().await {
                Ok(networks) => match out.format() {
                    Format::Table => {
                        let r = print_wifi_table(out.writer(), &networks);
                        out.check(r);
                    }
                    Format::Json => out.json(&networks),
                    Format::Ndjson => {
                        for n in &networks {
                            out.record(&Record::Network(n));
                        }
                        out.done(networks.len());
                    }
                    Format::Csv => out.csv(WIFI_CSV_HEADER, wifi_csv_rows(&networks)),
                },
                Err(e) => out.fail(&format!("{e:#}")),
            }
            out.finish();
        }
        Command::Ports {
            targets,
            ports,
            timeout,
            syn,
            services,
            concurrency,
            output,
        } => {
            let mut out = output.open("ports");
            let options = PortScanOptions {
                technique: if syn {
                    ScanTechnique::Syn
                } else {
                    ScanTechnique::Connect
                },
                concurrency,
                timeout: Duration::from_secs(timeout),
                detect_services: services,
            };
            cmd_ports(&mut out, &targets, ports.as_deref(), options).await;
            out.finish();
        }
        Command::Interfaces { output } => {
            let mut out = output.open("interfaces");
            let interfaces = list_interfaces();
            match out.format() {
                Format::Table => {
                    let r = print_interfaces_table(out.writer(), &interfaces);
                    out.check(r);
                }
                Format::Json => out.json(&interfaces),
                Format::Ndjson => {
                    for i in &interfaces {
                        out.record(&Record::Interface(i));
                    }
                    out.done(interfaces.len());
                }
                Format::Csv => out.csv(INTERFACES_CSV_HEADER, interfaces_csv_rows(&interfaces)),
            }
            out.finish();
        }
        Command::Watch {
            targets,
            interface,
            timeout,
            discovery,
            interval,
            missing,
            count,
            state,
            format,
            output,
        } => {
            let format = match format {
                WatchFormat::Table => Format::Table,
                WatchFormat::Ndjson => Format::Ndjson,
            };
            let mut out = Output::open("watch", format, output.as_deref());
            let settings = WatchSettings {
                interval: Duration::from_secs(interval),
                missing,
                count,
                state,
            };
            cmd_watch(
                &mut out,
                &targets,
                interface.as_deref(),
                &discovery.options(timeout),
                &settings,
            )
            .await;
            out.finish();
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------

async fn cmd_scan(
    out: &mut Output,
    targets: &[String],
    interface: Option<&str>,
    options: &DiscoveryOptions,
) {
    let plans = match plan_scans(targets, interface) {
        Ok(plans) => plans,
        Err(e) => out.fail(&format!("{e:#}")),
    };
    let ndjson = out.format() == Format::Ndjson;
    // -- a live progress line only for humans watching a terminal
    let progress = out.format() == Format::Table && std::io::stderr().is_terminal();
    let multi = targets.len() > 1;

    let mut hosts = HostSet::default();
    for (target, (cidr, iface)) in targets.iter().zip(&plans) {
        let result = discover(cidr, iface, options, |event| match event {
            DiscoveryEvent::Host(host) => {
                if let Some(host) = hosts.upsert(host)
                    && ndjson
                {
                    out.record(&Record::Host(host));
                }
            }
            DiscoveryEvent::Progress { done, total } if progress => {
                let pct = (done * 100).checked_div(total).unwrap_or(100);
                eprint!("\r\x1b[K{target}: {pct:>3}% ({done}/{total} probes)");
            }
            DiscoveryEvent::Settling if progress => {
                eprint!("\r\x1b[K{target}: waiting for late replies...");
            }
            _ => {}
        })
        .await;
        if progress {
            eprint!("\r\x1b[K");
        }
        match result {
            Ok(found) => {
                for host in found {
                    if let Some(host) = hosts.upsert(host)
                        && ndjson
                    {
                        out.record(&Record::Host(host));
                    }
                }
            }
            Err(e) if multi => out.fail(&format!("{target}: {e:#}")),
            Err(e) => out.fail(&format!("{e:#}")),
        }
    }

    let hosts = hosts.into_sorted();
    match out.format() {
        Format::Table => {
            let r = cli_output::print_hosts_table(out.writer(), &hosts);
            out.check(r);
        }
        Format::Json => out.json(&hosts),
        Format::Ndjson => out.done(hosts.len()),
        Format::Csv => out.csv(
            cli_output::HOSTS_CSV_HEADER,
            cli_output::hosts_csv_rows(&hosts),
        ),
    }
}

/// Resolve every scan target to (range, interface) before scanning anything.
fn plan_scans(
    targets: &[String],
    interface: Option<&str>,
) -> Result<Vec<(IpCidr, NetworkInterface)>> {
    targets.iter().map(|t| plan_scan(t, interface)).collect()
}

fn plan_scan(target: &str, interface: Option<&str>) -> Result<(IpCidr, NetworkInterface)> {
    let cidr = parse_cidr(target)?;

    let resolve_interface = |name: &str| {
        find_interface_by_name(name)?.ok_or_else(|| {
            eyre!("Interface '{name}' not found. Run `netscanner interfaces` to list available interfaces.")
        })
    };
    let interface = match interface {
        Some(name) => resolve_interface(name)?,
        // -- a %zone on the target implies the interface to scan on
        None => match split_zone(target)?.1 {
            Some(zone) => resolve_interface(zone)?,
            None => pick_default_interface()?,
        },
    };
    Ok((cidr, interface))
}

/// One discovery scan, feeding its events to `on_event` on this task.
async fn discover(
    cidr: &IpCidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
    on_event: impl FnMut(DiscoveryEvent),
) -> Result<Vec<HostEntry>> {
    let (tx, rx) = unbounded_channel();
    let scan = scan_hosts_with_events(cidr, interface, options, move |event| {
        let _ = tx.send(event);
    });
    drive(scan, rx, on_event).await
}

/// Scan all planned ranges (no streaming) and merge the results.
async fn scan_all(
    plans: &[(IpCidr, NetworkInterface)],
    options: &DiscoveryOptions,
) -> Result<Vec<HostEntry>> {
    let mut hosts = HostSet::default();
    for (cidr, iface) in plans {
        for host in discover(cidr, iface, options, |_| {}).await? {
            hosts.upsert(host);
        }
    }
    Ok(hosts.into_sorted())
}

/// Poll `fut` to completion while handing everything received on `rx` to
/// `on_item` (on the calling task, so it may borrow mutably).
async fn drive<T, E>(
    fut: impl Future<Output = T>,
    mut rx: UnboundedReceiver<E>,
    mut on_item: impl FnMut(E),
) -> T {
    tokio::pin!(fut);
    let result = loop {
        tokio::select! {
            biased;
            Some(item) = rx.recv() => on_item(item),
            result = &mut fut => break result,
        }
    };
    while let Ok(item) = rx.try_recv() {
        on_item(item);
    }
    result
}

/// Hosts merged across events and targets: upsert by IP, fill-only.
#[derive(Default)]
struct HostSet(HashMap<String, HostEntry>);

impl HostSet {
    /// Merge `host`; returns the merged entry when it is new or changed.
    fn upsert(&mut self, host: HostEntry) -> Option<&HostEntry> {
        use std::collections::hash_map::Entry;
        match self.0.entry(host.ip.clone()) {
            Entry::Vacant(slot) => Some(slot.insert(host)),
            Entry::Occupied(slot) => {
                let entry = slot.into_mut();
                let mut changed = false;
                for (dst, src) in [
                    (&mut entry.mac, host.mac),
                    (&mut entry.hostname, host.hostname),
                    (&mut entry.vendor, host.vendor),
                ] {
                    if dst.is_empty() && !src.is_empty() {
                        *dst = src;
                        changed = true;
                    }
                }
                changed.then_some(&*entry)
            }
        }
    }

    /// All hosts sorted by IP (IPv4 before IPv6).
    fn into_sorted(self) -> Vec<HostEntry> {
        let mut hosts: Vec<HostEntry> = self.0.into_values().collect();
        hosts.sort_by(|a, b| host_key(&a.ip).cmp(&host_key(&b.ip)));
        hosts
    }
}

/// Sort key: numeric address (zone ignored), unparsable strings last.
fn host_key(ip: &str) -> (bool, Option<IpAddr>, &str) {
    let addr: Option<IpAddr> = ip.split('%').next().and_then(|s| s.parse().ok());
    (addr.is_none(), addr, ip)
}

// ---------------------------------------------------------------------------
// ports
// ---------------------------------------------------------------------------

async fn cmd_ports(
    out: &mut Output,
    targets: &[String],
    ports_spec: Option<&str>,
    mut options: PortScanOptions,
) {
    let ports = match ports_spec.map(parse_ports_arg).transpose() {
        Ok(ports) => ports.unwrap_or_else(|| crate::enums::COMMON_PORTS.to_vec()),
        Err(e) => out.fail(&format!("{e:#}")),
    };
    let parsed: Vec<(IpAddr, Option<u32>)> =
        match targets.iter().map(|t| parse_target_ip(t)).collect() {
            Ok(parsed) => parsed,
            Err(e) => out.fail(&format!("{e:#}")),
        };
    let ndjson = out.format() == Format::Ndjson;
    let multi = targets.len() > 1;

    let mut results: Vec<PortsResult> = Vec::new();
    for (target, (ip, scope_id)) in targets.iter().zip(parsed) {
        let hostname = resolve_hostname(ip).await.unwrap_or_default();
        let ip_str = ip.to_string();

        let mut on_open = |port: u16| {
            if ndjson {
                out.record(&Record::Port { ip: &ip_str, port });
            }
        };
        let mut open = port_scan(ip, scope_id, &ports, &options, &mut on_open).await;
        if let Err(e) = &open
            && options.technique == ScanTechnique::Syn
            && is_permission_denied(e)
        {
            eprintln!("netscanner ports warning: {e:#}; falling back to a TCP connect scan");
            // -- once is enough: the remaining targets use connect too
            options.technique = ScanTechnique::Connect;
            open = port_scan(ip, scope_id, &ports, &options, &mut on_open).await;
        }
        let open = match open {
            Ok(open) => open,
            Err(e) if multi => out.fail(&format!("{target}: {e:#}")),
            Err(e) => out.fail(&format!("{e:#}")),
        };
        // -- scan_ports silently connect-scans IPv6 targets
        let technique = if options.technique == ScanTechnique::Syn && ip.is_ipv4() {
            "syn"
        } else {
            "connect"
        };

        let services = if options.detect_services && !open.is_empty() {
            detect_services(ip, scope_id, &open, DEFAULT_DETECT_TIMEOUT).await
        } else {
            Vec::new()
        };
        if ndjson {
            for service in &services {
                out.record(&Record::Service {
                    ip: &ip_str,
                    service,
                });
            }
        }

        let result = PortsResult {
            entry: PortEntry {
                // plain std Display address — no zone
                ip: ip_str,
                hostname,
                ports: open,
                services,
            },
            technique,
        };
        if ndjson {
            out.record(&Record::Ports(&result));
        }
        results.push(result);
    }

    match out.format() {
        Format::Table => {
            for (i, result) in results.iter().enumerate() {
                let w = out.writer();
                let r = if i > 0 { writeln!(w) } else { Ok(()) }
                    .and_then(|()| cli_output::print_ports_table(w, result));
                out.check(r);
            }
        }
        // -- one target keeps the historical object shape; several give an array
        Format::Json if multi => out.json(&results),
        Format::Json => out.json(&results[0]),
        Format::Ndjson => out.done(results.iter().map(|r| r.entry.ports.len()).sum()),
        Format::Csv => out.csv(
            cli_output::PORTS_CSV_HEADER,
            cli_output::ports_csv_rows(&results),
        ),
    }
}

/// One port scan, feeding open ports to `on_open` as they are found.
async fn port_scan(
    ip: IpAddr,
    scope_id: Option<u32>,
    ports: &[u16],
    options: &PortScanOptions,
    on_open: impl FnMut(u16),
) -> Result<Vec<u16>> {
    let (tx, rx) = unbounded_channel();
    drive(
        scan_ports(ip, scope_id, ports, options, Some(tx)),
        rx,
        on_open,
    )
    .await
}

/// `--ports`: `all` or a port spec (see [`parse_ports_spec`]).
fn parse_ports_arg(spec: &str) -> Result<Vec<u16>> {
    if spec.trim().eq_ignore_ascii_case("all") {
        Ok(all_ports())
    } else {
        parse_ports_spec(spec)
    }
}

// ---------------------------------------------------------------------------
// watch
// ---------------------------------------------------------------------------

struct WatchSettings {
    interval: Duration,
    missing: u32,
    count: Option<u64>,
    state: Option<PathBuf>,
}

/// Non-event NDJSON records of `watch`.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WatchRecord<'a> {
    /// Summary after every scan.
    Scan {
        time: &'a str,
        scan: u64,
        duration_ms: u64,
        /// Hosts seen by this scan.
        hosts_up: usize,
        /// Hosts considered up (seen, or missed fewer than --missing scans).
        present: usize,
        /// All hosts in the table, including those that left.
        known: usize,
        joined: usize,
        left: usize,
        changed: usize,
    },
    /// A scan failed (the watch continues).
    Error {
        time: &'a str,
        scan: u64,
        error: &'a str,
    },
}

async fn cmd_watch(
    out: &mut Output,
    targets: &[String],
    interface: Option<&str>,
    options: &DiscoveryOptions,
    settings: &WatchSettings,
) {
    let plans = match plan_scans(targets, interface) {
        Ok(plans) => plans,
        Err(e) => out.fail(&format!("{e:#}")),
    };
    let mut watcher = match &settings.state {
        Some(path) => match load_state(path, settings.missing) {
            Ok(watcher) => watcher,
            Err(e) => out.fail(&format!("watch state {}: {e}", path.display())),
        },
        None => Watcher::new(settings.missing),
    };

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut ticker = tokio::time::interval(settings.interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut scans: u64 = 0;
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            _ = ticker.tick() => {}
        }
        let started = Instant::now();
        let result = tokio::select! {
            biased;
            () = &mut shutdown => break,
            result = scan_all(&plans, options) => result,
        };
        scans += 1;
        let now = chrono::Local::now().to_rfc3339();
        let duration_ms = started.elapsed().as_millis() as u64;
        match result {
            Ok(hosts) => {
                let events = watcher.apply_scan(&hosts, &now);
                for event in &events {
                    emit_watch_event(out, event);
                }
                let count = |f: fn(&WatchEvent) -> bool| events.iter().filter(|e| f(e)).count();
                let summary = WatchRecord::Scan {
                    time: &now,
                    scan: scans,
                    duration_ms,
                    hosts_up: hosts.len(),
                    present: watcher.present_count(),
                    known: watcher.len(),
                    joined: count(|e| matches!(e, WatchEvent::Joined { .. })),
                    left: count(|e| matches!(e, WatchEvent::Left { .. })),
                    changed: count(|e| matches!(e, WatchEvent::Changed { .. })),
                };
                emit_watch_record(out, &summary);
                if let Some(path) = &settings.state
                    && let Err(e) = save_state(path, &watcher)
                {
                    eprintln!(
                        "netscanner watch warning: cannot save state to {}: {e}",
                        path.display()
                    );
                }
            }
            // -- a first scan that fails (bad interface, no privileges) will
            // keep failing: stop with exit 1 instead of looping
            Err(e) if scans == 1 => out.fail(&format!("{e:#}")),
            Err(e) => emit_watch_record(
                out,
                &WatchRecord::Error {
                    time: &now,
                    scan: scans,
                    error: &format!("{e:#}"),
                },
            ),
        }
        if settings.count.is_some_and(|max| scans >= max) {
            break;
        }
    }

    match out.format() {
        Format::Ndjson => out.done(scans as usize),
        _ => {
            let r = writeln!(
                out.writer(),
                "{} stopped after {scans} scan(s), {} host(s) up",
                chrono::Local::now().to_rfc3339(),
                watcher.present_count()
            );
            out.check(r);
        }
    }
}

fn emit_watch_event(out: &mut Output, event: &WatchEvent) {
    if out.format() == Format::Ndjson {
        out.record(event);
        return;
    }
    let line = match event {
        WatchEvent::Joined {
            time,
            ip,
            mac,
            hostname,
            vendor,
            first_seen,
        } => {
            let mut line = format!("{time} joined  {ip:<15} {mac:<17} {hostname} {vendor}");
            if first_seen != time {
                line = format!("{} (first seen {first_seen})", line.trim_end());
            }
            line
        }
        WatchEvent::Left {
            time,
            ip,
            mac,
            hostname,
            last_seen,
            ..
        } => format!(
            "{} (last seen {last_seen})",
            format!("{time} left    {ip:<15} {mac:<17} {hostname}").trim_end()
        ),
        WatchEvent::Changed {
            time,
            ip,
            field,
            old,
            new,
        } => format!("{time} changed {ip:<15} {}: {old} -> {new}", field.as_str()),
    };
    let r = writeln!(out.writer(), "{}", line.trim_end()).and_then(|()| out.writer().flush());
    out.check(r);
}

fn emit_watch_record(out: &mut Output, record: &WatchRecord) {
    if out.format() == Format::Ndjson {
        out.record(record);
        return;
    }
    let line = match record {
        WatchRecord::Scan {
            time,
            scan,
            duration_ms,
            hosts_up,
            present,
            joined,
            left,
            changed,
            ..
        } => format!(
            "{time} scan #{scan}: {hosts_up} up, {present} present \
             (+{joined} joined, -{left} left, {changed} changed) in {duration_ms} ms"
        ),
        WatchRecord::Error { time, scan, error } => {
            format!("{time} scan #{scan} failed: {error}")
        }
    };
    let r = writeln!(out.writer(), "{line}").and_then(|()| out.writer().flush());
    out.check(r);
}

/// Resolves on Ctrl-C (SIGINT) or SIGTERM.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Load the watch table from `path` (read as the invoking user); a missing
/// file starts an empty table.
fn load_state(path: &Path, missing: u32) -> std::result::Result<Watcher, String> {
    let owned = path.to_path_buf();
    let text = match crate::privs::as_invoking_user(move || std::fs::read_to_string(&owned)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Watcher::new(missing)),
        Err(e) => return Err(e.to_string()),
    };
    let state: WatchState =
        serde_json::from_str(&text).map_err(|e| format!("invalid state file: {e}"))?;
    Watcher::from_state(state, missing)
}

/// Save the watch table to `path` as the invoking user: written to a
/// temporary file next to it, then renamed over it. Refuses symlinks.
fn save_state(path: &Path, watcher: &Watcher) -> std::io::Result<()> {
    let mut json = serde_json::to_string_pretty(&watcher.to_state())?;
    json.push('\n');
    let path = path.to_path_buf();
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("state path has no file name"))?
        .to_string_lossy()
        .into_owned();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    crate::privs::as_invoking_user(move || {
        cli_output::refuse_symlink(&path)?;
        let mut file = crate::privs::write_options(false).open(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)
    })
}

/// Split an optional trailing `%zone` (interface name) off a scan target.
/// The zone, when present, must name an existing interface; the address
/// part keeps no trace of it.
fn split_zone(target: &str) -> Result<(&str, Option<&str>)> {
    match target.split_once('%') {
        None => Ok((target, None)),
        Some((addr_part, zone)) => {
            if zone.is_empty() {
                return Err(eyre!(
                    "Invalid target '{target}': missing interface name after '%'"
                ));
            }
            if find_interface_by_name(zone)?.is_none() {
                return Err(eyre!(
                    "Interface '{zone}' (zone of '{target}') not found. Run `netscanner interfaces` to list available interfaces."
                ));
            }
            Ok((addr_part, Some(zone)))
        }
    }
}

/// Parse a scan target into a CIDR: "192.168.1.0/24", a bare IPv4 (treated
/// as /32), "2001:db8::/32", a bare IPv6 (treated as /128) or any of those
/// with a trailing `%interface` zone for link-local scope, e.g.
/// "fe80::1%eno1".
fn parse_cidr(target: &str) -> Result<IpCidr> {
    let (addr_part, _) = split_zone(target)?;
    if let Ok(cidr) = addr_part.parse::<IpCidr>() {
        return Ok(cidr);
    }
    // -- an address with host bits set ("192.168.1.5/24") means its network
    if let Ok(inet) = addr_part.parse::<cidr::IpInet>() {
        return Ok(inet.network());
    }
    if let Ok(ip) = addr_part.parse::<IpAddr>() {
        return Ok(IpCidr::new_host(ip));
    }
    Err(eyre!(
        "Invalid CIDR or IP address '{target}'. Examples: 192.168.1.0/24, 192.168.1.1, 2001:db8::/32, 2001:db8::1, fe80::1%eno1"
    ))
}

/// Parse a `ports` target into `(IpAddr, optional scope id)`: an IP
/// address or hostname, optionally with a trailing `%interface` zone for
/// link-local IPv6 scope, e.g. "fe80::1%eno1". The zone is resolved to an
/// interface index; link-local targets without a zone are rejected.
/// Global IPv6 needs no zone; `PortEntry.ip` keeps the plain address.
fn parse_target_ip(target: &str) -> Result<(IpAddr, Option<u32>)> {
    let (addr_part, zone) = match target.split_once('%') {
        None => (target, None),
        Some((addr_part, zone)) => {
            if zone.is_empty() {
                return Err(eyre!(
                    "Invalid target '{target}': missing interface name after '%'"
                ));
            }
            (addr_part, Some(zone))
        }
    };

    let ip = if let Ok(ip) = addr_part.parse::<IpAddr>() {
        ip
    } else {
        lookup_host(addr_part)
            .map_err(|e| eyre!("Could not resolve hostname '{addr_part}': {e}"))?
            .into_iter()
            .next()
            .ok_or_else(|| eyre!("Hostname '{addr_part}' resolved to no addresses"))?
    };

    let scope_id = match zone {
        Some(zone) => match ip {
            IpAddr::V6(_) => Some(interface_index(zone)?),
            IpAddr::V4(_) => {
                return Err(eyre!(
                    "Zone '%{zone}' is only valid for IPv6 targets, '{addr_part}' is IPv4"
                ));
            }
        },
        // a link-local IPv6 target is unusable without a zone
        None if matches!(ip, IpAddr::V6(v6) if is_unicast_link_local_v6(v6)) => {
            return Err(eyre!(
                "Link-local IPv6 target requires an interface: fe80::1%eth0"
            ));
        }
        None => None,
    };

    Ok((ip, scope_id))
}

/// Resolve an interface name to its index for scoped IPv6 sockets
/// (`if_nametoindex`). Errors when the interface doesn't exist.
fn interface_index(name: &str) -> Result<u32> {
    let c_name =
        std::ffi::CString::new(name).map_err(|_| eyre!("Invalid interface name '{name}'"))?;
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return Err(eyre!(
            "Interface '{name}' not found. Run `netscanner interfaces` to list available interfaces."
        ));
    }
    Ok(index)
}

/// Parse "80,443,8000-8100" into a sorted, deduplicated port list.
fn parse_ports_spec(spec: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((from, to)) = part.split_once('-') {
            let from: u16 = from
                .trim()
                .parse()
                .map_err(|_| eyre!("Invalid port range '{part}'"))?;
            let to: u16 = to
                .trim()
                .parse()
                .map_err(|_| eyre!("Invalid port range '{part}'"))?;
            if from > to {
                return Err(eyre!("Invalid port range '{part}': start > end"));
            }
            ports.extend(from..=to);
        } else {
            let port: u16 = part.parse().map_err(|_| eyre!("Invalid port '{part}'"))?;
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err(eyre!("Empty port specification"));
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Default connect timeout used by the ports subcommand.
pub const PORTS_TIMEOUT: Duration = DEFAULT_TIMEOUT;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn parse_cidr_v4_forms() {
        assert_eq!(
            parse_cidr("192.168.1.0/24").unwrap(),
            IpCidr::V4("192.168.1.0/24".parse().unwrap())
        );
        // bare v4 -> /32
        assert_eq!(
            parse_cidr("192.168.1.1").unwrap(),
            IpCidr::V4("192.168.1.1/32".parse().unwrap())
        );
    }

    #[test]
    fn parse_cidr_v6_forms() {
        // explicit prefix, incl. compressed notation
        assert_eq!(
            parse_cidr("2001:db8::/32").unwrap(),
            IpCidr::V6("2001:db8::/32".parse().unwrap())
        );
        assert_eq!(
            parse_cidr("fe80:0000:0000:0000:0000:0000:0000:0000/10").unwrap(),
            IpCidr::V6("fe80::/10".parse().unwrap())
        );
        // bare v6 -> /128
        assert_eq!(
            parse_cidr("2001:db8::1").unwrap(),
            IpCidr::V6("2001:db8::1/128".parse().unwrap())
        );
    }

    #[test]
    fn parse_cidr_normalizes_host_bits() {
        assert_eq!(
            parse_cidr("192.168.1.5/24").unwrap(),
            IpCidr::V4("192.168.1.0/24".parse().unwrap())
        );
        assert_eq!(
            parse_cidr("2001:db8::7/120").unwrap(),
            IpCidr::V6("2001:db8::/120".parse().unwrap())
        );
        assert!(parse_cidr("192.168.1.5/33").is_err());
    }

    #[test]
    fn parse_cidr_v6_edge_forms() {
        // bare host address parses as /128
        assert_eq!(
            parse_cidr("::1").unwrap(),
            IpCidr::V6("::1/128".parse().unwrap())
        );
        // uppercase hex parses case-insensitively
        assert_eq!(
            parse_cidr("2001:DB8::1").unwrap(),
            IpCidr::V6("2001:db8::1/128".parse().unwrap())
        );
        // trailing-slash form with empty prefix is rejected
        assert!(parse_cidr("2001:db8::/").is_err());
        // prefix beyond /128 is rejected
        assert!(parse_cidr("2001:db8::/129").is_err());
    }

    #[test]
    fn parse_cidr_zone_forms() {
        // zone is separated from the address; `lo` always exists
        let cidr = parse_cidr("fe80::1%lo").unwrap();
        assert_eq!(cidr, IpCidr::V6("fe80::1/128".parse().unwrap()));
        // zone on a CIDR is also accepted
        assert_eq!(
            parse_cidr("fe80::/10%lo").unwrap(),
            IpCidr::V6("fe80::/10".parse().unwrap())
        );
        // unknown interface -> error
        assert!(parse_cidr("fe80::1%nosuchif0").is_err());
        // empty zone -> error
        assert!(parse_cidr("fe80::1%").is_err());
    }

    #[test]
    fn parse_cidr_invalid() {
        assert!(parse_cidr("not-a-address").is_err());
        assert!(parse_cidr("192.168.1.0/33").is_err());
        assert!(parse_cidr("2001:db8::z").is_err());
        // the error message mentions both v4 and v6 examples
        let err = parse_cidr("banana").unwrap_err().to_string();
        assert!(err.contains("192.168.1.0/24") && err.contains("2001:db8::1"));
    }

    #[test]
    fn parse_cidr_v6_display_is_standard() {
        // JSON hosts use std Display; compressed form round-trips
        let cidr = parse_cidr("2001:0db8:0000:0000:0000:0000:0000:0001").unwrap();
        match cidr {
            IpCidr::V6(v6) => assert_eq!(
                v6.first_address(),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)
            ),
            IpCidr::V4(_) => panic!("expected v6"),
        }
    }

    #[test]
    fn parse_target_ip_v4_and_global_v6_need_no_zone() {
        let (ip, scope) = parse_target_ip("192.168.1.1").unwrap();
        assert_eq!(ip, "192.168.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(scope, None);

        // global v6 needs no zone
        let (ip, scope) = parse_target_ip("2001:db8::1").unwrap();
        assert_eq!(ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(scope, None);
    }

    #[test]
    fn parse_target_ip_resolves_real_interface_zone() {
        // -- dynamically pick the first non-loopback, up interface that has a
        // link-local IPv6 address (machine-independent: CI hosts may not have
        // a physical interface like eno1)
        let iface = pnet::datalink::interfaces().into_iter().find(|i| {
            !i.is_loopback()
                && i.is_up()
                && i.ips.iter().any(|ip| match ip {
                    ipnetwork::IpNetwork::V6(v6) => is_unicast_link_local_v6(v6.ip()),
                    ipnetwork::IpNetwork::V4(_) => false,
                })
        });
        let Some(iface) = iface else {
            eprintln!(
                "skipping zone-resolution assertions: no non-loopback interface with a \
                 link-local IPv6 address"
            );
            return;
        };

        // -- the found interface name must resolve to a non-zero kernel index
        let ifname = std::ffi::CString::new(iface.name.clone()).unwrap();
        let expected = unsafe { libc::if_nametoindex(ifname.as_ptr()) };
        assert_ne!(
            expected, 0,
            "{} should resolve to a non-zero interface index",
            iface.name
        );
        let target = format!("fe80::1%{}", iface.name);
        let (ip, scope) = parse_target_ip(&target).unwrap();
        assert_eq!(ip, "fe80::1".parse::<IpAddr>().unwrap());
        assert_eq!(scope, Some(expected));

        // -- a bogus name must not resolve to an index and must be rejected
        assert_eq!(
            unsafe { libc::if_nametoindex(c"nosuchif0".as_ptr()) },
            0,
            "bogus interface name should not resolve to an index"
        );
        assert!(parse_target_ip("fe80::1%nosuchif0").is_err());
    }

    #[test]
    fn parse_target_ip_unknown_zone_is_error() {
        let err = parse_target_ip("fe80::1%nosuchif0")
            .unwrap_err()
            .to_string();
        assert!(err.contains("nosuchif0"));
    }

    #[test]
    fn parse_target_ip_link_local_without_zone_is_error() {
        let err = parse_target_ip("fe80::1").unwrap_err().to_string();
        assert!(err.contains("requires an interface") && err.contains("fe80::1%eth0"));
    }

    #[test]
    fn ports_arg_all_and_spec() {
        assert_eq!(parse_ports_arg("all").unwrap().len(), 65535);
        assert_eq!(parse_ports_arg(" ALL ").unwrap().len(), 65535);
        assert_eq!(parse_ports_arg("22,80-81").unwrap(), vec![22, 80, 81]);
        assert!(parse_ports_arg("allx").is_err());
    }

    fn entry(ip: &str, mac: &str, hostname: &str) -> HostEntry {
        HostEntry {
            ip: ip.into(),
            mac: mac.into(),
            hostname: hostname.into(),
            vendor: String::new(),
        }
    }

    #[test]
    fn host_set_merges_fill_only_and_sorts_numerically() {
        let mut set = HostSet::default();
        assert!(set.upsert(entry("10.0.0.10", "", "")).is_some());
        // same host, nothing new: no upsert record
        assert!(set.upsert(entry("10.0.0.10", "", "")).is_none());
        // a filled field is reported once
        assert_eq!(
            set.upsert(entry("10.0.0.10", "aa", ""))
                .map(|h| h.mac.clone()),
            Some("aa".into())
        );
        // never cleared or overwritten
        assert!(set.upsert(entry("10.0.0.10", "bb", "")).is_none());
        set.upsert(entry("10.0.0.9", "", ""));
        set.upsert(entry("fd00::1", "", ""));
        set.upsert(entry("10.0.0.128", "", ""));
        let ips: Vec<String> = set.into_sorted().into_iter().map(|h| h.ip).collect();
        assert_eq!(ips, vec!["10.0.0.9", "10.0.0.10", "10.0.0.128", "fd00::1"]);
    }

    #[test]
    fn multi_target_cli_parses() {
        let cli =
            Cli::try_parse_from(["netscanner", "scan", "10.0.0.0/25", "10.0.0.128/25"]).unwrap();
        match cli.command {
            Some(Command::Scan { targets, .. }) => assert_eq!(targets.len(), 2),
            other => panic!("unexpected {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "netscanner",
            "ports",
            "a",
            "b",
            "--syn",
            "--services",
            "--format",
            "ndjson",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Ports {
                targets,
                syn,
                services,
                output,
                ..
            }) => {
                assert_eq!(targets, vec!["a", "b"]);
                assert!(syn && services);
                assert_eq!(output.format(), Format::Ndjson);
            }
            other => panic!("unexpected {other:?}"),
        }
        // --json is an alias of --format json and conflicts with --format
        let cli = Cli::try_parse_from(["netscanner", "interfaces", "--json"]).unwrap();
        match cli.command {
            Some(Command::Interfaces { output }) => assert_eq!(output.format(), Format::Json),
            other => panic!("unexpected {other:?}"),
        }
        assert!(
            Cli::try_parse_from(["netscanner", "interfaces", "--json", "--format", "csv"]).is_err()
        );
        // validation
        assert!(Cli::try_parse_from(["netscanner", "scan", "x", "--arp-rate", "0"]).is_err());
        assert!(Cli::try_parse_from(["netscanner", "scan", "x", "--concurrency", "0"]).is_err());
        assert!(Cli::try_parse_from(["netscanner", "scan", "x", "--method", "nope"]).is_err());
        assert!(Cli::try_parse_from(["netscanner", "scan"]).is_err());
        assert!(Cli::try_parse_from(["netscanner", "watch", "x", "--format", "csv"]).is_err());
        let cli = Cli::try_parse_from(["netscanner", "scan", "x", "--method", "arp"]).unwrap();
        match cli.command {
            Some(Command::Scan { discovery, .. }) => {
                assert_eq!(discovery.method, DiscoveryMethod::Arp)
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn watch_state_save_and_load() {
        let dir = std::env::temp_dir().join(format!("netscanner-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let _ = std::fs::remove_file(&path);

        // missing file: empty table
        assert!(load_state(&path, 2).unwrap().is_empty());

        let mut watcher = Watcher::new(2);
        watcher.apply_scan(&[entry("10.0.0.1", "aa", "box")], "t1");
        save_state(&path, &watcher).unwrap();
        let loaded = load_state(&path, 2).unwrap();
        assert_eq!(loaded.to_state(), watcher.to_state());

        // corrupt state is an error, not silently replaced
        std::fs::write(&path, "{not json").unwrap();
        assert!(load_state(&path, 2).is_err());

        #[cfg(unix)]
        {
            let target = dir.join("target");
            let link = dir.join("link.json");
            std::fs::write(&target, "keep").unwrap();
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(save_state(&link, &watcher).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_target_ip_zone_edge_cases() {
        // empty zone
        assert!(parse_target_ip("fe80::1%").is_err());
        // a zone on an IPv4 target is rejected
        assert!(parse_target_ip("192.168.1.1%eno1").is_err());
    }
}
