use cidr::IpCidr;
use color_eyre::eyre::Result;

use pnet::datalink::NetworkInterface;

use ratatui::layout::Position;
use ratatui::{prelude::*, widgets::*};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use super::Component;
use crate::{
    action::Action,
    config::DEFAULT_BORDER_STYLE,
    enums::TabsEnum,
    layout::get_vertical_layout,
    mode::Mode,
    scan_core::{
        HostEntry,
        discovery::{
            DiscoveryEvent, DiscoveryMethod, DiscoveryOptions, RAW_ICMPV6_ROOT_REQUIRED,
            is_root_required_abort, scan_hosts_with_events,
        },
        services::PortService,
    },
    tui::Frame,
    utils::{MAX_CIDR_HOSTS, cidr_size_hint},
};
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use tui_input::Input;
use tui_input::backend::crossterm::EventHandler;

static INPUT_SIZE: usize = 30;
/// Columns from the table's left edge to the filter text in its bottom
/// border: corner, then the title's "|/ ".
const FILTER_TEXT_OFFSET: u16 = 4;
static DEFAULT_IP: &str = "192.168.1.0/24";
const SPINNER_SYMBOLS: [&str; 6] = ["⠷", "⠯", "⠟", "⠻", "⠽", "⠾"];
/// Status label in the table title while the scan settles (late ARP/NDP
/// replies, batched mDNS, reverse DNS).
const SETTLING_STATUS: &str = "settling";

#[derive(Clone, Debug, PartialEq)]
pub struct ScannedIp {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub vendor: String,
}

impl From<HostEntry> for ScannedIp {
    fn from(entry: HostEntry) -> Self {
        Self {
            ip: entry.ip,
            mac: entry.mac,
            hostname: entry.hostname,
            vendor: entry.vendor,
        }
    }
}

/// Open ports of a host as reported by the ports tab's scans
/// ([`Action::PortScanStarted`], [`Action::PortScan`], [`Action::PortScanDone`]).
#[derive(Clone, Debug, Default, PartialEq)]
struct HostPorts {
    ports: Vec<u16>,
    scanning: bool,
}

/// Text of the `ports` column: the open ports, ascending; `…` while the
/// scan runs (with what was found so far), `-` when none are open, empty
/// while the host waits for its scan.
fn ports_cell(host: Option<&HostPorts>, spinner: &str) -> String {
    let Some(host) = host else {
        return String::new();
    };
    let mut ports = host.ports.clone();
    ports.sort_unstable();
    let list = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    match (host.scanning, list.is_empty()) {
        (true, true) => spinner.to_string(),
        (true, false) => format!("{list} {spinner}"),
        (false, true) => "-".to_string(),
        (false, false) => list,
    }
}

/// Discovery scan progress forwarded from the scan task to the component
/// (wrapped in [`Action::Discovery`] with the scan generation).
#[derive(Clone, Debug, PartialEq)]
pub enum DiscoveryUpdate {
    /// A host appeared or one of its fields was filled (full current row).
    Host(ScannedIp),
    /// Probing progress, in probes (not hosts).
    Progress { done: u64, total: u64 },
    /// Probing finished; late replies and name lookups are settling.
    Settling,
    /// IPv4 address that did not answer (so far); see
    /// [`DiscoveryEvent::NoReply`].
    NoReply(IpAddr),
    /// The scan ended, with an inline error message when it failed.
    Finished(Option<String>),
}

impl From<DiscoveryEvent> for DiscoveryUpdate {
    fn from(event: DiscoveryEvent) -> Self {
        match event {
            DiscoveryEvent::Host(entry) => Self::Host(entry.into()),
            DiscoveryEvent::Progress { done, total } => Self::Progress { done, total },
            DiscoveryEvent::Settling => Self::Settling,
            DiscoveryEvent::NoReply(ip) => Self::NoReply(ip),
        }
    }
}

/// Next discovery method in the `m` key cycle.
fn next_method(method: DiscoveryMethod) -> DiscoveryMethod {
    match method {
        DiscoveryMethod::Auto => DiscoveryMethod::Arp,
        DiscoveryMethod::Arp => DiscoveryMethod::Icmp,
        DiscoveryMethod::Icmp => DiscoveryMethod::Both,
        DiscoveryMethod::Both => DiscoveryMethod::Auto,
    }
}

/// Inline message for a failed scan. The raw-ICMPv6 privilege abort keeps
/// its shared wording; `Action::Error` is never used (it quits the app).
fn scan_error_message(err: &color_eyre::eyre::Report) -> String {
    if is_root_required_abort(err) {
        RAW_ICMPV6_ROOT_REQUIRED.to_string()
    } else {
        format!("Scan failed: {err}")
    }
}

/// Parse a discovery-tab CIDR input: "192.168.1.0/24", a bare IPv4
/// (treated as /32), "2001:db8::/32", a bare IPv6 (treated as /128), any
/// of those with a trailing `%interface` zone for link-local scope (e.g.
/// "fe80::/64%eno1"). Mirrors the CLI `parse_cidr` semantics: the zone,
/// when present, must name an existing interface and is stripped before
/// the CIDR parse. Returns the CIDR plus the zone (interface selection).
fn parse_cidr_with_zone(input: &str) -> Result<(IpCidr, Option<String>), String> {
    let (addr_part, zone) = match input.split_once('%') {
        None => (input, None),
        Some((addr_part, zone)) => {
            if zone.is_empty() {
                return Err(format!(
                    "Invalid input '{input}': missing interface name after '%'"
                ));
            }
            if !pnet::datalink::interfaces().iter().any(|i| i.name == zone) {
                return Err(format!("Interface '{zone}' (zone of '{input}') not found"));
            }
            (addr_part, Some(zone.to_string()))
        }
    };
    if let Ok(cidr) = addr_part.parse::<IpCidr>() {
        return Ok((cidr, zone));
    }
    if let Ok(ip) = addr_part.parse::<IpAddr>() {
        return Ok((IpCidr::new_host(ip), zone));
    }
    Err(format!("Invalid CIDR or IP address '{input}'"))
}

/// Index after `selected` in a list of `len` items, wrapping to the top.
/// Shared by the discovery table and the ports list.
pub(super) fn next_index(selected: Option<usize>, len: usize) -> usize {
    match selected {
        Some(index) if index + 1 < len => index + 1,
        _ => 0,
    }
}

/// Index before `selected` in a list of `len` items, wrapping to the
/// bottom. Shared by the discovery table and the ports list.
pub(super) fn previous_index(selected: Option<usize>, len: usize) -> usize {
    match selected {
        Some(0) => len.saturating_sub(1),
        Some(index) => index - 1,
        None => 0,
    }
}

/// Rows a page-up/page-down moves in the lists.
pub(super) const PAGE_ROWS: usize = 10;

/// Selection after a jump action (`PageUp`, `PageDown`, `Top`, `Bottom`) in
/// a list of `len` items; `None` for other actions or an empty list. Unlike
/// up/down, jumps don't wrap around. Shared by the discovery table, the
/// ports list and the packet table.
pub(super) fn jump_index(selected: Option<usize>, len: usize, action: &Action) -> Option<usize> {
    let last = len.checked_sub(1)?;
    let current = selected.unwrap_or(0).min(last);
    Some(match action {
        Action::PageUp => current.saturating_sub(PAGE_ROWS),
        Action::PageDown => current.saturating_add(PAGE_ROWS).min(last),
        Action::Top => 0,
        Action::Bottom => last,
        _ => return None,
    })
}

/// Sort order of the discovery table (`o` cycles it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SortKey {
    #[default]
    Ip,
    Hostname,
    Vendor,
    /// Most open ports first.
    Ports,
}

impl SortKey {
    fn next(self) -> Self {
        match self {
            Self::Ip => Self::Hostname,
            Self::Hostname => Self::Vendor,
            Self::Vendor => Self::Ports,
            Self::Ports => Self::Ip,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Hostname => "hostname",
            Self::Vendor => "vendor",
            Self::Ports => "ports",
        }
    }
}

/// Largest IPv4 range whose silent addresses are listed as gap rows.
const MAX_GAP_ROWS: usize = 4096;

/// State of a row in the discovery table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowState {
    /// The host answered.
    Alive,
    /// No answer yet; the scan is still probing it.
    Probing,
    /// No answer to ping or ARP: a gap in the range.
    NoReply,
}

/// One row of the discovery table: a found host, or an address of the
/// scanned range without one (`host` then carries just the IP).
#[derive(Clone, Debug)]
struct ListedRow<'a> {
    host: Cow<'a, ScannedIp>,
    state: RowState,
}

/// Addresses of an IPv4 range listed as rows when it is small enough
/// (network and broadcast addresses left out below /31).
fn gap_addresses(cidr: IpCidr) -> Vec<Ipv4Addr> {
    let IpCidr::V4(v4) = cidr else {
        return Vec::new();
    };
    if cidr_size_hint(cidr).is_none_or(|n| n > MAX_GAP_ROWS as u64) {
        return Vec::new();
    }
    let all: Vec<Ipv4Addr> = v4.iter().map(|c| c.address()).collect();
    if v4.network_length() < 31 && all.len() > 2 {
        all[1..all.len() - 1].to_vec()
    } else {
        all
    }
}

/// What the discovery tab's text input edits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum InputTarget {
    /// The CIDR to scan (`i`).
    #[default]
    Cidr,
    /// The host filter (`/`).
    Filter,
}

/// Error message when a v4 range is too large to enumerate (`None` when
/// the range is acceptable). v6 ranges beyond the cap use neighbor
/// discovery instead and are always accepted.
fn oversized_cidr_error(cidr: IpCidr) -> Option<String> {
    match cidr {
        IpCidr::V4(_) if cidr_size_hint(cidr).is_none_or(|hosts| hosts > MAX_CIDR_HOSTS as u64) => {
            Some(format!("Range exceeds {MAX_CIDR_HOSTS} hosts"))
        }
        _ => None,
    }
}

/// First interface with an address inside `cidr` or a network covering
/// its first address.
fn interface_for_range(interfaces: &[NetworkInterface], cidr: IpCidr) -> Option<NetworkInterface> {
    let first = cidr.first_address();
    interfaces
        .iter()
        .find(|intf| {
            intf.ips
                .iter()
                .any(|net| cidr.contains(&net.ip()) || net.contains(first))
        })
        .cloned()
}

/// Insert `row` or replace the row with the same IP (the core reports the
/// full current entry), keeping the table sorted by IP — std `Ord` orders
/// IPv4 before IPv6 and numerically within a family. Returns whether the
/// row is new.
fn upsert_row(rows: &mut Vec<ScannedIp>, row: ScannedIp) -> bool {
    if let Some(existing) = rows.iter_mut().find(|item| item.ip == row.ip) {
        *existing = row;
        return false;
    }
    rows.push(row);
    rows.sort_by_key(|item| item.ip.parse::<IpAddr>().ok());
    true
}

pub struct Discovery {
    active_tab: TabsEnum,
    active_interface: Option<NetworkInterface>,
    action_tx: Option<UnboundedSender<Action>>,
    scanned_ips: Vec<ScannedIp>,
    /// Open ports per host IP (kept across discovery scans; refreshed
    /// whenever the host is port-scanned again).
    host_ports: HashMap<String, HostPorts>,
    /// Service detection results per host IP (from the ports tab's scans).
    host_services: HashMap<String, Vec<PortService>>,
    /// Host filter (`/`): case-insensitive substring of ip, mac, hostname,
    /// vendor or the open ports. Empty: all hosts.
    filter_input: Input,
    /// Which input the keyboard edits in input mode.
    input_target: InputTarget,
    sort: SortKey,
    /// Details panel of the selected host is open (Enter / Esc).
    details_open: bool,
    /// Addresses of the scanned IPv4 range (empty for IPv6 or ranges over
    /// [`MAX_GAP_ROWS`]); those without a host are listed as gaps.
    gap_range: Vec<Ipv4Addr>,
    /// Addresses that did not answer their probes (see
    /// [`DiscoveryUpdate::NoReply`]).
    no_reply: HashSet<IpAddr>,
    /// Probing is over: every address without a host is silent.
    probing_done: bool,
    /// List the silent addresses of the range (`x` toggles).
    show_gaps: bool,
    /// Probe progress `(done, total)` of the running scan.
    progress: (u64, u64),
    /// Generation of the current scan; [`Action::Discovery`] updates
    /// carrying a different id come from a cancelled scan and are dropped.
    scan_id: u64,
    input: Input,
    cidr: Option<IpCidr>,
    /// `%interface` zone parsed from the input — selects the interface the
    /// scan runs on. The TUI preselects the active interface, so an
    /// explicit zone naming a different interface wins (mirrors the CLI).
    zone: Option<String>,
    /// IPv4 probing method (`m` cycles it); other options are defaults.
    method: DiscoveryMethod,
    /// Inline scan error (setup or core failure). `Action::Error` quits the
    /// app and must not be used for this.
    scan_error: Option<String>,
    /// Status label shown instead of the progress counter (settle phase).
    scan_status: Option<&'static str>,
    cidr_error: bool,
    is_scanning: bool,
    mode: Mode,
    /// The running scan; aborting it drops the core future, which stops
    /// its capture threads and lookup tasks.
    task: Option<JoinHandle<()>>,
    table_state: TableState,
    scrollbar_state: ScrollbarState,
    spinner_index: usize,
}

impl Default for Discovery {
    fn default() -> Self {
        Self::new()
    }
}

impl Discovery {
    pub fn new() -> Self {
        Self {
            active_tab: TabsEnum::Discovery,
            active_interface: None,
            task: None,
            action_tx: None,
            scanned_ips: Vec::new(),
            host_ports: HashMap::new(),
            host_services: HashMap::new(),
            filter_input: Input::default(),
            input_target: InputTarget::default(),
            sort: SortKey::default(),
            details_open: false,
            gap_range: Vec::new(),
            no_reply: HashSet::new(),
            probing_done: false,
            show_gaps: true,
            progress: (0, 0),
            scan_id: 0,
            input: Input::default().with_value(String::from(DEFAULT_IP)),
            cidr: None,
            zone: None,
            method: DiscoveryMethod::default(),
            scan_error: None,
            scan_status: None,
            cidr_error: false,
            is_scanning: false,
            mode: Mode::Normal,
            table_state: {
                let mut state = TableState::default();
                state.select(Some(0));
                state
            },
            scrollbar_state: ScrollbarState::new(0),
            spinner_index: 0,
        }
    }

    pub fn get_scanned_ips(&self) -> &Vec<ScannedIp> {
        &self.scanned_ips
    }

    fn set_cidr(&mut self, cidr_str: String, scan: bool) {
        match parse_cidr_with_zone(&cidr_str) {
            Ok((ip_cidr, zone)) => {
                // -- refuse instead of building millions of probes
                if let Some(message) = oversized_cidr_error(ip_cidr) {
                    self.cidr = None;
                    self.scan_error = Some(message);
                    return;
                }
                self.cidr = Some(ip_cidr);
                self.zone = zone;
                if scan {
                    self.scan();
                }
            }
            Err(_) => self.cidr_error = true,
        }
    }

    fn reset_scan(&mut self) {
        self.scanned_ips.clear();
        self.gap_range.clear();
        self.no_reply.clear();
        self.probing_done = false;
        self.progress = (0, 0);
        self.set_scrollbar_height();
    }

    /// Stop the running scan (if any): aborting the task drops the core
    /// future (capture threads and lookups stop with it) and bumping the
    /// generation drops its already-queued updates.
    fn cancel_scan(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.scan_id = self.scan_id.wrapping_add(1);
        self.is_scanning = false;
        self.scan_status = None;
    }

    /// The interface to scan on: the input's `%zone` when given, else the
    /// active interface, else an interface with an address in (or a
    /// network covering) the range — e.g. `lo` for 127.0.0.0/30, which is
    /// never an active interface. v6 scans need an IPv6 address on it.
    fn scan_interface(&self, cidr: IpCidr) -> Result<NetworkInterface, String> {
        let interface = match self.zone.as_deref() {
            Some(zone_name) => pnet::datalink::interfaces()
                .into_iter()
                .find(|i| i.name == zone_name)
                .ok_or_else(|| format!("Interface '{zone_name}' not found — scan skipped"))?,
            None => self
                .active_interface
                .clone()
                .or_else(|| interface_for_range(&pnet::datalink::interfaces(), cidr))
                .ok_or_else(|| "No active interface — scan skipped".to_string())?,
        };
        if cidr.is_ipv6() && !interface.ips.iter().any(|ip| ip.is_ipv6()) {
            return Err(format!(
                "Interface '{}' has no IPv6 address — scan skipped",
                interface.name
            ));
        }
        Ok(interface)
    }

    fn scan(&mut self) {
        self.reset_scan();
        self.cancel_scan();
        self.scan_error = None;

        let Some(cidr) = self.cidr else {
            return;
        };
        let Some(tx) = self.action_tx.clone() else {
            return;
        };
        let interface = match self.scan_interface(cidr) {
            Ok(interface) => interface,
            Err(message) => {
                self.scan_error = Some(message);
                return;
            }
        };
        let options = DiscoveryOptions {
            method: self.method,
            ..Default::default()
        };

        self.is_scanning = true;
        self.progress = (0, cidr_size_hint(cidr).unwrap_or(0));
        // -- the whole range is listed from the start; rows turn alive or
        // -- silent as the probes finish
        self.gap_range = gap_addresses(cidr);
        self.refresh_selection(None);
        let scan_id = self.scan_id;
        self.task = Some(tokio::spawn(async move {
            let event_tx = tx.clone();
            let on_event = move |event: DiscoveryEvent| {
                let _ = event_tx.send(Action::Discovery(scan_id, event.into()));
            };
            let result = scan_hosts_with_events(&cidr, &interface, &options, on_event).await;
            let error = result.err().map(|e| scan_error_message(&e));
            let _ = tx.send(Action::Discovery(scan_id, DiscoveryUpdate::Finished(error)));
        }));
    }

    /// Apply one scan update. Updates of another generation (a cancelled
    /// scan) are dropped. A new or changed host is forwarded to the other
    /// components (ports tab) as [`Action::DiscoveredHost`].
    fn apply_update(&mut self, scan_id: u64, update: DiscoveryUpdate) -> Option<Action> {
        if scan_id != self.scan_id {
            return None;
        }
        match update {
            DiscoveryUpdate::Host(row) => {
                if upsert_row(&mut self.scanned_ips, row.clone()) {
                    self.set_scrollbar_height();
                }
                return Some(Action::DiscoveredHost(row));
            }
            DiscoveryUpdate::Progress { done, total } => self.progress = (done, total),
            DiscoveryUpdate::Settling => {
                self.scan_status = Some(SETTLING_STATUS);
                self.probing_done = true;
            }
            DiscoveryUpdate::NoReply(ip) => {
                self.no_reply.insert(ip);
            }
            DiscoveryUpdate::Finished(error) => {
                self.task = None;
                self.is_scanning = false;
                self.scan_status = None;
                if error.is_some() {
                    // -- a failed scan says nothing about the silent addresses
                    self.scan_error = error;
                    self.gap_range.clear();
                } else {
                    self.probing_done = true;
                }
                self.set_scrollbar_height();
            }
        }
        None
    }

    fn set_active_subnet(&mut self, intf: &NetworkInterface) {
        let ipv4 = intf.ips.iter().find(|ip| ip.is_ipv4());
        if let Some(ip_network) = ipv4 {
            let cidr_str = format!("{}/{}", ip_network.network(), ip_network.prefix());
            self.input = Input::default().with_value(cidr_str.clone());
            self.set_cidr(cidr_str, false);
        }
    }

    fn set_scrollbar_height(&mut self) {
        let ip_len = self.visible_rows().len().saturating_sub(1);
        self.scrollbar_state = self.scrollbar_state.content_length(ip_len);
    }

    fn open_ports(&self, ip: &str) -> usize {
        self.host_ports.get(ip).map_or(0, |h| h.ports.len())
    }

    /// True when the host matches the filter (see `filter_input`).
    fn matches_filter(&self, host: &ScannedIp, needle: &str) -> bool {
        if needle.is_empty() {
            return true;
        }
        let ports = self
            .host_ports
            .get(&host.ip)
            .map(|h| {
                h.ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        [
            host.ip.as_str(),
            host.mac.as_str(),
            host.hostname.as_str(),
            host.vendor.as_str(),
            ports.as_str(),
        ]
        .iter()
        .any(|field| field.to_lowercase().contains(needle))
    }

    /// The hosts shown, in table order: filtered, then sorted by `sort`
    /// (ties and empty values ordered by IP, empty values last).
    /// State of a range address without a host.
    fn gap_state(&self, ip: IpAddr) -> RowState {
        if self.probing_done || self.no_reply.contains(&ip) {
            RowState::NoReply
        } else {
            RowState::Probing
        }
    }

    /// Rows that are not hosts: the range addresses nobody answered for.
    fn gap_rows(&self) -> Vec<ListedRow<'_>> {
        if !self.show_gaps || self.gap_range.is_empty() {
            return Vec::new();
        }
        let alive: HashSet<&str> = self.scanned_ips.iter().map(|h| h.ip.as_str()).collect();
        self.gap_range
            .iter()
            .map(|ip| ip.to_string())
            .filter(|ip| !alive.contains(ip.as_str()))
            .map(|ip| {
                let state = self.gap_state(ip.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
                ListedRow {
                    host: Cow::Owned(ScannedIp {
                        ip,
                        mac: String::new(),
                        hostname: String::new(),
                        vendor: String::new(),
                    }),
                    state,
                }
            })
            .collect()
    }

    /// The rows shown, in table order: hosts plus (with `show_gaps`) the
    /// silent addresses of the range, filtered, then sorted by `sort`.
    /// In IP order gaps sit between the hosts; other orders put them last.
    fn visible_rows(&self) -> Vec<ListedRow<'_>> {
        let needle = self.filter_input.value().trim().to_lowercase();
        let mut rows: Vec<ListedRow<'_>> = self
            .scanned_ips
            .iter()
            .map(|h| ListedRow {
                host: Cow::Borrowed(h),
                state: RowState::Alive,
            })
            .chain(self.gap_rows())
            .filter(|r| self.matches_filter(&r.host, &needle))
            .collect();
        rows.sort_by_key(|r| r.host.ip.parse::<IpAddr>().ok());
        // -- the sorts below are stable: ties stay in IP order
        let gap = |r: &ListedRow| r.state != RowState::Alive;
        match self.sort {
            SortKey::Ip => {}
            SortKey::Hostname => rows.sort_by_key(|r| {
                (
                    gap(r),
                    r.host.hostname.is_empty(),
                    r.host.hostname.to_lowercase(),
                )
            }),
            SortKey::Vendor => rows.sort_by_key(|r| {
                (
                    gap(r),
                    r.host.vendor.is_empty(),
                    r.host.vendor.to_lowercase(),
                )
            }),
            SortKey::Ports => {
                rows.sort_by_key(|r| (gap(r), std::cmp::Reverse(self.open_ports(&r.host.ip))));
            }
        }
        rows
    }

    /// The host under the selection, if any.
    fn selected_host(&self) -> Option<ListedRow<'_>> {
        let index = self.table_state.selected()?;
        self.visible_rows().into_iter().nth(index)
    }

    /// Re-select after the shown rows changed (filter edited, sort
    /// changed): the host with IP `keep` when still shown, else the top.
    fn refresh_selection(&mut self, keep: Option<String>) {
        let index = keep
            .and_then(|ip| self.visible_rows().iter().position(|r| r.host.ip == ip))
            .unwrap_or(0);
        self.select_in_table(index);
        self.set_scrollbar_height();
    }

    fn selected_ip(&self) -> Option<String> {
        self.selected_host().map(|r| r.host.ip.clone())
    }

    fn select_in_table(&mut self, index: usize) {
        self.table_state.select(Some(index));
        self.scrollbar_state = self.scrollbar_state.position(index);
    }

    fn make_table(&self) -> Table<'_> {
        // -- the sorted column is marked
        let headers = [
            (SortKey::Ip, "ip"),
            (SortKey::Ip, "mac"),
            (SortKey::Hostname, "hostname"),
            (SortKey::Ports, "ports"),
            (SortKey::Vendor, "vendor"),
        ];
        let header = Row::new(headers.iter().enumerate().map(|(i, (key, name))| {
            if *key == self.sort && (i != 1) {
                format!("{name} ▾")
            } else {
                (*name).to_string()
            }
        }))
        .style(Style::default().fg(Color::Yellow))
        .top_margin(1)
        .bottom_margin(1);
        let visible = self.visible_rows();
        let alive_shown = visible
            .iter()
            .filter(|r| r.state == RowState::Alive)
            .count();
        let silent = if self.show_gaps {
            self.gap_rows()
                .iter()
                .filter(|r| r.state == RowState::NoReply)
                .count()
        } else {
            0
        };
        let dim = Style::default().fg(Color::DarkGray);
        let rows: Vec<Row> = visible
            .into_iter()
            .map(|row| {
                let sip = row.host;
                match row.state {
                    RowState::Alive => Row::new(vec![
                        Cell::from(Span::styled(
                            format!("{:<2}", sip.ip),
                            Style::default().fg(Color::Blue),
                        )),
                        Cell::from(sip.mac.clone().green()),
                        Cell::from(sip.hostname.clone()),
                        Cell::from(
                            ports_cell(
                                self.host_ports.get(&sip.ip),
                                SPINNER_SYMBOLS[self.spinner_index],
                            )
                            .cyan(),
                        ),
                        Cell::from(sip.vendor.clone().yellow()),
                    ]),
                    state => Row::new(vec![
                        Cell::from(Span::styled(sip.ip.clone(), dim)),
                        Cell::from(Span::styled(
                            if state == RowState::NoReply {
                                "no reply"
                            } else {
                                "…"
                            },
                            dim.add_modifier(Modifier::ITALIC),
                        )),
                    ]),
                }
            })
            .collect();

        let mut scan_title = vec![
            Span::styled("|", Style::default().fg(Color::Yellow)),
            "◉ ".green(),
            Span::styled(
                if alive_shown == self.scanned_ips.len() {
                    format!("{alive_shown}")
                } else {
                    format!("{alive_shown}/{}", self.scanned_ips.len())
                },
                Style::default().fg(Color::Red),
            ),
            Span::styled("|", Style::default().fg(Color::Yellow)),
        ];
        if silent > 0 {
            scan_title.push(Span::styled(format!("○ {silent} no reply"), dim));
            scan_title.push(Span::styled("|", Style::default().fg(Color::Yellow)));
        }
        if self.is_scanning {
            scan_title.push(" ⣿(".yellow());
            if let Some(status) = self.scan_status {
                scan_title.push(status.red());
            } else {
                let (done, total) = self.progress;
                scan_title.push(format!("{done}").red());
                scan_title.push(format!("/{total}").green());
            }
            scan_title.push(")".yellow());
        }

        let key = |k: &'static str| {
            Span::styled(
                k,
                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
            )
        };
        let yellow = |t: String| Span::styled(t, Style::default().fg(Color::Yellow));

        Table::new(
            rows,
            [
                Constraint::Length(16),
                Constraint::Length(19),
                Constraint::Fill(1),
                // -- open ports; the ports tab has the full list and services
                Constraint::Length(24),
                Constraint::Fill(1),
            ],
        )
        .header(header)
        .block(
            Block::default()
                .title_top(
                    Line::from(format!("|Discovery: {}|", self.method))
                        .yellow()
                        .right_aligned(),
                )
                // -- first bottom-left title: its text starts right after
                // -- the corner (FILTER_TEXT_OFFSET places the cursor)
                .title_bottom(self.filter_title().left_aligned())
                .title_bottom(
                    Line::from(vec![
                        yellow("|".into()),
                        key("e"),
                        yellow("xport|".into()),
                        key("m"),
                        yellow(format!("ethod: {}|", self.method)),
                        key("o"),
                        yellow(format!(" sort: {}|", self.sort.name())),
                        key("x"),
                        yellow(format!(
                            " gaps: {}|",
                            if self.show_gaps { "on" } else { "off" }
                        )),
                    ])
                    .left_aligned(),
                )
                .title_top(Line::from(scan_title).left_aligned())
                .title_bottom(
                    Line::from(vec![
                        Span::styled("|", Style::default().fg(Color::Yellow)),
                        String::from(char::from_u32(0x25b2).unwrap_or('>')).red(),
                        String::from(char::from_u32(0x25bc).unwrap_or('>')).red(),
                        Span::styled("select|", Style::default().fg(Color::Yellow)),
                        key("⏎"),
                        yellow(" details|".into()),
                    ])
                    .right_aligned(),
                )
                .border_style(Style::default().fg(Color::Rgb(100, 100, 100)))
                .borders(Borders::ALL)
                .border_type(DEFAULT_BORDER_STYLE),
        )
        .highlight_symbol(String::from(char::from_u32(0x25b6).unwrap_or('>')).red())
        .column_spacing(1)
    }

    /// Bottom title with the host filter: `|/filter|` when unused, the
    /// filter text (green while edited) otherwise.
    fn filter_title(&self) -> Line<'_> {
        let editing = self.mode == Mode::Input && self.input_target == InputTarget::Filter;
        let value = self.filter_input.value();
        let slash = Span::styled(
            "/",
            Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
        );
        if value.is_empty() && !editing {
            return Line::from(vec!["|".yellow(), slash, "filter|".yellow()]);
        }
        let text = if editing { value.green() } else { value.cyan() };
        Line::from(vec!["|".yellow(), slash, " ".into(), text, " |".yellow()])
    }

    /// Details panel of the selected host: addresses, vendor, and the open
    /// ports with what runs on them.
    fn make_details(&self, row: &ListedRow) -> Paragraph<'_> {
        let host: &ScannedIp = &row.host;
        let label =
            |t: &'static str| Span::styled(format!("{t:<10}"), Style::default().fg(Color::Yellow));
        let value = |t: &str| {
            if t.is_empty() {
                Span::styled("-", Style::default().fg(Color::DarkGray))
            } else {
                Span::raw(t.to_string())
            }
        };
        let mut lines = vec![
            Line::from(vec![label("ip"), host.ip.clone().blue()]),
            Line::from(vec![label("mac"), value(&host.mac).green()]),
            Line::from(vec![label("hostname"), value(&host.hostname)]),
            Line::from(vec![label("vendor"), value(&host.vendor).yellow()]),
            Line::from(""),
        ];
        if row.state == RowState::Alive {
            let scan = self.host_ports.get(&host.ip);
            let services = self.host_services.get(&host.ip);
            let mut ports = scan.map(|h| h.ports.clone()).unwrap_or_default();
            ports.sort_unstable();
            let status = match scan {
                None => "waiting for port scan".to_string(),
                Some(h) if h.scanning => format!(
                    "scanning {}",
                    SPINNER_SYMBOLS[self.spinner_index % SPINNER_SYMBOLS.len()]
                ),
                Some(_) if ports.is_empty() => "no open ports (common ports scanned)".to_string(),
                Some(_) => format!("{} open", ports.len()),
            };
            lines.push(Line::from(vec![label("ports"), status.cyan()]));
            for port in ports {
                let service = services.and_then(|s| s.iter().find(|s| s.port == port));
                let mut spans = vec![
                    Span::raw("  "),
                    Span::styled(format!("{port:>5}/tcp  "), Style::default().fg(Color::Cyan)),
                ];
                let name = service
                    .and_then(|s| s.service.clone())
                    .or_else(|| crate::scan_core::services::service_name(port))
                    .unwrap_or_default();
                spans.push(Span::styled(
                    format!("{name:<12}"),
                    Style::default().fg(Color::Green),
                ));
                if let Some(s) = service {
                    spans.push(Span::raw(s.summary()));
                }
                lines.push(Line::from(spans));
            }
        } else {
            let status = if row.state == RowState::NoReply {
                "no reply to ping or ARP"
            } else {
                "probing…"
            };
            lines.push(Line::from(vec![
                label("status"),
                Span::styled(status, Style::default().fg(Color::DarkGray)),
            ]));
        }

        let key = |k: &'static str| {
            Span::styled(
                k,
                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
            )
        };
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .title_top(Line::from(format!("|{}|", host.ip)).yellow().left_aligned())
                .title_bottom(
                    Line::from(vec![
                        "|".yellow(),
                        key("▲▼"),
                        " host|".yellow(),
                        key("Esc"),
                        " close|".yellow(),
                    ])
                    .right_aligned(),
                )
                .borders(Borders::ALL)
                .border_type(BorderType::Double)
                .border_style(Style::default().fg(Color::Yellow)),
        )
    }

    pub fn make_scrollbar<'a>() -> Scrollbar<'a> {
        Scrollbar::default()
            .orientation(ScrollbarOrientation::VerticalRight)
            .style(Style::default().fg(Color::Rgb(100, 100, 100)))
            .begin_symbol(None)
            .end_symbol(None)
    }

    fn make_input(&self, scroll: usize) -> Paragraph<'_> {
        Paragraph::new(self.input.value())
            .style(Style::default().fg(Color::Green))
            .scroll((0, scroll as u16))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(match self.mode {
                        Mode::Input => Style::default().fg(Color::Green),
                        Mode::Normal => Style::default().fg(Color::Rgb(100, 100, 100)),
                    })
                    .border_type(DEFAULT_BORDER_STYLE)
                    .title_bottom(
                        Line::from(vec![
                            Span::raw("|"),
                            Span::styled(
                                "i",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled("nput", Style::default().fg(Color::Yellow)),
                            Span::raw("/"),
                            Span::styled(
                                "ESC",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::raw("|"),
                        ])
                        .right_aligned(),
                    )
                    .title_bottom(
                        Line::from(vec![
                            Span::raw("|"),
                            Span::styled(
                                "s",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled("can", Style::default().fg(Color::Yellow)),
                            Span::raw("|"),
                        ])
                        .left_aligned(),
                    ),
            )
    }

    fn make_error<'a>(&self, message: &'a str) -> Paragraph<'a> {
        Paragraph::new(message)
            .style(Style::default().fg(Color::Red))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Double)
                    .border_style(Style::default().fg(Color::Red)),
            )
    }

    fn make_spinner(&self) -> Span<'_> {
        let spinner = SPINNER_SYMBOLS[self.spinner_index % SPINNER_SYMBOLS.len()];
        Span::styled(
            format!("{spinner}scanning.."),
            Style::default().fg(Color::Yellow),
        )
    }
}

impl Component for Discovery {
    fn init(&mut self, _area: Size) -> Result<()> {
        if self.cidr.is_none() {
            self.set_cidr(String::from(DEFAULT_IP), false);
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
        self.action_tx = Some(tx);
        Ok(())
    }

    fn handle_key_events(&mut self, key: KeyEvent) -> Result<Option<Action>> {
        if self.active_tab == TabsEnum::Discovery {
            let action = match self.mode {
                Mode::Normal => return Ok(None),
                // -- host filter: applied as it is typed; Enter keeps it,
                // -- Esc clears it
                Mode::Input if self.input_target == InputTarget::Filter => {
                    match key.code {
                        KeyCode::Enter => {}
                        KeyCode::Esc => self.filter_input.reset(),
                        _ => {
                            self.filter_input
                                .handle_event(&ratatui::crossterm::event::Event::Key(key));
                        }
                    }
                    let keep = self.selected_ip();
                    self.refresh_selection(keep);
                    match key.code {
                        KeyCode::Enter | KeyCode::Esc => Action::ModeChange(Mode::Normal),
                        _ => return Ok(None),
                    }
                }
                Mode::Input => match key.code {
                    KeyCode::Enter => {
                        self.set_cidr(self.input.value().to_string(), true);
                        Action::ModeChange(Mode::Normal)
                    }
                    _ => {
                        self.input
                            .handle_event(&ratatui::crossterm::event::Event::Key(key));
                        return Ok(None);
                    }
                },
            };
            Ok(Some(action))
        } else {
            Ok(None)
        }
    }

    fn update(&mut self, action: Action) -> Result<Option<Action>> {
        match action {
            Action::Tick if self.is_scanning || self.host_ports.values().any(|h| h.scanning) => {
                self.spinner_index = (self.spinner_index + 1) % SPINNER_SYMBOLS.len();
            }
            // -- open ports found by the ports tab's scans
            Action::PortScanStarted(ip) => {
                self.host_ports.insert(
                    ip,
                    HostPorts {
                        ports: Vec::new(),
                        scanning: true,
                    },
                );
            }
            Action::PortScan(ip, port) => {
                let entry = self.host_ports.entry(ip).or_default();
                if !entry.ports.contains(&port) {
                    entry.ports.push(port);
                }
            }
            Action::PortScanDone(ip) => self.host_ports.entry(ip).or_default().scanning = false,
            // -- scan task updates (stale generations are dropped)
            Action::Discovery(scan_id, update) => return Ok(self.apply_update(scan_id, update)),
            Action::ScanCidr if !self.is_scanning && self.active_tab == TabsEnum::Discovery => {
                self.scan();
            }
            Action::CycleDiscoveryMethod if self.active_tab == TabsEnum::Discovery => {
                // -- applies to the next scan
                self.method = next_method(self.method);
            }
            Action::ActiveInterface(intf) => {
                // -- stop the running scan (its results belong to the old
                // interface), then update subnet input and clear old results
                self.cancel_scan();
                self.scan_error = None;
                self.set_active_subnet(&intf);
                self.reset_scan();
                self.active_interface = Some(intf);
            }
            Action::PortServices(ip, services) => {
                self.host_services.insert(ip, services);
            }
            Action::Down if self.active_tab == TabsEnum::Discovery => {
                self.select_in_table(next_index(
                    self.table_state.selected(),
                    self.visible_rows().len(),
                ));
            }
            Action::Up if self.active_tab == TabsEnum::Discovery => {
                self.select_in_table(previous_index(
                    self.table_state.selected(),
                    self.visible_rows().len(),
                ));
            }
            Action::PageUp | Action::PageDown | Action::Top | Action::Bottom
                if self.active_tab == TabsEnum::Discovery =>
            {
                if let Some(index) = jump_index(
                    self.table_state.selected(),
                    self.visible_rows().len(),
                    &action,
                ) {
                    self.select_in_table(index);
                }
            }
            Action::ToggleGaps if self.active_tab == TabsEnum::Discovery => {
                let keep = self.selected_ip();
                self.show_gaps = !self.show_gaps;
                self.refresh_selection(keep);
            }
            Action::Sort if self.active_tab == TabsEnum::Discovery => {
                let keep = self.selected_ip();
                self.sort = self.sort.next();
                self.refresh_selection(keep);
            }
            Action::Filter
                if self.active_tab == TabsEnum::Discovery && self.mode == Mode::Normal =>
            {
                self.details_open = false;
                self.input_target = InputTarget::Filter;
                self.mode = Mode::Input;
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(Action::AppModeChange(Mode::Input));
                }
            }
            Action::Select if self.active_tab == TabsEnum::Discovery => {
                self.details_open = !self.details_open && self.selected_host().is_some();
            }
            Action::Back if self.active_tab == TabsEnum::Discovery => {
                // -- Esc: close the details panel, else clear the filter
                if self.details_open {
                    self.details_open = false;
                } else if !self.filter_input.value().is_empty() {
                    let keep = self.selected_ip();
                    self.filter_input.reset();
                    self.refresh_selection(keep);
                }
            }
            Action::ModeChange(mode) if self.active_tab == TabsEnum::Discovery => {
                // -- when scanning don't switch to input mode
                if self.is_scanning && mode == Mode::Input {
                    if let Some(tx) = &self.action_tx {
                        let _ = tx.send(Action::ModeChange(Mode::Normal));
                    }
                    return Ok(None);
                }
                if mode == Mode::Input {
                    self.cidr_error = false;
                    self.scan_error = None;
                    self.details_open = false;
                }
                self.input_target = InputTarget::Cidr;
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(Action::AppModeChange(mode));
                }
                self.mode = mode;
            }
            Action::TabChange(tab) => self.tab_changed(tab)?,
            _ => {}
        }
        Ok(None)
    }

    fn tab_changed(&mut self, tab: TabsEnum) -> Result<()> {
        self.active_tab = tab;
        Ok(())
    }

    fn draw(&mut self, f: &mut Frame<'_>, area: Rect) -> Result<()> {
        if self.active_tab == TabsEnum::Discovery {
            let layout = get_vertical_layout(area);

            // -- TABLE
            let mut table_rect = layout.bottom;
            table_rect.y = table_rect.y.saturating_add(1);
            table_rect.height = table_rect.height.saturating_sub(1);

            let table = self.make_table();
            let mut table_state = self.table_state;
            f.render_stateful_widget(table, table_rect, &mut table_state);
            self.table_state = table_state;

            // -- SCROLLBAR
            let scrollbar = Self::make_scrollbar();
            let mut scroll_rect = table_rect;
            scroll_rect.y = scroll_rect.y.saturating_add(3);
            scroll_rect.height = scroll_rect.height.saturating_sub(3);
            f.render_stateful_widget(
                scrollbar,
                scroll_rect.inner(Margin {
                    vertical: 1,
                    horizontal: 1,
                }),
                &mut self.scrollbar_state,
            );

            // -- ERROR
            if self.cidr_error || self.scan_error.is_some() {
                let message = self
                    .scan_error
                    .clone()
                    .unwrap_or_else(|| "CIDR parse error".to_string());
                // same right edge as the fixed parse-error box, grown
                // leftward to fit longer messages (clamped to the space)
                let right_edge = table_rect.width.saturating_sub(42);
                let width = u16::try_from(message.chars().count())
                    .unwrap_or(u16::MAX)
                    .saturating_add(2)
                    .max(18)
                    .min(right_edge);
                let error_rect = Rect::new(
                    right_edge.saturating_sub(width),
                    table_rect.y.saturating_add(1),
                    width,
                    3,
                );
                let block = self.make_error(&message);
                f.render_widget(block, error_rect);
            }

            // -- INPUT
            let input_size: u16 = INPUT_SIZE as u16;
            let input_rect = Rect::new(
                table_rect.width.saturating_sub(input_size + 1),
                table_rect.y.saturating_add(1),
                input_size,
                3,
            );

            // -- INPUT_SIZE - 3 is offset for border + 1char for cursor
            let scroll = self.input.visual_scroll(INPUT_SIZE - 3);
            let mut block = self.make_input(scroll);
            if self.is_scanning {
                block = block.add_modifier(Modifier::DIM);
            }
            f.render_widget(block, input_rect);

            // -- cursor
            if self.mode == Mode::Input && self.input_target == InputTarget::Filter {
                // -- in the first bottom-left title: "|/ " then the text
                let offset = u16::try_from(self.filter_input.visual_cursor()).unwrap_or(u16::MAX);
                f.set_cursor_position(Position {
                    x: table_rect
                        .x
                        .saturating_add(FILTER_TEXT_OFFSET)
                        .saturating_add(offset)
                        .min(table_rect.right().saturating_sub(2)),
                    y: table_rect.bottom().saturating_sub(1),
                });
            } else if self.mode == Mode::Input {
                let offset = self.input.visual_cursor().max(scroll) - scroll;
                f.set_cursor_position(Position {
                    x: input_rect
                        .x
                        .saturating_add(u16::try_from(offset).unwrap_or(u16::MAX))
                        .saturating_add(1),
                    y: input_rect.y.saturating_add(1),
                });
            }

            // -- THROBBER
            if self.is_scanning {
                let throbber = self.make_spinner();
                let throbber_rect = Rect::new(input_rect.x.saturating_add(1), input_rect.y, 12, 1);
                f.render_widget(throbber, throbber_rect);
            }

            // -- HOST DETAILS (follows the selection)
            if self.details_open
                && let Some(host) = self.selected_host()
            {
                let details = self.make_details(&host);
                let width = table_rect.width.saturating_mul(2) / 3;
                let height = table_rect.height.saturating_sub(4).min(24);
                let rect = Rect::new(
                    table_rect.x + (table_rect.width - width) / 2,
                    table_rect.y + (table_rect.height - height) / 2,
                    width,
                    height,
                );
                f.render_widget(Clear, rect);
                f.render_widget(details, rect);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ip: &str) -> ScannedIp {
        ScannedIp {
            ip: ip.to_string(),
            mac: String::new(),
            hostname: String::new(),
            vendor: String::new(),
        }
    }

    fn host(ip: &str, mac: &str, hostname: &str, vendor: &str) -> DiscoveryEvent {
        DiscoveryEvent::Host(HostEntry {
            ip: ip.to_string(),
            mac: mac.to_string(),
            hostname: hostname.to_string(),
            vendor: vendor.to_string(),
        })
    }

    fn ips(d: &Discovery) -> Vec<&str> {
        d.scanned_ips.iter().map(|r| r.ip.as_str()).collect()
    }

    #[test]
    fn parse_cidr_with_zone_accepts_v4_v6_bare_and_zone_forms() {
        // v4 CIDR and bare v4 -> /32
        let (cidr, zone) = parse_cidr_with_zone("192.168.1.0/24").unwrap();
        assert_eq!(cidr, IpCidr::V4("192.168.1.0/24".parse().unwrap()));
        assert_eq!(zone, None);
        let (cidr, _) = parse_cidr_with_zone("192.168.1.1").unwrap();
        assert_eq!(cidr, IpCidr::V4("192.168.1.1/32".parse().unwrap()));

        // v6 CIDR and bare v6 -> /128
        let (cidr, zone) = parse_cidr_with_zone("2001:db8::/32").unwrap();
        assert_eq!(cidr, IpCidr::V6("2001:db8::/32".parse().unwrap()));
        assert_eq!(zone, None);
        let (cidr, _) = parse_cidr_with_zone("2001:db8::1").unwrap();
        assert_eq!(cidr, IpCidr::V6("2001:db8::1/128".parse().unwrap()));

        // zone forms (`lo` always exists) — zone separated from the
        // address and stripped before the CIDR parse
        let (cidr, zone) = parse_cidr_with_zone("fe80::1%lo").unwrap();
        assert_eq!(cidr, IpCidr::V6("fe80::1/128".parse().unwrap()));
        assert_eq!(zone, Some("lo".to_string()));
        let (cidr, zone) = parse_cidr_with_zone("fe80::/10%lo").unwrap();
        assert_eq!(cidr, IpCidr::V6("fe80::/10".parse().unwrap()));
        assert_eq!(zone, Some("lo".to_string()));
        // zone on a v4 CIDR is tolerated (mirrors the CLI parse_cidr)
        let (cidr, zone) = parse_cidr_with_zone("192.168.1.0/24%lo").unwrap();
        assert_eq!(cidr, IpCidr::V4("192.168.1.0/24".parse().unwrap()));
        assert_eq!(zone, Some("lo".to_string()));
    }

    #[test]
    fn parse_cidr_with_zone_rejects_bad_input() {
        // empty zone
        assert!(parse_cidr_with_zone("fe80::1%").is_err());
        // unknown interface name
        assert!(parse_cidr_with_zone("fe80::1%nosuchif0").is_err());
        // garbage / bad prefix lengths / bad hex
        assert!(parse_cidr_with_zone("banana").is_err());
        assert!(parse_cidr_with_zone("192.168.1.0/33").is_err());
        assert!(parse_cidr_with_zone("2001:db8::z").is_err());
    }

    #[test]
    fn oversized_v4_ranges_are_refused_v6_accepted() {
        assert!(oversized_cidr_error("10.0.0.0/8".parse().unwrap()).is_some());
        assert!(oversized_cidr_error("10.0.0.0/16".parse().unwrap()).is_none());
        assert!(oversized_cidr_error("2001:db8::/32".parse().unwrap()).is_none());
    }

    #[test]
    fn upsert_sorts_v4_before_v6() {
        let mut rows = Vec::new();
        for ip in ["2001:db8::1", "192.168.1.5", "10.0.0.2", "fe80::1"] {
            assert!(upsert_row(&mut rows, row(ip)));
        }
        let sorted: Vec<&str> = rows.iter().map(|i| i.ip.as_str()).collect();
        assert_eq!(
            sorted,
            ["10.0.0.2", "192.168.1.5", "2001:db8::1", "fe80::1"]
        );
    }

    #[test]
    fn host_events_upsert_by_ip_and_forward_to_ports() {
        let mut d = Discovery::new();
        let id = d.scan_id;
        for event in [
            host("10.0.0.9", "", "", ""),
            host("10.0.0.2", "", "", ""),
            host("10.0.0.10", "", "", ""),
        ] {
            d.apply_update(id, event.into());
        }
        // numeric order, not string order
        assert_eq!(ips(&d), ["10.0.0.2", "10.0.0.9", "10.0.0.10"]);

        // a later event carries the full entry and replaces the row
        let forwarded = d.apply_update(id, host("10.0.0.9", "aa:bb", "nas", "Acme").into());
        let expected = ScannedIp {
            ip: "10.0.0.9".into(),
            mac: "aa:bb".into(),
            hostname: "nas".into(),
            vendor: "Acme".into(),
        };
        assert_eq!(forwarded, Some(Action::DiscoveredHost(expected.clone())));
        assert_eq!(d.scanned_ips.len(), 3);
        assert_eq!(d.scanned_ips[1], expected);
    }

    #[test]
    fn stale_generation_updates_are_dropped() {
        let mut d = Discovery::new();
        let old = d.scan_id;
        d.is_scanning = true;
        d.cancel_scan();
        assert_ne!(d.scan_id, old);
        assert_eq!(
            d.apply_update(old, host("10.0.0.1", "", "", "").into()),
            None
        );
        d.apply_update(old, DiscoveryUpdate::Progress { done: 5, total: 9 });
        d.apply_update(old, DiscoveryUpdate::Finished(Some("boom".into())));
        assert!(d.scanned_ips.is_empty());
        assert_eq!(d.progress, (0, 0));
        assert_eq!(d.scan_error, None);
    }

    #[test]
    fn progress_settling_and_finish_drive_scan_state() {
        let mut d = Discovery::new();
        let id = d.scan_id;
        d.is_scanning = true;
        d.apply_update(id, DiscoveryEvent::Progress { done: 3, total: 8 }.into());
        assert_eq!(d.progress, (3, 8));
        d.apply_update(id, DiscoveryEvent::Settling.into());
        assert_eq!(d.scan_status, Some(SETTLING_STATUS));
        d.apply_update(id, DiscoveryUpdate::Finished(None));
        assert!(!d.is_scanning);
        assert_eq!(d.scan_status, None);
        assert_eq!(d.scan_error, None);

        // a failed scan surfaces its message inline
        d.is_scanning = true;
        d.apply_update(id, DiscoveryUpdate::Finished(Some("nope".into())));
        assert!(!d.is_scanning);
        assert_eq!(d.scan_error.as_deref(), Some("nope"));
    }

    #[test]
    fn root_required_abort_keeps_shared_wording() {
        let err: color_eyre::eyre::Report =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "x").into();
        assert_eq!(scan_error_message(&err), RAW_ICMPV6_ROOT_REQUIRED);
        let other = color_eyre::eyre::eyre!("no ARP on lo");
        assert_eq!(scan_error_message(&other), "Scan failed: no ARP on lo");
    }

    #[test]
    fn range_interface_fallback_matches_covering_interface() {
        let lo = pnet::datalink::interfaces()
            .into_iter()
            .filter(|i| i.is_loopback())
            .collect::<Vec<_>>();
        if lo.is_empty() {
            return;
        }
        let found = interface_for_range(&lo, "127.0.0.0/30".parse().unwrap());
        assert!(found.is_some_and(|i| i.is_loopback()));
        assert!(interface_for_range(&lo, "203.0.113.0/24".parse().unwrap()).is_none());
    }

    #[test]
    fn method_cycles_through_all_four() {
        let mut m = DiscoveryMethod::Auto;
        let mut seen = Vec::new();
        for _ in 0..4 {
            m = next_method(m);
            seen.push(m);
        }
        assert_eq!(
            seen,
            [
                DiscoveryMethod::Arp,
                DiscoveryMethod::Icmp,
                DiscoveryMethod::Both,
                DiscoveryMethod::Auto
            ]
        );
    }

    #[test]
    fn ports_column_follows_port_scans() {
        let mut d = Discovery::new();
        let ip = String::from("10.0.0.5");
        assert_eq!(ports_cell(d.host_ports.get(&ip), "*"), "");

        d.update(Action::PortScanStarted(ip.clone())).unwrap();
        assert_eq!(ports_cell(d.host_ports.get(&ip), "*"), "*");
        for port in [443, 22, 80, 22] {
            d.update(Action::PortScan(ip.clone(), port)).unwrap();
        }
        assert_eq!(ports_cell(d.host_ports.get(&ip), "*"), "22,80,443 *");
        d.update(Action::PortScanDone(ip.clone())).unwrap();
        assert_eq!(ports_cell(d.host_ports.get(&ip), "*"), "22,80,443");

        // -- a rescan replaces the old result
        d.update(Action::PortScanStarted(ip.clone())).unwrap();
        d.update(Action::PortScanDone(ip.clone())).unwrap();
        assert_eq!(ports_cell(d.host_ports.get(&ip), "*"), "-");
    }

    fn found(d: &mut Discovery, ip: &str, hostname: &str, vendor: &str, ports: &[u16]) {
        let id = d.scan_id;
        d.apply_update(
            id,
            DiscoveryUpdate::Host(ScannedIp {
                ip: ip.to_string(),
                mac: String::from("aa:bb:cc:dd:ee:ff"),
                hostname: hostname.to_string(),
                vendor: vendor.to_string(),
            }),
        );
        d.update(Action::PortScanStarted(ip.to_string())).unwrap();
        for p in ports {
            d.update(Action::PortScan(ip.to_string(), *p)).unwrap();
        }
        d.update(Action::PortScanDone(ip.to_string())).unwrap();
    }

    fn shown(d: &Discovery) -> Vec<String> {
        d.visible_rows().iter().map(|r| r.host.ip.clone()).collect()
    }

    fn lab() -> Discovery {
        let mut d = Discovery::new();
        found(&mut d, "10.0.0.2", "", "Apple", &[]);
        found(&mut d, "10.0.0.10", "nas", "Synology", &[22, 80, 443]);
        found(&mut d, "10.0.0.3", "printer", "", &[8080]);
        d
    }

    #[test]
    fn jump_index_pages_and_ends_without_wrapping() {
        assert_eq!(jump_index(Some(3), 25, &Action::PageDown), Some(13));
        assert_eq!(jump_index(Some(20), 25, &Action::PageDown), Some(24));
        assert_eq!(jump_index(Some(3), 25, &Action::PageUp), Some(0));
        assert_eq!(jump_index(None, 25, &Action::Bottom), Some(24));
        assert_eq!(jump_index(Some(9), 25, &Action::Top), Some(0));
        // -- stale selection past a shrunk list
        assert_eq!(jump_index(Some(40), 5, &Action::PageUp), Some(0));
        assert_eq!(jump_index(Some(1), 0, &Action::Bottom), None);
        assert_eq!(jump_index(Some(1), 5, &Action::Down), None);
    }

    #[test]
    fn filter_matches_any_field_including_ports() {
        let mut d = lab();
        let mut filter = |text: &str| {
            d.filter_input = Input::default().with_value(text.to_string());
            shown(&d)
        };
        assert_eq!(filter("SYNO"), ["10.0.0.10"]);
        assert_eq!(filter("8080"), ["10.0.0.3"]);
        assert_eq!(filter("443"), ["10.0.0.10"]);
        assert_eq!(filter("10.0.0."), ["10.0.0.2", "10.0.0.3", "10.0.0.10"]);
        assert_eq!(filter("aa:bb").len(), 3);
        assert!(filter("nothing").is_empty());
    }

    #[test]
    fn sort_cycles_and_keeps_the_selected_host() {
        let mut d = lab();
        d.update(Action::TabChange(TabsEnum::Discovery)).unwrap();
        d.select_in_table(2); // 10.0.0.10
        assert_eq!(d.selected_ip().as_deref(), Some("10.0.0.10"));

        d.update(Action::Sort).unwrap(); // hostname, empty last
        assert_eq!(shown(&d), ["10.0.0.10", "10.0.0.3", "10.0.0.2"]);
        assert_eq!(d.selected_ip().as_deref(), Some("10.0.0.10"));
        d.update(Action::Sort).unwrap(); // vendor, empty last
        assert_eq!(shown(&d), ["10.0.0.2", "10.0.0.10", "10.0.0.3"]);
        d.update(Action::Sort).unwrap(); // most open ports first
        assert_eq!(shown(&d), ["10.0.0.10", "10.0.0.3", "10.0.0.2"]);
        d.update(Action::Sort).unwrap(); // back to ip
        assert_eq!(shown(&d), ["10.0.0.2", "10.0.0.3", "10.0.0.10"]);
        assert_eq!(d.selected_ip().as_deref(), Some("10.0.0.10"));
    }

    #[test]
    fn filter_input_enter_keeps_esc_clears_and_details_toggle() {
        use ratatui::crossterm::event::KeyModifiers;
        let key = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);
        let mut d = lab();
        d.update(Action::TabChange(TabsEnum::Discovery)).unwrap();

        // -- `/` then typing filters live; keys don't leak as actions
        d.update(Action::Filter).unwrap();
        assert_eq!(d.mode, Mode::Input);
        for c in "nas".chars() {
            assert_eq!(d.handle_key_events(key(KeyCode::Char(c))).unwrap(), None);
        }
        assert_eq!(shown(&d), ["10.0.0.10"]);
        assert_eq!(
            d.handle_key_events(key(KeyCode::Enter)).unwrap(),
            Some(Action::ModeChange(Mode::Normal))
        );
        d.update(Action::ModeChange(Mode::Normal)).unwrap();
        assert_eq!(shown(&d), ["10.0.0.10"]); // kept

        // -- Enter opens the details of the selected host, Esc closes them,
        // -- a second Esc clears the filter
        d.update(Action::Select).unwrap();
        assert!(d.details_open);
        assert_eq!(d.selected_ip().as_deref(), Some("10.0.0.10"));
        d.update(Action::Back).unwrap();
        assert!(!d.details_open);
        assert_eq!(shown(&d).len(), 1);
        d.update(Action::Back).unwrap();
        assert_eq!(shown(&d).len(), 3);
        assert_eq!(d.selected_ip().as_deref(), Some("10.0.0.10"));

        // -- Esc while typing drops the filter
        d.update(Action::Filter).unwrap();
        d.handle_key_events(key(KeyCode::Char('x'))).unwrap();
        assert!(shown(&d).is_empty());
        d.handle_key_events(key(KeyCode::Esc)).unwrap();
        assert_eq!(shown(&d).len(), 3);

        // -- `i` still edits the CIDR
        d.update(Action::ModeChange(Mode::Normal)).unwrap();
        d.update(Action::ModeChange(Mode::Input)).unwrap();
        assert_eq!(d.input_target, InputTarget::Cidr);
    }

    #[test]
    fn gap_addresses_skip_network_and_broadcast_and_cap_the_range() {
        let ips = gap_addresses("10.0.0.0/29".parse().unwrap());
        assert_eq!(ips.first(), Some(&Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(ips.last(), Some(&Ipv4Addr::new(10, 0, 0, 6)));
        assert_eq!(ips.len(), 6);
        assert_eq!(gap_addresses("10.0.0.4/31".parse().unwrap()).len(), 2);
        assert_eq!(gap_addresses("10.0.0.0/20".parse().unwrap()).len(), 4094);
        assert!(gap_addresses("10.0.0.0/19".parse().unwrap()).is_empty());
        assert!(gap_addresses("fd00::/120".parse().unwrap()).is_empty());
    }

    #[test]
    fn gaps_fill_in_as_the_scan_reports_them() {
        let mut d = Discovery::new();
        d.update(Action::TabChange(TabsEnum::Discovery)).unwrap();
        // -- what scan() sets up for 10.0.0.0/29
        d.gap_range = gap_addresses("10.0.0.0/29".parse().unwrap());
        d.is_scanning = true;
        let id = d.scan_id;
        let states = |d: &Discovery| -> Vec<(String, RowState)> {
            d.visible_rows()
                .into_iter()
                .map(|r| (r.host.ip.to_string(), r.state))
                .collect()
        };
        // -- every address listed from the start, all probing
        assert_eq!(states(&d).len(), 6);
        assert!(states(&d).iter().all(|(_, s)| *s == RowState::Probing));

        found(&mut d, "10.0.0.3", "nas", "", &[22]);
        d.apply_update(id, DiscoveryUpdate::NoReply("10.0.0.2".parse().unwrap()));
        let now = states(&d);
        assert_eq!(now[1], ("10.0.0.2".into(), RowState::NoReply));
        assert_eq!(now[2], ("10.0.0.3".into(), RowState::Alive));
        assert_eq!(now[3].1, RowState::Probing);

        // -- a late reply turns a gap into a host
        found(&mut d, "10.0.0.2", "", "", &[]);
        assert_eq!(states(&d)[1].1, RowState::Alive);

        // -- end of probing: the rest is silent
        d.apply_update(id, DiscoveryUpdate::Settling);
        let done = states(&d);
        assert_eq!(done.len(), 6);
        assert_eq!(
            done.iter().filter(|(_, s)| *s == RowState::NoReply).count(),
            4
        );

        // -- other sorts put the gaps last; `x` hides them, keeping the selection
        d.update(Action::Sort).unwrap();
        assert_eq!(shown(&d)[..2], ["10.0.0.3", "10.0.0.2"]);
        d.update(Action::Sort).unwrap();
        d.update(Action::Sort).unwrap();
        d.update(Action::Sort).unwrap();
        d.select_in_table(2); // 10.0.0.3
        d.update(Action::ToggleGaps).unwrap();
        assert_eq!(shown(&d), ["10.0.0.2", "10.0.0.3"]);
        assert_eq!(d.selected_ip().as_deref(), Some("10.0.0.3"));
        d.update(Action::ToggleGaps).unwrap();
        assert_eq!(shown(&d).len(), 6);

        // -- a gap filtered by IP; a failed scan drops the gaps
        d.filter_input = Input::default().with_value("10.0.0.5".into());
        assert_eq!(states(&d), [("10.0.0.5".into(), RowState::NoReply)]);
        d.filter_input.reset();
        d.apply_update(id, DiscoveryUpdate::Finished(Some("boom".into())));
        assert_eq!(shown(&d).len(), 2);
    }
}
