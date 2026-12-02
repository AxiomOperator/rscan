use cidr::IpCidr;
use color_eyre::eyre::Result;

use pnet::datalink::NetworkInterface;

use ratatui::layout::Position;
use ratatui::{prelude::*, widgets::*};
use std::collections::HashMap;
use std::net::IpAddr;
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
    },
    tui::Frame,
    utils::{MAX_CIDR_HOSTS, cidr_size_hint},
};
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use tui_input::Input;
use tui_input::backend::crossterm::EventHandler;

static INPUT_SIZE: usize = 30;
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
    /// The scan ended, with an inline error message when it failed.
    Finished(Option<String>),
}

impl From<DiscoveryEvent> for DiscoveryUpdate {
    fn from(event: DiscoveryEvent) -> Self {
        match event {
            DiscoveryEvent::Host(entry) => Self::Host(entry.into()),
            DiscoveryEvent::Progress { done, total } => Self::Progress { done, total },
            DiscoveryEvent::Settling => Self::Settling,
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
            DiscoveryUpdate::Settling => self.scan_status = Some(SETTLING_STATUS),
            DiscoveryUpdate::Finished(error) => {
                self.task = None;
                self.is_scanning = false;
                self.scan_status = None;
                if error.is_some() {
                    self.scan_error = error;
                }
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
        let ip_len = self.scanned_ips.len().saturating_sub(1);
        self.scrollbar_state = self.scrollbar_state.content_length(ip_len);
    }

    fn select_in_table(&mut self, index: usize) {
        self.table_state.select(Some(index));
        self.scrollbar_state = self.scrollbar_state.position(index);
    }

    fn make_table(&self) -> Table<'_> {
        let header = Row::new(vec!["ip", "mac", "hostname", "ports", "vendor"])
            .style(Style::default().fg(Color::Yellow))
            .top_margin(1)
            .bottom_margin(1);
        let rows = self.scanned_ips.iter().map(|sip| {
            Row::new(vec![
                Cell::from(Span::styled(
                    format!("{:<2}", sip.ip),
                    Style::default().fg(Color::Blue),
                )),
                Cell::from(sip.mac.as_str().green()),
                Cell::from(sip.hostname.as_str()),
                Cell::from(
                    ports_cell(
                        self.host_ports.get(&sip.ip),
                        SPINNER_SYMBOLS[self.spinner_index],
                    )
                    .cyan(),
                ),
                Cell::from(sip.vendor.as_str().yellow()),
            ])
        });

        let mut scan_title = vec![
            Span::styled("|", Style::default().fg(Color::Yellow)),
            "◉ ".green(),
            Span::styled(
                format!("{}", self.scanned_ips.len()),
                Style::default().fg(Color::Red),
            ),
            Span::styled("|", Style::default().fg(Color::Yellow)),
        ];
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
                .title_bottom(
                    Line::from(vec![
                        yellow("|".into()),
                        key("e"),
                        yellow("xport data|".into()),
                        key("m"),
                        yellow(format!("ethod: {}|", self.method)),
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
            Action::Down if self.active_tab == TabsEnum::Discovery => {
                self.select_in_table(next_index(
                    self.table_state.selected(),
                    self.scanned_ips.len(),
                ));
            }
            Action::Up if self.active_tab == TabsEnum::Discovery => {
                self.select_in_table(previous_index(
                    self.table_state.selected(),
                    self.scanned_ips.len(),
                ));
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
                }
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
            if self.mode == Mode::Input {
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
}
