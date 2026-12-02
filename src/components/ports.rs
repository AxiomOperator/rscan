use color_eyre::eyre::Result;

use ratatui::style::Stylize;

use ratatui::{prelude::*, widgets::*};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::Component;
use super::discovery::{Discovery, ScannedIp, jump_index, next_index, previous_index};
use crate::enums::COMMON_PORTS;
use crate::scan_core::ports::{
    DEFAULT_DETECT_TIMEOUT, PortScanOptions, PortService, ScanTechnique, all_ports,
    detect_services, is_permission_denied, scan_ports, service_name,
};
use crate::{
    action::Action,
    config::DEFAULT_BORDER_STYLE,
    enums::{PortsScanState, TabsEnum},
    layout::get_vertical_layout,
    tui::Frame,
};
const SPINNER_SYMBOLS: [&str; 6] = ["⠷", "⠯", "⠟", "⠻", "⠽", "⠾"];
/// Hosts port-scanned at once when discovery triggers the scans (each scan
/// runs up to `POOL_SIZE` connections, so this bounds open sockets too).
const AUTO_SCAN_HOSTS: usize = 4;

#[derive(Debug, Clone, PartialEq)]
pub struct ScannedIpPorts {
    pub ip: String,
    state: PortsScanState,
    hostname: String,
    pub ports: Vec<u16>,
    /// Service detection results, filled after the port scan finished.
    pub services: Vec<PortService>,
    /// Service detection is running for this host.
    detecting: bool,
    /// Note about the last scan (e.g. SYN fell back to connect).
    note: Option<String>,
}

/// Result of a spawned port-scan task, kept off the global `Action` enum
/// and drained on every `update`.
enum ScanMsg {
    /// Note for the host with this IP (technique fallback, scan error).
    Note(String, String),
}

/// Scan `ports` on `ip` with `technique`. A SYN scan without raw-socket
/// privileges falls back to a connect scan; the returned note says so.
async fn run_port_scan(
    ip: IpAddr,
    ports: &[u16],
    technique: ScanTechnique,
) -> (Vec<u16>, Option<String>) {
    let options = PortScanOptions {
        technique,
        ..Default::default()
    };
    match scan_ports(ip, None, ports, &options, None).await {
        Ok(open) => (open, None),
        Err(e) if technique == ScanTechnique::Syn && is_permission_denied(&e) => {
            let connect = PortScanOptions::default();
            let open = scan_ports(ip, None, ports, &connect, None)
                .await
                .unwrap_or_default();
            (
                open,
                Some("SYN scan needs root/CAP_NET_RAW, used connect".to_string()),
            )
        }
        Err(e) => (Vec::new(), Some(format!("scan failed: {e}"))),
    }
}

fn technique_name(technique: ScanTechnique) -> &'static str {
    match technique {
        ScanTechnique::Connect => "connect",
        ScanTechnique::Syn => "syn",
    }
}

pub struct Ports {
    active_tab: TabsEnum,
    action_tx: Option<UnboundedSender<Action>>,
    ip_ports: Vec<ScannedIpPorts>,
    list_state: ListState,
    scrollbar_state: ScrollbarState,
    spinner_index: usize,
    /// How ports are probed (`t` toggles connect/SYN).
    technique: ScanTechnique,
    /// Scan all 65535 ports instead of the common list (`a` toggles).
    all_ports: bool,
    /// Results of spawned scan tasks (see [`ScanMsg`]).
    msg_tx: UnboundedSender<ScanMsg>,
    msg_rx: UnboundedReceiver<ScanMsg>,
    /// Limits concurrent scans started automatically for discovered hosts.
    auto_scan_slots: Arc<Semaphore>,
}

impl Default for Ports {
    fn default() -> Self {
        Self::new()
    }
}

impl Ports {
    pub fn new() -> Self {
        let (msg_tx, msg_rx) = unbounded_channel();
        Self {
            active_tab: TabsEnum::Discovery,
            action_tx: None,
            ip_ports: Vec::new(),
            list_state: {
                let mut state = ListState::default();
                state.select(Some(0));
                state
            },
            scrollbar_state: ScrollbarState::new(0),
            spinner_index: 0,
            technique: ScanTechnique::default(),
            all_ports: false,
            msg_tx,
            msg_rx,
            auto_scan_slots: Arc::new(Semaphore::new(AUTO_SCAN_HOSTS)),
        }
    }

    pub fn get_scanned_ports(&self) -> &Vec<ScannedIpPorts> {
        &self.ip_ports
    }

    /// Add a host found by discovery (upsert by IP; the hostname is
    /// filled as discovery resolves it). Returns true for a new host.
    fn upsert_host(&mut self, host: &ScannedIp) -> bool {
        if let Some(entry) = self.ip_ports.iter_mut().find(|item| item.ip == host.ip) {
            if !host.hostname.is_empty() {
                entry.hostname = host.hostname.clone();
            }
            return false;
        }
        self.ip_ports.push(ScannedIpPorts {
            ip: host.ip.clone(),
            hostname: host.hostname.clone(),
            state: PortsScanState::Waiting,
            ports: Vec::new(),
            services: Vec::new(),
            detecting: false,
            note: None,
        });
        self.ip_ports
            .sort_by_key(|item| item.ip.parse::<IpAddr>().ok());
        self.set_scrollbar_height();
        true
    }

    fn set_scrollbar_height(&mut self) {
        let ip_len = self.ip_ports.len().saturating_sub(1);
        self.scrollbar_state = self.scrollbar_state.content_length(ip_len);
    }

    fn select_in_list(&mut self, index: usize) {
        self.list_state.select(Some(index));
        self.scrollbar_state = self.scrollbar_state.position(index);
    }

    /// Scan the host at `index`. `auto` scans (started by discovery) use
    /// the common ports and wait for one of [`AUTO_SCAN_HOSTS`] slots;
    /// manual scans start at once with the tab's settings.
    fn scan_ports(&mut self, index: usize, auto: bool) {
        let Some(tx) = self.action_tx.clone() else {
            return;
        };
        let Some(entry) = self.ip_ports.get_mut(index) else {
            return; // -- index out of bounds
        };
        let Ok(ip) = entry.ip.parse::<IpAddr>() else {
            return;
        };

        entry.state = PortsScanState::Scanning;
        entry.services.clear();
        entry.ports.clear();
        entry.detecting = false;
        entry.note = None;

        // -- results are keyed by IP, not list index: the list is re-sorted
        // whenever discovery adds hosts while the scan runs
        let ip_key = entry.ip.clone();
        let ports = if self.all_ports && !auto {
            all_ports()
        } else {
            COMMON_PORTS.to_vec()
        };
        let technique = self.technique;
        let msg_tx = self.msg_tx.clone();
        let slots = auto.then(|| self.auto_scan_slots.clone());

        tokio::spawn(async move {
            let _permit = match slots {
                Some(slots) => match slots.acquire_owned().await {
                    Ok(permit) => Some(permit),
                    Err(_) => return,
                },
                None => None,
            };
            let _ = tx.send(Action::PortScanStarted(ip_key.clone()));
            let (open_ports, note) = run_port_scan(ip, &ports, technique).await;
            if let Some(note) = note {
                let _ = msg_tx.send(ScanMsg::Note(ip_key.clone(), note));
            }
            for port in &open_ports {
                let _ = tx.send(Action::PortScan(ip_key.clone(), *port));
            }
            let _ = tx.send(Action::PortScanDone(ip_key.clone()));
            // -- then identify what runs on the open ports
            if !open_ports.is_empty() {
                let services = detect_services(ip, None, &open_ports, DEFAULT_DETECT_TIMEOUT).await;
                // -- an action, so the discovery tab's host details see them too
                let _ = tx.send(Action::PortServices(ip_key, services));
            }
        });
    }

    fn scan_selected(&mut self) {
        if let Some(index) = self.list_state.selected() {
            self.scan_ports(index, false);
        }
    }

    fn store_scanned_port(&mut self, ip: &str, port: u16) {
        if let Some(ip_ports) = self.ip_ports.iter_mut().find(|item| item.ip == ip)
            && !ip_ports.ports.contains(&port)
        {
            ip_ports.ports.push(port);
        }
    }

    /// Apply finished service detections and scan notes (keyed by IP,
    /// like port results).
    fn drain_messages(&mut self) {
        while let Ok(msg) = self.msg_rx.try_recv() {
            match msg {
                ScanMsg::Note(ip, note) => {
                    if let Some(entry) = self.ip_ports.iter_mut().find(|item| item.ip == ip) {
                        entry.note = Some(note);
                    }
                }
            }
        }
    }

    /// One compact line per detected service: "22 ssh OpenSSH_9.6".
    fn service_lines(&self, ip: &ScannedIpPorts, width: usize) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        if ip.detecting {
            let spinner = SPINNER_SYMBOLS[self.spinner_index];
            lines.push(Line::from(vec![
                "SVC:   ".yellow(),
                spinner.magenta(),
                " detecting services".gray(),
            ]));
            return lines;
        }
        let avail = width.saturating_sub(7);
        let mut first = true;
        for svc in &ip.services {
            let summary = svc.summary();
            if summary.is_empty() {
                continue;
            }
            let label = if first { "SVC:   " } else { "       " };
            first = false;
            let port = svc.port.to_string();
            let name = svc.service.clone().unwrap_or_default();
            let used = port.len() + 1 + name.len() + 1;
            let detail: String = summary.chars().take(avail.saturating_sub(used)).collect();
            lines.push(Line::from(vec![
                label.yellow(),
                port.green(),
                " ".into(),
                name.light_magenta(),
                " ".into(),
                detail.white(),
            ]));
        }
        lines
    }

    fn make_list(&self, rect: Rect) -> List<'_> {
        let mut items = Vec::new();
        for ip in &self.ip_ports {
            let mut lines = Vec::new();

            let mut ip_line_vec = vec!["IP:    ".yellow(), ip.ip.clone().blue()];
            if !ip.hostname.is_empty() {
                ip_line_vec.push(" (".into());
                ip_line_vec.push(ip.hostname.clone().cyan());
                ip_line_vec.push(")".into());
            }
            lines.push(Line::from(ip_line_vec));

            let mut ports_spans = vec!["PORTS: ".yellow()];
            if ip.state == PortsScanState::Waiting {
                ports_spans.push("?".red());
            } else if ip.state == PortsScanState::Scanning {
                let spinner = SPINNER_SYMBOLS[self.spinner_index];
                ports_spans.push(spinner.magenta());
            } else {
                let mut line_size = 0;

                for p in &ip.ports {
                    let port = p.to_string();
                    line_size += port.len();

                    ports_spans.push(port.green());

                    if let Some(p_type) = service_name(*p) {
                        let p_type_str = format!("({})", p_type);
                        line_size += p_type_str.len();
                        ports_spans.push(p_type_str.light_magenta());
                    }

                    ports_spans.push(", ".yellow());

                    let t_width: usize = (rect.width as usize).saturating_sub(8);
                    if line_size >= t_width {
                        line_size = 0;
                        lines.push(Line::from(ports_spans.clone()));
                        ports_spans.clear();
                        ports_spans.push("       ".gray());
                    }
                }
            }
            lines.push(Line::from(ports_spans.clone()));
            if let Some(note) = &ip.note {
                lines.push(Line::from(vec!["NOTE:  ".yellow(), note.clone().red()]));
            }
            lines.extend(self.service_lines(ip, (rect.width as usize).saturating_sub(6)));

            let t = Text::from(lines);
            items.push(t);
        }

        List::new(items)
            .block(
                Block::default()
                    .title_bottom(
                        Line::from(vec![
                            Span::styled("|", Style::default().fg(Color::Yellow)),
                            Span::styled(
                                "s",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled("can selected", Style::default().fg(Color::Yellow)),
                            Span::styled("|", Style::default().fg(Color::Yellow)),
                        ])
                        .right_aligned(),
                    )
                    .title_top(
                        Line::from(format!(
                            "|Ports: {} · {}|",
                            technique_name(self.technique),
                            if self.all_ports { "all" } else { "common" }
                        ))
                        .yellow()
                        .right_aligned(),
                    )
                    .title_bottom(
                        Line::from(vec![
                            Span::styled("|", Style::default().fg(Color::Yellow)),
                            Span::styled(
                                "t",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled(
                                format!("echnique: {}|", technique_name(self.technique)),
                                Style::default().fg(Color::Yellow),
                            ),
                            Span::styled(
                                "a",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled(
                                format!("ll ports: {}|", if self.all_ports { "on" } else { "off" }),
                                Style::default().fg(Color::Yellow),
                            ),
                        ])
                        .left_aligned(),
                    )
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
                    .border_type(DEFAULT_BORDER_STYLE)
                    .padding(Padding::new(1, 3, 1, 1)),
            )
            .highlight_symbol("*")
            .highlight_style(
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .bg(Color::Rgb(100, 100, 100)),
            )
    }
}

impl Component for Ports {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
        self.action_tx = Some(tx);
        Ok(())
    }

    fn tab_changed(&mut self, tab: TabsEnum) -> Result<()> {
        self.active_tab = tab;
        Ok(())
    }

    fn update(&mut self, action: Action) -> Result<Option<Action>> {
        self.drain_messages();

        if let Action::Tick = action {
            self.spinner_index = (self.spinner_index + 1) % SPINNER_SYMBOLS.len();
        }

        // -- tab change
        if let Action::TabChange(tab) = action {
            self.tab_changed(tab)?;
        }

        if self.active_tab == TabsEnum::Ports {
            // -- prev & next select item in list
            if let Action::Down = action {
                self.select_in_list(next_index(self.list_state.selected(), self.ip_ports.len()));
            }
            if let Action::Up = action {
                self.select_in_list(previous_index(
                    self.list_state.selected(),
                    self.ip_ports.len(),
                ));
            }

            if let Some(index) =
                jump_index(self.list_state.selected(), self.ip_ports.len(), &action)
            {
                self.select_in_list(index);
            }

            if let Action::ScanCidr = action {
                self.scan_selected();
            }
            // -- technique / port set apply to the next scan
            if let Action::TogglePortTechnique = action {
                self.technique = match self.technique {
                    ScanTechnique::Connect => ScanTechnique::Syn,
                    ScanTechnique::Syn => ScanTechnique::Connect,
                };
            }
            if let Action::TogglePortRange = action {
                self.all_ports = !self.all_ports;
            }
        }

        if let Action::PortServices(ref ip, ref services) = action
            && let Some(entry) = self.ip_ports.iter_mut().find(|item| item.ip == *ip)
        {
            entry.services = services.clone();
            entry.detecting = false;
        }

        if let Action::PortScan(ref ip, port) = action {
            self.store_scanned_port(ip, port);
        }

        if let Action::PortScanDone(ref ip) = action
            && let Some(n) = self.ip_ports.iter_mut().find(|item| item.ip == *ip)
        {
            n.state = PortsScanState::Done;
            // -- the scan task runs service detection next when ports are open
            n.detecting = !n.ports.is_empty() && n.services.is_empty();
        }

        // -- host found (or hostname resolved) by discovery
        // -- a new host is port-scanned right away (common ports)
        if let Action::DiscoveredHost(ref host) = action
            && self.upsert_host(host)
            && let Some(index) = self.ip_ports.iter().position(|item| item.ip == host.ip)
        {
            self.scan_ports(index, true);
        }

        Ok(None)
    }

    fn draw(&mut self, f: &mut Frame<'_>, area: Rect) -> Result<()> {
        if self.active_tab == TabsEnum::Ports {
            let layout = get_vertical_layout(area);

            let mut list_rect = layout.bottom;
            list_rect.y += 1;
            list_rect.height = list_rect.height.saturating_sub(1);

            // -- LIST
            let list = self.make_list(list_rect);
            f.render_stateful_widget(list, list_rect, &mut self.list_state.clone());

            // -- SCROLLBAR
            let scrollbar = Discovery::make_scrollbar();
            let mut scroll_rect = list_rect;
            scroll_rect.y += 1;
            scroll_rect.height = scroll_rect.height.saturating_sub(2);
            f.render_stateful_widget(
                scrollbar,
                scroll_rect.inner(Margin {
                    vertical: 1,
                    horizontal: 1,
                }),
                &mut self.scrollbar_state,
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(ip: &str, hostname: &str) -> ScannedIp {
        ScannedIp {
            ip: ip.to_string(),
            mac: String::new(),
            hostname: hostname.to_string(),
            vendor: String::new(),
        }
    }

    #[test]
    fn discovered_hosts_upsert_sorted_and_fill_hostname() {
        let mut p = Ports::new();
        for h in [
            host("10.0.0.10", ""),
            host("10.0.0.2", ""),
            host("fe80::1", ""),
        ] {
            p.update(Action::DiscoveredHost(h)).unwrap();
        }
        p.update(Action::DiscoveredHost(host("10.0.0.10", "nas")))
            .unwrap();
        // an empty hostname in a later update never clears a known one
        p.update(Action::DiscoveredHost(host("10.0.0.10", "")))
            .unwrap();
        let rows: Vec<(&str, &str)> = p
            .ip_ports
            .iter()
            .map(|r| (r.ip.as_str(), r.hostname.as_str()))
            .collect();
        assert_eq!(
            rows,
            [("10.0.0.2", ""), ("10.0.0.10", "nas"), ("fe80::1", "")]
        );
    }

    #[test]
    fn technique_and_range_toggle_only_on_ports_tab() {
        let mut p = Ports::new();
        p.update(Action::TogglePortTechnique).unwrap();
        assert_eq!(p.technique, ScanTechnique::Connect);
        p.update(Action::TabChange(TabsEnum::Ports)).unwrap();
        p.update(Action::TogglePortTechnique).unwrap();
        p.update(Action::TogglePortRange).unwrap();
        assert_eq!(p.technique, ScanTechnique::Syn);
        assert!(p.all_ports);
        p.update(Action::TogglePortTechnique).unwrap();
        assert_eq!(p.technique, ScanTechnique::Connect);
    }

    #[tokio::test]
    async fn syn_without_privileges_falls_back_to_connect() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (open, note) = run_port_scan(ip, &[port], ScanTechnique::Syn).await;
        assert_eq!(open, vec![port]);
        // rootless: the SYN scan is refused and connect is used instead;
        // with privileges the SYN scan itself finds the port
        if let Some(note) = note {
            assert!(note.contains("used connect"), "{note}");
        }
    }
}
