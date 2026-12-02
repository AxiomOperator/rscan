use color_eyre::eyre::Result;

use ratatui::style::Stylize;

use port_desc::{PortDescription, TransportProtocol};
use ratatui::{prelude::*, widgets::*};
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

use super::Component;
use super::discovery::{Discovery, next_index, previous_index};
use crate::enums::COMMON_PORTS;
use crate::scan_core::ports::{POOL_SIZE, scan_tcp_ports};
use crate::{
    action::Action,
    config::DEFAULT_BORDER_STYLE,
    enums::{PortsScanState, TabsEnum},
    layout::get_vertical_layout,
    tui::Frame,
};
const SPINNER_SYMBOLS: [&str; 6] = ["⠷", "⠯", "⠟", "⠻", "⠽", "⠾"];

#[derive(Debug, Clone, PartialEq)]
pub struct ScannedIpPorts {
    pub ip: String,
    state: PortsScanState,
    hostname: String,
    pub ports: Vec<u16>,
}

pub struct Ports {
    active_tab: TabsEnum,
    action_tx: Option<UnboundedSender<Action>>,
    ip_ports: Vec<ScannedIpPorts>,
    list_state: ListState,
    scrollbar_state: ScrollbarState,
    spinner_index: usize,
    port_desc: Option<PortDescription>,
}

impl Default for Ports {
    fn default() -> Self {
        Self::new()
    }
}

impl Ports {
    pub fn new() -> Self {
        let mut port_desc = None;
        if let Ok(pd) = PortDescription::default() {
            port_desc = Some(pd);
        }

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
            port_desc,
        }
    }

    pub fn get_scanned_ports(&self) -> &Vec<ScannedIpPorts> {
        &self.ip_ports
    }

    fn process_ip(&mut self, ip: &str) {
        // The IP is added immediately with empty hostname; the async task
        // will fill in the hostname via HostnameUpdate action. The
        // resolver runs blocking syscalls on a dedicated thread internally.
        if let (Some(tx), Ok(hip)) = (self.action_tx.clone(), ip.parse::<IpAddr>()) {
            let ip_clone = ip.to_string();
            tokio::spawn(async move {
                if let Some(hostname) = crate::scan_core::discovery::resolve_hostname(hip).await {
                    let _ = tx.send(Action::HostnameUpdate(ip_clone, hostname));
                }
            });
        }

        if !self.ip_ports.iter().any(|item| item.ip == ip) {
            self.ip_ports.push(ScannedIpPorts {
                ip: ip.to_string(),
                hostname: String::new(),
                state: PortsScanState::Waiting,
                ports: Vec::new(),
            });

            self.ip_ports
                .sort_by_key(|item| item.ip.parse::<IpAddr>().ok());
        }

        self.set_scrollbar_height();
    }

    fn set_scrollbar_height(&mut self) {
        let ip_len = self.ip_ports.len().saturating_sub(1);
        self.scrollbar_state = self.scrollbar_state.content_length(ip_len);
    }

    fn select_in_list(&mut self, index: usize) {
        self.list_state.select(Some(index));
        self.scrollbar_state = self.scrollbar_state.position(index);
    }

    fn scan_ports(&mut self, index: usize) {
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

        // -- results are keyed by IP, not list index: the list is re-sorted
        // whenever discovery adds hosts while the scan runs
        let ip_key = entry.ip.clone();
        let ports = COMMON_PORTS.to_vec();

        tokio::spawn(async move {
            let open_ports =
                scan_tcp_ports(ip, &ports, POOL_SIZE, Duration::from_secs(2), None).await;
            for port in open_ports {
                let _ = tx.send(Action::PortScan(ip_key.clone(), port));
            }
            let _ = tx.send(Action::PortScanDone(ip_key));
        });
    }

    fn scan_selected(&mut self) {
        if let Some(index) = self.list_state.selected() {
            self.scan_ports(index);
        }
    }

    fn store_scanned_port(&mut self, ip: &str, port: u16) {
        if let Some(ip_ports) = self.ip_ports.iter_mut().find(|item| item.ip == ip)
            && !ip_ports.ports.contains(&port)
        {
            ip_ports.ports.push(port);
        }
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

                    if let Some(pd) = &self.port_desc {
                        let p_type = pd.get_port_service_name(p.to_owned(), TransportProtocol::Tcp);
                        let p_type_str = format!("({})", p_type);
                        ports_spans.push(p_type_str.clone().light_magenta());
                        line_size += p_type_str.len();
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
                    .title_top(Line::from("|Ports|").yellow().right_aligned())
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

            if let Action::ScanCidr = action {
                self.scan_selected();
            }
        }

        if let Action::PortScan(ref ip, port) = action {
            self.store_scanned_port(ip, port);
        }

        if let Action::PortScanDone(ref ip) = action
            && let Some(n) = self.ip_ports.iter_mut().find(|item| item.ip == *ip)
        {
            n.state = PortsScanState::Done;
        }

        // -- PING IP
        if let Action::PingIp(_, ref ip) = action {
            self.process_ip(ip);
        }

        // -- hostname update from async DNS lookup
        if let Action::HostnameUpdate(ref ip, ref host) = action
            && let Some(n) = self.ip_ports.iter_mut().find(|item| item.ip == *ip)
        {
            n.hostname = host.clone();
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
