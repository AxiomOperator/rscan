use pnet::{
    datalink::{self, NetworkInterface},
    util::MacAddr,
};
use std::net::IpAddr;
use std::time::Instant;

use color_eyre::eyre::Result;
use ratatui::{prelude::*, widgets::*};
use tokio::sync::mpsc::UnboundedSender;

use super::Component;
use crate::{
    action::Action,
    config::DEFAULT_BORDER_STYLE,
    layout::{get_horizontal_layout, get_vertical_layout},
    tui::Frame,
};

pub struct Interfaces {
    action_tx: Option<UnboundedSender<Action>>,
    interfaces: Vec<NetworkInterface>,
    last_update_time: Instant,
    active_interfaces: Vec<NetworkInterface>,
    active_interface_index: usize,
    /// Name of the selected interface. The list is rebuilt on every
    /// refresh, so the selection is tracked by name and the index is
    /// re-resolved afterwards.
    active_interface_name: Option<String>,
}

impl Default for Interfaces {
    fn default() -> Self {
        Self::new()
    }
}

impl Interfaces {
    pub fn new() -> Self {
        Self {
            action_tx: None,
            interfaces: Vec::new(),
            last_update_time: Instant::now(),
            active_interfaces: Vec::new(),
            active_interface_index: 0,
            active_interface_name: None,
        }
    }

    fn get_interfaces(&mut self) {
        self.interfaces.clear();
        self.active_interfaces.clear();

        let interfaces = datalink::interfaces();
        for intf in &interfaces {
            // -- get active interface with non-local IP
            // (Windows doesn't have the is_up() method)
            if (cfg!(windows) || intf.is_up())
                && intf.ips.iter().any(|ip| match ip.ip() {
                    IpAddr::V4(ipv4) => {
                        ipv4.is_private() && !ipv4.is_loopback() && !ipv4.is_unspecified()
                    }
                    IpAddr::V6(_) => false,
                })
            {
                self.active_interfaces.push(intf.clone());
            }
            // -- store interfaces into a vec
            self.interfaces.push(intf.clone());
        }
        // -- sort interfaces
        self.interfaces.sort_by(|a, b| a.name.cmp(&b.name));

        self.resolve_active_interface();
    }

    /// Re-resolve the selection after the interface list was rebuilt: keep
    /// the previously selected interface (by name) when it still exists,
    /// otherwise clamp the index into range. Announces the selection
    /// whenever the effectively selected interface changed — including
    /// the first time one becomes available.
    fn resolve_active_interface(&mut self) {
        let previous = self.active_interface_name.take();
        if let Some(index) = previous
            .as_ref()
            .and_then(|name| self.active_interfaces.iter().position(|i| &i.name == name))
        {
            self.active_interface_index = index;
        } else {
            self.active_interface_index = self
                .active_interface_index
                .min(self.active_interfaces.len().saturating_sub(1));
        }
        self.active_interface_name = self.active_interface().map(|i| i.name.clone());
        if self.active_interface_name != previous {
            self.send_active_interface();
        }
    }

    fn active_interface(&self) -> Option<&NetworkInterface> {
        self.active_interfaces.get(self.active_interface_index)
    }

    fn next_active_interface(&mut self) {
        if self.active_interfaces.is_empty() {
            return;
        }
        let new_index = (self.active_interface_index + 1) % self.active_interfaces.len();
        if new_index != self.active_interface_index {
            self.active_interface_index = new_index;
            self.active_interface_name = self.active_interface().map(|i| i.name.clone());
            self.send_active_interface();
        }
    }

    fn send_active_interface(&self) {
        if let (Some(tx), Some(active_interface)) = (&self.action_tx, self.active_interface()) {
            let _ = tx.send(Action::ActiveInterface(active_interface.clone()));
        }
    }

    fn app_tick(&mut self) -> Result<()> {
        let now = Instant::now();
        let elapsed = (now - self.last_update_time).as_secs_f64();
        if elapsed > 5.0 {
            self.last_update_time = now;
            self.get_interfaces();
        }
        Ok(())
    }

    fn make_table(&mut self) -> Table<'_> {
        let active_interface = self.active_interface();
        let header = Row::new(vec!["", "name", "mac", "ipv4", "ipv6"])
            .style(Style::default().fg(Color::Yellow))
            .height(1);
        let mut rows = Vec::new();
        for w in &self.interfaces {
            let active = if active_interface == Some(w) { "*" } else { "" };
            let name = if cfg!(windows) {
                w.description.clone()
            } else {
                w.name.clone()
            };
            let mac = w.mac.unwrap_or(MacAddr::default()).to_string();
            let ipv4: Vec<Line> = w
                .ips
                .iter()
                .filter(|f| f.is_ipv4())
                .cloned()
                .map(|ip| {
                    let ip_str = ip.ip().to_string();
                    Line::from(vec![Span::styled(
                        format!("{ip_str:<2}"),
                        Style::default().fg(Color::Blue),
                    )])
                })
                .collect();
            let ipv6: Vec<Span> = w
                .ips
                .iter()
                .filter(|f| f.is_ipv6())
                .cloned()
                .map(|ip| Span::from(ip.ip().to_string()))
                .collect();

            let row_height = ipv4.len().max(1) as u16;
            rows.push(
                Row::new(vec![
                    Cell::from(Span::styled(
                        format!("{active:<1}"),
                        Style::default().fg(Color::Red),
                    )),
                    Cell::from(Span::styled(
                        format!("{name:<2}"),
                        Style::default().fg(Color::Green),
                    )),
                    Cell::from(mac),
                    Cell::from(ipv4),
                    Cell::from(vec![Line::from(ipv6)]),
                ])
                .height(row_height), // .bottom_margin((ipv4.len()) as u16)
            );
        }

        Table::new(
            rows,
            [
                Constraint::Length(1),
                Constraint::Length(8),
                Constraint::Length(18),
                Constraint::Length(14),
                Constraint::Length(25),
            ],
        )
        .header(header)
        .block(
            Block::default()
                .title(Line::from(vec![
                    Span::styled("|Inter", Style::default().fg(Color::Yellow)),
                    Span::styled("f", Style::default().fg(Color::Red)),
                    Span::styled("aces|", Style::default().fg(Color::Yellow)),
                ]))
                .border_style(Style::default().fg(Color::Rgb(100, 100, 100)))
                .title_style(Style::default().fg(Color::Yellow))
                .title_alignment(Alignment::Right)
                .borders(Borders::ALL)
                .border_type(DEFAULT_BORDER_STYLE)
                .padding(Padding::new(0, 0, 1, 0)),
        )
        .column_spacing(1)
    }
}

impl Component for Interfaces {
    fn init(&mut self, _area: Size) -> Result<()> {
        // -- announces the initial selection (see resolve_active_interface)
        self.get_interfaces();
        Ok(())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
        self.action_tx = Some(tx);
        Ok(())
    }

    fn update(&mut self, action: Action) -> Result<Option<Action>> {
        if let Action::Tick = action {
            self.app_tick()?
        }
        if let Action::InterfaceSwitch = action {
            self.next_active_interface();
        }

        Ok(None)
    }

    fn draw(&mut self, f: &mut Frame<'_>, area: Rect) -> Result<()> {
        let v_layout = get_vertical_layout(area);
        let h_layout = get_horizontal_layout(area);

        let table_rect = Rect::new(
            h_layout.right.x,
            1,
            h_layout.right.width,
            v_layout.top.height,
        );

        let block = self.make_table();
        f.render_widget(block, table_rect);

        Ok(())
    }
}
