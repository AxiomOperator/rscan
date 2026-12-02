use color_eyre::eyre::Result;

use ipnetwork::IpNetwork;
use ratatui::style::Stylize;

use ratatui::{prelude::*, widgets::*};
use std::collections::HashMap;
use std::net::IpAddr;
use tokio::sync::mpsc::UnboundedSender;

use super::Component;
use crate::{
    action::Action,
    capture::names::NameTable,
    enums::{PacketTypeEnum, PacketsInfoTypesEnum, TabsEnum},
    layout::{HORIZONTAL_CONSTRAINTS, get_vertical_layout},
    tui::Frame,
    utils::bytes_convert,
    widgets::scroll_traffic::TrafficScroll,
};

/// Maximum number of tracked hosts; when full, the host with the least
/// traffic is evicted to make room for a new one.
const MAX_TRAFFIC_IPS: usize = 4096;

#[derive(Clone, Debug)]
pub struct IPTraffic {
    pub ip: IpAddr,
    pub download: f64,
    pub upload: f64,
    pub hostname: String,
}

impl IPTraffic {
    fn total(&self) -> f64 {
        self.download + self.upload
    }
}

pub struct Sniffer {
    active_tab: TabsEnum,
    action_tx: Option<UnboundedSender<Action>>,
    /// Per-host traffic; sorted (descending by total) lazily before drawing.
    traffic_ips: Vec<IPTraffic>,
    /// Index of each host in `traffic_ips`.
    traffic_index: HashMap<IpAddr, usize>,
    traffic_sorted: bool,
    /// Vertical scroll offset (in lines) of the traffic list.
    traffic_scroll: usize,
    udp_sum: f64,
    tcp_sum: f64,
    /// Bytes received / sent by the active interface's own IPs.
    total_download: f64,
    total_upload: f64,
    active_inft_ips: Vec<IpNetwork>,
    /// Host names learned passively from captured DNS answers, TLS SNI and
    /// HTTP Host headers, shown next to the IPs.
    learned_names: NameTable,
}

impl Default for Sniffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Sniffer {
    pub fn new() -> Self {
        Self {
            active_tab: TabsEnum::Discovery,
            action_tx: None,
            traffic_ips: Vec::new(),
            traffic_index: HashMap::new(),
            traffic_sorted: true,
            traffic_scroll: 0,
            udp_sum: 0.0,
            tcp_sum: 0.0,
            total_download: 0.0,
            total_upload: 0.0,
            active_inft_ips: Vec::new(),
            learned_names: NameTable::default(),
        }
    }

    fn scroll_down(&mut self) {
        // -- clamped to the content height when rendering
        self.traffic_scroll = self.traffic_scroll.saturating_add(1);
    }

    fn scroll_up(&mut self) {
        self.traffic_scroll = self.traffic_scroll.saturating_sub(1);
    }

    fn is_local_ip(&self, ip: &IpAddr) -> bool {
        self.active_inft_ips.iter().any(|n| n.ip() == *ip)
    }

    /// Returns the traffic entry for `ip`, inserting it (and evicting the
    /// smallest entry when the table is full) if it is not tracked yet.
    fn traffic_entry(&mut self, ip: IpAddr) -> &mut IPTraffic {
        let index = match self.traffic_index.get(&ip) {
            Some(&index) => index,
            None => {
                if self.traffic_ips.len() >= MAX_TRAFFIC_IPS {
                    self.evict_smallest();
                }
                // Avoid blocking DNS lookup here: use a name learned from
                // captured DNS/SNI traffic, if any. Doing blocking lookups
                // per-packet would freeze the event loop.
                let hostname = self.learned_names.get(&ip).unwrap_or("unknown").to_string();
                self.traffic_ips.push(IPTraffic {
                    ip,
                    download: 0.0,
                    upload: 0.0,
                    hostname,
                });
                let index = self.traffic_ips.len() - 1;
                self.traffic_index.insert(ip, index);
                index
            }
        };
        &mut self.traffic_ips[index]
    }

    fn evict_smallest(&mut self) {
        let smallest = self
            .traffic_ips
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| a.total().total_cmp(&b.total()))
            .map(|(index, _)| index);
        if let Some(index) = smallest {
            let removed = self.traffic_ips.swap_remove(index);
            self.traffic_index.remove(&removed.ip);
            if let Some(moved) = self.traffic_ips.get(index) {
                self.traffic_index.insert(moved.ip, index);
            }
        }
    }

    /// Sorts hosts by total traffic (descending) if anything changed since the last sort.
    fn sort_traffic(&mut self) {
        if self.traffic_sorted {
            return;
        }
        self.traffic_ips
            .sort_by(|a, b| b.total().total_cmp(&a.total()));
        for (index, t) in self.traffic_ips.iter().enumerate() {
            self.traffic_index.insert(t.ip, index);
        }
        self.traffic_sorted = true;
    }

    fn count_traffic_packet(&mut self, source: IpAddr, destination: IpAddr, length: usize) {
        let length = length as f64;
        self.traffic_entry(destination).download += length;
        self.traffic_entry(source).upload += length;
        self.traffic_sorted = false;

        if self.is_local_ip(&destination) {
            self.total_download += length;
        }
        if self.is_local_ip(&source) {
            self.total_upload += length;
        }
    }

    /// Records a learned name and shows it for an already tracked host.
    fn learn_name(&mut self, ip: IpAddr, name: &str) {
        if self.learned_names.insert(ip, name)
            && let Some(&index) = self.traffic_index.get(&ip)
            && let Some(t) = self.traffic_ips.get_mut(index)
        {
            t.hostname = name.to_string();
        }
    }

    fn process_packet(&mut self, packet: PacketsInfoTypesEnum) {
        match packet {
            PacketsInfoTypesEnum::Tcp(p) => {
                self.count_traffic_packet(p.source, p.destination, p.length);
                self.tcp_sum += p.length as f64;
            }
            PacketsInfoTypesEnum::Udp(p) => {
                self.count_traffic_packet(p.source, p.destination, p.length);
                self.udp_sum += p.length as f64;
            }
            _ => {}
        }
    }

    fn make_charts(&self) -> BarChart<'_> {
        BarChart::default()
            .direction(Direction::Vertical)
            .bar_width(12)
            .bar_gap(4)
            .data(
                BarGroup::default().bars(&[
                    Bar::default()
                        .value(self.udp_sum as u64)
                        .text_value(bytes_convert(self.udp_sum))
                        .label(String::from("UDP"))
                        .style(Color::Yellow),
                    Bar::default()
                        .value(self.tcp_sum as u64)
                        .text_value(bytes_convert(self.tcp_sum))
                        .label(String::from("TCP"))
                        .style(Color::Green),
                ]),
            )
    }

    fn make_ips_block(&self) -> Block<'_> {
        Block::default()
            .title_bottom(
                Line::from(vec![
                    Span::styled("|", Style::default().fg(Color::Yellow)),
                    Span::styled(
                        String::from(char::from_u32(0x25b2).unwrap_or('<')),
                        Style::default().fg(Color::Red),
                    ),
                    Span::styled(
                        String::from(char::from_u32(0x25bc).unwrap_or('>')),
                        Style::default().fg(Color::Red),
                    ),
                    Span::styled("scroll|", Style::default().fg(Color::Yellow)),
                ])
                .right_aligned(),
            )
            .title_top(
                Line::from(vec![Span::styled(
                    "|Download/Upload|",
                    Style::default().fg(Color::Yellow),
                )])
                .right_aligned(),
            )
            .borders(Borders::ALL)
            .border_style(Color::Rgb(100, 100, 100))
            .border_type(BorderType::Rounded)
    }

    fn make_sum_block(&self) -> Block<'_> {
        Block::default()
            .title_top(
                Line::from(vec![Span::styled(
                    "|Summary|",
                    Style::default().fg(Color::Yellow),
                )])
                .right_aligned(),
            )
            .borders(Borders::ALL)
            .border_style(Color::Rgb(100, 100, 100))
            .border_type(BorderType::Rounded)
    }

    fn make_charts_block(&self) -> Block<'_> {
        Block::default()
            .title_top(
                Line::from(vec![Span::styled(
                    "|Protocols sum|",
                    Style::default().fg(Color::Yellow),
                )])
                .right_aligned(),
            )
            .borders(Borders::ALL)
            .border_style(Color::Rgb(100, 100, 100))
            .border_type(BorderType::Rounded)
    }

    fn render_summary(&self, f: &mut Frame<'_>, area: Rect) {
        if self.traffic_ips.is_empty() {
            return;
        }
        let line_rect = |offset: u16| {
            Rect {
                x: area.x.saturating_add(2),
                y: area.y.saturating_add(offset),
                width: area.width.saturating_sub(2),
                height: 1,
            }
            .intersection(area)
        };

        let total_download = Line::from(vec![
            "Total download: ".into(),
            bytes_convert(self.total_download).green(),
        ]);
        f.render_widget(total_download, line_rect(2));

        let total_upload = Line::from(vec![
            "Total upload: ".into(),
            bytes_convert(self.total_upload).red(),
        ]);
        f.render_widget(total_upload, line_rect(3));

        // -- top remote hosts (the active interface's own IPs are excluded)
        let remote = || self.traffic_ips.iter().filter(|t| !self.is_local_ip(&t.ip));
        let host_spans = |t: Option<&IPTraffic>| match t {
            Some(t) => (t.ip.to_string(), format!(" ({})", t.hostname)),
            None => (String::new(), String::new()),
        };

        let (tu_ip, tu_name) = host_spans(remote().max_by(|a, b| a.upload.total_cmp(&b.upload)));
        let top_uploader = Line::from(vec![
            "Top uploader: ".into(),
            tu_ip.blue(),
            tu_name.magenta(),
        ]);
        f.render_widget(top_uploader, line_rect(5));

        let (td_ip, td_name) =
            host_spans(remote().max_by(|a, b| a.download.total_cmp(&b.download)));
        let top_downloader = Line::from(vec![
            "Top downloader: ".into(),
            td_ip.blue(),
            td_name.magenta(),
        ]);
        f.render_widget(top_downloader, line_rect(6));
    }

    fn tab_changed(&mut self, tab: TabsEnum) -> Result<()> {
        self.active_tab = tab;
        Ok(())
    }
}

impl Component for Sniffer {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
        self.action_tx = Some(tx);
        Ok(())
    }

    fn update(&mut self, action: Action) -> Result<Option<Action>> {
        // -- tab change
        if let Action::TabChange(tab) = action {
            self.tab_changed(tab).unwrap();
        }

        if self.active_tab == TabsEnum::Traffic {
            if let Action::Down = action {
                self.scroll_down();
            }

            if let Action::Up = action {
                self.scroll_up();
            }

            // -- offsets are in lines; rendering clamps them to the content
            let page = super::discovery::PAGE_ROWS * crate::widgets::scroll_traffic::ITEM_HEIGHT;
            match action {
                Action::PageUp => self.traffic_scroll = self.traffic_scroll.saturating_sub(page),
                Action::PageDown => self.traffic_scroll = self.traffic_scroll.saturating_add(page),
                Action::Top => self.traffic_scroll = 0,
                Action::Bottom => self.traffic_scroll = usize::MAX,
                _ => {}
            }
        }

        if let Action::ActiveInterface(ref interface) = action {
            self.active_inft_ips = interface.ips.clone();
        }

        // -- traffic is counted regardless of the packet dump's capture filter
        if let Action::TrafficSample(source, destination, length, packet_type) = action {
            self.count_traffic_packet(source, destination, length);
            match packet_type {
                PacketTypeEnum::Tcp => self.tcp_sum += length as f64,
                PacketTypeEnum::Udp => self.udp_sum += length as f64,
                _ => {}
            }
        }

        if let Action::DnsNames(ref names) = action {
            for (ip, name) in names {
                self.learn_name(*ip, name);
            }
        }

        if let Action::PacketDump(_, packet, PacketTypeEnum::Tcp | PacketTypeEnum::Udp) = action {
            self.process_packet(packet);
        }

        Ok(None)
    }

    fn draw(&mut self, f: &mut Frame<'_>, area: Rect) -> Result<()> {
        if self.active_tab == TabsEnum::Traffic {
            let layout = get_vertical_layout(area);

            // -- IPs block
            let mut ips_block_rect = layout.bottom;
            ips_block_rect.y = ips_block_rect.y.saturating_add(1);
            ips_block_rect.height = ips_block_rect.height.saturating_sub(1);
            let ips_layout = Layout::horizontal(HORIZONTAL_CONSTRAINTS).split(ips_block_rect);
            let b = self.make_ips_block();
            f.render_widget(b, ips_layout[0]);

            // -- scrollview
            let ips_rect = ips_layout[0].inner(Margin {
                vertical: 1,
                horizontal: 1,
            });
            self.sort_traffic();
            let ips_scroll = TrafficScroll {
                traffic_ips: &self.traffic_ips,
            };
            f.render_stateful_widget(ips_scroll, ips_rect, &mut self.traffic_scroll);

            // -- summary
            let sum_layout =
                Layout::vertical([Constraint::Percentage(30), Constraint::Percentage(70)])
                    .split(ips_layout[1]);
            let sum_block = self.make_sum_block();
            f.render_widget(sum_block, sum_layout[0]);

            self.render_summary(f, sum_layout[0]);

            // -- charts
            let charts_block = self.make_charts_block();
            f.render_widget(charts_block, sum_layout[1]);

            let charts = self.make_charts();
            let charts_rect = Rect {
                x: sum_layout[1].x.saturating_add(2),
                y: sum_layout[1].y.saturating_add(2),
                width: sum_layout[1].width.saturating_sub(5),
                height: sum_layout[1].height.saturating_sub(3),
            };
            f.render_widget(charts, charts_rect);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enums::{TCPPacketInfo, UDPPacketInfo};
    use std::net::Ipv6Addr;

    #[test]
    fn ipv6_tcp_udp_flows_counted_in_traffic() {
        let mut sniffer = Sniffer::new();
        let src = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let dst = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap());

        // -- v6 UDP packet src -> dst
        sniffer.process_packet(PacketsInfoTypesEnum::Udp(UDPPacketInfo {
            interface_name: String::from("test0"),
            source: src,
            source_port: 5353,
            destination: dst,
            destination_port: 5353,
            length: 100,
            raw_str: String::new(),
            app: None,
        }));
        // -- v6 TCP packet dst -> src
        sniffer.process_packet(PacketsInfoTypesEnum::Tcp(TCPPacketInfo {
            interface_name: String::from("test0"),
            source: dst,
            source_port: 443,
            destination: src,
            destination_port: 50_000,
            length: 50,
            raw_str: String::new(),
            app: None,
        }));

        assert_eq!(sniffer.udp_sum, 100.0);
        assert_eq!(sniffer.tcp_sum, 50.0);
        assert_eq!(sniffer.traffic_ips.len(), 2);
        let src_entry = sniffer
            .traffic_ips
            .iter()
            .find(|t| t.ip == src)
            .expect("v6 source ip should be tracked");
        assert_eq!(src_entry.upload, 100.0);
        assert_eq!(src_entry.download, 50.0);
        let dst_entry = sniffer
            .traffic_ips
            .iter()
            .find(|t| t.ip == dst)
            .expect("v6 destination ip should be tracked");
        assert_eq!(dst_entry.download, 100.0);
        assert_eq!(dst_entry.upload, 50.0);
    }

    #[test]
    fn traffic_table_is_capped_and_sorted_on_demand() {
        let mut sniffer = Sniffer::new();
        let local = IpAddr::from([10, 0, 0, 1]);
        sniffer.active_inft_ips = vec!["10.0.0.1/24".parse().unwrap()];
        for i in 0..(MAX_TRAFFIC_IPS as u32 + 100) {
            let remote = IpAddr::from((0x0b00_0000 + i).to_be_bytes());
            sniffer.count_traffic_packet(remote, local, 10);
        }
        sniffer.count_traffic_packet(local, IpAddr::from([8, 8, 8, 8]), 5);
        assert!(sniffer.traffic_ips.len() <= MAX_TRAFFIC_IPS);
        assert_eq!(sniffer.traffic_ips.len(), sniffer.traffic_index.len());
        for (index, t) in sniffer.traffic_ips.iter().enumerate() {
            assert_eq!(sniffer.traffic_index[&t.ip], index);
        }
        // -- totals count the local host's traffic, regardless of eviction
        assert_eq!(
            sniffer.total_download,
            10.0 * (MAX_TRAFFIC_IPS as f64 + 100.0)
        );
        assert_eq!(sniffer.total_upload, 5.0);

        sniffer.sort_traffic();
        assert_eq!(sniffer.traffic_ips[0].ip, local);
        assert_eq!(sniffer.traffic_index[&local], 0);
    }

    #[test]
    fn learned_names_and_filtered_samples() {
        let mut sniffer = Sniffer::new();
        let ip = IpAddr::from([93, 184, 216, 34]);
        let local = IpAddr::from([10, 0, 0, 1]);
        sniffer
            .update(Action::TrafficSample(local, ip, 40, PacketTypeEnum::Tcp))
            .unwrap();
        assert_eq!(sniffer.tcp_sum, 40.0);
        assert_eq!(sniffer.traffic_ips.len(), 2);
        sniffer
            .update(Action::DnsNames(vec![(ip, "example.com".into())]))
            .unwrap();
        let entry = &sniffer.traffic_ips[sniffer.traffic_index[&ip]];
        assert_eq!(entry.hostname, "example.com");
        // -- a host first seen after its name was learned gets it immediately
        let other = IpAddr::from([1, 1, 1, 1]);
        sniffer
            .update(Action::DnsNames(vec![(other, "one.one.one.one".into())]))
            .unwrap();
        sniffer
            .update(Action::TrafficSample(local, other, 10, PacketTypeEnum::Udp))
            .unwrap();
        assert_eq!(sniffer.udp_sum, 10.0);
        let entry = &sniffer.traffic_ips[sniffer.traffic_index[&other]];
        assert_eq!(entry.hostname, "one.one.one.one");
    }
}
