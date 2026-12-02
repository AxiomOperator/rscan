use chrono::{DateTime, Local};
use color_eyre::eyre::Result;
use ratatui::crossterm::event::{KeyCode, KeyEvent};

use pnet::datalink::{Channel, ChannelType, NetworkInterface};
use pnet::packet::icmpv6::{Icmpv6Type, Icmpv6Types};
use pnet::packet::{
    Packet,
    arp::ArpPacket,
    ethernet::{EtherTypes, EthernetPacket},
    icmp::{IcmpPacket, IcmpTypes, echo_reply, echo_request},
    icmpv6::Icmpv6Packet,
    ip::{IpNextHeaderProtocol, IpNextHeaderProtocols},
    ipv4::Ipv4Packet,
    ipv6::Ipv6Packet,
    tcp::TcpPacket,
    udp::UdpPacket,
};
use pnet::util::MacAddr;

use ratatui::layout::Position;
use ratatui::{prelude::*, widgets::*};
use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime},
};
use tokio::sync::mpsc::UnboundedSender;
use tui_input::Input;
use tui_input::backend::crossterm::EventHandler;

use super::{Component, Frame};
use crate::{
    action::Action,
    capture::{
        self, Transport,
        filter::Expr,
        meta::{FrameMeta, LinkType},
        names::NameTable,
        pcap::{Frame as CapturedFrame, FrameRing},
    },
    config::DEFAULT_BORDER_STYLE,
    enums::{
        ARPPacketInfo, ICMP6PacketInfo, ICMPPacketInfo, PacketTypeEnum, PacketsInfoTypesEnum,
        TCPPacketInfo, TabsEnum, UDPPacketInfo,
    },
    layout::get_vertical_layout,
    mode::Mode,
    utils::MaxSizeVec,
};
use strum::{EnumCount, IntoEnumIterator};

static INPUT_SIZE: usize = 30;

/// The app's action receiver was dropped (the app is shutting down).
struct ReceiverGone;

/// Result of forwarding a parsed packet to the app.
type SendResult = Result<(), ReceiverGone>;

fn send_action(tx: &UnboundedSender<Action>, action: Action) -> SendResult {
    tx.send(action).map_err(|_| ReceiverGone)
}

/// State shared between the UI and the capture thread.
#[derive(Default)]
struct CaptureShared {
    /// Last frames that passed the capture filter, for pcap export.
    ring: Mutex<FrameRing>,
    /// Active capture filter (`None`: capture everything).
    filter: Mutex<Option<Arc<Expr>>>,
    /// Packet dump paused: frames are not kept for pcap export either.
    paused: AtomicBool,
}

/// Per-frame context of the capture thread's packet handlers.
struct Ctx<'a> {
    interface_name: &'a str,
    tx: &'a UnboundedSender<Action>,
    /// The frame passed the capture filter: log it. Otherwise it only feeds
    /// the traffic counters (`Action::TrafficSample`), discovery's ARP table
    /// and the learned names.
    log: bool,
}

impl Ctx<'_> {
    fn send(&self, action: Action) -> SendResult {
        send_action(self.tx, action)
    }
}

/// Outcome of the last pcap export, shown in the packet dump panel.
#[derive(Clone, Debug)]
enum PcapStatus {
    Writing,
    Saved(PathBuf, usize),
    Failed(String),
}

/// What the packet dump's input box edits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputTarget {
    /// Substring search over the shown log lines.
    Search,
    /// Capture filter expression.
    Capture,
}

/// Text appended to a log line for a decoded application layer.
fn with_app(raw_str: String, app: &Option<String>) -> String {
    match app {
        Some(app) => format!("{raw_str}; {app}"),
        None => raw_str,
    }
}

/// Style of the application-layer summary in the packet log.
fn app_style(app: &str) -> Style {
    let color = if app.starts_with("DNS") {
        Color::Magenta
    } else if app.starts_with("TLS") {
        Color::Cyan
    } else {
        Color::LightRed
    };
    Style::default().fg(color)
}

/// Returns the offset of the IP header for interfaces that deliver layer-3
/// packets without an Ethernet header, or `None` for regular Ethernet interfaces.
fn l3_payload_offset(interface: &NetworkInterface) -> Option<usize> {
    if cfg!(any(target_os = "macos", target_os = "ios")) {
        if interface.is_up()
            && !interface.is_broadcast()
            && (interface.is_point_to_point() || interface.is_loopback())
        {
            // -- the pnet BPF loopback code adds a zero'd out Ethernet header;
            // -- otherwise it is probably a TUN interface (no link header)
            return Some(if interface.is_loopback() { 14 } else { 0 });
        }
        None
    } else if interface.is_point_to_point() || (interface.mac.is_none() && !interface.is_loopback())
    {
        // -- point-to-point interfaces (wg, tun, ppp) carry raw IP packets
        Some(0)
    } else {
        None
    }
}

/// Link type of the frames captured on `interface` (pcap export): raw IP
/// for interfaces without a link header, Ethernet otherwise.
fn capture_link_type(interface: &NetworkInterface) -> LinkType {
    match l3_payload_offset(interface) {
        Some(_) => LinkType::RawIp,
        None => LinkType::Ethernet,
    }
}

/// The preformatted log line of a packet entry (used for filtering).
fn packet_raw_str(packet: &PacketsInfoTypesEnum) -> &str {
    match packet {
        PacketsInfoTypesEnum::Icmp(p) => &p.raw_str,
        PacketsInfoTypesEnum::Icmp6(p) => &p.raw_str,
        PacketsInfoTypesEnum::Arp(p) => &p.raw_str,
        PacketsInfoTypesEnum::Udp(p) => &p.raw_str,
        PacketsInfoTypesEnum::Tcp(p) => &p.raw_str,
    }
}

/// Maps an ICMPv6 type to a human-readable label used in the packet dump table.
/// Unrecognized type values render as " unknown " — this match is total, so any
/// `Icmpv6Type` value is handled without panicking.
fn icmp6_type_label(icmp_type: Icmpv6Type) -> &'static str {
    match icmp_type {
        Icmpv6Types::DestinationUnreachable => " destination unreachable ",
        Icmpv6Types::PacketTooBig => " packet too big ",
        Icmpv6Types::TimeExceeded => " time exceeded ",
        Icmpv6Types::ParameterProblem => " parameter problem ",
        Icmpv6Types::EchoRequest => " echo request ",
        Icmpv6Types::EchoReply => " echo reply ",
        Icmpv6Types::RouterSolicit => " router solicit ",
        Icmpv6Types::RouterAdvert => " router advert ",
        Icmpv6Types::NeighborSolicit => " neighbor solicit ",
        Icmpv6Types::NeighborAdvert => " neighbor advert ",
        Icmpv6Types::Redirect => " redirect ",
        _ => " unknown ",
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ArpPacketData {
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
    pub operation: pnet::packet::arp::ArpOperation,
}

pub struct PacketDump {
    active_tab: TabsEnum,
    action_tx: Option<UnboundedSender<Action>>,
    loop_thread: Option<JoinHandle<()>>,
    dump_paused: bool,
    /// Stop flag of the currently running capture thread.
    dump_stop: Arc<AtomicBool>,
    /// Capture setup error reported by the capture thread, shown in the panel.
    capture_error: Arc<Mutex<Option<String>>>,
    active_interface: Option<NetworkInterface>,
    table_state: TableState,
    scrollbar_state: ScrollbarState,
    packet_type: PacketTypeEnum,
    input: Input,
    mode: Mode,
    filter_str: String,
    /// What the input box currently edits.
    input_target: InputTarget,
    capture_input: Input,
    /// Text of the active capture filter ("" = none).
    capture_filter_str: String,
    /// Parse error of the last capture filter the user entered.
    capture_filter_error: Option<String>,
    shared: Arc<CaptureShared>,
    pcap_status: Arc<Mutex<Option<PcapStatus>>>,
    /// Host → names learned from DNS answers, TLS SNI and HTTP Host.
    names: NameTable,

    arp_packets: MaxSizeVec<(DateTime<Local>, PacketsInfoTypesEnum)>,
    udp_packets: MaxSizeVec<(DateTime<Local>, PacketsInfoTypesEnum)>,
    tcp_packets: MaxSizeVec<(DateTime<Local>, PacketsInfoTypesEnum)>,
    icmp_packets: MaxSizeVec<(DateTime<Local>, PacketsInfoTypesEnum)>,
    icmp6_packets: MaxSizeVec<(DateTime<Local>, PacketsInfoTypesEnum)>,
    /// TCP/UDP packets with a decoded application layer.
    app_packets: MaxSizeVec<(DateTime<Local>, PacketsInfoTypesEnum)>,
    all_packets: MaxSizeVec<(DateTime<Local>, PacketsInfoTypesEnum)>,
}

impl Default for PacketDump {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketDump {
    pub fn new() -> Self {
        Self {
            active_tab: TabsEnum::Discovery,
            action_tx: None,
            loop_thread: None,
            dump_paused: false,
            dump_stop: Arc::new(AtomicBool::new(false)),
            capture_error: Arc::new(Mutex::new(None)),
            active_interface: None,
            table_state: {
                let mut state = TableState::default();
                state.select(Some(0));
                state
            },
            scrollbar_state: ScrollbarState::new(0),
            packet_type: PacketTypeEnum::All,
            input: Input::default().with_value(String::from("")),
            mode: Mode::Normal,
            filter_str: String::from(""),
            input_target: InputTarget::Search,
            capture_input: Input::default(),
            capture_filter_str: String::new(),
            capture_filter_error: None,
            shared: Arc::new(CaptureShared::default()),
            pcap_status: Arc::new(Mutex::new(None)),
            names: NameTable::default(),

            arp_packets: MaxSizeVec::new(1000),
            udp_packets: MaxSizeVec::new(1000),
            tcp_packets: MaxSizeVec::new(1000),
            icmp_packets: MaxSizeVec::new(1000),
            icmp6_packets: MaxSizeVec::new(1000),
            app_packets: MaxSizeVec::new(1000),
            all_packets: MaxSizeVec::new(1000),
        }
    }

    /// Decodes the application layer of a TCP/UDP payload and forwards the
    /// learned host names.
    fn decode_app(
        ctx: &Ctx,
        transport: Transport,
        destination: IpAddr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Result<Option<String>, ReceiverGone> {
        let Some(info) = capture::decode_app(transport, destination, sport, dport, payload) else {
            return Ok(None);
        };
        if !info.names.is_empty() {
            ctx.send(Action::DnsNames(info.names))?;
        }
        Ok(Some(info.summary))
    }

    fn handle_udp_packet(
        ctx: &Ctx,
        source: IpAddr,
        destination: IpAddr,
        packet: &[u8],
    ) -> SendResult {
        let Some(udp) = UdpPacket::new(packet) else {
            return Ok(());
        };
        let length = udp.get_length() as usize;
        if !ctx.log {
            return ctx.send(Action::TrafficSample(
                source,
                destination,
                length,
                PacketTypeEnum::Udp,
            ));
        }
        // -- the payload ends where the UDP length says (not at Ethernet padding)
        let payload = udp.payload();
        let payload = &payload[..payload.len().min(length.saturating_sub(8))];
        let app = Self::decode_app(
            ctx,
            Transport::Udp,
            destination,
            udp.get_source(),
            udp.get_destination(),
            payload,
        )?;
        let raw_str = format!(
            "[{}]: UDP Packet: {}:{} > {}:{}; length: {}",
            ctx.interface_name,
            source,
            udp.get_source(),
            destination,
            udp.get_destination(),
            udp.get_length()
        );

        ctx.send(Action::PacketDump(
            Local::now(),
            PacketsInfoTypesEnum::Udp(UDPPacketInfo {
                interface_name: ctx.interface_name.to_string(),
                source,
                source_port: udp.get_source(),
                destination,
                destination_port: udp.get_destination(),
                length,
                raw_str: with_app(raw_str, &app),
                app,
            }),
            PacketTypeEnum::Udp,
        ))
    }

    fn handle_icmp_packet(
        ctx: &Ctx,
        source: IpAddr,
        destination: IpAddr,
        packet: &[u8],
    ) -> SendResult {
        if !ctx.log {
            return Ok(());
        }
        let Some(icmp_packet) = IcmpPacket::new(packet) else {
            return Ok(());
        };
        // -- echo packets need 8 bytes; a shorter (malformed) one is skipped
        let (icmp_type, label, seq, id) = match icmp_packet.get_icmp_type() {
            IcmpTypes::EchoReply => match echo_reply::EchoReplyPacket::new(packet) {
                Some(p) => (
                    IcmpTypes::EchoReply,
                    "reply",
                    p.get_sequence_number(),
                    p.get_identifier(),
                ),
                None => return Ok(()),
            },
            IcmpTypes::EchoRequest => match echo_request::EchoRequestPacket::new(packet) {
                Some(p) => (
                    IcmpTypes::EchoRequest,
                    "request",
                    p.get_sequence_number(),
                    p.get_identifier(),
                ),
                None => return Ok(()),
            },
            _ => return Ok(()),
        };

        let raw_str = format!(
            "[{}]: ICMP echo {} {} -> {} (seq={:?}, id={:?})",
            ctx.interface_name, label, source, destination, seq, id
        );

        ctx.send(Action::PacketDump(
            Local::now(),
            PacketsInfoTypesEnum::Icmp(ICMPPacketInfo {
                interface_name: ctx.interface_name.to_string(),
                source,
                destination,
                seq,
                id,
                icmp_type,
                raw_str,
            }),
            PacketTypeEnum::Icmp,
        ))
    }

    fn handle_icmpv6_packet(
        ctx: &Ctx,
        source: IpAddr,
        destination: IpAddr,
        packet: &[u8],
    ) -> SendResult {
        if !ctx.log {
            return Ok(());
        }
        let Some(icmpv6_packet) = Icmpv6Packet::new(packet) else {
            return Ok(());
        };
        let raw_str = format!(
            "[{}]: ICMPv6 packet {} -> {} (type={:?})",
            ctx.interface_name,
            source,
            destination,
            icmpv6_packet.get_icmpv6_type()
        );

        ctx.send(Action::PacketDump(
            Local::now(),
            PacketsInfoTypesEnum::Icmp6(ICMP6PacketInfo {
                interface_name: ctx.interface_name.to_string(),
                source,
                destination,
                icmp_type: icmpv6_packet.get_icmpv6_type(),
                raw_str,
            }),
            PacketTypeEnum::Icmp6,
        ))
    }

    fn handle_tcp_packet(
        ctx: &Ctx,
        source: IpAddr,
        destination: IpAddr,
        packet: &[u8],
    ) -> SendResult {
        let Some(tcp) = TcpPacket::new(packet) else {
            return Ok(());
        };
        if !ctx.log {
            return ctx.send(Action::TrafficSample(
                source,
                destination,
                packet.len(),
                PacketTypeEnum::Tcp,
            ));
        }
        let app = Self::decode_app(
            ctx,
            Transport::Tcp,
            destination,
            tcp.get_source(),
            tcp.get_destination(),
            tcp.payload(),
        )?;
        let raw_str = format!(
            "[{}]: TCP Packet: {}:{} > {}:{}; length: {}",
            ctx.interface_name,
            source,
            tcp.get_source(),
            destination,
            tcp.get_destination(),
            packet.len()
        );

        ctx.send(Action::PacketDump(
            Local::now(),
            PacketsInfoTypesEnum::Tcp(TCPPacketInfo {
                interface_name: ctx.interface_name.to_string(),
                source,
                source_port: tcp.get_source(),
                destination,
                destination_port: tcp.get_destination(),
                length: packet.len(),
                raw_str: with_app(raw_str, &app),
                app,
            }),
            PacketTypeEnum::Tcp,
        ))
    }

    fn handle_transport_protocol(
        ctx: &Ctx,
        source: IpAddr,
        destination: IpAddr,
        protocol: IpNextHeaderProtocol,
        packet: &[u8],
    ) -> SendResult {
        match protocol {
            IpNextHeaderProtocols::Udp => Self::handle_udp_packet(ctx, source, destination, packet),
            IpNextHeaderProtocols::Tcp => Self::handle_tcp_packet(ctx, source, destination, packet),
            IpNextHeaderProtocols::Icmp => {
                Self::handle_icmp_packet(ctx, source, destination, packet)
            }
            IpNextHeaderProtocols::Icmpv6 => {
                Self::handle_icmpv6_packet(ctx, source, destination, packet)
            }
            _ => Ok(()),
        }
    }

    fn handle_ipv4_packet(ctx: &Ctx, packet: &[u8]) -> SendResult {
        let Some(header) = Ipv4Packet::new(packet) else {
            log::debug!("[{}]: Malformed IPv4 Packet", ctx.interface_name);
            return Ok(());
        };
        Self::handle_transport_protocol(
            ctx,
            IpAddr::V4(header.get_source()),
            IpAddr::V4(header.get_destination()),
            header.get_next_level_protocol(),
            header.payload(),
        )
    }

    fn handle_ipv6_packet(ctx: &Ctx, packet: &[u8]) -> SendResult {
        let Some(header) = Ipv6Packet::new(packet) else {
            log::debug!("[{}]: Malformed IPv6 Packet", ctx.interface_name);
            return Ok(());
        };
        Self::handle_transport_protocol(
            ctx,
            IpAddr::V6(header.get_source()),
            IpAddr::V6(header.get_destination()),
            header.get_next_header(),
            header.payload(),
        )
    }

    fn handle_arp_packet(ctx: &Ctx, ethernet: &EthernetPacket) -> SendResult {
        let Some(header) = ArpPacket::new(ethernet.payload()) else {
            return Ok(());
        };
        // -- discovery's ARP table is fed regardless of the capture filter
        ctx.send(Action::ArpRecieve(ArpPacketData {
            sender_mac: header.get_sender_hw_addr(),
            sender_ip: header.get_sender_proto_addr(),
            target_mac: header.get_target_hw_addr(),
            target_ip: header.get_target_proto_addr(),
            operation: header.get_operation(),
        }))?;
        if !ctx.log {
            return Ok(());
        }

        let raw_str = format!(
            "[{}]: ARP packet: {}({}) > {}({}); operation: {:?}",
            ctx.interface_name,
            ethernet.get_source(),
            header.get_sender_proto_addr(),
            ethernet.get_destination(),
            header.get_target_proto_addr(),
            header.get_operation()
        );

        ctx.send(Action::PacketDump(
            Local::now(),
            PacketsInfoTypesEnum::Arp(ARPPacketInfo {
                interface_name: ctx.interface_name.to_string(),
                source_mac: ethernet.get_source(),
                source_ip: header.get_sender_proto_addr(),
                destination_mac: ethernet.get_destination(),
                destination_ip: header.get_target_proto_addr(),
                operation: header.get_operation(),
                raw_str,
            }),
            PacketTypeEnum::Arp,
        ))
    }

    fn handle_ethernet_frame(ctx: &Ctx, packet: &[u8]) -> SendResult {
        // -- frames shorter than an Ethernet header are dropped
        let Some(ethernet) = EthernetPacket::new(packet) else {
            return Ok(());
        };
        match ethernet.get_ethertype() {
            EtherTypes::Ipv4 => Self::handle_ipv4_packet(ctx, ethernet.payload()),
            EtherTypes::Ipv6 => Self::handle_ipv6_packet(ctx, ethernet.payload()),
            EtherTypes::Arp => Self::handle_arp_packet(ctx, &ethernet),
            _ => Ok(()),
        }
    }

    /// Handles a raw layer-3 packet (no link header) by its IP version nibble.
    /// Returns `None` when the version is neither 4 nor 6.
    fn handle_l3_packet(ctx: &Ctx, packet: &[u8]) -> Option<SendResult> {
        match packet.first().map(|b| b >> 4) {
            Some(4) => Some(Self::handle_ipv4_packet(ctx, packet)),
            Some(6) => Some(Self::handle_ipv6_packet(ctx, packet)),
            _ => None,
        }
    }

    /// Applies the capture filter to one captured frame, keeps it for pcap
    /// export when it passes, and decodes it (log, traffic, names).
    fn process_frame(
        shared: &CaptureShared,
        link: LinkType,
        l3_offset: Option<usize>,
        interface_name: &str,
        tx: &UnboundedSender<Action>,
        packet: &[u8],
    ) -> SendResult {
        let now = SystemTime::now();
        // -- raw IP on L3 interfaces; anything else falls back to Ethernet parsing
        let l3 = l3_offset
            .and_then(|offset| packet.get(offset..))
            .filter(|p| matches!(p.first().map(|b| b >> 4), Some(4 | 6)));
        let (meta, pcap_bytes) = match l3 {
            Some(ip) => (FrameMeta::parse_ip(ip), Some(ip)),
            // -- the ring holds one link type: Ethernet fallback frames on an
            // -- L3 interface are not recorded
            None => (
                FrameMeta::parse_ethernet(packet),
                (link == LinkType::Ethernet).then_some(packet),
            ),
        };
        let filter = shared.filter.lock().ok().and_then(|f| f.clone());
        let log = filter.is_none_or(|f| f.matches(&meta));
        if log
            && !shared.paused.load(Ordering::Relaxed)
            && let Some(bytes) = pcap_bytes
            && let Ok(mut ring) = shared.ring.lock()
        {
            ring.push(CapturedFrame::new(now, bytes));
        }
        let ctx = Ctx {
            interface_name,
            tx,
            log,
        };
        match l3.and_then(|ip| Self::handle_l3_packet(&ctx, ip)) {
            Some(result) => result,
            None => Self::handle_ethernet_frame(&ctx, packet),
        }
    }

    fn t_logic(
        tx: UnboundedSender<Action>,
        interface: NetworkInterface,
        stop: Arc<AtomicBool>,
        error: Arc<Mutex<Option<String>>>,
        shared: Arc<CaptureShared>,
    ) {
        let set_error = |msg: String| {
            log::error!("packetdump [{}]: {}", interface.name, msg);
            if let Ok(mut e) = error.lock() {
                *e = Some(msg);
            }
        };
        let mut receiver = match pnet::datalink::channel(
            &interface,
            pnet::datalink::Config {
                write_buffer_size: 4096,
                read_buffer_size: 4096,
                read_timeout: Some(Duration::new(1, 0)),
                write_timeout: None,
                channel_type: ChannelType::Layer2,
                bpf_fd_attempts: 1000,
                linux_fanout: None,
                promiscuous: true,
                socket_fd: None,
            },
        ) {
            Ok(Channel::Ethernet(_, rx)) => rx,
            Ok(_) => {
                set_error(String::from("Unknown or unsupported channel type"));
                return;
            }
            Err(e) => {
                set_error(format!("Unable to create datalink channel: {e}"));
                return;
            }
        };

        let interface_name = interface.name.as_str();
        let l3_offset = l3_payload_offset(&interface);
        let link = capture_link_type(&interface);

        while !stop.load(Ordering::Relaxed) {
            let Ok(packet) = receiver.next() else {
                // -- read timeout or transient error: re-check the stop flag
                continue;
            };
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let result = Self::process_frame(&shared, link, l3_offset, interface_name, &tx, packet);
            if result.is_err() {
                // -- the action receiver is gone (app shutting down)
                break;
            }
        }
    }

    /// Spawns a capture thread for the active interface, stopping any previous one.
    /// Each thread gets its own stop flag, so an old thread still finishing its
    /// last read can never be revived by the new one.
    fn start_loop(&mut self) {
        self.stop_loop();
        let (Some(tx), Some(interface)) = (self.action_tx.clone(), self.active_interface.clone())
        else {
            return;
        };
        if let Ok(mut e) = self.capture_error.lock() {
            *e = None;
        }
        // -- a new capture session: the pcap ring holds a single link type
        if let Ok(mut ring) = self.shared.ring.lock() {
            ring.reset(capture_link_type(&interface));
        }
        let dump_stop = Arc::new(AtomicBool::new(false));
        self.dump_stop = dump_stop.clone();
        let error = self.capture_error.clone();
        let shared = self.shared.clone();
        self.loop_thread = Some(thread::spawn(move || {
            Self::t_logic(tx, interface, dump_stop, error, shared);
        }));
    }

    /// Signals the capture thread to stop. It exits after its current read
    /// (bounded by the 1s read timeout); it is not joined so the UI never blocks.
    fn stop_loop(&mut self) {
        self.dump_stop.store(true, Ordering::Relaxed);
        self.loop_thread = None;
    }

    pub fn get_array_by_packet_type(
        &self,
        packet_type: PacketTypeEnum,
    ) -> &[(DateTime<Local>, PacketsInfoTypesEnum)] {
        match packet_type {
            PacketTypeEnum::Arp => self.arp_packets.get_vec(),
            PacketTypeEnum::Tcp => self.tcp_packets.get_vec(),
            PacketTypeEnum::Udp => self.udp_packets.get_vec(),
            PacketTypeEnum::Icmp => self.icmp_packets.get_vec(),
            PacketTypeEnum::Icmp6 => self.icmp6_packets.get_vec(),
            PacketTypeEnum::App => self.app_packets.get_vec(),
            PacketTypeEnum::All => self.all_packets.get_vec(),
            // -- not a packet list (see `names_rows`)
            PacketTypeEnum::Names => &[],
        }
    }

    /// Number of rows of the current view.
    fn view_len(&self) -> usize {
        match self.packet_type {
            PacketTypeEnum::Names => self.names.len(),
            t => self.get_array_by_packet_type(t).len(),
        }
    }

    /// Rows of the learned names view: last seen, host, names.
    fn names_rows(&self) -> Vec<Row<'static>> {
        let f_str = self.filter_str.as_str();
        self.names
            .rows()
            .into_iter()
            .filter_map(|(ip, entry)| {
                let ip = ip.to_string();
                let names = entry.names.join(", ");
                if !f_str.is_empty() && !ip.contains(f_str) && !names.contains(f_str) {
                    return None;
                }
                Some(Row::new(vec![
                    Cell::from(Span::styled(
                        entry.last_seen.format("%H:%M:%S").to_string(),
                        Style::default().fg(Color::Cyan),
                    )),
                    Cell::from(Line::from(vec![
                        Span::styled(ip, Style::default().fg(Color::Blue)),
                        Span::styled(" -> ", Style::default().fg(Color::Yellow)),
                        Span::styled(names, Style::default().fg(Color::Magenta)),
                    ])),
                ]))
            })
            .collect()
    }

    /// Parses and activates the capture filter typed in the input box.
    /// An empty expression removes the filter. Returns false on a parse error
    /// (kept in `capture_filter_error` for display).
    fn apply_capture_filter(&mut self) -> bool {
        let text = self.capture_input.value().trim().to_string();
        let filter = if text.is_empty() {
            None
        } else {
            match Expr::parse(&text) {
                Ok(expr) => Some(Arc::new(expr)),
                Err(e) => {
                    self.capture_filter_error = Some(e.to_string());
                    return false;
                }
            }
        };
        if let Ok(mut f) = self.shared.filter.lock() {
            *f = filter;
        }
        self.capture_filter_str = text;
        self.capture_filter_error = None;
        true
    }

    /// Writes the pcap ring to `~/.netscanner/capture.<ts>.pcap` on a worker
    /// thread. `explicit`: requested with the pcap key (an empty ring is
    /// reported); otherwise part of "export everything" (an empty ring is skipped).
    fn export_pcap(&mut self, explicit: bool) {
        if let Ok(status) = self.pcap_status.lock()
            && matches!(*status, Some(PcapStatus::Writing))
        {
            return;
        }
        let Ok((link, frames)) = self
            .shared
            .ring
            .lock()
            .map(|ring| (ring.link(), ring.snapshot()))
        else {
            return;
        };
        let set_status = |status: &Arc<Mutex<Option<PcapStatus>>>, value: PcapStatus| {
            if let Ok(mut s) = status.lock() {
                *s = Some(value);
            }
        };
        if frames.is_empty() {
            if explicit {
                set_status(
                    &self.pcap_status,
                    PcapStatus::Failed(String::from("no captured frames to save")),
                );
            }
            return;
        }
        set_status(&self.pcap_status, PcapStatus::Writing);
        let status = self.pcap_status.clone();
        let timestamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
        thread::spawn(move || {
            let result = capture::pcap::save_capture(link, &frames, &timestamp);
            let value = match result {
                Ok(path) => PcapStatus::Saved(path, frames.len()),
                Err(e) => {
                    log::error!("pcap export failed: {e}");
                    PcapStatus::Failed(e.to_string())
                }
            };
            set_status(&status, value);
        });
    }

    pub fn clone_array_by_packet_type(
        &self,
        packet_type: PacketTypeEnum,
    ) -> Vec<(DateTime<Local>, PacketsInfoTypesEnum)> {
        self.get_array_by_packet_type(packet_type).to_vec()
    }

    fn set_scrollbar_height(&mut self) {
        let logs_len = self.view_len();
        if logs_len > 0 {
            self.scrollbar_state = self.scrollbar_state.content_length(logs_len - 1);
        }
    }

    fn select_in_table(&mut self, index: usize) {
        self.table_state.select(Some(index));
        self.scrollbar_state = self.scrollbar_state.position(index);
    }

    fn previous_in_table(&mut self) {
        let logs_len = self.view_len();
        let index = match self.table_state.selected() {
            Some(0) => logs_len.saturating_sub(1),
            Some(index) => index - 1,
            None => 0,
        };
        self.select_in_table(index);
    }

    fn next_in_table(&mut self) {
        let logs_len = self.view_len();
        let index = match self.table_state.selected() {
            Some(index) if index + 1 < logs_len => index + 1,
            _ => 0,
        };
        self.select_in_table(index);
    }

    fn get_table_rows_by_packet_type(&self, packet_type: PacketTypeEnum) -> Vec<Row<'static>> {
        if packet_type == PacketTypeEnum::Names {
            return self.names_rows();
        }
        let f_str = self.filter_str.as_str();
        self.get_array_by_packet_type(packet_type)
            .iter()
            .filter(|(_, p)| packet_raw_str(p).contains(f_str))
            .map(|(time, log)| {
                let t = time.format("%H:%M:%S").to_string();
                let mut spans = vec![];
                match log {
                    // -----------------------------
                    // -- ICMP
                    PacketsInfoTypesEnum::Icmp(icmp) => {
                        spans.push(Span::styled(
                            format!("[{}] ", icmp.interface_name.clone()),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(
                            "ICMP",
                            Style::default().fg(Color::Black).bg(Color::White),
                        ));
                        match icmp.icmp_type {
                            IcmpTypes::EchoRequest => {
                                spans.push(Span::styled(
                                    " echo request ",
                                    Style::default().fg(Color::Yellow),
                                ));
                            }
                            IcmpTypes::EchoReply => {
                                spans.push(Span::styled(
                                    " echo reply ",
                                    Style::default().fg(Color::Yellow),
                                ));
                            }
                            _ => {}
                        }
                        spans.push(Span::styled(
                            icmp.source.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(" -> ", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            icmp.destination.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled("(seq=", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            format!("{:?}", icmp.seq.to_string()),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(", ", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled("id=", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            format!("{:?}", icmp.id.to_string()),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(")", Style::default().fg(Color::Yellow)));
                    }
                    // -----------------------------
                    // -- ICMP6
                    PacketsInfoTypesEnum::Icmp6(icmp) => {
                        spans.push(Span::styled(
                            format!("[{}] ", icmp.interface_name.clone()),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(
                            "ICMP6",
                            Style::default().fg(Color::Red).bg(Color::Black),
                        ));

                        spans.push(Span::styled(
                            icmp6_type_label(icmp.icmp_type),
                            Style::default().fg(Color::Yellow),
                        ));

                        spans.push(Span::styled(
                            icmp.source.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(" -> ", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            icmp.destination.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(", ", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(")", Style::default().fg(Color::Yellow)));
                    }
                    // -----------------------------
                    // -- UDP
                    PacketsInfoTypesEnum::Udp(udp) => {
                        spans.push(Span::styled(
                            format!("[{}] ", udp.interface_name.clone()),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(
                            "UDP",
                            Style::default().fg(Color::Yellow).bg(Color::Blue),
                        ));
                        spans.push(Span::styled(
                            " Packet: ",
                            Style::default().fg(Color::Yellow),
                        ));
                        spans.push(Span::styled(
                            udp.source.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(":", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            udp.source_port.to_string(),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(" > ", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            udp.destination.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(":", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            udp.destination_port.to_string(),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(";", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            " length: ",
                            Style::default().fg(Color::Yellow),
                        ));
                        spans.push(Span::styled(
                            format!("{}", udp.length),
                            Style::default().fg(Color::Red),
                        ));
                        if let Some(app) = &udp.app {
                            spans.push(Span::raw(" "));
                            spans.push(Span::styled(app.clone(), app_style(app)));
                        }
                    }
                    // -----------------------------
                    // -- TCP
                    PacketsInfoTypesEnum::Tcp(tcp) => {
                        spans.push(Span::styled(
                            format!("[{}] ", tcp.interface_name.clone()),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(
                            "TCP",
                            Style::default().fg(Color::Black).bg(Color::Green),
                        ));
                        spans.push(Span::styled(
                            " Packet: ",
                            Style::default().fg(Color::Yellow),
                        ));
                        spans.push(Span::styled(
                            tcp.source.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(":", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            tcp.source_port.to_string(),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(" > ", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            tcp.destination.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(":", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            tcp.destination_port.to_string(),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(";", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            " length: ",
                            Style::default().fg(Color::Yellow),
                        ));
                        spans.push(Span::styled(
                            format!("{}", tcp.length),
                            Style::default().fg(Color::Red),
                        ));
                        if let Some(app) = &tcp.app {
                            spans.push(Span::raw(" "));
                            spans.push(Span::styled(app.clone(), app_style(app)));
                        }
                    }
                    // -----------------------------
                    // -- ARP
                    PacketsInfoTypesEnum::Arp(arp) => {
                        spans.push(Span::styled(
                            format!("[{}] ", arp.interface_name.clone()),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(
                            "ARP",
                            Style::default().fg(Color::Yellow).bg(Color::Red),
                        ));
                        spans.push(Span::styled(
                            " Packet: ",
                            Style::default().fg(Color::Yellow),
                        ));
                        spans.push(Span::styled(
                            arp.source_mac.to_string(),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(
                            arp.source_ip.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(" > ", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            arp.destination_mac.to_string(),
                            Style::default().fg(Color::Green),
                        ));
                        spans.push(Span::styled(
                            arp.destination_ip.to_string(),
                            Style::default().fg(Color::Blue),
                        ));
                        spans.push(Span::styled(";", Style::default().fg(Color::Yellow)));
                        spans.push(Span::styled(
                            format!(" {:?}", arp.operation),
                            Style::default().fg(Color::Red),
                        ));
                    }
                }
                let line = Line::from(spans);
                Row::new(vec![
                    Cell::from(Span::styled(t, Style::default().fg(Color::Cyan))),
                    Cell::from(line),
                ])
            })
            .collect()
    }

    fn make_table<'a>(
        rows: Vec<Row<'a>>,
        packet_type: PacketTypeEnum,
        dump_paused: bool,
        capture_error: Option<String>,
        filter_title: Line<'a>,
        status_lines: Vec<Line<'a>>,
    ) -> Table<'a> {
        let log_header = if packet_type == PacketTypeEnum::Names {
            "host -> names learned from DNS answers / TLS SNI / HTTP Host"
        } else {
            "packet log"
        };
        let header = Row::new(vec!["time", log_header])
            .style(Style::default().fg(Color::Yellow))
            .top_margin(1)
            .bottom_margin(1);

        let mut type_titles = vec![
            Span::styled("|", Style::default().fg(Color::Yellow)),
            Span::styled(
                String::from(char::from_u32(0x25c0).unwrap_or('<')),
                Style::default().fg(Color::Red),
            ),
        ];
        let mut enum_titles = PacketTypeEnum::iter()
            .enumerate()
            .map(|(idx, p)| {
                let mut span_str = format!("{} ", p);
                if idx == PacketTypeEnum::COUNT - 1 {
                    span_str = format!("{}", p);
                }
                if p == packet_type {
                    Span::styled(span_str, Style::new().green().bold())
                } else {
                    Span::styled(span_str, Style::new().dark_gray())
                }
            })
            .collect::<Vec<Span>>();
        type_titles.append(&mut enum_titles);
        type_titles.push(Span::styled(
            String::from(char::from_u32(0x25b6).unwrap_or('>')),
            Style::default().fg(Color::Red),
        ));
        type_titles.push(Span::styled("|", Style::default().fg(Color::Yellow)));

        // -- dump title
        let mut dump_spans = vec![
            Span::styled("|", Style::default().fg(Color::Yellow)),
            Span::styled(
                "d",
                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
            ),
            Span::styled("ump:", Style::default().fg(Color::Yellow)),
        ];
        if capture_error.is_some() {
            dump_spans.push(Span::styled("error", Style::default().fg(Color::Red)))
        } else if dump_paused {
            dump_spans.push(Span::styled("paused", Style::default().fg(Color::DarkGray)))
        } else {
            dump_spans.push(Span::styled("running", Style::default().fg(Color::Green)))
        }
        dump_spans.push(Span::styled("|", Style::default().fg(Color::Yellow)));

        let mut block = Block::default();
        if let Some(err) = capture_error {
            block = block.title_bottom(
                Line::from(Span::styled(
                    format!("|{err}|"),
                    Style::default().fg(Color::Red),
                ))
                .centered(),
            );
        }
        for line in status_lines {
            block = block.title_bottom(line.centered());
        }
        let key = |k: &'static str| {
            Span::styled(
                k,
                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
            )
        };

        Table::new(rows, [Constraint::Min(10), Constraint::Percentage(100)])
            .header(header)
            .block(
                block
                    .title_top(Line::from(dump_spans).right_aligned())
                    .title_bottom(
                        Line::from(vec![
                            Span::raw("|"),
                            Span::styled(
                                "e",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled("xport data", Style::default().fg(Color::Yellow)),
                            Span::raw("|"),
                            key("w"),
                            Span::styled("rite pcap", Style::default().fg(Color::Yellow)),
                            Span::raw("|"),
                        ])
                        .left_aligned(),
                    )
                    .title_top(filter_title.centered())
                    .title_top(
                        Line::from(vec![Span::styled(
                            "|Packets|",
                            Style::default().fg(Color::Yellow),
                        )])
                        .right_aligned(),
                    )
                    .title_top(Line::from(type_titles).left_aligned())
                    .title_bottom(
                        Line::from(vec![
                            Span::styled("|", Style::default().fg(Color::Yellow)),
                            Span::styled(
                                String::from(char::from_u32(0x25b2).unwrap_or('>')),
                                Style::default().fg(Color::Red),
                            ),
                            Span::styled(
                                String::from(char::from_u32(0x25bc).unwrap_or('>')),
                                Style::default().fg(Color::Red),
                            ),
                            Span::styled("select|", Style::default().fg(Color::Yellow)),
                        ])
                        .right_aligned(),
                    )
                    .border_style(Style::default().fg(Color::Rgb(100, 100, 100)))
                    .borders(Borders::ALL) // .padding(Padding::new(1, 0, 2, 0)),
                    .border_type(DEFAULT_BORDER_STYLE),
            )
            .highlight_symbol(Span::styled(
                String::from(char::from_u32(0x25b6).unwrap_or('>')),
                Style::default().fg(Color::Red),
            ))
            .column_spacing(1)
    }

    pub fn make_scrollbar<'a>() -> Scrollbar<'a> {
        Scrollbar::default()
            .orientation(ScrollbarOrientation::VerticalRight)
            .style(Style::default().fg(Color::Rgb(100, 100, 100)))
            .begin_symbol(None)
            .end_symbol(None)
    }

    /// The input the input box currently edits.
    fn current_input(&self) -> &Input {
        match self.input_target {
            InputTarget::Search => &self.input,
            InputTarget::Capture => &self.capture_input,
        }
    }

    /// Top title: the active capture filter, or how to set one.
    fn filter_title(&self) -> Line<'static> {
        let yellow = Style::default().fg(Color::Yellow);
        if self.capture_filter_str.is_empty() {
            Line::from(vec![
                Span::styled("|", yellow),
                Span::styled(
                    "b",
                    Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                ),
                Span::styled(": capture filter|", yellow),
            ])
        } else {
            Line::from(vec![
                Span::styled("|filter: ", yellow),
                Span::styled(
                    capture::sanitize(&self.capture_filter_str, 60),
                    Style::default().fg(Color::Cyan),
                ),
                Span::styled("|", yellow),
            ])
        }
    }

    /// Bottom status lines: filter parse error / help, pcap export status.
    fn status_lines(&self) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        if let Some(err) = &self.capture_filter_error {
            lines.push(Line::from(Span::styled(
                format!("|filter error: {err}|"),
                Style::default().fg(Color::Red),
            )));
        } else if self.input_target == InputTarget::Capture {
            lines.push(Line::from(Span::styled(
                "|userspace filter (not kernel BPF): host/src/dst/net/port/portrange, tcp udp icmp icmp6 arp ip ip6, and/or/not, (); empty = all|",
                Style::default().fg(Color::DarkGray),
            )));
        }
        let status = self.pcap_status.lock().ok().and_then(|s| s.clone());
        match status {
            Some(PcapStatus::Writing) => lines.push(Line::from(Span::styled(
                "|writing pcap...|",
                Style::default().fg(Color::Yellow),
            ))),
            Some(PcapStatus::Saved(path, n)) => lines.push(Line::from(Span::styled(
                format!("|pcap: {n} frames -> {}|", path.display()),
                Style::default().fg(Color::Green),
            ))),
            Some(PcapStatus::Failed(e)) => lines.push(Line::from(Span::styled(
                format!("|pcap failed: {e}|"),
                Style::default().fg(Color::Red),
            ))),
            None => {}
        }
        lines
    }

    fn make_input(&self, scroll: usize) -> Paragraph<'_> {
        let title = match self.input_target {
            InputTarget::Search => "|search|",
            InputTarget::Capture => "|capture filter|",
        };
        Paragraph::new(self.current_input().value())
            .style(Style::default().fg(Color::Green))
            .scroll((0, scroll as u16))
            .block(
                Block::default()
                    .title_top(Line::from(Span::styled(
                        title,
                        Style::default().fg(Color::Yellow),
                    )))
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
                                "c",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled("lear", Style::default().fg(Color::Yellow)),
                            Span::raw("|"),
                        ])
                        .left_aligned(),
                    ),
            )
    }

    fn set_filter_str(&mut self, value: String) {
        self.filter_str = value;
    }
}

impl Drop for PacketDump {
    fn drop(&mut self) {
        self.stop_loop();
    }
}

impl Component for PacketDump {
    fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
        self.action_tx = Some(tx);
        Ok(())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn handle_key_events(&mut self, key: KeyEvent) -> Result<Option<Action>> {
        if self.active_tab == TabsEnum::Packets {
            let action = match self.mode {
                Mode::Normal => return Ok(None),
                Mode::Input => match (key.code, self.input_target) {
                    (KeyCode::Enter, InputTarget::Search) => {
                        self.set_filter_str(self.input.value().to_string());
                        Action::ModeChange(Mode::Normal)
                    }
                    (KeyCode::Enter, InputTarget::Capture) => {
                        if !self.apply_capture_filter() {
                            // -- stay in input mode so the expression can be fixed
                            return Ok(None);
                        }
                        Action::ModeChange(Mode::Normal)
                    }
                    (_, target) => {
                        let event = ratatui::crossterm::event::Event::Key(key);
                        match target {
                            InputTarget::Search => self.input.handle_event(&event),
                            InputTarget::Capture => self.capture_input.handle_event(&event),
                        };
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
        // -- tab change
        if let Action::TabChange(tab) = action {
            self.tab_changed(tab)?;
        }
        // -- active interface set: (re)start capturing on it
        if let Action::ActiveInterface(ref interface) = action {
            self.active_interface = Some(interface.clone());
            self.start_loop();
        }
        // -- stop the capture thread on quit
        if let Action::Quit = action {
            self.stop_loop();
        }
        if self.active_tab == TabsEnum::Packets {
            // -- prev & next select item in table
            if let Action::Down = action {
                self.next_in_table();
            }
            if let Action::Up = action {
                self.previous_in_table();
            }
            if let Action::Left | Action::Right = action {
                self.packet_type = if let Action::Left = action {
                    self.packet_type.previous()
                } else {
                    self.packet_type.next()
                };
                self.set_scrollbar_height();
                self.select_in_table(0);
            }
            // -- dumping toggle: the capture thread keeps running (other tabs
            // -- consume its packets); only storing packets here is paused
            if let Action::DumpToggle = action {
                self.dump_paused = !self.dump_paused;
                self.shared
                    .paused
                    .store(self.dump_paused, Ordering::Relaxed);
            }

            // -- MODE CHANGE (`i` edits the search, Esc/Enter leave input mode)
            if let Action::ModeChange(mode) = action {
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(Action::AppModeChange(mode));
                }
                self.mode = mode;
                self.input_target = InputTarget::Search;
                self.capture_filter_error = None;
            }

            // -- edit the capture filter
            if let Action::CaptureFilterInput = action
                && self.mode == Mode::Normal
            {
                self.input_target = InputTarget::Capture;
                self.capture_input = Input::default().with_value(self.capture_filter_str.clone());
                self.capture_filter_error = None;
                self.mode = Mode::Input;
                if let Some(tx) = &self.action_tx {
                    let _ = tx.send(Action::AppModeChange(Mode::Input));
                }
            }

            // -- save the captured frames as pcap
            if let Action::PcapExport = action {
                self.export_pcap(true);
            }

            // -- clear input
            if let Action::Clear = action {
                self.input.reset();
                self.filter_str = String::from("");
            }
        }

        // -- "export everything" also saves the captured frames (if any)
        if let Action::Export = action {
            self.export_pcap(false);
        }

        // -- names learned from DNS answers / TLS SNI / HTTP Host
        if let Action::DnsNames(ref names) = action {
            for (ip, name) in names {
                self.names.insert(*ip, name);
            }
        }

        // -- packet recieved
        if !self.dump_paused
            && let Action::PacketDump(time, packet, packet_type) = action
        {
            match packet_type {
                PacketTypeEnum::Tcp => self.tcp_packets.push((time, packet.clone())),
                PacketTypeEnum::Arp => self.arp_packets.push((time, packet.clone())),
                PacketTypeEnum::Udp => self.udp_packets.push((time, packet.clone())),
                PacketTypeEnum::Icmp => self.icmp_packets.push((time, packet.clone())),
                PacketTypeEnum::Icmp6 => self.icmp6_packets.push((time, packet.clone())),
                PacketTypeEnum::All | PacketTypeEnum::App | PacketTypeEnum::Names => {}
            }
            let has_app = match &packet {
                PacketsInfoTypesEnum::Tcp(p) => p.app.is_some(),
                PacketsInfoTypesEnum::Udp(p) => p.app.is_some(),
                _ => false,
            };
            if has_app {
                self.app_packets.push((time, packet.clone()));
            }
            self.all_packets.push((time, packet));
        }

        Ok(None)
    }

    fn tab_changed(&mut self, tab: TabsEnum) -> Result<()> {
        self.active_tab = tab;
        Ok(())
    }

    fn draw(&mut self, f: &mut Frame<'_>, area: Rect) -> Result<()> {
        if self.active_tab == TabsEnum::Packets {
            let layout = get_vertical_layout(area);
            let mut table_rect = layout.bottom;
            table_rect.y = table_rect.y.saturating_add(1);
            table_rect.height = table_rect.height.saturating_sub(1);

            // -- TABLE
            let capture_error = self.capture_error.lock().ok().and_then(|e| e.clone());
            let rows = self.get_table_rows_by_packet_type(self.packet_type);
            let table = Self::make_table(
                rows,
                self.packet_type,
                self.dump_paused,
                capture_error,
                self.filter_title(),
                self.status_lines(),
            );
            f.render_stateful_widget(table, table_rect, &mut self.table_state.clone());

            // -- INPUT
            let input_size: u16 = INPUT_SIZE as u16;
            let input_rect = Rect::new(
                table_rect.width.saturating_sub(input_size + 1),
                table_rect.y.saturating_add(1),
                input_size,
                3,
            )
            .intersection(area);
            // -- INPUT_SIZE - 3 is offset for border + 1char for cursor
            let scroll = self.current_input().visual_scroll(INPUT_SIZE - 3);
            let block = self.make_input(scroll);
            f.render_widget(block, input_rect);
            // -- cursor
            match self.mode {
                Mode::Input => {
                    f.set_cursor_position(Position {
                        x: input_rect.x.saturating_add(
                            (self.current_input().visual_cursor().saturating_sub(scroll) as u16)
                                .saturating_add(1),
                        ),
                        y: input_rect.y.saturating_add(1),
                    });
                }
                Mode::Normal => {}
            }

            // -- SCROLLBAR
            let scrollbar = Self::make_scrollbar();
            let mut scroll_rect = table_rect;
            scroll_rect.y = scroll_rect.y.saturating_add(1);
            scroll_rect.height = scroll_rect.height.saturating_sub(1);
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

    /// Minimal IPv4 header (20 bytes) carrying `payload` with protocol `proto`.
    fn ipv4_packet(proto: u8, payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut p = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn ctx(tx: &UnboundedSender<Action>) -> Ctx<'_> {
        Ctx {
            interface_name: "t0",
            tx,
            log: true,
        }
    }

    #[test]
    fn short_icmp_echo_and_tiny_frames_do_not_panic() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let tx = &tx;
        // -- echo request (type 8) with only 4..7 bytes: IcmpPacket parses, echo does not
        for len in 4..8 {
            let mut icmp = vec![0u8; len];
            icmp[0] = 8;
            let ip = ipv4_packet(1, &icmp);
            assert!(PacketDump::handle_l3_packet(&ctx(tx), &ip).is_some());
            assert!(PacketDump::handle_ethernet_frame(&ctx(tx), &ip[..3]).is_ok());
        }
        assert!(rx.try_recv().is_err());
        // -- a full echo request is reported
        let ip = ipv4_packet(1, &[8, 0, 0, 0, 0, 1, 0, 2]);
        assert!(matches!(
            PacketDump::handle_l3_packet(&ctx(tx), &ip),
            Some(Ok(()))
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(Action::PacketDump(_, PacketsInfoTypesEnum::Icmp(_), _))
        ));
        // -- unknown version nibble falls back to Ethernet parsing
        assert!(PacketDump::handle_l3_packet(&ctx(tx), &[0x00, 1, 2]).is_none());
        assert!(PacketDump::handle_l3_packet(&ctx(tx), &[]).is_none());
    }

    #[test]
    fn send_fails_gracefully_when_receiver_dropped() {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        let ip = ipv4_packet(1, &[8, 0, 0, 0, 0, 1, 0, 2]);
        assert!(matches!(
            PacketDump::handle_l3_packet(&ctx(&tx), &ip),
            Some(Err(ReceiverGone))
        ));
    }

    #[test]
    fn icmp6_type_labels_cover_known_types_and_unknown_fallback() {
        assert_eq!(icmp6_type_label(Icmpv6Types::EchoRequest), " echo request ");
        assert_eq!(icmp6_type_label(Icmpv6Types::EchoReply), " echo reply ");
        assert_eq!(
            icmp6_type_label(Icmpv6Types::RouterSolicit),
            " router solicit "
        );
        assert_eq!(
            icmp6_type_label(Icmpv6Types::RouterAdvert),
            " router advert "
        );
        assert_eq!(
            icmp6_type_label(Icmpv6Types::NeighborSolicit),
            " neighbor solicit "
        );
        assert_eq!(
            icmp6_type_label(Icmpv6Types::NeighborAdvert),
            " neighbor advert "
        );
        assert_eq!(icmp6_type_label(Icmpv6Types::Redirect), " redirect ");
        assert_eq!(
            icmp6_type_label(Icmpv6Types::DestinationUnreachable),
            " destination unreachable "
        );
        assert_eq!(
            icmp6_type_label(Icmpv6Types::PacketTooBig),
            " packet too big "
        );
        assert_eq!(
            icmp6_type_label(Icmpv6Types::TimeExceeded),
            " time exceeded "
        );
        assert_eq!(
            icmp6_type_label(Icmpv6Types::ParameterProblem),
            " parameter problem "
        );
        // -- any unrecognized type value renders as " unknown " (no panic)
        assert_eq!(icmp6_type_label(Icmpv6Type(42)), " unknown ");
        assert_eq!(icmp6_type_label(Icmpv6Type(255)), " unknown ");
    }

    fn frame_actions(shared: &CaptureShared, link: LinkType, frame: &[u8]) -> Vec<Action> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let offset = (link == LinkType::RawIp).then_some(0);
        assert!(PacketDump::process_frame(shared, link, offset, "t0", &tx, frame).is_ok());
        let mut out = Vec::new();
        while let Ok(a) = rx.try_recv() {
            out.push(a);
        }
        out
    }

    #[test]
    fn capture_filter_limits_log_and_pcap_but_not_traffic() {
        use crate::capture::{dns, meta::test_packets as tp};
        let shared = CaptureShared::default();
        *shared.filter.lock().unwrap() = Some(Arc::new(Expr::parse("udp port 53").unwrap()));

        // -- DNS response: passes, logged with its summary, names learned, kept
        let dns_ip = tp::ipv4(
            17,
            [8, 8, 8, 8],
            [10, 0, 0, 1],
            &tp::l4(53, 40000, &dns::tests::response("www.example.com")),
        );
        let actions = frame_actions(&shared, LinkType::Ethernet, &tp::ethernet(0x0800, &dns_ip));
        assert!(actions.iter().any(|a| matches!(a,
            Action::DnsNames(n) if n.len() == 2 && n[0].1 == "www.example.com")));
        let logged = actions.iter().find_map(|a| match a {
            Action::PacketDump(_, PacketsInfoTypesEnum::Udp(u), PacketTypeEnum::Udp) => Some(u),
            _ => None,
        });
        let logged = logged.expect("dns packet logged");
        assert_eq!(
            logged.app.as_deref(),
            Some("DNS R www.example.com CNAME edge.cdn.net A 1.2.3.4 A 5.6.7.8")
        );
        assert!(
            logged
                .raw_str
                .ends_with("; DNS R www.example.com CNAME edge.cdn.net A 1.2.3.4 A 5.6.7.8")
        );
        assert_eq!(shared.ring.lock().unwrap().len(), 1);

        // -- TLS on 443: filtered out -> only a traffic sample, nothing kept
        let tls_ip = tp::ipv4(
            6,
            [10, 0, 0, 1],
            [1, 1, 1, 1],
            &tp::tcp(
                50000,
                443,
                &crate::capture::tls::tests::client_hello("one.one.one.one"),
            ),
        );
        let actions = frame_actions(&shared, LinkType::RawIp, &tls_ip);
        assert!(matches!(
            actions.as_slice(),
            [Action::TrafficSample(_, _, _, PacketTypeEnum::Tcp)]
        ));
        assert_eq!(shared.ring.lock().unwrap().len(), 1);

        // -- no filter: TLS logged with SNI, name learned for the server
        *shared.filter.lock().unwrap() = None;
        let actions = frame_actions(&shared, LinkType::RawIp, &tls_ip);
        assert!(actions.iter().any(|a| matches!(a,
            Action::DnsNames(n) if n == &vec![(IpAddr::from([1, 1, 1, 1]), "one.one.one.one".to_string())])));
        assert!(actions.iter().any(|a| matches!(a,
            Action::PacketDump(_, PacketsInfoTypesEnum::Tcp(t), _) if t.app.as_deref() == Some("TLS SNI one.one.one.one"))));

        // -- paused: logged frames are not kept for pcap
        shared.paused.store(true, Ordering::Relaxed);
        frame_actions(&shared, LinkType::RawIp, &tls_ip);
        assert_eq!(shared.ring.lock().unwrap().len(), 2);
    }

    #[test]
    fn filtered_arp_still_feeds_discovery() {
        use crate::capture::meta::test_packets as tp;
        let shared = CaptureShared::default();
        *shared.filter.lock().unwrap() = Some(Arc::new(Expr::parse("tcp").unwrap()));
        let frame = tp::arp(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let actions = frame_actions(&shared, LinkType::Ethernet, &frame);
        assert!(matches!(actions.as_slice(), [Action::ArpRecieve(_)]));
        assert!(shared.ring.lock().unwrap().is_empty());
    }

    #[test]
    fn capture_filter_input_reports_parse_errors() {
        let mut pd = PacketDump::new();
        pd.capture_input = Input::default().with_value("tcp and".into());
        assert!(!pd.apply_capture_filter());
        assert!(
            pd.capture_filter_error
                .as_deref()
                .unwrap()
                .contains("unexpected end")
        );
        assert!(pd.shared.filter.lock().unwrap().is_none());
        pd.capture_input = Input::default().with_value(" port 53 ".into());
        assert!(pd.apply_capture_filter());
        assert_eq!(pd.capture_filter_str, "port 53");
        assert!(pd.shared.filter.lock().unwrap().is_some());
        pd.capture_input = Input::default();
        assert!(pd.apply_capture_filter());
        assert!(pd.shared.filter.lock().unwrap().is_none());
    }

    #[test]
    fn names_view_lists_learned_hosts() {
        let mut pd = PacketDump::new();
        pd.update(Action::DnsNames(vec![(
            IpAddr::from([1, 2, 3, 4]),
            "a.example".into(),
        )]))
        .unwrap();
        pd.packet_type = PacketTypeEnum::Names;
        assert_eq!(pd.view_len(), 1);
        assert_eq!(
            pd.get_table_rows_by_packet_type(PacketTypeEnum::Names)
                .len(),
            1
        );
        pd.filter_str = "nomatch".into();
        assert!(
            pd.get_table_rows_by_packet_type(PacketTypeEnum::Names)
                .is_empty()
        );
    }
}
