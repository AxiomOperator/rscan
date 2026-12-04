use chrono::{DateTime, Local};
use pnet::datalink::NetworkInterface;
use serde::{
    Deserialize,
    de::{self, Deserializer, Visitor},
};
use std::fmt;
use std::net::IpAddr;

use crate::{
    components::{
        discovery::{DiscoveryUpdate, ScannedIp},
        wifi_interface::WifiConn,
        wifi_scan::WifiInfo,
    },
    enums::{ExportData, PacketTypeEnum, PacketsInfoTypesEnum, TabsEnum},
    mode::Mode,
    scan_core::services::PortService,
};

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Tick,
    Render,
    Resize(u16, u16),
    Suspend,
    Resume,
    Quit,
    Refresh,
    Error(String),
    Help,

    // -- custom actions
    Up,
    Down,
    /// Move the selection a page up/down, or to the first/last item.
    PageUp,
    PageDown,
    Top,
    Bottom,
    /// Filter the current list (Discovery: hosts; Packets: search).
    Filter,
    /// Cycle the sort order of the current list (Discovery).
    Sort,
    /// Open the selected item (Discovery: host details).
    Select,
    /// Close a detail view.
    Back,
    /// Show/hide the addresses that did not answer (Discovery).
    ToggleGaps,
    Left,
    Right,
    Tab,
    TabChange(TabsEnum),
    GraphToggle,
    DumpToggle,
    InterfaceSwitch,
    ScanCidr,
    ActiveInterface(NetworkInterface),
    Scan(Vec<WifiInfo>),
    /// Result of a background `iw dev <if> info` poll (`None`: no
    /// connected WiFi interface found).
    WifiInterfaceInfo(Option<WifiConn>),
    AppModeChange(Mode),
    ModeChange(Mode),
    /// Discovery scan update, tagged with the scan generation so updates
    /// of a cancelled scan can be dropped.
    Discovery(u64, DiscoveryUpdate),
    /// A host of the current discovery scan appeared or changed (full row;
    /// consumers upsert by IP). Emitted by the discovery component.
    DiscoveredHost(ScannedIp),
    /// Cycle the discovery method (auto/arp/icmp/both).
    CycleDiscoveryMethod,
    /// Toggle the port scan technique (connect/SYN).
    TogglePortTechnique,
    /// Toggle the scanned port set (common/all).
    TogglePortRange,
    PacketDump(DateTime<Local>, PacketsInfoTypesEnum, PacketTypeEnum),
    /// Open port found for the host with this IP.
    PortScan(String, u16),
    /// Port scan of the host with this IP finished.
    PortScanDone(String),
    /// A port scan of this host began (its earlier results are void).
    PortScanStarted(String),
    /// Service detection results for the host with this IP.
    PortServices(String, Vec<PortService>),
    Clear,
    Export,
    ExportData(ExportData),
    /// Write the packet dump's captured frames to a pcap file.
    PcapExport,
    /// Edit the packet dump's (userspace) capture filter expression.
    CaptureFilterInput,
    /// Host → name associations learned from captured DNS answers, TLS SNI
    /// or HTTP Host headers.
    DnsNames(Vec<(IpAddr, String)>),
    /// A TCP/UDP packet excluded by the capture filter, still counted by the
    /// traffic view: source, destination, length, TCP or UDP.
    TrafficSample(IpAddr, IpAddr, usize, PacketTypeEnum),
}

impl<'de> Deserialize<'de> for Action {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ActionVisitor;

        impl<'de> Visitor<'de> for ActionVisitor {
            type Value = Action;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a valid string representation of Action")
            }

            fn visit_str<E>(self, value: &str) -> Result<Action, E>
            where
                E: de::Error,
            {
                match value {
                    // -- custom actions
                    "InputMode" => Ok(Action::ModeChange(Mode::Input)),
                    "NormalMode" => Ok(Action::ModeChange(Mode::Normal)),
                    "Graph" => Ok(Action::GraphToggle),
                    "Dump" => Ok(Action::DumpToggle),
                    "Interface" => Ok(Action::InterfaceSwitch),
                    "Scan" => Ok(Action::ScanCidr),
                    "DiscoveryMethod" => Ok(Action::CycleDiscoveryMethod),
                    "PortTechnique" => Ok(Action::TogglePortTechnique),
                    "PortRange" => Ok(Action::TogglePortRange),
                    "Clear" => Ok(Action::Clear),
                    "Up" => Ok(Action::Up),
                    "Down" => Ok(Action::Down),
                    "PageUp" => Ok(Action::PageUp),
                    "PageDown" => Ok(Action::PageDown),
                    "Top" => Ok(Action::Top),
                    "Bottom" => Ok(Action::Bottom),
                    "Filter" => Ok(Action::Filter),
                    "Sort" => Ok(Action::Sort),
                    "Select" => Ok(Action::Select),
                    "Back" => Ok(Action::Back),
                    "Gaps" => Ok(Action::ToggleGaps),
                    "Left" => Ok(Action::Left),
                    "Right" => Ok(Action::Right),
                    "Tab" => Ok(Action::Tab),
                    "Export" => Ok(Action::Export),
                    "WritePcap" => Ok(Action::PcapExport),
                    "CaptureFilter" => Ok(Action::CaptureFilterInput),
                    "JumpDiscovery" => Ok(Action::TabChange(TabsEnum::Discovery)),
                    "JumpPackets" => Ok(Action::TabChange(TabsEnum::Packets)),
                    "JumpPorts" => Ok(Action::TabChange(TabsEnum::Ports)),
                    "JumpSniffer" => Ok(Action::TabChange(TabsEnum::Traffic)),

                    // -- default actions
                    "Tick" => Ok(Action::Tick),
                    "Render" => Ok(Action::Render),
                    "Suspend" => Ok(Action::Suspend),
                    "Resume" => Ok(Action::Resume),
                    "Quit" => Ok(Action::Quit),
                    "Refresh" => Ok(Action::Refresh),
                    "Help" => Ok(Action::Help),
                    data if data.starts_with("Error(") => {
                        let error_msg = data.trim_start_matches("Error(").trim_end_matches(')');
                        Ok(Action::Error(error_msg.to_string()))
                    }
                    data if data.starts_with("Resize(") => {
                        let parts: Vec<&str> = data
                            .trim_start_matches("Resize(")
                            .trim_end_matches(')')
                            .split(',')
                            .collect();
                        if parts.len() == 2 {
                            let width: u16 = parts[0].trim().parse().map_err(E::custom)?;
                            let height: u16 = parts[1].trim().parse().map_err(E::custom)?;
                            Ok(Action::Resize(width, height))
                        } else {
                            Err(E::custom(format!("Invalid Resize format: {}", value)))
                        }
                    }
                    _ => Err(E::custom(format!("Unknown Action variant: {}", value))),
                }
            }
        }

        deserializer.deserialize_str(ActionVisitor)
    }
}
