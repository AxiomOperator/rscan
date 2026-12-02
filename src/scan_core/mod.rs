//! Headless core scanning logic shared by the TUI and the CLI.
//!
//! Everything in this module is plain async/sync functions and serializable
//! data — no ratatui, no `Action` channels. The TUI components and the CLI
//! subcommands both call into this module.

/// ARP-first IPv4 discovery: on-link detection, method planning, ARP rounds.
pub mod arp;
/// Passive datalink capture (ARP replies, NDP) with stop-on-drop.
pub mod capture;
pub mod discovery;
pub mod interfaces;
/// Linux-only: NDP (NS/NA) datalink capture and solicitation injection for
/// IPv6 MAC resolution — mirrors the v4 ARP machinery in `discovery.rs`.
#[cfg(target_os = "linux")]
pub mod ndp;
pub mod oui;
/// Linux-only: raw IPPROTO_ICMPV6 sockets; BSD/macOS drop these packets
/// (no checksum fixup on raw v6 sends).
#[cfg(target_os = "linux")]
pub mod ping6;
pub mod ports;
pub mod services;
pub mod syn;
/// Watch mode host table and scan-to-scan diff (`netscanner watch`).
pub mod watch;
pub mod wifi;

use serde::Serialize;

/// Version of the CLI JSON output schema. Bump on breaking changes.
pub const SCHEMA_VERSION: u32 = 1;

/// Top-level envelope for all CLI JSON output. Stable contract for
/// machine/LLM consumers: parse `error` first, then `data`.
#[derive(Debug, Serialize)]
pub struct CliOutput<T: Serialize> {
    pub schema_version: u32,
    pub command: String,
    pub timestamp: String,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub data: T,
}

impl<T: Serialize> CliOutput<T> {
    pub fn new(command: &str, duration_ms: u64, data: T) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.to_string(),
            timestamp: chrono::Local::now().to_rfc3339(),
            duration_ms,
            error: None,
            data,
        }
    }

    pub fn error(command: &str, duration_ms: u64, error: &str) -> Self
    where
        T: Default,
    {
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.to_string(),
            timestamp: chrono::Local::now().to_rfc3339(),
            duration_ms,
            error: Some(error.to_string()),
            data: T::default(),
        }
    }
}

/// A discovered host on the local network (host discovery / `netscanner scan`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct HostEntry {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub vendor: String,
}

/// A visible WiFi network (`netscanner wifi`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct WifiEntry {
    pub ssid: String,
    pub channel: u8,
    pub signal: f32,
    pub mac: String,
}

/// Open TCP ports for one host (`netscanner ports`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct PortEntry {
    pub ip: String,
    pub hostname: String,
    pub ports: Vec<u16>,
    /// Service detection results for the open ports (only when detection
    /// ran). Additive JSON field, omitted when empty — `schema_version`
    /// stays 1.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ports::PortService>,
}

/// A network interface (`netscanner interfaces`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct InterfaceEntry {
    pub name: String,
    pub mac: Option<String>,
    pub ipv4: Option<String>,
    /// First usable IPv6 as "addr/prefix": global unicast (2000::/3) or
    /// unique-local (fc00::/7), falling back to link-local (fe80::/10)
    /// with a `%ifname` zone suffix. Additive JSON field — `schema_version`
    /// stays 1.
    pub ipv6: Option<String>,
    pub is_up: bool,
    /// Running, with a usable IPv4 (any non-loopback, non-link-local
    /// address) or a global/unique-local IPv6 address.
    pub is_active: bool,
    /// The interface scans and capture use by default: the active one
    /// carrying the best default route. Additive JSON field.
    pub is_default: bool,
}
