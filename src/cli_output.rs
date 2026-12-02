//! CLI output rendering: output formats (table, JSON envelope, NDJSON
//! records, CSV), the output sink (stdout or `--output FILE`) and the
//! human-readable tables.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;

use crate::scan_core::{
    CliOutput, HostEntry, InterfaceEntry, PortEntry, SCHEMA_VERSION, WifiEntry, ports::PortService,
};

/// Output format of a CLI subcommand (`--format`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// Human-readable table (default)
    #[default]
    Table,
    /// One pretty-printed JSON envelope (same as --json)
    Json,
    /// Newline-delimited JSON records, streamed as results arrive
    Ndjson,
    /// CSV with a header row
    Csv,
}

/// One port-scan result: the [`PortEntry`] plus the technique actually
/// used (`"connect"` or `"syn"`). Additive field, `schema_version` stays 1.
#[derive(Debug, Clone, Serialize)]
pub struct PortsResult {
    #[serde(flatten)]
    pub entry: PortEntry,
    pub technique: &'static str,
}

/// A streamed NDJSON record (one JSON object per line, tagged by `type`).
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Record<'a> {
    /// `scan`: a host was found or one of its fields was filled (upsert by `ip`).
    Host(&'a HostEntry),
    /// `ports`: an open port, as found.
    Port { ip: &'a str, port: u16 },
    /// `ports --services`: service detection result for one open port.
    Service {
        ip: &'a str,
        #[serde(flatten)]
        service: &'a PortService,
    },
    /// `ports`: the complete result for one target (same object as `data`
    /// in the JSON envelope).
    Ports(&'a PortsResult),
    /// `wifi`: one network.
    Network(&'a WifiEntry),
    /// `interfaces`: one interface.
    Interface(&'a InterfaceEntry),
    /// Last record of a successful run.
    Done {
        command: &'a str,
        schema_version: u32,
        duration_ms: u64,
        count: usize,
    },
    /// Last record of a failed run.
    Error {
        command: &'a str,
        schema_version: u32,
        error: &'a str,
    },
}

/// Where and how a subcommand writes its results.
pub struct Output {
    command: &'static str,
    format: Format,
    start: Instant,
    w: Box<dyn Write + Send>,
}

impl Output {
    /// Results go to stdout.
    pub fn stdout(command: &'static str, format: Format) -> Self {
        Self {
            command,
            format,
            start: Instant::now(),
            w: Box::new(io::stdout()),
        }
    }

    /// Results go to `path` (or stdout without one). When the file cannot
    /// be opened the error is reported on stdout/stderr and we exit 1.
    pub fn open(command: &'static str, format: Format, path: Option<&Path>) -> Self {
        let mut out = Self::stdout(command, format);
        if let Some(path) = path {
            match open_output_file(path) {
                Ok(file) => out.w = Box::new(io::BufWriter::new(file)),
                Err(e) => out.fail(&format!("cannot write {}: {e}", path.display())),
            }
        }
        out
    }

    pub fn format(&self) -> Format {
        self.format
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// The sink, for tables and CSV. Check the result with [`Self::check`].
    pub fn writer(&mut self) -> &mut dyn Write {
        &mut self.w
    }

    /// Handle a write error: a closed pipe (`| head`) ends the run quietly,
    /// anything else is reported and exits 1.
    pub fn check(&mut self, result: io::Result<()>) {
        if let Err(e) = result {
            if e.kind() == io::ErrorKind::BrokenPipe {
                std::process::exit(0);
            }
            eprintln!("netscanner {} error: write failed: {e}", self.command);
            std::process::exit(1);
        }
    }

    /// Write the stable JSON envelope with `data`.
    pub fn json<T: Serialize>(&mut self, data: &T) {
        let envelope = CliOutput::new(self.command, self.elapsed_ms(), data);
        match serde_json::to_string_pretty(&envelope) {
            Ok(s) => {
                let r = writeln!(self.w, "{s}");
                self.check(r);
            }
            Err(e) => self.fail(&format!("JSON serialization failed: {e}")),
        }
    }

    /// Write one NDJSON line and flush it, so consumers see it right away.
    pub fn record<T: Serialize + ?Sized>(&mut self, record: &T) {
        let line = serde_json::to_string(record).unwrap_or_else(|e| {
            format!(r#"{{"type":"error","error":"JSON serialization failed: {e}"}}"#)
        });
        let r = writeln!(self.w, "{line}").and_then(|()| self.w.flush());
        self.check(r);
    }

    /// NDJSON: the final `done` record.
    pub fn done(&mut self, count: usize) {
        let record = Record::Done {
            command: self.command,
            schema_version: SCHEMA_VERSION,
            duration_ms: self.elapsed_ms(),
            count,
        };
        self.record(&record);
    }

    /// Write a CSV table (header + rows); cells are formula-neutralized.
    pub fn csv(&mut self, header: &[&str], rows: Vec<Vec<String>>) {
        let r = write_csv(&mut self.w, header, rows);
        self.check(r);
    }

    /// Flush buffered output (call before returning).
    pub fn finish(&mut self) {
        let r = self.w.flush();
        self.check(r);
    }

    /// Report an error in the selected format and exit 1: the JSON envelope
    /// with `error` set (`json`), an `error` record (`ndjson`), or a plain
    /// message on stderr (`table`, `csv`). Usage errors from clap exit 2.
    pub fn fail(&mut self, error: &str) -> ! {
        match self.format {
            Format::Json => {
                let envelope =
                    CliOutput::<serde_json::Value>::error(self.command, self.elapsed_ms(), error);
                let s = serde_json::to_string_pretty(&envelope).unwrap_or_default();
                let _ = writeln!(self.w, "{s}");
            }
            Format::Ndjson => {
                let record = Record::Error {
                    command: self.command,
                    schema_version: SCHEMA_VERSION,
                    error,
                };
                let _ = writeln!(
                    self.w,
                    "{}",
                    serde_json::to_string(&record).unwrap_or_default()
                );
            }
            Format::Table | Format::Csv => {
                eprintln!("netscanner {} error: {error}", self.command);
            }
        }
        let _ = self.w.flush();
        std::process::exit(1);
    }
}

/// Open `--output FILE` for writing as the invoking user (a setuid or sudo
/// run cannot clobber files the user could not write), refusing symlinks.
pub fn open_output_file(path: &Path) -> io::Result<std::fs::File> {
    let path: PathBuf = path.to_path_buf();
    crate::privs::as_invoking_user(move || {
        refuse_symlink(&path)?;
        crate::privs::write_options(false).open(&path)
    })
}

/// Error when `path` exists and is a symlink (write_options also refuses
/// via O_NOFOLLOW; this gives a clearer message and covers other platforms).
pub fn refuse_symlink(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write through a symlink",
        )),
        _ => Ok(()),
    }
}

/// Neutralize spreadsheet formula injection (same rule as the TUI export).
pub fn safe_cell(value: String) -> String {
    if value.starts_with(['=', '+', '-', '@']) {
        format!("'{value}")
    } else {
        value
    }
}

fn write_csv(w: &mut dyn Write, header: &[&str], rows: Vec<Vec<String>>) -> io::Result<()> {
    let mut csv = csv::Writer::from_writer(w);
    csv.write_record(header)?;
    for row in rows {
        csv.write_record(row.into_iter().map(safe_cell))?;
    }
    csv.flush()
}

// ---------------------------------------------------------------------------
// CSV layouts
// ---------------------------------------------------------------------------

pub const HOSTS_CSV_HEADER: &[&str] = &["ip", "mac", "hostname", "vendor"];

pub fn hosts_csv_rows(hosts: &[HostEntry]) -> Vec<Vec<String>> {
    hosts
        .iter()
        .map(|h| {
            vec![
                h.ip.clone(),
                h.mac.clone(),
                h.hostname.clone(),
                h.vendor.clone(),
            ]
        })
        .collect()
}

pub const PORTS_CSV_HEADER: &[&str] = &[
    "ip",
    "hostname",
    "port",
    "service",
    "banner",
    "http_server",
    "tls_names",
    "technique",
];

/// One row per open port; service columns are empty without `--services`.
pub fn ports_csv_rows(results: &[PortsResult]) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for r in results {
        for &port in &r.entry.ports {
            let svc = r.entry.services.iter().find(|s| s.port == port);
            let service = svc
                .and_then(|s| s.service.clone())
                .or_else(|| known_service(port).map(str::to_string))
                .unwrap_or_default();
            rows.push(vec![
                r.entry.ip.clone(),
                r.entry.hostname.clone(),
                port.to_string(),
                service,
                svc.and_then(|s| s.banner.clone()).unwrap_or_default(),
                svc.and_then(|s| s.http_server.clone()).unwrap_or_default(),
                svc.map(|s| s.tls_names.join(";")).unwrap_or_default(),
                r.technique.to_string(),
            ]);
        }
    }
    rows
}

pub const WIFI_CSV_HEADER: &[&str] = &["ssid", "channel", "signal", "mac"];

pub fn wifi_csv_rows(networks: &[WifiEntry]) -> Vec<Vec<String>> {
    networks
        .iter()
        .map(|w| {
            vec![
                w.ssid.clone(),
                w.channel.to_string(),
                w.signal.to_string(),
                w.mac.clone(),
            ]
        })
        .collect()
}

pub const INTERFACES_CSV_HEADER: &[&str] = &[
    "name",
    "mac",
    "ipv4",
    "ipv6",
    "is_up",
    "is_active",
    "is_default",
];

pub fn interfaces_csv_rows(interfaces: &[InterfaceEntry]) -> Vec<Vec<String>> {
    interfaces
        .iter()
        .map(|i| {
            vec![
                i.name.clone(),
                i.mac.clone().unwrap_or_default(),
                i.ipv4.clone().unwrap_or_default(),
                i.ipv6.clone().unwrap_or_default(),
                i.is_up.to_string(),
                i.is_active.to_string(),
                i.is_default.to_string(),
            ]
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Human-readable tables (plain text, no ANSI colors, so output pipes cleanly)
// ---------------------------------------------------------------------------

/// Widths for the human-readable tables.
const W_IP: usize = 16;
const W_MAC: usize = 19;
const W_HOSTNAME: usize = 32;
const W_SSID: usize = 24;
const W_CHANNEL: usize = 6;
const W_NAME: usize = 20;
const W_IPV4: usize = 20;
/// Worst-case IPv6 with prefix: 39-char address + "/128".
const W_IPV6: usize = 43;
const W_PORTS: usize = 8;
const W_SERVICE: usize = 16;

/// Human-readable table for host discovery results.
pub fn print_hosts_table(w: &mut dyn Write, hosts: &[HostEntry]) -> io::Result<()> {
    if hosts.is_empty() {
        return writeln!(w, "No live hosts found.");
    }
    writeln!(
        w,
        "{:<W_IP$} {:<W_MAC$} {:<W_HOSTNAME$} VENDOR",
        "IP", "MAC", "HOSTNAME"
    )?;
    for h in hosts {
        writeln!(
            w,
            "{:<W_IP$} {:<W_MAC$} {:<W_HOSTNAME$} {}",
            h.ip, h.mac, h.hostname, h.vendor
        )?;
    }
    writeln!(w, "\n{} host(s) found.", hosts.len())
}

/// Human-readable table for WiFi scan results.
pub fn print_wifi_table(w: &mut dyn Write, networks: &[WifiEntry]) -> io::Result<()> {
    if networks.is_empty() {
        return writeln!(w, "No WiFi networks found.");
    }
    writeln!(
        w,
        "{:<W_SSID$} {:<W_CHANNEL$} {:<W_MAC$} SIGNAL (dBm)",
        "SSID", "CH", "MAC"
    )?;
    for n in networks {
        writeln!(
            w,
            "{:<W_SSID$} {:<W_CHANNEL$} {:<W_MAC$} {}",
            n.ssid, n.channel, n.mac, n.signal
        )?;
    }
    writeln!(w, "\n{} network(s) found.", networks.len())
}

/// Human-readable output for one port scan result.
pub fn print_ports_table(w: &mut dyn Write, result: &PortsResult) -> io::Result<()> {
    let entry = &result.entry;
    if entry.hostname.is_empty() {
        writeln!(w, "Host: {} ({} scan)", entry.ip, result.technique)?;
    } else {
        writeln!(
            w,
            "Host: {} ({}) ({} scan)",
            entry.ip, entry.hostname, result.technique
        )?;
    }
    if entry.ports.is_empty() {
        return writeln!(w, "No open TCP ports found.");
    }
    let with_services = !entry.services.is_empty();
    if with_services {
        writeln!(w, "{:<W_PORTS$} {:<W_SERVICE$} DETAILS", "PORT", "SERVICE")?;
    } else {
        writeln!(w, "{:<W_PORTS$} SERVICE", "PORT")?;
    }
    for &port in &entry.ports {
        let svc = entry.services.iter().find(|s| s.port == port);
        let name = svc
            .and_then(|s| s.service.clone())
            .or_else(|| known_service(port).map(str::to_string))
            .unwrap_or_default();
        if with_services {
            let details = svc.map(PortService::summary).unwrap_or_default();
            writeln!(w, "{port:<W_PORTS$} {name:<W_SERVICE$} {details}")?;
        } else {
            writeln!(w, "{port:<W_PORTS$} {name}")?;
        }
    }
    writeln!(w, "\n{} open port(s).", entry.ports.len())
}

/// Human-readable table for interface listing.
pub fn print_interfaces_table(w: &mut dyn Write, interfaces: &[InterfaceEntry]) -> io::Result<()> {
    writeln!(
        w,
        "{:<W_NAME$} {:<W_IPV4$} {:<W_IPV6$} {:<W_MAC$} STATE",
        "NAME", "IPV4", "IPV6", "MAC"
    )?;
    for i in interfaces {
        let state = if i.is_default {
            "default"
        } else if i.is_active {
            "active"
        } else if i.is_up {
            "up"
        } else {
            "down"
        };
        writeln!(
            w,
            "{:<W_NAME$} {:<W_IPV4$} {:<W_IPV6$} {:<W_MAC$} {}",
            i.name,
            i.ipv4.as_deref().unwrap_or(""),
            i.ipv6.as_deref().unwrap_or(""),
            i.mac.as_deref().unwrap_or(""),
            state
        )?;
    }
    Ok(())
}

/// Best-effort well-known service names for the ports table.
fn known_service(port: u16) -> Option<&'static str> {
    let name = match port {
        20 => "ftp-data",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "domain",
        80 => "http",
        110 => "pop3",
        123 => "ntp",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        443 => "https",
        445 => "microsoft-ds",
        465 => "smtps",
        587 => "submission",
        631 => "ipp",
        993 => "imaps",
        995 => "pop3s",
        1433 => "ms-sql",
        1521 => "oracle",
        2049 => "nfs",
        3306 => "mysql",
        3389 => "ms-wbt",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        8080 => "http-proxy",
        8443 => "https-alt",
        9200 => "elasticsearch",
        27017 => "mongod",
        _ => return None,
    };
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(ip: &str, hostname: &str) -> HostEntry {
        HostEntry {
            ip: ip.into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            hostname: hostname.into(),
            vendor: String::new(),
        }
    }

    #[test]
    fn records_are_tagged() {
        let h = host("10.0.0.1", "box");
        let v = serde_json::to_value(Record::Host(&h)).unwrap();
        assert_eq!(v["type"], "host");
        assert_eq!(v["ip"], "10.0.0.1");
        assert_eq!(v["hostname"], "box");

        let v = serde_json::to_value(Record::Port {
            ip: "10.0.0.1",
            port: 22,
        })
        .unwrap();
        assert_eq!(
            v,
            serde_json::json!({"type":"port","ip":"10.0.0.1","port":22})
        );

        let svc = PortService {
            port: 22,
            service: Some("ssh".into()),
            banner: Some("SSH-2.0-x".into()),
            ..Default::default()
        };
        let v = serde_json::to_value(Record::Service {
            ip: "10.0.0.1",
            service: &svc,
        })
        .unwrap();
        assert_eq!(v["type"], "service");
        assert_eq!(v["port"], 22);
        assert_eq!(v["banner"], "SSH-2.0-x");

        let result = PortsResult {
            entry: PortEntry {
                ip: "10.0.0.1".into(),
                hostname: String::new(),
                ports: vec![22],
                services: vec![],
            },
            technique: "syn",
        };
        let v = serde_json::to_value(Record::Ports(&result)).unwrap();
        assert_eq!(v["type"], "ports");
        assert_eq!(v["technique"], "syn");
        assert!(v.get("services").is_none());

        let v = serde_json::to_value(Record::Done {
            command: "scan",
            schema_version: 1,
            duration_ms: 5,
            count: 2,
        })
        .unwrap();
        assert_eq!(v["type"], "done");
        assert_eq!(v["count"], 2);
    }

    #[test]
    fn csv_is_escaped_and_neutralized() {
        let hosts = vec![
            host("10.0.0.1", "=cmd|' /C calc'!A0"),
            host("10.0.0.2", "a,b \"q\""),
        ];
        let mut buf = Vec::new();
        write_csv(&mut buf, HOSTS_CSV_HEADER, hosts_csv_rows(&hosts)).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "ip,mac,hostname,vendor");
        assert_eq!(lines[1], "10.0.0.1,aa:bb:cc:dd:ee:ff,'=cmd|' /C calc'!A0,");
        assert_eq!(lines[2], "10.0.0.2,aa:bb:cc:dd:ee:ff,\"a,b \"\"q\"\"\",");
    }

    #[test]
    fn ports_csv_one_row_per_open_port() {
        let result = PortsResult {
            entry: PortEntry {
                ip: "10.0.0.1".into(),
                hostname: "h".into(),
                ports: vec![22, 8080],
                services: vec![PortService {
                    port: 8080,
                    service: Some("http-alt".into()),
                    http_server: Some("e2e".into()),
                    tls_names: vec!["a".into(), "b".into()],
                    ..Default::default()
                }],
            },
            technique: "connect",
        };
        let rows = ports_csv_rows(&[result]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][2], "22");
        assert_eq!(rows[0][3], "ssh");
        assert_eq!(rows[1][3], "http-alt");
        assert_eq!(rows[1][5], "e2e");
        assert_eq!(rows[1][6], "a;b");
        assert_eq!(rows[1][7], "connect");
    }

    #[test]
    fn safe_cell_prefixes_formula_starters() {
        for s in ["=1", "+1", "-1", "@x"] {
            assert_eq!(safe_cell(s.into()), format!("'{s}"));
        }
        assert_eq!(safe_cell("10.0.0.1".into()), "10.0.0.1");
    }

    #[cfg(unix)]
    #[test]
    fn output_file_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("netscanner-out-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        let link = dir.join("link");
        std::fs::write(&target, "keep").unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = open_output_file(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");

        // a regular file is created / truncated
        let file = dir.join("out.json");
        std::fs::write(&file, "old contents").unwrap();
        let mut f = open_output_file(&file).unwrap();
        f.write_all(b"new").unwrap();
        drop(f);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "new");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
