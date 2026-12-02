use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local};
use color_eyre::eyre::Result;
use csv::Writer;
use ratatui::prelude::*;
use tokio::sync::mpsc::UnboundedSender;

use super::{Component, Frame, ports::ScannedIpPorts};
use crate::{action::Action, enums::PacketsInfoTypesEnum};

/// Outcome of the last export, shown in the footer.
enum ExportStatus {
    Idle,
    Done(PathBuf),
    Failed(String),
}

pub struct Export {
    action_tx: Option<UnboundedSender<Action>>,
    status: ExportStatus,
}

impl Default for Export {
    fn default() -> Self {
        Self::new()
    }
}

/// Home directory of the user who started netscanner: the real user of a
/// setuid run or the `sudo` caller (from the password database), otherwise
/// `$HOME` (`%USERPROFILE%` on Windows).
fn user_home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(identity) = crate::privs::invoking_user() {
        return home_of_uid(identity.uid);
    }
    #[cfg(windows)]
    let var = "USERPROFILE";
    #[cfg(not(windows))]
    let var = "HOME";
    std::env::var_os(var).map(PathBuf::from)
}

#[cfg(unix)]
fn home_of_uid(uid: u32) -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes into `passwd`/`buf`, which outlive the call;
    // `pw_dir` points into `buf` and is copied out before `buf` is dropped.
    let rc =
        unsafe { libc::getpwuid_r(uid, &mut passwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() || passwd.pw_dir.is_null() {
        return None;
    }
    let dir = unsafe { CStr::from_ptr(passwd.pw_dir) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes())))
}

/// Create `<dir>/<stem>.<timestamp>.csv` without ever replacing an existing
/// file or following a symlink; a numeric suffix keeps two exports in the
/// same second apart.
fn create_unique(dir: &Path, stem: &str, timestamp: &str) -> io::Result<(PathBuf, File)> {
    for attempt in 0..100 {
        let name = match attempt {
            0 => format!("{stem}.{timestamp}.csv"),
            n => format!("{stem}.{timestamp}-{n}.csv"),
        };
        let path = dir.join(name);
        match crate::privs::write_options(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("too many exports named {stem}.{timestamp}*"),
    ))
}

/// Neutralize spreadsheet formula injection: hostnames, vendors and packet
/// logs come from the network, and a cell starting with `=`, `+`, `-` or `@`
/// would be evaluated by spreadsheet apps.
fn safe_cell(value: String) -> String {
    if value.starts_with(['=', '+', '-', '@']) {
        format!("'{value}")
    } else {
        value
    }
}

fn write_csv(file: File, header: &[&str], rows: Vec<Vec<String>>) -> io::Result<()> {
    let mut w = Writer::from_writer(file);
    w.write_record(header)?;
    for row in rows {
        w.write_record(row.into_iter().map(safe_cell))?;
    }
    w.flush()
}

/// One export file: name stem, header and rows.
type CsvFile = (&'static str, &'static [&'static str], Vec<Vec<String>>);

fn packet_rows(data: Vec<(DateTime<Local>, PacketsInfoTypesEnum)>) -> Vec<Vec<String>> {
    data.into_iter()
        .map(|(t, p)| {
            let log_str = match p {
                PacketsInfoTypesEnum::Icmp(log) => log.raw_str,
                PacketsInfoTypesEnum::Arp(log) => log.raw_str,
                PacketsInfoTypesEnum::Icmp6(log) => log.raw_str,
                PacketsInfoTypesEnum::Udp(log) => log.raw_str,
                PacketsInfoTypesEnum::Tcp(log) => log.raw_str,
            };
            vec![t.to_string(), log_str]
        })
        .collect()
}

impl Export {
    pub fn new() -> Self {
        Self {
            action_tx: None,
            status: ExportStatus::Idle,
        }
    }

    /// Write every export file into `~/.netscanner` as the invoking user
    /// (never as root on behalf of a setuid caller). Returns the directory.
    fn export(&self, data: crate::enums::ExportData) -> io::Result<PathBuf> {
        let home = user_home_dir().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "cannot determine the home directory",
            )
        })?;
        let dir = home.join(".netscanner");
        let timestamp = Local::now().format("%Y%m%d-%H%M%S").to_string();

        let mut files: Vec<CsvFile> = vec![
            (
                "scanned_ips",
                &["ip", "mac", "hostname", "vendor"],
                data.scanned_ips
                    .into_iter()
                    .map(|s| vec![s.ip, s.mac, s.hostname, s.vendor])
                    .collect(),
            ),
            (
                "scanned_ports",
                &["ip", "ports"],
                data.scanned_ports
                    .into_iter()
                    .map(|s: ScannedIpPorts| {
                        let ports = s
                            .ports
                            .iter()
                            .map(|n| n.to_string())
                            .collect::<Vec<String>>()
                            .join(":");
                        vec![s.ip, ports]
                    })
                    .collect(),
            ),
        ];
        for (name, packets) in [
            ("arp_packets", data.arp_packets),
            ("tcp_packets", data.tcp_packets),
            ("udp_packets", data.udp_packets),
            ("icmp_packets", data.icmp_packets),
            ("icmp6_packets", data.icmp6_packets),
        ] {
            files.push((name, &["time", "log"], packet_rows(packets)));
        }

        crate::privs::as_invoking_user(move || {
            std::fs::create_dir_all(&dir)?;
            for (stem, header, rows) in files {
                let (path, file) = create_unique(&dir, stem, &timestamp)?;
                write_csv(file, header, rows)
                    .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
            }
            Ok(dir)
        })
    }
}

impl Component for Export {
    fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
        self.action_tx = Some(tx);
        Ok(())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn update(&mut self, action: Action) -> Result<Option<Action>> {
        if let Action::ExportData(data) = action {
            self.status = match self.export(data) {
                Ok(dir) => ExportStatus::Done(dir),
                Err(e) => {
                    log::error!("export failed: {e}");
                    ExportStatus::Failed(e.to_string())
                }
            };
        }
        Ok(None)
    }

    fn draw(&mut self, f: &mut Frame<'_>, area: Rect) -> Result<()> {
        let (label, detail, color) = match &self.status {
            ExportStatus::Idle => return Ok(()),
            ExportStatus::Done(dir) => ("exported: ", format!("{}/*", dir.display()), Color::Green),
            ExportStatus::Failed(e) => ("export failed: ", e.clone(), Color::Red),
        };
        if area.height == 0 || area.width <= 15 {
            return Ok(());
        }
        let l_area = Rect {
            x: area.x + 15,
            y: area.y + area.height - 1,
            width: area.width - 15,
            height: 1,
        };
        let line = Line::from(vec![
            Span::styled("|", Style::default().fg(Color::Yellow)),
            Span::styled(label, Style::default().fg(Color::Yellow)),
            Span::styled(detail, Style::default().fg(color)),
            Span::styled("|", Style::default().fg(Color::Yellow)),
        ]);
        f.render_widget(line, l_area);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula_cells_are_neutralized() {
        assert_eq!(safe_cell("=HYPERLINK(\"x\")".into()), "'=HYPERLINK(\"x\")");
        assert_eq!(safe_cell("@cmd".into()), "'@cmd");
        assert_eq!(safe_cell("printer.local".into()), "printer.local");
    }

    #[test]
    fn unique_names_never_overwrite() {
        let dir = std::env::temp_dir().join(format!("netscanner-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (first, _) = create_unique(&dir, "scanned_ips", "ts").unwrap();
        let (second, _) = create_unique(&dir, "scanned_ips", "ts").unwrap();
        assert_ne!(first, second);
        assert!(second.to_string_lossy().ends_with("scanned_ips.ts-1.csv"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
