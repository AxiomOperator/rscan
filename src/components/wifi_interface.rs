use color_eyre::eyre::Result;
use pnet::datalink;
use ratatui::{prelude::*, widgets::*};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::sync::mpsc::UnboundedSender;

use super::Component;
use crate::{
    action::Action,
    layout::{get_horizontal_layout, get_vertical_layout},
    tui::Frame,
};

/// Fixed locations `iw` is looked up at. The binary may run setuid root,
/// so `iw` is never resolved through the caller's `PATH`.
const IW_PATHS: [&str; 4] = ["/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw", "/bin/iw"];
/// Sanitized `PATH` for the `iw` child process.
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Clone, Debug, PartialEq)]
pub struct WifiConn {
    ssid: String,
    channel: String,
}

/// First existing `iw` binary from [`IW_PATHS`].
fn iw_path() -> Option<&'static str> {
    IW_PATHS.into_iter().find(|path| Path::new(path).is_file())
}

/// Run `iw dev <interface> info` (blocking) and return its stdout when
/// the command succeeded — it fails for non-wireless interfaces.
fn iw_dev_info(intf_name: &str) -> Option<String> {
    let output = Command::new(iw_path()?)
        .arg("dev")
        .arg(intf_name)
        .arg("info")
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_iw_command(output: &str) -> WifiConn {
    let mut hash = HashMap::new();
    for l in output.lines() {
        let split = l.trim().split(" ").collect::<Vec<&str>>();
        if split.len() > 1 {
            hash.insert(split[0], split[1].trim());
        }
    }
    WifiConn {
        ssid: hash.get("ssid").unwrap_or(&"").to_string(),
        channel: hash.get("channel").unwrap_or(&"").to_string(),
    }
}

/// Blocking: query every interface with `iw`; the last wireless one
/// found wins.
fn query_connected_wifi() -> Option<WifiConn> {
    datalink::interfaces()
        .iter()
        .rev()
        .find_map(|i| iw_dev_info(&i.name))
        .map(|output| parse_iw_command(&output))
}

pub struct WifiInterface {
    action_tx: Option<UnboundedSender<Action>>,
    last_update: Instant,
    wifi_info: Option<WifiConn>,
    /// Set while a background `iw` query runs, so polls never overlap.
    query_in_flight: Arc<AtomicBool>,
}

impl Default for WifiInterface {
    fn default() -> Self {
        Self::new()
    }
}

impl WifiInterface {
    pub fn new() -> Self {
        Self {
            action_tx: None,
            last_update: Instant::now(),
            wifi_info: None,
            query_in_flight: Arc::new(AtomicBool::new(false)),
        }
    }

    fn app_tick(&mut self) -> Result<()> {
        let now = Instant::now();
        let elapsed = (now - self.last_update).as_secs_f64();

        if self.wifi_info.is_none() || elapsed > 5.0 {
            self.last_update = now;
            self.get_connected_wifi_info();
        }
        Ok(())
    }

    /// Spawn the (blocking) `iw` query off the render loop; the result
    /// comes back as `Action::WifiInterfaceInfo`.
    fn get_connected_wifi_info(&mut self) {
        let Some(tx) = self.action_tx.clone() else {
            return;
        };
        if self.query_in_flight.swap(true, Ordering::AcqRel) {
            return;
        }
        let in_flight = self.query_in_flight.clone();
        tokio::task::spawn_blocking(move || {
            let info = query_connected_wifi();
            in_flight.store(false, Ordering::Release);
            let _ = tx.send(Action::WifiInterfaceInfo(info));
        });
    }

    fn make_list(&mut self) -> List<'_> {
        if let Some(wifi_info) = &self.wifi_info {
            let ssid = &wifi_info.ssid;
            let ssid_label = "SSID:";
            let channel = &wifi_info.channel;
            let channel_label = "Channel:";

            let items = vec![ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("{ssid_label:<12}"),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(format!("{ssid:<12}"), Style::default().fg(Color::Green)),
                ]),
                Line::from(vec![
                    Span::styled(
                        format!("{channel_label:<12}"),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(format!("{channel:<12}"), Style::default().fg(Color::Green)),
                ]),
            ])];

            List::new(items).block(
                Block::default()
                    .borders(Borders::TOP)
                    .title("|WiFi Interface|")
                    .border_style(Style::default().fg(Color::Rgb(100, 100, 100)))
                    .title_style(Style::default().fg(Color::Yellow))
                    .padding(Padding::new(2, 0, 0, 0))
                    .title_alignment(Alignment::Right),
            )
        } else {
            let items: Vec<ListItem> = Vec::new();
            List::new(items)
        }
    }
}

impl Component for WifiInterface {
    fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
        self.action_tx = Some(tx);
        Ok(())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn update(&mut self, action: Action) -> Result<Option<Action>> {
        if let Action::Tick = action {
            self.app_tick()?
        }
        // -- result of the background `iw` query (a failed query keeps the
        // last known info)
        if let Action::WifiInterfaceInfo(Some(info)) = action {
            self.wifi_info = Some(info);
        }
        Ok(None)
    }

    fn draw(&mut self, f: &mut Frame<'_>, area: Rect) -> Result<()> {
        let v_layout = get_vertical_layout(area);
        let h_layout = get_horizontal_layout(area);

        let rect = Rect::new(
            h_layout.right.x + 1,
            (v_layout.top.y + v_layout.top.height).saturating_sub(3),
            h_layout.right.width.saturating_sub(2),
            4,
        );

        let block = self.make_list();
        f.render_widget(block, rect);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_iw_command_reads_ssid_and_channel() {
        let output =
            "Interface wlan0\n\tifindex 3\n\tssid MyNet\n\tchannel 36 (5180 MHz), width: 80 MHz\n";
        assert_eq!(
            parse_iw_command(output),
            WifiConn {
                ssid: "MyNet".to_string(),
                channel: "36".to_string(),
            }
        );
    }
}
