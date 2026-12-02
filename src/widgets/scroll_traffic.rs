use crate::components::sniff::IPTraffic;
use crate::utils::{bytes_convert, count_traffic_total};
use ratatui::{prelude::*, widgets::*};

/// Number of lines each host occupies: title, gauges, spacer.
pub(crate) const ITEM_HEIGHT: usize = 3;

/// Scrollable per-host traffic list. Only the visible lines are rendered;
/// the state is the vertical scroll offset in lines (clamped on render).
#[derive(Debug)]
pub struct TrafficScroll<'a> {
    pub traffic_ips: &'a [IPTraffic],
}

impl TrafficScroll<'_> {
    fn safe_ratio(value: f64, total: f64) -> f64 {
        if total <= 0.0 {
            return 0.0;
        }
        (value / total).clamp(0.0, 1.0)
    }

    fn render_title(item: &IPTraffic, area: Rect, buf: &mut Buffer) {
        Line::from(vec![
            Span::styled(item.ip.to_string(), Style::default().fg(Color::Blue)),
            Span::styled(
                format!(" ({})", item.hostname),
                Style::default().fg(Color::Magenta),
            ),
        ])
        .render(area, buf);
    }

    /// Data row: D label + D bar | U label + U bar
    fn render_gauges(item: &IPTraffic, total: (f64, f64), area: Rect, buf: &mut Buffer) {
        let row_width = area.width.saturating_sub(2);
        // Split into two halves: left for download, right for upload
        let half_width = (row_width / 2).saturating_sub(1);

        let gauge = |value: f64, total: f64, label: String, color: Color| {
            LineGauge::default()
                .ratio(Self::safe_ratio(value, total))
                .label(Span::styled(label, Style::default().fg(color)))
                .filled_style(Style::default().fg(color))
                .unfilled_style(Style::default().fg(Color::Rgb(60, 60, 60)))
        };

        let d_rect = Rect {
            x: area.x.saturating_add(1),
            width: half_width,
            ..area
        }
        .intersection(area);
        gauge(
            item.download,
            total.0,
            format!("D: {}", bytes_convert(item.download)),
            Color::Green,
        )
        .render(d_rect, buf);

        let u_rect = Rect {
            x: area.x.saturating_add(1).saturating_add(half_width),
            width: half_width,
            ..area
        }
        .intersection(area);
        gauge(
            item.upload,
            total.1,
            format!("U: {}", bytes_convert(item.upload)),
            Color::Red,
        )
        .render(u_rect, buf);
    }
}

impl StatefulWidget for TrafficScroll<'_> {
    type State = usize;

    fn render(self, area: Rect, buf: &mut Buffer, offset: &mut Self::State) {
        let area = area.intersection(buf.area);
        if area.is_empty() {
            return;
        }
        let height = area.height as usize;
        let content_height = self.traffic_ips.len().saturating_mul(ITEM_HEIGHT);
        let max_offset = content_height.saturating_sub(height);
        *offset = (*offset).min(max_offset);

        // -- leave room for the scrollbar column (as the former ScrollView did)
        let content_width = area.width.saturating_sub(2);
        let total = count_traffic_total(self.traffic_ips);

        for (row, y) in (area.top()..area.bottom()).enumerate() {
            let line = *offset + row;
            let Some(item) = self.traffic_ips.get(line / ITEM_HEIGHT) else {
                break;
            };
            let line_rect = Rect::new(area.x, y, content_width, 1);
            match line % ITEM_HEIGHT {
                0 => Self::render_title(item, line_rect, buf),
                1 => Self::render_gauges(item, total, line_rect, buf),
                _ => {} // -- spacer row
            }
        }

        if max_offset > 0 {
            let mut scrollbar_state = ScrollbarState::new(max_offset).position(*offset);
            Scrollbar::default()
                .orientation(ScrollbarOrientation::VerticalRight)
                .render(area, buf, &mut scrollbar_state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn renders_visible_lines_and_clamps_offset() {
        let traffic: Vec<IPTraffic> = (0..10u8)
            .map(|i| IPTraffic {
                ip: IpAddr::from([10, 0, 0, i]),
                download: f64::from(i),
                upload: 1.0,
                hostname: String::from("unknown"),
            })
            .collect();
        let mut offset = usize::MAX;
        for (w, h) in [(40, 7), (1, 1), (0, 0), (3, 40)] {
            let area = Rect::new(0, 0, w, h);
            let mut buf = Buffer::empty(area);
            TrafficScroll {
                traffic_ips: &traffic,
            }
            .render(area, &mut buf, &mut offset);
            assert!(offset <= 30usize.saturating_sub(h as usize));
        }
    }
}
