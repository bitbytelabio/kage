//! Recorded WebSocket messages (`ws.messages`, `ws.message`) as WebSockets history and the
//! WebSocket Repeater show them.

use serde::Deserialize;

use super::{events, grid::GridRow};

/// The Time column of [`grid_row`].
const TIME_COL: usize = 4;

/// A `ws.messages` row (or a `ws.message` reply).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct WsMsg {
    pub seq: i64,
    pub ts: i64,
    /// `c2s`, `s2c` or `meta`.
    pub dir: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub size: i64,
    /// Text, or base64 when `base64`.
    pub data: String,
    pub base64: bool,
    /// `data` is shorter than the message: `ws.message` reads it whole.
    pub clipped: bool,
    /// Stored cut at 1 MiB.
    pub truncated: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct WsPage {
    pub items: Vec<WsMsg>,
    pub meta: WsPageMeta,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct WsPageMeta {
    pub total: i64,
    pub next: Option<i64>,
    /// Rows the page read (filters may keep fewer).
    pub scanned: i64,
}

/// What "Send to Repeater" hands over: the socket and, from a message row, that message.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct WsHandoff {
    /// The handshake's exchange id.
    pub id: String,
    pub url: String,
    pub seq: Option<i64>,
}

pub(super) fn direction_label(dir: &str) -> &'static str {
    match dir {
        "c2s" => "→ To server",
        "s2c" => "← To client",
        _ => "—",
    }
}

/// A message on one line, at most 200 characters.
pub(super) fn preview(m: &WsMsg) -> String {
    if m.base64 {
        return format!("[binary {} bytes]", m.size);
    }
    let mut chars = m.data.chars();
    let mut out: String = chars
        .by_ref()
        .take(200)
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    if chars.next().is_some() || m.clipped {
        out.push('…');
    }
    out
}

/// A message's full text for a viewer: base64 behind a header for binary messages.
pub(super) fn body_text(m: &WsMsg) -> String {
    if m.base64 {
        format!("[binary {} bytes, base64]\n{}", m.size, m.data)
    } else {
        m.data.clone()
    }
}

/// The Type cell: the message type, marked when kaged stored it cut.
fn type_label(m: &WsMsg) -> String {
    if m.truncated {
        format!("{} · truncated", m.kind)
    } else {
        m.kind.clone()
    }
}

/// `#`, Direction, Type, Length, Time, Message.
pub(super) fn grid_row(key: usize, m: &WsMsg) -> GridRow {
    GridRow::new(
        key,
        [
            m.seq.to_string(),
            direction_label(&m.dir).to_owned(),
            type_label(m),
            m.size.to_string(),
            events::local_time(m.ts, "%H:%M:%S"),
            preview(m),
        ],
    )
    .sort_key(TIME_COL, m.ts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previews_are_one_line_and_marked_when_cut() {
        let text = |data: &str, clipped| WsMsg {
            data: data.into(),
            size: data.len() as i64,
            clipped,
            ..WsMsg::default()
        };
        assert_eq!(preview(&text("a\nb\rc", false)), "a b c");
        assert_eq!(preview(&text("hi", true)), "hi…");
        let long = "é".repeat(250);
        let p = preview(&text(&long, false));
        assert_eq!(p.chars().count(), 201);
        assert!(p.ends_with('…'));
        let bin = WsMsg {
            base64: true,
            size: 10,
            data: "AAAA".into(),
            ..WsMsg::default()
        };
        assert_eq!(preview(&bin), "[binary 10 bytes]");
        assert_eq!(body_text(&bin), "[binary 10 bytes, base64]\nAAAA");
    }

    #[test]
    fn directions() {
        assert_eq!(direction_label("c2s"), "→ To server");
        assert_eq!(direction_label("s2c"), "← To client");
        assert_eq!(direction_label("meta"), "—");
    }
}
