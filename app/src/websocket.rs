//! Recorded WebSocket messages (`ws.messages`, `ws.message`) as WebSockets history and the
//! WebSocket Repeater show them.

use serde::Deserialize;

use super::{events, grid::GridRow, message::Part, versions::EditedBy};

/// The columns of [`grid_row`].
pub(super) const COLS: [(&str, f32); 7] = [
    ("#", 56.),
    ("Direction", 110.),
    ("Type", 120.),
    ("Edited", 150.),
    ("Length", 80.),
    ("Time", 80.),
    ("Message", 600.),
];
/// The Time column of [`COLS`].
const TIME_COL: usize = 5;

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
    /// A server-sent event's `event:`, `id:` and `retry:` fields (`type` "event").
    pub event: String,
    pub event_id: String,
    pub retry: Option<i64>,
    /// Intercept, a rule or a hook changed the message.
    pub edited: bool,
    /// The receiver never got the message.
    pub dropped: bool,
    /// `<sensitive>` stands for what a sensitive rule made of it.
    pub masked: bool,
    pub edited_by: Vec<EditedBy>,
}

impl WsMsg {
    /// The side of the exchange the message belongs to: the client's messages are requests.
    pub(super) fn part(&self) -> Part {
        if self.dir == "c2s" {
            Part::Req
        } else {
            Part::Resp
        }
    }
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
    /// Recorded frames excluding `meta` recording-limit notes.
    pub messages: i64,
    pub next: Option<i64>,
    /// Rows the page read (filters may keep fewer).
    pub scanned: i64,
    /// Messages whose Rhai filter errored or timed out.
    pub errors: u32,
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
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    if chars.next().is_some() || m.clipped {
        out.push('…');
    }
    out
}

/// The Type cell: the message type (a server-sent event's name, id and retry), marked when
/// kaged stored it cut.
fn type_label(m: &WsMsg) -> String {
    let mut label = m.kind.clone();
    if m.kind == "event" {
        if !m.event.is_empty() {
            label = format!("event: {}", m.event);
        }
        if !m.event_id.is_empty() {
            label.push_str(&format!(" · id {}", m.event_id));
        }
        if let Some(retry) = m.retry.filter(|&r| r > 0) {
            label.push_str(&format!(" · retry {retry}"));
        }
    }
    if m.truncated {
        label.push_str(" · truncated");
    }
    label
}

/// The Edited cell, including whether a sensitive rule masked the stored payload.
pub(super) fn edited_label(m: &WsMsg) -> &'static str {
    match (m.edited, m.dropped, m.masked) {
        (true, true, true) => "✎ Edited ✕ Dropped · Masked",
        (true, true, false) => "✎ Edited ✕ Dropped",
        (true, false, true) => "✎ Edited · Masked",
        (true, false, false) => "✎ Edited",
        (false, true, true) => "✕ Dropped · Masked",
        (false, true, false) => "✕ Dropped",
        (false, false, true) => "Masked",
        (false, false, false) => "",
    }
}

/// The cells of [`COLS`].
pub(super) fn grid_row(key: usize, m: &WsMsg) -> GridRow {
    GridRow::new(
        key,
        [
            m.seq.to_string(),
            direction_label(&m.dir).to_owned(),
            type_label(m),
            edited_label(m).to_owned(),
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
    fn event_rows_show_their_fields() {
        let m: WsMsg = serde_json::from_str(
            r#"{"seq":1,"dir":"s2c","type":"event","data":"hi","event":"tick","event_id":"7","retry":3000}"#,
        )
        .expect("an SSE row");
        assert_eq!(type_label(&m), "event: tick · id 7 · retry 3000");
        let plain = WsMsg {
            kind: "text".into(),
            truncated: true,
            ..WsMsg::default()
        };
        assert_eq!(type_label(&plain), "text · truncated");
    }

    #[test]
    fn previews_are_one_line_and_marked_when_cut() {
        let text = |data: &str, clipped| WsMsg {
            data: data.into(),
            size: data.len() as i64,
            clipped,
            ..WsMsg::default()
        };
        assert_eq!(preview(&text("a\nb\rc\td", false)), "a b c d");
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
    }

    #[test]
    fn directions() {
        assert_eq!(direction_label("c2s"), "→ To server");
        assert_eq!(direction_label("s2c"), "← To client");
        assert_eq!(direction_label("meta"), "—");
    }

    #[test]
    fn ws_page_meta_deserializes_filter_errors() {
        let page: WsPage = serde_json::from_str(
            r#"{"items":[],"meta":{"total":2500,"next":1000,"scanned":1000,"errors":7}}"#,
        )
        .expect("ws page");
        assert_eq!(page.meta.total, 2500);
        assert_eq!(page.meta.next, Some(1000));
        assert_eq!(page.meta.scanned, 1000);
        assert_eq!(page.meta.errors, 7);

        let no_errors: WsPage =
            serde_json::from_str(r#"{"items":[],"meta":{"total":10,"scanned":10}}"#)
                .expect("ws page without errors field");
        assert_eq!(no_errors.meta.errors, 0);
        assert_eq!(no_errors.meta.messages, 0);

        let with_messages: WsPage =
            serde_json::from_str(r#"{"items":[],"meta":{"total":12,"messages":10,"scanned":12}}"#)
                .expect("ws page with messages field");
        assert_eq!(with_messages.meta.total, 12);
        assert_eq!(with_messages.meta.messages, 10);
    }

    #[test]
    fn edited_label_surfaces_masked_frames() {
        let msg = |edited, dropped, masked| WsMsg {
            edited,
            dropped,
            masked,
            ..WsMsg::default()
        };
        assert_eq!(edited_label(&msg(false, false, false)), "");
        assert_eq!(edited_label(&msg(true, false, false)), "✎ Edited");
        assert_eq!(edited_label(&msg(false, true, false)), "✕ Dropped");
        assert_eq!(edited_label(&msg(true, true, false)), "✎ Edited ✕ Dropped");
        assert_eq!(edited_label(&msg(false, false, true)), "Masked");
        assert_eq!(edited_label(&msg(true, false, true)), "✎ Edited · Masked");
        assert_eq!(edited_label(&msg(false, true, true)), "✕ Dropped · Masked");
        assert_eq!(
            edited_label(&msg(true, true, true)),
            "✎ Edited ✕ Dropped · Masked"
        );
    }
}
