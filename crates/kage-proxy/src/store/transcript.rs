//! The messages of a WebSocket or an event stream as one text per direction, which stands for a
//! body where one is read: evidence snapshots and scans.
//!
//! A transcript is a sequence of frames, oldest first:
//!
//! ```text
//! #<seq> bytes=<N>[ <attribute>]...
//! <N bytes of payload>
//! ```
//!
//! Payloads stand as they were sent, so a payload may hold a line that looks like a header. The
//! mark before `<seq>` therefore grows (`##`, `###`, ...) until no line of any payload starts with
//! it and a digit: a line that does is a header, whether or not the reader follows the lengths.
//! What is missing is told in `[...]` lines before the first frame.
//!
//! Attributes: `binary`; `event` and `id` (quoted) of an event; `edited` (the proxy changed
//! it: this is what the server got or sent); `dropped` (the proxy never passed it on); `injected`
//! (written to the client by the proxy, not by the server: its payload is left out); `masked`
//! ([`MASK`](crate::MASK) stands in it for a value that was sent and is not stored); `escaped`
//! (not plain text: `\x{HH}` stands for a byte that is none and `\\` for a backslash); `cut=<S>`
//! (only the start of a message of `S` bytes is here).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use rusqlite::params;

use crate::capture::stream::{MESSAGE_COLS, MessageRow};
use crate::error::Result;
use crate::store::sqlite_pool::{DbError, row_bytes, row_string};
use crate::store::{MAX_STREAM_PAYLOAD, Traffic, Version, truncate_utf8};

/// Bytes set aside for the lines that tell what is missing.
const NOTES_ROOM: usize = 320;
/// The least a frame takes.
const MIN_FRAME: usize = "#1 bytes=0\n\n".len();
/// Bytes shown of an event's name or id.
const MAX_FIELD: usize = 256;

/// The messages of a stream exchange as text ([`Traffic::stream_transcript`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamTranscript {
    /// What the client sent; `None` for an event stream, whose client sends an ordinary request.
    pub client: Option<String>,
    /// What the server sent.
    pub server: String,
    /// Messages, or parts of some, are missing, or the stream is not known to have ended.
    pub truncated: bool,
}

impl Traffic {
    /// The messages of stream exchange `id`, at most `max_bytes` per direction: the newest are
    /// kept. `None` when `id` is no recorded stream.
    pub fn stream_transcript(
        &self,
        id: &str,
        max_bytes: usize,
    ) -> Result<Option<StreamTranscript>> {
        self.flush();
        // Read before the messages: a stream that has ended has them all.
        let row = self.db.query_row(
            &format!("SELECT e.content_type,{IS_OPEN},{IS_STREAM},e.req_len,e.resp_len FROM exchanges e WHERE e.id=?"),
            params![id],
            |r| {
                Ok((
                    row_string(r, 0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            },
        );
        let (content_type, open, req_len, resp_len) = match row {
            Ok((content_type, open, true, req_len, resp_len)) => {
                (content_type, open, req_len, resp_len)
            }
            Ok(_) | Err(DbError::NoRows) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let whole = Recording {
            open,
            unrecorded: self.unrecorded_messages(id)?,
        };
        let events = content_type
            .to_ascii_lowercase()
            .contains("text/event-stream");
        let (server, mut truncated) = self.one_direction(id, "s2c", resp_len, max_bytes, whole)?;
        let client = if events {
            None
        } else {
            let (client, cut) = self.one_direction(id, "c2s", req_len, max_bytes, whole)?;
            truncated |= cut;
            Some(client)
        };
        Ok(Some(StreamTranscript {
            client,
            server,
            truncated,
        }))
    }

    /// Messages and bytes of both directions past the limits of the recorder.
    fn unrecorded_messages(&self, id: &str) -> Result<Option<(i64, i64)>> {
        let meta = self.db.query_row(
            "SELECT payload FROM stream_messages WHERE exchange_id=? AND direction='meta' ORDER BY seq DESC LIMIT 1",
            params![id],
            |r| row_bytes(r, 0),
        );
        match meta {
            Ok(meta) => {
                let meta: serde_json::Value = serde_json::from_slice(&meta).unwrap_or_default();
                let count = |key: &str| meta[key].as_i64().unwrap_or(0);
                Ok(Some((count("dropped_messages"), count("dropped_bytes"))))
            }
            Err(DbError::NoRows) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// The transcript of `direction`, in which `sent` bytes went, and whether something is
    /// missing in it.
    fn one_direction(
        &self,
        id: &str,
        direction: &str,
        sent: i64,
        max_bytes: usize,
        Recording { open, unrecorded }: Recording,
    ) -> Result<(String, bool)> {
        let room = max_bytes.saturating_sub(NOTES_ROOM);
        let (count, bytes, rows) = self.db.with_conn(|c| {
            let (count, bytes): (i64, i64) = c.query_row(
                "SELECT COUNT(*),COALESCE(SUM(size),0) FROM stream_messages WHERE exchange_id=? AND direction=?",
                params![id, direction],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let mut stmt = c.prepare(&format!(
                "SELECT {MESSAGE_COLS} FROM stream_messages m LEFT JOIN stream_message_edits e ON e.exchange_id=m.exchange_id AND e.seq=m.seq WHERE m.exchange_id=? AND m.direction=? ORDER BY m.seq DESC"
            ))?;
            let mut found = stmt.query(params![id, direction])?;
            let mut rows = Vec::new();
            let mut taken = 0;
            while taken < room
                && let Some(r) = found.next()?
            {
                let row = MessageRow::read(r, Version::Wire)?;
                taken += MIN_FRAME + usize::try_from(row.message.size).unwrap_or(0);
                rows.push(row);
            }
            Ok((count, bytes, rows))
        })?;

        // Newest first.
        let mut frames = self.frames(&rows, room, 1);
        let mut mark = unused_mark(&frames);
        let mut total: usize = frames.iter().map(|f| f.len(mark)).sum();
        if total > room {
            // Room for the longer mark leaves no more text than before, so none longer is needed.
            frames = self.frames(&rows, room, mark);
            mark = unused_mark(&frames);
            total = frames.iter().map(|f| f.len(mark)).sum();
        }

        let older = count - frames.len() as i64;
        // An archive written before it kept messages restores a stream without them.
        let lost = count == 0 && sent > 0 && !open && unrecorded.is_none();
        let mut truncated = open || older > 0 || lost || unrecorded.is_some();
        let mut out = String::with_capacity(total + NOTES_ROOM);
        if open {
            out.push_str("[recorded before the end of the stream was seen]\n");
        }
        if lost {
            let _ = writeln!(out, "[its messages ({sent} bytes) are not in the store]");
        }
        if older > 0 {
            let kept: i64 = frames.iter().map(|f| f.size).sum();
            let _ = writeln!(
                out,
                "[{older} older messages ({} bytes) left out]",
                bytes - kept
            );
        }
        if let Some((messages, bytes)) = unrecorded {
            let _ = writeln!(
                out,
                "[{messages} later messages ({bytes} bytes, both directions) not recorded]"
            );
        }
        if mark > 1 && !frames.is_empty() {
            let _ = writeln!(out, "[each message starts with {mark} times #]");
        }
        for frame in frames.iter().rev() {
            truncated |= frame.partial;
            out.extend(std::iter::repeat_n('#', mark));
            out.push_str(&frame.header);
            out.push_str(&frame.text);
            out.push('\n');
        }
        // No room even for the notes: `truncated` tells it.
        if out.len() > max_bytes {
            out.clear();
        }
        Ok((out, truncated))
    }

    /// The frames of `rows`, newest first, that fit in `room` bytes with a mark of `mark`
    /// characters.
    fn frames(&self, rows: &[MessageRow], room: usize, mark: usize) -> Vec<Frame> {
        let mut frames: Vec<Frame> = Vec::with_capacity(rows.len());
        let mut left = room;
        for row in rows {
            let Some(frame) = self.frame(row, left, mark, frames.is_empty()) else {
                break;
            };
            left -= frame.len(mark);
            frames.push(frame);
        }
        frames
    }

    /// The frame of `row` in at most `room` bytes with a mark of `mark` characters; `None` when
    /// it does not fit. The `newest` one is cut to fit instead.
    fn frame(&self, row: &MessageRow, room: usize, mark: usize, newest: bool) -> Option<Frame> {
        let m = &row.message;
        let size = i64::from(m.size);
        let recorded = usize::try_from(size).unwrap_or(0).min(MAX_STREAM_PAYLOAD);
        let mut attrs = String::new();
        let mut partial = m.truncated;
        if row.msg_type() == "binary" {
            attrs.push_str(" binary");
        }
        for (name, value) in [("event", &m.event), ("id", &m.event_id)] {
            if !value.is_empty() {
                partial |= value.len() > MAX_FIELD;
                let shown = truncate_utf8(value.as_bytes(), MAX_FIELD);
                let _ = write!(attrs, " {name}={shown:?}");
            }
        }
        for (set, name) in [
            (m.edited, " edited"),
            (m.dropped, " dropped"),
            (row.injected, " injected"),
            (m.masked, " masked"),
        ] {
            if set {
                attrs.push_str(name);
            }
        }
        let seq = m.seq;
        // The mark, the longest rest of the header (escapes may add a digit to the length) and
        // the line end after the payload.
        let header = format!("{seq} bytes={size}{attrs} escaped cut={size}\n\n");
        let header_room = mark + header.len() + 1;
        let text_room = room.checked_sub(header_room)?;
        if !newest && !row.injected && recorded > text_room {
            return None;
        }

        let (text, escaped) = if row.injected {
            (String::new(), false)
        } else {
            let payload: Cow<'_, [u8]> = if row.blob.is_empty() {
                Cow::Borrowed(&row.payload)
            } else {
                // A blob removed meanwhile leaves the message empty and cut.
                self.blob_range(&row.blob, 0, i64::try_from(text_room).unwrap_or(i64::MAX))
                    .map_or(Cow::Borrowed(&[]), |(b, _)| Cow::Owned(b))
            };
            let all = i64::try_from(payload.len()).is_ok_and(|n| n >= size);
            let shown = Shown::of(&payload, all, text_room);
            if !newest && !shown.fits {
                return None;
            }
            partial |= !all || !shown.fits;
            (shown.text, shown.escaped)
        };
        if escaped {
            attrs.push_str(" escaped");
        }
        if partial {
            let _ = write!(attrs, " cut={size}");
        }
        Some(Frame {
            header: format!("{seq} bytes={}{attrs}\n", text.len()),
            text,
            size,
            partial,
        })
    }
}

/// SQL: the end of stream exchange `e` was not recorded.
pub(super) const IS_OPEN: &str = "EXISTS(SELECT 1 FROM open_streams o WHERE o.exchange_id=e.id)";
/// SQL: exchange `e` is a stream whose messages are stored apart, or are lost: a WebSocket, or an
/// event stream of some length without a body.
pub(super) const IS_STREAM: &str = "(EXISTS(SELECT 1 FROM stream_messages s WHERE s.exchange_id=e.id) OR EXISTS(SELECT 1 FROM open_streams o WHERE o.exchange_id=e.id) OR (e.status=101 AND e.content_type='websocket') OR (e.resp_len>0 AND e.content_type LIKE '%text/event-stream%' AND EXISTS(SELECT 1 FROM exchange_bodies x WHERE x.id=e.id AND x.resp_body IS NULL AND x.resp_blob IS NULL)))";

/// What is known of the recording of a stream as a whole.
#[derive(Clone, Copy)]
struct Recording {
    /// Its end was not recorded.
    open: bool,
    /// Messages and bytes past the limits of the recorder.
    unrecorded: Option<(i64, i64)>,
}

/// One message as [`read_transcript`] finds it in a transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptMessage<'a> {
    /// The mark and the number: `#3`.
    pub name: &'a str,
    /// The rest of the header line.
    pub attributes: &'a str,
    pub payload: &'a str,
}

impl TranscriptMessage<'_> {
    /// The message, or the name or id of its event, is not plain text: escapes stand in it.
    pub fn is_escaped(&self) -> bool {
        let flags = self
            .attributes
            .rsplit_once(" cut=")
            .filter(|(_, size)| size.bytes().all(|b| b.is_ascii_digit()))
            .map_or(self.attributes, |(flags, _)| flags);
        flags.ends_with(" escaped") || self.attributes.contains('\\')
    }
}

/// The lines of the transcript `text` before its first message, and its messages by their
/// lengths. `None` when `text` is not a whole transcript ([`Traffic::stream_transcript`]).
pub fn read_transcript(text: &str) -> Option<(&str, Vec<TranscriptMessage<'_>>)> {
    let mut rest = text;
    while rest.starts_with('[') {
        rest = rest.split_once('\n')?.1;
    }
    let notes = &text[..text.len() - rest.len()];
    let mark = rest.len() - rest.trim_start_matches('#').len();
    if mark == 0 && !rest.is_empty() {
        return None;
    }
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut messages = Vec::new();
    while !rest.is_empty() {
        let (header, body) = rest.split_once('\n')?;
        let (name, attributes) = header.split_once(' ')?;
        let (marks, seq) = name.split_at_checked(mark)?;
        let len = attributes.strip_prefix("bytes=")?.split(' ').next()?;
        if marks.bytes().any(|b| b != b'#') || !number(seq) || !number(len) {
            return None;
        }
        let (payload, after) = body.split_at_checked(len.parse().ok()?)?;
        rest = after.strip_prefix('\n')?;
        messages.push(TranscriptMessage {
            name,
            attributes,
            payload,
        });
    }
    Some((notes, messages))
}

struct Frame {
    /// The header line after its mark.
    header: String,
    text: String,
    /// Bytes of the message as it was sent.
    size: i64,
    partial: bool,
}

impl Frame {
    /// Its bytes in a transcript with a mark of `mark` characters.
    fn len(&self, mark: usize) -> usize {
        mark + self.header.len() + self.text.len() + 1
    }
}

/// The length of the shortest mark that starts no line of a payload in front of a digit.
fn unused_mark(frames: &[Frame]) -> usize {
    let taken: BTreeSet<usize> = frames
        .iter()
        .flat_map(|f| f.text.split(['\n', '\r', '\u{2028}', '\u{2029}']))
        .filter_map(|line| {
            let rest = line.trim_start_matches('#');
            let marks = line.len() - rest.len();
            (marks > 0 && rest.starts_with(|c: char| c.is_ascii_digit())).then_some(marks)
        })
        .collect();
    // The lengths taken before the first gap.
    1 + (1..).zip(&taken).take_while(|(n, t)| n == *t).count()
}

/// A payload as a transcript shows it.
struct Shown {
    text: String,
    escaped: bool,
    /// Nothing was left out for want of room.
    fits: bool,
}

impl Shown {
    /// `payload` (`all` of the message, or its start) in at most `room` bytes.
    fn of(payload: &[u8], all: bool, room: usize) -> Self {
        let mut payload = payload;
        if !all
            && let Err(err) = std::str::from_utf8(payload)
            && err.error_len().is_none()
        {
            // The cut went through a character.
            payload = &payload[..err.valid_up_to()];
        }
        let plain = |c: char| !c.is_control() || matches!(c, '\t' | '\n' | '\r');
        if let Ok(text) = std::str::from_utf8(payload)
            && text.chars().all(plain)
        {
            let end = text.floor_char_boundary(room);
            return Self {
                text: text[..end].to_owned(),
                escaped: false,
                fits: end == text.len(),
            };
        }
        let mut text = String::with_capacity(payload.len().min(room));
        let mut unit = String::new();
        let mut fits = true;
        'payload: for chunk in payload.utf8_chunks() {
            let bytes = chunk.invalid().iter().map(|b| Err(*b));
            for c in chunk.valid().chars().map(Ok).chain(bytes) {
                unit.clear();
                match c {
                    Ok('\\') => unit.push_str("\\\\"),
                    Ok(c) if plain(c) => unit.push(c),
                    Ok(c) => {
                        for b in c.encode_utf8(&mut [0; 4]).bytes() {
                            let _ = write!(unit, "\\x{{{b:02x}}}");
                        }
                    }
                    Err(b) => {
                        let _ = write!(unit, "\\x{{{b:02x}}}");
                    }
                }
                if text.len() + unit.len() > room {
                    fits = false;
                    break 'payload;
                }
                text.push_str(&unit);
            }
        }
        Self {
            text,
            escaped: true,
            fits,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::SystemTime;

    use super::*;
    use crate::TrafficOptions;
    use crate::capture::stream::{StreamStartMeta, StreamState, WS_BINARY, WS_TEXT};
    use crate::store::{RequestView, ResponseView};

    struct Store {
        tr: Arc<Traffic>,
        dir: PathBuf,
    }

    impl Drop for Store {
        fn drop(&mut self) {
            let _ = self.tr.close();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Store {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kage-transcript-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
            Self { tr, dir }
        }

        fn ws(&self, messages: &[(bool, i32, &[u8])]) -> String {
            let messages = messages
                .iter()
                .map(|(client, kind, p)| (*client, *kind, p.to_vec(), SystemTime::now()))
                .collect();
            self.tr
                .record_ws_replay(
                    &request("ws://chat.test/ws"),
                    &ResponseView::default(),
                    "",
                    crate::origin::PROXY,
                    "",
                    messages,
                )
                .expect("record")
        }

        fn start(&self, url: &str, kind: &str, body: &[u8]) -> String {
            let mut rq = request(url);
            rq.body = body.to_vec();
            let mut head = http::HeaderMap::new();
            let sse = http::HeaderValue::from_static("text/event-stream");
            head.insert("content-type", sse);
            let rs = ResponseView::of(200, &head);
            self.tr
                .record_stream_start(&rq, &rs, kind, &StreamStartMeta::default())
                .expect("start")
        }

        fn message(&self, id: &str, seq: i64, direction: &str, event: &str, payload: &str) {
            self.tr
                .db()
                .exec(
                    "INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,size,payload) VALUES(?,?,0,?,?,?,?,?)",
                    params![id, seq, direction, i32::from(event.is_empty()), event, payload.len() as i64, payload.as_bytes()],
                )
                .expect("message");
        }

        fn end(&self, id: &str) {
            self.tr.finish_stream(&StreamState {
                id: id.to_owned(),
                resp_bytes: 9,
                ..StreamState::default()
            });
            self.tr.flush();
        }

        fn read(&self, id: &str, max: usize) -> StreamTranscript {
            self.tr
                .stream_transcript(id, max)
                .expect("read")
                .expect("a stream")
        }
    }

    fn request(url: &str) -> RequestView {
        RequestView::on_the_wire(
            "GET",
            url.parse().expect("uri"),
            "HTTP/1.1",
            None,
            &http::HeaderMap::new(),
        )
    }

    /// The payloads of `text`, read by their lengths.
    fn by_length(text: &str) -> Vec<&str> {
        let (_, messages) = read_transcript(text).expect("a transcript");
        messages.iter().map(|m| m.payload).collect()
    }

    /// The numbers of the frames of `text`, read by its lines alone.
    fn by_line(text: &str) -> Vec<i64> {
        let lines = || text.split(['\n', '\r', '\u{2028}', '\u{2029}']);
        let first = lines().find(|l| l.starts_with('#')).unwrap_or_default();
        let mark: String = first.chars().take_while(|c| *c == '#').collect();
        lines()
            .filter_map(|l| l.strip_prefix(&mark))
            .filter(|_| !mark.is_empty())
            .filter(|l| l.starts_with(|c: char| c.is_ascii_digit()))
            .map(|l| l.split(' ').next().unwrap_or_default())
            .map(|n| n.parse().expect("a frame number"))
            .collect()
    }

    #[test]
    fn a_closed_websocket_shows_both_directions() {
        let s = Store::new("both");
        let id = s.ws(&[
            (true, WS_TEXT, b"hello"),
            (false, WS_TEXT, b"<script>alert(1)</script>"),
            (true, WS_TEXT, b""),
            (false, WS_BINARY, b"\x01key\\AKIA\xff"),
        ]);
        let t = s.read(&id, 1 << 20);
        assert_eq!(
            t.client.as_deref(),
            Some("#1 bytes=5\nhello\n#3 bytes=0\n\n")
        );
        assert_eq!(
            t.server,
            "#2 bytes=25\n<script>alert(1)</script>\n#4 bytes=21 binary escaped\n\\x{01}key\\\\AKIA\\x{ff}\n"
        );
        assert!(!t.truncated);
        let view = s.tr.scan_view(&id, 1 << 20).unwrap().unwrap();
        assert_eq!(view.req_body, t.client.unwrap().into_bytes());
        assert_eq!(view.resp_body, t.server.into_bytes());
        assert!(!view.truncated);
        // What is sent again is the handshake.
        let base = s.tr.base_view(&id, 1 << 20).unwrap().unwrap();
        assert!(base.req_body.is_empty() && base.truncated);
        s.tr.read_evidence(std::slice::from_ref(&id), |mut e| {
            let mut sent = Vec::new();
            std::io::Read::read_to_end(&mut e.request, &mut sent)?;
            assert!(sent.is_empty() && e.stream.is_some());
            Ok(())
        })
        .expect("evidence");
    }

    #[test]
    fn a_payload_cannot_forge_a_frame() {
        let s = Store::new("forge");
        let forged = "x\n#9 bytes=3\nABC\n##7 bytes=1\nA";
        let id = s.ws(&[
            (false, WS_TEXT, forged.as_bytes()),
            (false, WS_TEXT, b"#2 bytes=0"),
        ]);
        let t = s.read(&id, 1 << 20);
        assert!(
            t.server.contains("\n###2 bytes=10\n#2 bytes=0\n"),
            "{}",
            t.server
        );
        assert_eq!(by_line(&t.server), [1, 2]);
        assert_eq!(by_length(&t.server)[0], forged);

        // Any mix of what a header is made of reads back as it was sent, both ways.
        const PARTS: &[&str] = &[
            "#", "##", "###", "1", "23", " bytes=", "4", "\n", "\r", "\u{2028}", "[", "é", "\\",
            " binary", "\u{0}", "\u{85}",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % n as u64).unwrap()
        };
        for round in 0..300 {
            let payloads: Vec<String> = (0..1 + next(6))
                .map(|_| (0..next(24)).map(|_| PARTS[next(PARTS.len())]).collect())
                .collect();
            let messages: Vec<_> = payloads
                .iter()
                .map(|p| (false, WS_TEXT, p.as_bytes()))
                .collect();
            let t = s.read(&s.ws(&messages), 1 << 20);
            let seqs: Vec<i64> = (1..=payloads.len() as i64).collect();
            assert_eq!(by_line(&t.server), seqs, "round {round}: {}", t.server);
            let read = by_length(&t.server);
            assert_eq!(read.len(), payloads.len());
            for (got, sent) in read.iter().zip(&payloads) {
                if !sent.contains(['\u{0}', '\u{85}']) {
                    assert_eq!(got, sent);
                }
            }
        }
    }

    #[test]
    fn the_newest_messages_are_kept_and_the_cut_is_told() {
        let s = Store::new("newest");
        let long = "a".repeat(400);
        let id = s.ws(&[
            (false, WS_TEXT, long.as_bytes()),
            (false, WS_TEXT, long.as_bytes()),
            (false, WS_TEXT, b"last"),
        ]);
        let t = s.read(&id, 800);
        assert!(t.truncated);
        assert!(
            t.server
                .starts_with("[1 older messages (400 bytes) left out]\n#2 bytes=400\n"),
            "{}",
            t.server
        );
        assert!(t.server.ends_with("#3 bytes=4\nlast\n"));
        for max in [0, 1, 300, 330, 400, 900, 5000] {
            let t = s.read(&id, max);
            assert!(t.server.len() <= max, "{max}: {}", t.server.len());
            assert_eq!(t.truncated, max < 1200, "{max}");
        }
        // A newest message over the whole room is cut, not dropped.
        let id = s.ws(&[(false, WS_TEXT, "é".repeat(2000).as_bytes())]);
        let t = s.read(&id, 1000);
        assert!(t.truncated && t.server.len() <= 1000);
        assert!(t.server.contains("é") && t.server.contains(" cut=4000\n"));
    }

    /// Lines like headers make the mark longer: the room for it comes from the text of the newest
    /// message, not from the message.
    #[test]
    fn a_long_mark_does_not_push_out_the_newest_message() {
        const MAX: usize = 1 << 20;
        let s = Store::new("long-mark");
        let marks = |n: usize| -> String { (1..=n).map(|k| "#".repeat(k) + "1\n").collect() };
        for (lines, extra) in [(2, "\0"), (10, ""), (40, "")] {
            let mut text = format!("AKIASSSSSSSSSSSSSSSS\n{}{extra}", marks(lines));
            // Whole for the recorder, over the room of the transcript.
            text.push_str(&"a".repeat(MAX_STREAM_PAYLOAD - text.len()));
            let id = s.ws(&[
                (false, WS_TEXT, b"older"),
                (false, WS_TEXT, text.as_bytes()),
            ]);
            let t = s.read(&id, MAX);
            assert!(t.truncated && t.server.len() <= MAX);
            let (_, messages) = read_transcript(&t.server).expect("a transcript");
            assert_eq!(messages.len(), 1, "{lines} lines");
            assert_eq!(messages[0].name, format!("{}2", "#".repeat(lines + 1)));
            assert!(
                messages[0]
                    .payload
                    .starts_with("AKIASSSSSSSSSSSSSSSS\n#1\n")
            );
            assert!(messages[0].payload.len() > MAX - 1000);
            assert!(messages[0].attributes.contains(" cut="));
            assert_eq!(messages[0].is_escaped(), !extra.is_empty());
        }
    }

    #[test]
    fn a_reader_tells_escaped_messages() {
        let s = Store::new("escaped");
        let token = "Zk39vQpL7sXw2RtY8uBnZk39vQpL7sXw";
        let id = s.ws(&[
            (
                false,
                WS_BINARY,
                format!("?token? {token}").replace('?', "\u{a5}").as_bytes(),
            ),
            (
                false,
                WS_BINARY,
                &[b"\xa5token\xd9\x20", token.as_bytes()].concat(),
            ),
            (false, WS_BINARY, b"plain"),
            (false, WS_TEXT, b"say escaped"),
        ]);
        let server = s.read(&id, 1 << 20).server;
        let (notes, messages) = read_transcript(&server).expect("a transcript");
        assert_eq!(notes, "");
        assert_eq!(
            messages[1].payload,
            format!("\\x{{a5}}token\\x{{d9}} {token}")
        );
        let escaped: Vec<bool> = messages.iter().map(TranscriptMessage::is_escaped).collect();
        assert_eq!(escaped, [false, true, false, false]);

        let id = s.start("https://sse.test/feed", "sse", b"");
        s.message(&id, 1, "s2c", "an escaped", "one");
        s.message(&id, 2, "s2c", "a\u{0}b", "two");
        let server = s.read(&id, 1 << 20).server;
        let (notes, messages) = read_transcript(&server).expect("a transcript");
        assert!(notes.starts_with('['));
        let escaped: Vec<bool> = messages.iter().map(TranscriptMessage::is_escaped).collect();
        assert_eq!(escaped, [false, true]);
        for text in [
            "data: hi\n\n",
            "#1 bytes=9\nabc\n",
            "#1 bytes=3\nabcd\n",
            "#x bytes=1\na\n",
        ] {
            assert_eq!(read_transcript(text), None, "{text}");
        }
    }

    /// A stream an older archive restored: its lengths, and neither body nor messages.
    #[test]
    fn a_stream_without_its_messages_is_told() {
        let s = Store::new("lost");
        for (url, kind, client) in [
            ("ws://chat.test/ws", "websocket", true),
            ("https://sse.test/feed", "sse", false),
        ] {
            let id = s.start(url, kind, b"");
            s.end(&id);
            let t = s.read(&id, 4096);
            assert_eq!(t.server, "[its messages (9 bytes) are not in the store]\n");
            assert_eq!(t.client.is_some(), client);
            assert!(t.truncated && s.tr.scan_view(&id, 4096).unwrap().unwrap().truncated);
        }
    }

    #[test]
    fn a_missing_blob_is_told() {
        let s = Store::new("blob");
        let id = s.ws(&[(false, WS_TEXT, "z".repeat(9000).as_bytes())]);
        assert!(!s.read(&id, 1 << 20).truncated);
        std::fs::remove_dir_all(s.dir.join("_blobs/sha256")).expect("remove blobs");
        let t = s.read(&id, 1 << 20);
        assert_eq!(t.server, "#1 bytes=0 cut=9000\n\n");
        assert!(t.truncated);
    }

    #[test]
    fn an_event_stream_is_open_until_its_end() {
        let s = Store::new("sse");
        let mut ends = s.tr.subscribe_stream_ends();
        let id = s.start("https://sse.test/feed", "sse", b"{\"q\":1}");
        let view = s.tr.scan_view(&id, 4096).unwrap().unwrap();
        assert!(view.truncated, "no message yet");
        s.message(&id, 1, "s2c", "tick \"\n#4 bytes=1", "one");
        let view = s.tr.scan_view(&id, 4096).unwrap().unwrap();
        assert!(view.truncated);
        assert!(ends.try_recv().is_err());
        s.end(&id);
        let ended = ends.try_recv().expect("the end is announced");
        assert_eq!((ended.id.as_str(), ended.resp_len), (id.as_str(), 9));
        assert!(ends.try_recv().is_err(), "once");
        let t = s.read(&id, 4096);
        assert_eq!(t.client, None);
        assert_eq!(
            t.server,
            "#1 bytes=3 event=\"tick \\\"\\n#4 bytes=1\"\none\n"
        );
        let view = s.tr.scan_view(&id, 4096).unwrap().unwrap();
        assert!(!view.truncated);
        assert_eq!(view.req_body, b"{\"q\":1}");
        assert_eq!(view.resp_body, t.server.into_bytes());
    }

    #[test]
    fn deleting_an_open_stream_leaves_nothing() {
        let s = Store::new("delete");
        let id = s.start("https://sse.test/feed", "sse", b"");
        s.tr.delete_host("sse.test").expect("delete");
        let left: i64 =
            s.tr.db()
                .query_row("SELECT COUNT(*) FROM open_streams", [], |r| r.get(0))
                .expect("count");
        assert_eq!(left, 0);
        assert!(s.tr.stream_transcript(&id, 4096).unwrap().is_none());
    }

    #[test]
    fn an_ordinary_exchange_is_no_stream_and_its_cut_bodies_are_told() {
        let s = Store::new("plain");
        let id =
            s.tr.record_raw(crate::RawExchange {
                method: "GET".into(),
                url: "https://h/events".into(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "text/event-stream".into())],
                response_body: b"data: hi\n\n".to_vec(),
                ..crate::RawExchange::default()
            })
            .expect("record");
        assert!(s.tr.stream_transcript(&id, 4096).unwrap().is_none());
        let view = |max| s.tr.scan_view(&id, max).unwrap().unwrap();
        assert_eq!(view(10).resp_body, b"data: hi\n\n");
        assert!(!view(10).truncated);
        assert!(view(9).truncated);
    }
}
