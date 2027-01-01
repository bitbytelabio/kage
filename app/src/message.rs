//! One side of an HTTP exchange in an editor: Pretty, Raw or Hex, read-only (history) or
//! editable (Repeater, Intruder, Intercept; Pretty and Hex then preview the Raw text). Adds
//! Find & Replace, the Inspector rail, non-printable characters, a right-click menu
//! (convert, Send to, Copy as, Insert) and, for large bodies, Load full and Save body.

use std::{
    cell::Cell,
    collections::HashSet,
    hash::{DefaultHasher, Hash, Hasher},
    ops::Range,
    path::PathBuf,
    rc::Rc,
    sync::Arc,
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        diff::{Diff as DiffElement, DiffFile, DiffInlineUnit, DiffState},
        h_flex, h_resizable,
        input::{
            Editor, EditorState, InlayHintProvider, InputEvent, InputState, Rope, RopeExt,
            default_context_menu,
        },
        menu::{ContextMenuExt, PopupMenu, PopupMenuItem},
        native_menu::NativeMenu,
        resizable_panel,
        tooltip::Tooltip,
        v_flex,
    },
    prelude::*,
    *,
};
use kage_diff::text::{Unit, text_diff};
use kage_http::msg::{self, Snippet};
use kage_view::{
    bytes::{hex_pairs, hexdump, parse_hex_pairs, visible_controls},
    inspector::{self, Facts},
    jwt::Jwt,
    pretty::{self, body_extension, content_type_of, is_protobuf},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    actions::{SendToIntruder, SendToRepeater},
    api_client::Edited,
    comparer::{diff_controls, patch},
    find::{FindBar, FindClosed},
    highlight,
    history::table::SendFn,
    live,
    preferences::Tool,
    remote::Site,
    shared::{self, Debounce, Handoff, Shared, ToolEvent},
    versions::{Edits, MessageEdits, Shown, exchange_at, plain_id, shown_version},
    websocket::WsMsg,
    widgets,
};

gpui::actions!(
    kage_editor,
    [
        UrlEncode,
        UrlDecode,
        Base64Encode,
        Base64Decode,
        HtmlEncode,
        HtmlDecode,
        SmartDecode,
        SendToDecoder,
        SendToComparer,
        SendToIntruderMsg,
        SendToRepeaterMsg,
        TestHookOnExchange,
        CopyAsCurl,
        CopyAsPython,
        CopyAsRaw,
        CopyUrl,
        InsertOast,
        InsertSecret,
        InsertAccount,
        FindInEditor,
        CloseFind
    ]
);

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Part {
    Req,
    Resp,
}

impl Part {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Part::Req => "req",
            Part::Resp => "resp",
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Pretty,
    Raw,
    Hex,
    /// An HTML page's text and links (no page scripts run).
    Render,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Mode::Pretty => "Pretty",
            Mode::Raw => "Raw",
            Mode::Hex => "Hex",
            Mode::Render => "Render",
        }
    }
}

const MODES: [Mode; 3] = [Mode::Pretty, Mode::Raw, Mode::Hex];

/// Edited hex as the request editor's text.
pub(super) fn hex_to_text(text: &str) -> Result<String, String> {
    String::from_utf8(parse_hex_pairs(text)?)
        .map_err(|_| "the edited bytes are not UTF-8; the request editor holds text".to_owned())
}

/// An Inspector row being edited, or (`index: None`) added.
struct RowEdit {
    key: &'static str,
    index: Option<usize>,
    /// The row's name before the edit (cookies are found by name).
    old_name: String,
    /// The value before the edit: an unchanged value is not rewritten.
    old_value: String,
    name: Entity<InputState>,
    /// The name can change (not for start-line attributes or XML fields).
    rename: bool,
    value: Entity<InputState>,
    /// A response cookie's attributes (`Path=/; HttpOnly`).
    extra: Option<Entity<InputState>>,
    _subscriptions: Vec<Subscription>,
}

/// What an Inspector section's rows offer.
#[derive(Clone, Copy, Default)]
struct RowCaps {
    edit: bool,
    add: bool,
    remove: bool,
}

/// The JWT editor's signing choices.
const JWT_SIGNS: [&str; 5] = ["Keep signature", "alg: none", "HS256", "HS384", "HS512"];

/// A JWT being edited: its header and payload JSON, how it is signed, the HMAC key.
struct JwtEdit {
    token: String,
    header: Entity<EditorState>,
    payload: Entity<EditorState>,
    /// Index into [`JWT_SIGNS`].
    sign: usize,
    key: Entity<InputState>,
}

/// A body edit: bytes `range` of the body replaced by the text.
type BodyEdit = (Range<usize>, String);

/// The JSON token a value typed in the Inspector becomes: a string field stays a string;
/// otherwise the text when it is JSON (a number, `true`, an object…), else a string.
fn json_token(value: &str, string: bool) -> String {
    let t = value.trim();
    if !string && serde_json::from_str::<Value>(t).is_ok() {
        t.to_owned()
    } else {
        serde_json::to_string(value).unwrap_or_default()
    }
}

/// XML text with `& < > " '` escaped.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The new key of the member at `old_path` (whose key is `old_key`, dots and all) after its
/// path was edited to `new_path`.
fn json_key(old_path: &str, old_key: &str, new_path: &str) -> String {
    // The parent path keeps its trailing `.`; empty for a top-level key.
    let parent = old_path.strip_suffix(old_key).unwrap_or("");
    new_path.strip_prefix(parent).unwrap_or(new_path).to_owned()
}

/// The body edits of body field `i` (JSON, multipart or XML) of `body` renamed from
/// `old_name` to `name` and set to `value` (left as is when it equals `old_value`), later
/// range first.
fn field_edits(
    f: &Facts,
    body: &str,
    i: usize,
    old_name: &str,
    name: &str,
    old_value: &str,
    value: &str,
) -> Result<Vec<BodyEdit>, String> {
    let field = f.fields.get(i).ok_or("The message changed; try again")?;
    let mut edits = Vec::new();
    if name != old_name {
        let span = field
            .name
            .clone()
            .ok_or("This field's name cannot change here")?;
        let new = match f.body_kind {
            "JSON" => {
                let changed = "The message changed; try again";
                let old_key: String = serde_json::from_str(body.get(span.clone()).ok_or(changed)?)
                    .map_err(|_| changed)?;
                serde_json::to_string(&json_key(old_name, &old_key, name)).unwrap_or_default()
            }
            _ => name.to_owned(),
        };
        edits.push((span, new));
    }
    if value != old_value {
        let token = match f.body_kind {
            "JSON" => json_token(value, field.string),
            "XML" => xml_escape(value),
            _ => value.to_owned(),
        };
        edits.push((field.value.clone(), token));
    }
    edits.sort_by_key(|(r, _)| std::cmp::Reverse(r.start));
    Ok(edits)
}

/// The body edit adding field `name` = `value` to a JSON object or multipart body.
fn field_add(f: &Facts, body: &str, name: &str, value: &str) -> Result<BodyEdit, String> {
    match f.body_kind {
        "JSON" => {
            let at = f
                .json_insert
                .ok_or("Fields are added to a JSON object only")?;
            let at = body[..at].trim_end().len();
            let key = serde_json::to_string(name).unwrap_or_default();
            let token = json_token(value, false);
            let comma = if body[..at].ends_with('{') { "" } else { "," };
            Ok((at..at, format!("{comma}{key}:{token}")))
        }
        "Multipart" => {
            let (at, boundary) = f
                .multipart_insert
                .clone()
                .ok_or("The multipart body has no closing boundary")?;
            let nl = if body.contains("\r\n") { "\r\n" } else { "\n" };
            Ok((
                at..at,
                format!(
                    "--{boundary}{nl}Content-Disposition: form-data; name=\"{name}\"{nl}{nl}{value}{nl}"
                ),
            ))
        }
        _ => Err("Fields cannot be added to this body".into()),
    }
}

/// The body edit removing field `i`: a JSON member with its comma, a multipart part.
fn field_remove(f: &Facts, body: &str, i: usize) -> Result<BodyEdit, String> {
    let member = f
        .fields
        .get(i)
        .map(|x| x.member.clone())
        .ok_or("The message changed; try again")?;
    match f.body_kind {
        "JSON" => {
            let after = &body[member.end..];
            let rest = after.trim_start();
            if let Some(next) = rest.strip_prefix(',') {
                let end = body.len() - next.trim_start().len();
                return Ok((member.start..end, String::new()));
            }
            let before = body[..member.start].trim_end();
            let start = before.strip_suffix(',').map_or(member.start, str::len);
            Ok((start..member.end, String::new()))
        }
        "Multipart" => Ok((member, String::new())),
        _ => Err("Fields cannot be removed from this body".into()),
    }
}

/// `text` with body `edits` applied (a frame's text is all body), later range first.
fn apply_body_edits(text: &str, frame: bool, edits: &[BodyEdit]) -> String {
    let mut out = text.to_owned();
    for (range, with) in edits {
        out = if frame {
            match (out.get(..range.start), out.get(range.end..)) {
                (Some(a), Some(b)) => format!("{a}{with}{b}"),
                _ => out,
            }
        } else {
            msg::replace_body_range(&out, range.clone(), with)
        };
    }
    out
}

/// A `Set-Cookie` value: `name=value`, then `; attrs` when given.
fn set_cookie_line(name: &str, value: &str, attrs: &str) -> String {
    if attrs.trim().is_empty() {
        format!("{name}={value}")
    } else {
        format!("{name}={value}; {}", attrs.trim())
    }
}

/// The start-line field (`msg::set_start_field`) an attribute row edits.
fn start_field(request: bool, label: &str) -> Option<usize> {
    match (request, label) {
        (true, "Method") | (false, "Protocol") => Some(0),
        (true, "Path") | (false, "Status") => Some(1),
        (true, "Protocol") | (false, "Reason") => Some(2),
        _ => None,
    }
}

/// A JWT claim as shown: times (`exp`, `iat`, `nbf`) as UTC dates, `exp` marked when past.
fn claim_text(name: &str, value: &Value, now: i64) -> String {
    match (name, value.as_i64()) {
        ("exp" | "iat" | "nbf", Some(t)) => {
            let date = jiff::Timestamp::from_second(t).map_or_else(
                |_| t.to_string(),
                |ts| {
                    ts.to_zoned_datetime(jiff::tz::TimeZone::UTC)
                        .strftime("%Y-%m-%d %H:%M:%S UTC")
                        .to_string()
                },
            );
            if name == "exp" && t < now {
                format!("{date} (expired)")
            } else {
                date
            }
        }
        _ => match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        },
    }
}

/// A JWT part as base64url of its compact JSON.
fn jwt_part(v: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap_or_default())
}

fn text_hash(text: &str) -> u64 {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// `history.message`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Message {
    pub head: String,
    pub headers: Vec<(String, String)>,
    pub status: i64,
    pub body: String,
    pub binary: bool,
    pub non_utf8: bool,
    pub truncated: bool,
    pub body_total: u64,
    /// The request's URL (`part=req`).
    pub url: String,
}

/// Most body bytes the Hex view reads and shows.
const HEX_MAX: u64 = 256 * 1024;

/// Most text bytes the Pretty and Raw views show.
const VIEW_MAX: usize = 256 * 1024;

/// Most body bytes "Load full" reads and the views then show.
const FULL_MAX: u64 = 32 * 1024 * 1024;

/// Most protobuf bytes the structured view decodes.
const PROTO_MAX: u64 = 4 * 1024 * 1024;
/// Initial byte slice read from an editable rope when checking its HTTP head.
const HEAD_SLICE: usize = 4 * 1024;

/// Reads just enough of `rope` (doubling from `initial` bytes) to cover the HTTP head,
/// avoiding materializing a large body during render.
fn head_slice(rope: &Rope, initial: usize) -> String {
    let total = rope.len();
    let mut limit = initial.max(4);
    loop {
        let end = rope.floor_char_boundary(limit.min(total));
        let prefix = rope.slice(..end).to_string();
        let (head, _) = msg::split(&prefix);
        if end == total {
            return head.to_owned();
        }
        let after = &prefix[head.len()..];
        if after.starts_with("\n\n")
            || after.starts_with("\r\n\r\n")
            || after.starts_with("\n\r\n")
            || after.starts_with("\r\n\n")
        {
            return head.to_owned();
        }
        limit = limit.saturating_mul(2);
    }
}

fn is_html_head(head: &str) -> bool {
    kage_query::mime::mime_class(content_type_of(&msg::parse(head).headers), "")
        == kage_query::mime::Mime::Html
}

fn grpc_decode_args(
    body: String,
    bare: bool,
    encoding: Option<String>,
    schema: Option<(&str, &str)>,
) -> Value {
    let mut args = json!({"base64": body, "bare": bare});
    if let Some(encoding) = encoding {
        args["encoding"] = encoding.into();
    }
    if let Some((descriptor_set, message_type)) = schema {
        args["descriptor_set"] = descriptor_set.into();
        args["message_type"] = message_type.into();
    }
    args
}

/// First per-message `$error` returned by `grpc.decode`, if any.
fn proto_decode_error(value: &Value) -> Option<String> {
    value
        .get("messages")
        .and_then(Value::as_array)?
        .iter()
        .find_map(|m| m.get("$error").and_then(Value::as_str))
        .map(str::to_owned)
}

/// Most body bytes handed raw to Decoder or Comparer.
const HANDOFF_MAX: u64 = 4 * 1024 * 1024;

/// Most bytes of a binary body the Diff view compares, as a hex dump.
const DIFF_HEX_MAX: u64 = 64 * 1024;
/// The unchanged lines around a change and the most hunks the Diff view shows.
const DIFF_CONTEXT: usize = 100;
const DIFF_HUNKS: usize = 200;

/// Most selection bytes the Inspector decodes.
const SELECTION_MAX: usize = 64 * 1024;

/// The convert operations: label, `codec.bake` recipe step (`smart`: `codec.decode`).
const CONVERTS: [(&str, &str); 7] = [
    ("URL-encode", "url_encode"),
    ("URL-decode", "url_decode"),
    ("Base64-encode", "base64_encode"),
    ("Base64-decode", "base64_decode"),
    ("HTML-encode", "html_encode"),
    ("HTML-decode", "html_decode"),
    ("Smart decode", "smart"),
];

fn convert_action(op: &str) -> Box<dyn Action> {
    match op {
        "url_encode" => Box::new(UrlEncode),
        "url_decode" => Box::new(UrlDecode),
        "base64_encode" => Box::new(Base64Encode),
        "base64_decode" => Box::new(Base64Decode),
        "html_encode" => Box::new(HtmlEncode),
        "html_decode" => Box::new(HtmlDecode),
        _ => Box::new(SmartDecode),
    }
}

/// An Inspector section: its collapse key, title and rows.
type Section<'a> = (&'static str, String, &'a [(String, String)]);

/// Smart-decoded selection: UTF-8 text (`None` when binary) and the recipe that produced it.
struct Decoded {
    text: Option<String>,
    recipe: Vec<String>,
    /// The recipe's steps as `codec.unbake` takes them (Re-encode & apply).
    steps: Vec<Value>,
}

/// What the Inspector's Selection section shows.
#[derive(Default)]
struct SelectionInfo {
    text: String,
    /// Smart decode: the result and its recipe.
    decoded: Option<Decoded>,
    /// A convert button's result (read-only views).
    result: Option<String>,
}

/// `codec.decode` / `codec.bake`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Codec {
    data: Value,
    binary: bool,
    recipe: Vec<Value>,
}

impl Codec {
    /// The text result; `None` when it is binary.
    fn text(&self) -> Option<&str> {
        self.data.as_str().filter(|_| !self.binary)
    }

    fn recipe_names(&self) -> Vec<String> {
        self.recipe
            .iter()
            .map(|step| match step {
                Value::String(s) => s.clone(),
                Value::Array(parts) => parts
                    .first()
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                other => other.to_string(),
            })
            .collect()
    }
}

pub(super) struct MessageView {
    title: &'static str,
    part: Part,
    mode: Mode,
    editable: bool,
    editor: Entity<EditorState>,
    /// Pretty and Hex of an editable view (read-only), made on first use.
    preview: Option<Entity<EditorState>>,
    msg: Option<Arc<Message>>,
    exchange: Option<String>,
    /// The recorded WebSocket message shown: its socket's exchange and number.
    frame_of: Option<(String, i64)>,
    /// Who changed or dropped the loaded message; `None`: nobody.
    edits: Option<MessageEdits>,
    /// The version of an edited message on screen.
    shown: Shown,
    /// The Diff version, once compared.
    diff: Option<DiffPane>,
    load: Option<Task<()>>,
    /// Builds the shown text off the UI thread.
    render: Option<Task<()>>,
    status: Option<String>,
    language: &'static str,
    send: Option<SendFn>,
    /// The URL of the loaded request, in the version shown (read-only views).
    url: Option<String>,
    /// `scheme://host:port` the edited request goes to (editable views).
    origin: Option<String>,
    length_toggle: bool,
    update_length: bool,
    /// The "Re-encode (…)" toggle's coding label (a held message decoded for editing).
    encoding_toggle: Option<String>,
    reencode: bool,
    /// Shows a WebSocket frame: no HTTP head, JSON highlighting, frame facts.
    frame: bool,
    /// The shown frame's bytes (read-only frame views).
    frame_bytes: Option<Arc<Vec<u8>>>,
    /// The edited frame is binary: its text is base64 (Hex decodes it).
    frame_binary: bool,
    invisibles: bool,
    /// Whether the editable text shows its line ends (`invisibles`, read by [`LineEnds`]).
    line_ends: Rc<Cell<bool>>,
    /// The whole body (up to `FULL_MAX`) is loaded.
    full: bool,
    /// The shown view cut text the loaded body fits in (Pretty or protobuf grew past the
    /// limit): "Load full" shows the rest.
    cut: bool,
    /// "Load full" is reading the body; its task has its own slot so another action does
    /// not cancel it.
    loading_full: bool,
    full_task: Option<Task<()>>,
    find: Option<Entity<FindBar>>,
    inspector_open: bool,
    facts: Option<Arc<Facts>>,
    /// The hash of the text `facts` describe: a row edit on other text is refused.
    facts_hash: u64,
    facts_task: Option<Task<()>>,
    facts_debounce: Debounce,
    collapsed: HashSet<&'static str>,
    selection: Option<SelectionInfo>,
    last_selection: Range<usize>,
    selection_debounce: Debounce,
    selection_task: Option<Task<()>>,
    /// Convert, Copy as, Send to lookups, Load full, Save body.
    action: Option<Task<()>>,
    /// The Inspector row being edited (editable views).
    row_edit: Option<RowEdit>,
    /// The JWT being edited (editable views).
    jwt_edit: Option<JwtEdit>,
    /// The decoded selection as edited for Re-encode & apply (editable views).
    sel_edit: Option<Entity<InputState>>,
    /// Project-relative `.pb` descriptor set selected for the Protobuf view (DR-3).
    proto_schema: Option<String>,
    /// Fully qualified message type for typed `grpc.decode`, created on first Protobuf view.
    proto_type: Option<Entity<InputState>>,
    /// Inline error from schema picking or typed protobuf decoding.
    proto_error: Option<String>,
    /// Open `.pb` file picker task.
    proto_picker: Option<Task<()>>,
    /// Whether a `grpc.decode` call is currently running.
    loading_proto: bool,
    _subscriptions: Vec<Subscription>,
}

/// The Diff version on screen.
struct DiffPane {
    state: Entity<DiffState>,
    equal: bool,
    /// Only the start of the bodies was compared.
    partial: bool,
}

/// The original of a message against the edited one.
struct Compared {
    files: Vec<DiffFile>,
    equal: bool,
    partial: bool,
}

/// One version of a message as the Diff view compares it.
struct DiffInput {
    msg: Arc<Message>,
    /// A frame's bytes, or those of a binary body.
    bytes: Option<Vec<u8>>,
}

impl DiffInput {
    /// The compared text, as `mode` shows it; with `hex` the body as a hex dump, for a binary
    /// body is only named elsewhere.
    fn text(&self, frame: bool, hex: bool, mode: Mode, opts: ViewOpts) -> String {
        match &self.bytes {
            Some(bytes) if frame => {
                let mode = if hex { Mode::Hex } else { mode };
                frame_text(&self.msg, bytes, mode, opts).0
            }
            Some(bytes) if mode == Mode::Hex => {
                hex_text(&self.msg.head, bytes, self.msg.body_total, opts)
            }
            Some(bytes) => format!(
                "{}\n\n{}",
                head_text(&self.msg.head),
                frame_text(&self.msg, bytes, Mode::Hex, opts).0
            ),
            None => view_text(&self.msg, mode, opts).0,
        }
    }

    /// Whether [`Self::text`] leaves out the end of the body.
    fn partial(&self, frame: bool) -> bool {
        let max = match &self.bytes {
            Some(bytes) if !frame => bytes.len() as u64,
            _ => VIEW_MAX as u64,
        };
        self.msg.truncated || self.msg.body_total > max
    }
}

/// Compares the `original` of a message with the `edited` one, line by line.
fn compare(
    original: &DiffInput,
    edited: &DiffInput,
    frame: bool,
    mode: Mode,
    opts: ViewOpts,
) -> Result<Compared, String> {
    let hex = original.msg.binary || edited.msg.binary;
    // A last line without a line end would be marked as such on both sides.
    let text = |side: &DiffInput| side.text(frame, hex, mode, opts) + "\n";
    let diff = text_diff(
        &text(original),
        &text(edited),
        Unit::Line,
        DIFF_CONTEXT,
        DIFF_HUNKS,
    );
    Ok(Compared {
        files: patch(&diff.hunks)?,
        equal: diff.equal,
        partial: diff.truncated || original.partial(frame) || edited.partial(frame),
    })
}

/// A recorded WebSocket message as a message without a head, and its bytes.
fn frame_message(m: &WsMsg) -> (Message, Vec<u8>) {
    let (body, binary, bytes) = if m.base64 {
        let bytes = STANDARD.decode(m.data.trim()).unwrap_or_default();
        match String::from_utf8(bytes) {
            // A binary frame that is text reads as text; Hex shows its bytes either way.
            Ok(text) => {
                let bytes = text.as_bytes().to_vec();
                (text, false, bytes)
            }
            Err(e) => (m.data.clone(), true, e.into_bytes()),
        }
    } else {
        (m.data.clone(), false, m.data.as_bytes().to_vec())
    };
    let msg = Message {
        body,
        binary,
        truncated: m.truncated,
        body_total: u64::try_from(m.size).unwrap_or(0),
        ..Message::default()
    };
    (msg, bytes)
}

/// `history.message` of side `part` of exchange `id` in `version`.
async fn read_message(
    mut api: live::Api,
    id: String,
    part: Part,
    version: Option<&'static str>,
) -> Result<Message, String> {
    let args = json!({"id": exchange_at(&id, version), "part": part.as_str()});
    live::call(&mut api, true, "history.message", args).await
}

fn head_text(head: &str) -> String {
    head.replace("\r\n", "\n").trim_end_matches('\n').to_owned()
}

/// The message as editable text: head with `\n` line ends, a blank line, the body.
pub(super) fn raw_text(msg: &Message) -> String {
    format!("{}\n\n{}", head_text(&msg.head), msg.body)
}

/// Marks each line end of the editable text as it is sent, while the flag is set: the
/// editor holds `\n`, the head goes out as CRLF (see [`msg::line_ends`]).
struct LineEnds(Rc<Cell<bool>>);

impl InlayHintProvider for LineEnds {
    fn inlay_hints(
        &self,
        text: &Rope,
        _: Range<usize>,
        _: &mut Window,
        _: &mut App,
    ) -> Task<anyhow::Result<Vec<lsp_types::InlayHint>>> {
        if !self.0.get() {
            return Task::ready(Ok(Vec::new()));
        }
        let hints = msg::line_ends(&text.to_string())
            .into_iter()
            .map(|(at, label)| lsp_types::InlayHint {
                position: text.offset_to_position(at),
                label: lsp_types::InlayHintLabel::String(label.into()),
                kind: None,
                text_edits: None,
                tooltip: None,
                padding_left: None,
                padding_right: None,
                data: None,
            })
            .collect();
        Task::ready(Ok(hints))
    }
}

fn binary_note(msg: &Message) -> String {
    format!("[binary body, {} bytes — see Hex]", msg.body_total)
}

fn cap_note(total: impl std::fmt::Display, full: bool) -> String {
    if full {
        format!("[showing the first 32 MiB of {total} bytes — use Save body]")
    } else {
        format!("[showing the first 256 KiB of {total} bytes]")
    }
}

/// How the read-only views build their text.
#[derive(Clone, Copy, Default)]
struct ViewOpts {
    invisibles: bool,
    full: bool,
}

impl ViewOpts {
    fn text_max(self) -> usize {
        if self.full {
            FULL_MAX as usize
        } else {
            VIEW_MAX
        }
    }

    fn hex_max(self) -> u64 {
        if self.full { FULL_MAX } else { HEX_MAX }
    }
}

/// At most the first [`VIEW_MAX`] bytes of `body`, cut on a char boundary: Render's input.
fn view_prefix(body: &str) -> &str {
    &body[..body.floor_char_boundary(VIEW_MAX)]
}

/// `text`, cut to the view's limit with a note naming `total` when longer, and whether it
/// was cut.
fn capped(text: &str, total: usize, opts: ViewOpts) -> (String, bool) {
    let cut = text.floor_char_boundary(opts.text_max());
    // A full load names what it left out even when the text fits.
    if cut == text.len() && !(opts.full && total > text.len()) {
        return (text.to_owned(), false);
    }
    (
        format!("{}\n\n{}", &text[..cut], cap_note(total, opts.full)),
        cut < text.len(),
    )
}

/// The head bytes, a blank line and `body` as a hex dump.
fn hex_text(head: &str, body: &[u8], total: u64, opts: ViewOpts) -> String {
    let shown = &body[..body.len().min(opts.hex_max() as usize)];
    let mut all = head.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
    all.extend_from_slice(b"\r\n\r\n");
    all.extend_from_slice(shown);
    let mut text = hexdump(&all);
    if total > shown.len() as u64 {
        text.push('\n');
        text.push_str(&cap_note(total, opts.full));
    }
    text
}

/// What `mode` shows for `msg`, except a binary body in Hex (read from the blob), and
/// whether the view cut text the body itself fits in (a Pretty body grown past the limit).
/// Hex cuts at the body size, which `body_total` already tells.
fn view_text(msg: &Message, mode: Mode, opts: ViewOpts) -> (String, bool) {
    let total = msg.body_total.max(msg.body.len() as u64);
    let (body, cut) = match mode {
        Mode::Hex => return (hex_text(&msg.head, msg.body.as_bytes(), total, opts), false),
        Mode::Raw | Mode::Pretty | Mode::Render if msg.binary => (binary_note(msg), false),
        Mode::Render => return (pretty::html_text(view_prefix(&msg.body)), false),
        Mode::Raw => capped(&msg.body, total as usize, opts),
        Mode::Pretty => match pretty::pretty_body(content_type_of(&msg.headers), &msg.body) {
            Some(body) => {
                let total = body.len();
                capped(&body, total, opts)
            }
            None => capped(&msg.body, total as usize, opts),
        },
    };
    let text = if opts.invisibles {
        // The head as received (CRLF), so its line ends show too.
        format!("{}{}", visible_controls(&msg.head), visible_controls(&body))
    } else {
        format!("{}\n\n{body}", head_text(&msg.head))
    };
    (text, cut)
}

fn frame_binary_note(total: u64) -> String {
    format!("[binary frame, {total} bytes — see Hex]")
}

/// What `mode` shows for a WebSocket frame: its text (a binary frame's base64 in Raw), JSON
/// pretty-printed, or `bytes` as a hex dump; no head. Also whether the view cut it.
fn frame_text(msg: &Message, bytes: &[u8], mode: Mode, opts: ViewOpts) -> (String, bool) {
    let total = msg.body_total.max(bytes.len() as u64);
    let (body, cut) = match mode {
        Mode::Hex => {
            let shown = &bytes[..bytes.len().min(opts.hex_max() as usize)];
            let mut text = hexdump(shown);
            if total > shown.len() as u64 {
                text.push('\n');
                text.push_str(&cap_note(total, opts.full));
            }
            return (text, false);
        }
        Mode::Pretty | Mode::Render if msg.binary => (frame_binary_note(total), false),
        Mode::Raw => capped(&msg.body, msg.body.len(), opts),
        Mode::Pretty | Mode::Render => match pretty::pretty_body("application/json", &msg.body) {
            Some(body) => {
                let total = body.len();
                capped(&body, total, opts)
            }
            None => capped(&msg.body, msg.body.len(), opts),
        },
    };
    if opts.invisibles {
        (visible_controls(&body), cut)
    } else {
        (body, cut)
    }
}

/// `$HOME/Downloads` when it exists, else `$HOME`.
pub(super) fn downloads_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
    let downloads = home.join("Downloads");
    if downloads.is_dir() { downloads } else { home }
}

fn editor_state(
    lang: &'static str,
    window: &mut Window,
    cx: &mut Context<MessageView>,
) -> Entity<EditorState> {
    cx.new(|cx| {
        let mut editor = EditorState::new(window, cx)
            .line_number(true)
            .searchable(false)
            .soft_wrap(true);
        highlight::install(&mut editor, lang, cx);
        editor
    })
}

/// "Update Content-Length" toggled (the Repeater saves its tabs).
impl EventEmitter<Edited> for MessageView {}

impl MessageView {
    pub(super) fn new(
        title: &'static str,
        part: Part,
        editable: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let editor = editor_state("http", window, cx);
        let line_ends = Rc::new(Cell::new(false));
        if editable {
            let provider = Rc::new(LineEnds(line_ends.clone()));
            editor.update(cx, |e, _| e.lsp_mut().inlay_hint_provider = Some(provider));
        }
        let subscriptions = vec![
            cx.subscribe_in(&editor, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) && view.editable {
                    view.text_changed(window, cx);
                }
            }),
            cx.observe_in(&editor, window, |view, editor, window, cx| {
                view.selection_moved(&editor, window, cx)
            }),
        ];
        Self {
            title,
            part,
            mode: if editable { Mode::Raw } else { Mode::Pretty },
            editable,
            editor,
            preview: None,
            msg: None,
            exchange: None,
            frame_of: None,
            edits: None,
            shown: Shown::default(),
            diff: None,
            load: None,
            render: None,
            status: None,
            language: "http",
            send: None,
            url: None,
            origin: None,
            length_toggle: false,
            update_length: true,
            encoding_toggle: None,
            reencode: true,
            frame: false,
            frame_bytes: None,
            frame_binary: false,
            invisibles: false,
            line_ends,
            full: false,
            cut: false,
            loading_full: false,
            full_task: None,
            find: None,
            inspector_open: false,
            facts: None,
            facts_hash: 0,
            facts_task: None,
            facts_debounce: Debounce::default(),
            collapsed: HashSet::new(),
            selection: None,
            last_selection: 0..0,
            selection_debounce: Debounce::default(),
            selection_task: None,
            action: None,
            row_edit: None,
            jwt_edit: None,
            sel_edit: None,
            proto_schema: None,
            proto_type: None,
            proto_error: None,
            proto_picker: None,
            loading_proto: false,
            _subscriptions: subscriptions,
        }
    }

    /// Where "Send to …" and "Export host as HAR…" go.
    pub(super) fn set_sender(&mut self, send: SendFn) {
        self.send = Some(send);
    }

    /// `scheme://host:port` the edited request goes to (Send to, Copy as).
    pub(super) fn set_origin(&mut self, origin: Option<String>) {
        self.origin = origin.filter(|o| !o.trim().is_empty());
    }

    /// The highlighter: `"http"`, `"json"` or `"text"`.
    pub(super) fn set_language(&mut self, lang: &'static str, cx: &mut Context<Self>) {
        if self.language == lang {
            return;
        }
        self.language = lang;
        // `␍␊` hints describe an HTTP head, never a WebSocket frame.
        self.line_ends.set(self.invisibles && lang == "http");
        if self.editable {
            self.editor.update(cx, |e, cx| e.refresh(cx));
        }
        if self.mode != Mode::Hex {
            self.editor.update(cx, |e, cx| e.set_highlighter(lang, cx));
            if let Some(preview) = &self.preview {
                preview.update(cx, |e, cx| e.set_highlighter(lang, cx));
            }
        }
        cx.notify();
    }

    /// Shows the "Update Content-Length" toggle (Repeater, Intruder).
    pub(super) fn set_length_toggle(&mut self, on: bool) {
        self.length_toggle = on;
    }

    /// Whether sending fixes `Content-Length` to the body.
    pub(super) fn update_length(&self) -> bool {
        !self.length_toggle || self.update_length
    }

    /// Sets the "Update Content-Length" toggle (a restored Repeater tab).
    pub(super) fn set_update_length(&mut self, on: bool) {
        self.update_length = on;
    }

    /// Shows "Re-encode (`label`)" (a held body decoded from `label`); `None` hides it.
    pub(super) fn set_encoding_toggle(&mut self, label: Option<String>) {
        self.encoding_toggle = label;
    }

    /// Whether an edited body goes out compressed again (only while the toggle shows).
    pub(super) fn reencode(&self) -> bool {
        self.encoding_toggle.is_some() && self.reencode
    }

    pub(super) fn set_reencode(&mut self, on: bool) {
        self.reencode = on;
    }

    /// Shows WebSocket frames from now on (`on`): no HTTP head, JSON highlighting, frame facts
    /// in the Inspector, and no HTTP-only menu items.
    pub(super) fn set_frame_mode(&mut self, on: bool, cx: &mut Context<Self>) {
        self.frame = on;
        if on && self.mode == Mode::Render {
            self.mode = Mode::Pretty;
        }
        if !on {
            self.frame_bytes = None;
            self.frame_binary = false;
        }
        self.set_language(if on { "json" } else { "http" }, cx);
    }

    /// The edited frame is binary: its text is base64.
    pub(super) fn set_frame_binary(&mut self, on: bool) {
        self.frame_binary = on;
    }

    /// Shows recorded message `m` of WebSocket exchange `socket` (read-only frame views), an
    /// edited one as edited; what `m` does not hold is read from kaged.
    pub(super) fn show_frame(
        &mut self,
        socket: &str,
        m: &WsMsg,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.unload();
        self.part = m.part();
        self.edits = MessageEdits::of_frame(m);
        self.frame_of = Some((socket.to_owned(), m.seq));
        let version = self.version();
        if version.is_none() {
            self.put_frame(m, window, cx);
        }
        if version.is_some() || m.clipped {
            self.fetch(window, cx);
        }
        cx.notify();
    }

    fn put_frame(&mut self, m: &WsMsg, window: &mut Window, cx: &mut Context<Self>) {
        let (msg, bytes) = frame_message(m);
        self.frame_bytes = Some(Arc::new(bytes));
        self.put_message(msg, window, cx);
    }

    /// The loaded message arrived.
    fn put_message(&mut self, msg: Message, window: &mut Window, cx: &mut Context<Self>) {
        self.url = (!msg.url.is_empty()).then(|| msg.url.clone());
        self.msg = Some(Arc::new(msg));
        if !self.leave_render(window, cx) {
            self.render_text(window, cx);
        }
        self.refresh_facts(window, cx);
        cx.notify();
    }

    /// Reads the loaded exchange side or WebSocket message again, in the version on screen.
    fn fetch(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (part, version) = (self.part, self.version());
        self.status = Some("Loading…".into());
        if let Some((socket, seq)) = self.frame_of.clone() {
            let id = exchange_at(&socket, version);
            self.load = Some(shared::request(
                window,
                cx,
                false,
                "ws.message",
                json!({"id": id, "seq": seq}),
                |view: &mut Self, result: Result<WsMsg, String>, window, cx| {
                    view.status = None;
                    match result {
                        Ok(m) => view.put_frame(&m, window, cx),
                        Err(e) => view.load_failed(e, window, cx),
                    }
                },
            ));
        } else if let Some(id) = self.exchange.clone() {
            self.load = Some(shared::spawn(
                window,
                cx,
                move |api| read_message(api, id, part, version),
                |view: &mut Self, result, window, cx| {
                    view.status = None;
                    match result {
                        Ok(msg) => view.put_message(msg, window, cx),
                        Err(e) => view.load_failed(e, window, cx),
                    }
                },
            ));
        }
        cx.notify();
    }

    /// Shows version `shown` of the loaded message.
    fn show_version(&mut self, shown: Shown, window: &mut Window, cx: &mut Context<Self>) {
        if self.shown == shown {
            return;
        }
        let (exchange, frame_of, edits) = (
            self.exchange.take(),
            self.frame_of.take(),
            self.edits.take(),
        );
        self.unload();
        (self.exchange, self.frame_of, self.edits) = (exchange, frame_of, edits);
        self.shown = shown;
        if shown == Shown::Diff {
            if let Some(find) = self.find.take() {
                find.update(cx, |f, cx| f.close(cx));
            }
            if self.mode == Mode::Render {
                self.set_mode(Mode::Pretty, window, cx);
            }
        }
        self.fetch(window, cx);
    }

    /// The `version` kaged reads for what is on screen; `None`: its default.
    pub(super) fn version(&self) -> Option<&'static str> {
        shown_version(self.part, self.shown, self.edits.as_ref())
    }

    /// The loaded exchange in the version on screen, as kaged and the other tools take it.
    fn shown_id(&self) -> Option<String> {
        self.exchange
            .as_deref()
            .map(|id| exchange_at(id, self.version()))
    }

    /// The Diff version is on screen.
    fn diffing(&self) -> bool {
        self.shown == Shown::Diff
    }

    /// Which side of an exchange this view shows from now on (its menus follow it).
    pub(super) fn set_part(&mut self, part: Part) {
        self.part = part;
    }

    /// The Raw editor (subscribe to it for text changes).
    pub(super) fn editor(&self) -> &Entity<EditorState> {
        &self.editor
    }

    /// Opens Find (literal, case-insensitive) searching for `query`.
    pub(super) fn find_text(&mut self, query: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.open_find(window, cx);
        if let Some(find) = &self.find {
            find.update(cx, |f, cx| f.set_query(query, window, cx));
        }
    }

    /// Opens Find on `pattern`: a case-sensitive regex with `regex`, else literal text.
    pub(super) fn find_pattern(
        &mut self,
        pattern: &str,
        regex: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !regex {
            return self.find_text(pattern, window, cx);
        }
        self.open_find(window, cx);
        if let Some(find) = &self.find {
            find.update(cx, |f, cx| f.set_regex_query(pattern, true, window, cx));
        }
    }

    /// Forgets the loaded message and every call about it.
    fn unload(&mut self) {
        self.load = None;
        self.render = None;
        self.msg = None;
        self.exchange = None;
        self.frame_of = None;
        self.edits = None;
        self.shown = Shown::default();
        self.diff = None;
        self.url = None;
        self.status = None;
        self.action = None;
        self.full = false;
        self.cut = false;
        self.loading_full = false;
        self.loading_proto = false;
        self.proto_error = None;
        self.full_task = None;
        self.facts_task = None;
        self.row_edit = None;
        self.forget_selection();
    }

    /// Shows one side of exchange `id` (an edited one as edited), or nothing.
    pub(super) fn load(&mut self, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        self.unload();
        self.facts = None;
        self.exchange.clone_from(&id);
        let Some(id) = id else {
            self.leave_render(window, cx);
            self.set_editor(String::new(), window, cx);
            return;
        };
        self.status = Some("Loading…".into());
        let part = self.part;
        self.load = Some(shared::spawn(
            window,
            cx,
            move |api| async move {
                let mut edits_api = api.clone();
                let args = json!({"id": id});
                // An unedited side reads the same in every version.
                let version = Shown::default().version(part);
                tokio::try_join!(
                    live::call::<Edits>(&mut edits_api, true, "history.edits", args),
                    read_message(api, id, part, version),
                )
            },
            move |view: &mut Self, result: Result<(Edits, Message), String>, window, cx| {
                view.status = None;
                match result {
                    Ok((edits, msg)) => {
                        view.edits = edits.into_side(part);
                        view.put_message(msg, window, cx);
                    }
                    Err(e) => view.load_failed(e, window, cx),
                }
            },
        ));
        cx.notify();
    }

    /// The message could not be read: the text of the one shown before goes, but the start of
    /// a long WebSocket message stays.
    fn load_failed(&mut self, error: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.msg.is_none() {
            self.facts = None;
            self.leave_render(window, cx);
            self.set_editor(String::new(), window, cx);
        }
        self.status = Some(error);
    }

    /// Replaces the text (editable use); forgets any loaded exchange.
    pub(super) fn set_text(&mut self, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.unload();
        self.set_editor(text.to_owned(), window, cx);
        if self.editable {
            self.text_changed(window, cx);
        } else {
            self.leave_render(window, cx);
        }
    }

    /// The Inspector's selection belongs to the text being replaced.
    fn forget_selection(&mut self) {
        self.sel_edit = None;
        self.jwt_edit = None;
        self.selection = None;
        self.selection_task = None;
        self.selection_debounce.cancel();
        self.last_selection = 0..0;
    }

    pub(super) fn text(&self, cx: &App) -> String {
        self.editor.read(cx).value().to_string()
    }

    pub(super) fn selected_range(&self, cx: &App) -> Range<usize> {
        self.editor.read(cx).selected_range()
    }

    pub(super) fn set_status(&mut self, status: Option<String>, cx: &mut Context<Self>) {
        self.status = status;
        cx.notify();
    }

    fn set_editor(&self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        let text = SharedString::from(text);
        self.editor
            .update(cx, |e, cx| e.set_value(text, window, cx));
        self.find_target_replaced(window, cx);
        cx.notify();
    }

    /// `set_value` sends no edit event: an open find bar recomputes its matches.
    fn find_target_replaced(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(find) = &self.find {
            find.update(cx, |f, cx| f.target_replaced(window, cx));
        }
    }

    /// The editor on screen: the Raw editor, or an editable view's preview.
    fn shown_editor(&self) -> &Entity<EditorState> {
        match &self.preview {
            Some(preview) if self.editable && self.mode != Mode::Raw => preview,
            _ => &self.editor,
        }
    }

    /// The text can be edited where it shows.
    fn editing(&self) -> bool {
        self.editable && self.mode == Mode::Raw
    }

    /// The Hex view of an editable HTTP message takes edits, applied with Apply.
    fn hex_editing(&self) -> bool {
        self.editable && self.mode == Mode::Hex && !self.frame && self.language == "http"
    }

    /// Whether the message is an HTML page (Render is offered).
    fn is_html(&self, cx: &App) -> bool {
        match &self.msg {
            Some(msg) if msg.binary => false,
            Some(msg) => {
                kage_query::mime::mime_class(content_type_of(&msg.headers), "")
                    == kage_query::mime::Mime::Html
            }
            None if self.editable && !self.frame => {
                is_html_head(&head_slice(self.editor.read(cx).text(), HEAD_SLICE))
            }
            None => false,
        }
    }

    fn is_protobuf_view(&self) -> bool {
        !self.editable
            && !self.diffing()
            && self.mode == Mode::Pretty
            && self.shown_id().is_some()
            && self
                .msg
                .as_ref()
                .is_some_and(|m| is_protobuf(content_type_of(&m.headers)))
    }

    fn proto_type_text(&self, cx: &App) -> String {
        self.proto_type
            .as_ref()
            .map(|i| i.read(cx).value().trim().to_owned())
            .unwrap_or_default()
    }

    fn ensure_proto_type(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.proto_type.is_some() || !self.is_protobuf_view() {
            return;
        }
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("e.g. acme.v1.Order"));
        self._subscriptions.push(cx.subscribe_in(
            &input,
            window,
            |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.apply_proto_schema(window, cx);
                }
            },
        ));
        self.proto_type = Some(input);
    }

    fn pick_proto_schema(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if cx.global::<Shared>().site.is_none() {
            self.proto_error = Some("Open a project before choosing a schema (.pb) file.".into());
            cx.notify();
            return;
        }
        self.proto_picker = Some(shared::pick_project_path(
            window,
            cx,
            "Choose",
            false,
            |view: &mut Self, picked, window, cx| {
                view.proto_picker = None;
                match picked {
                    Ok(None) => {}
                    Ok(Some(picked)) => {
                        // A copy stays: every decode names it.
                        view.proto_schema = Some(picked.keep());
                        view.proto_error = None;
                        view.ensure_proto_type(window, cx);
                        if view.proto_type_text(cx).is_empty() {
                            if let Some(input) = &view.proto_type {
                                input.update(cx, |s, cx| s.focus(window, cx));
                            }
                        } else {
                            view.render_text(window, cx);
                        }
                    }
                    Err(e) => view.proto_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn apply_proto_schema(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let msg_type = self.proto_type_text(cx);
        match (self.proto_schema.is_some(), msg_type.is_empty()) {
            (true, true) => {
                self.proto_error = Some("Enter a message type, e.g. acme.v1.Order.".into());
                cx.notify();
                return;
            }
            (false, false) => {
                self.proto_error = Some("Choose a schema (.pb) file first.".into());
                cx.notify();
                return;
            }
            _ => self.proto_error = None,
        }
        self.render_text(window, cx);
        cx.notify();
    }

    fn clear_proto_schema(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.proto_schema = None;
        self.proto_error = None;
        self.render_text(window, cx);
        cx.notify();
    }

    /// Switches Render to Pretty once the message is no longer an HTML page; whether it did
    /// (the new mode is rendered then).
    fn leave_render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.mode != Mode::Render || self.modes(cx).contains(&Mode::Render) {
            return false;
        }
        self.set_mode(Mode::Pretty, window, cx);
        true
    }

    /// The modes the header offers: Render only for an HTML page.
    fn modes(&self, cx: &App) -> Vec<Mode> {
        let mut modes = MODES.to_vec();
        if !self.frame && !self.diffing() && self.is_html(cx) {
            modes.push(Mode::Render);
        }
        modes
    }

    /// Replaces the edited text as one undoable edit (previews, facts and owners follow).
    fn apply_text(&mut self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        let editor = self.editor.clone();
        let len = editor.read(cx).value().len();
        editor.update(cx, |e, cx| {
            e.set_selected_range(0..len, cx);
            e.replace(text, window, cx);
        });
        cx.emit(Edited);
        cx.notify();
    }

    /// The Hex view's edited bytes become the request text.
    fn apply_hex(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(preview) = self.preview.clone() else {
            return;
        };
        match hex_to_text(&preview.read(cx).value()) {
            Ok(text) => {
                self.status = None;
                self.apply_text(text, window, cx);
                self.render_text(window, cx);
            }
            Err(e) => {
                self.status = Some(e);
                cx.notify();
            }
        }
    }

    /// Writes the body to a temporary file and opens it in the default browser.
    fn open_in_browser(&mut self, cx: &mut Context<Self>) {
        let body = match &self.msg {
            Some(msg) => msg.body.clone(),
            None => msg::parse(&self.text(cx)).body,
        };
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let path = std::env::temp_dir().join(format!("kage-render-{millis}.html"));
        match std::fs::write(&path, body) {
            Ok(()) => cx.open_url(&format!("file://{}", path.display())),
            Err(e) => {
                self.status = Some(format!("Couldn't write {}: {e}", path.display()));
                cx.notify();
            }
        }
    }

    /// The Inspector edits the message (an editable view, in any mode).
    fn inspector_editing(&self) -> bool {
        self.editable
    }

    /// Opens Inspector row `index` of section `key` (`None`: a new row) for editing.
    fn start_row_edit(
        &mut self,
        key: &'static str,
        index: Option<usize>,
        name: String,
        value: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let facts = self.facts.clone();
        let response = facts.as_ref().is_some_and(|f| !f.request && !f.frame);
        // A multipart part edits its raw content (or a file part's filename), not the
        // shortened text the row shows.
        let value = match (key, index, facts.as_deref()) {
            ("body", Some(i), Some(f)) if f.body_kind == "Multipart" => {
                let text = self.text(cx);
                f.fields
                    .get(i)
                    .and_then(|field| self.body_of(&text).get(field.value.clone()))
                    .map_or(value, str::to_owned)
            }
            _ => value,
        };
        let rename = !(key == "attrs"
            || (key == "body" && facts.as_ref().is_some_and(|f| f.body_kind == "XML")));
        let name_in = cx.new(|cx| InputState::new(window, cx).placeholder("Name"));
        let value_in = cx.new(|cx| InputState::new(window, cx).placeholder("Value"));
        super::fill(&name_in, name.clone(), window, cx);
        super::fill(&value_in, value.clone(), window, cx);
        let extra = (key == "cookies" && response).then(|| {
            let attrs = index
                .and_then(|i| facts.as_ref()?.set_cookie_attrs.get(i).cloned())
                .unwrap_or_default();
            let input = cx.new(|cx| InputState::new(window, cx).placeholder("Attributes"));
            super::fill(&input, attrs, window, cx);
            input
        });
        let focus = if index.is_some() || !rename {
            &value_in
        } else {
            &name_in
        };
        focus.update(cx, |s, cx| s.focus(window, cx));
        let commit = |view: &mut Self,
                      _: &Entity<InputState>,
                      e: &InputEvent,
                      window: &mut Window,
                      cx: &mut Context<Self>| {
            if matches!(e, InputEvent::PressEnter { .. }) {
                view.commit_row_edit(window, cx);
            }
        };
        let mut subscriptions = vec![
            cx.subscribe_in(&name_in, window, commit),
            cx.subscribe_in(&value_in, window, commit),
        ];
        if let Some(extra) = &extra {
            subscriptions.push(cx.subscribe_in(extra, window, commit));
        }
        self.row_edit = Some(RowEdit {
            key,
            index,
            old_name: name,
            old_value: value,
            name: name_in,
            rename,
            value: value_in,
            extra,
            _subscriptions: subscriptions,
        });
        cx.notify();
    }

    /// The facts the Inspector shows, when they still describe `text`.
    fn current_facts(&self, text: &str) -> Result<Arc<Facts>, String> {
        match &self.facts {
            Some(f) if self.facts_hash == text_hash(text) => Ok(f.clone()),
            _ => Err("The message changed; try again".into()),
        }
    }

    /// The edited body of `text` (a frame's whole text).
    fn body_of<'a>(&self, text: &'a str) -> &'a str {
        if self.frame { text } else { msg::split(text).1 }
    }

    /// The text after the row edit, or why it cannot be made.
    fn row_edit_text(&self, edit: &RowEdit, text: &str, cx: &App) -> Result<String, String> {
        let raw_name = edit.name.read(cx).value().to_string();
        let name = raw_name.trim().to_owned();
        let value = edit.value.read(cx).value().to_string();
        let attrs = edit
            .extra
            .as_ref()
            .map(|e| e.read(cx).value().to_string())
            .unwrap_or_default();
        if name.is_empty() {
            return Err("Give the field a name".into());
        }
        let f = self.current_facts(text)?;
        let response = !f.request && !f.frame;
        let span_body = matches!(f.body_kind, "JSON" | "Multipart" | "XML");
        let next = match (edit.key, edit.index) {
            ("attrs", Some(i)) => {
                let label = f.attrs.get(i).map_or("", |(k, _)| *k);
                let field = start_field(f.request, label).ok_or("This attribute cannot change")?;
                msg::set_start_field(text, field, value.trim())
            }
            ("query", Some(i)) => msg::set_query_param(text, i, &name, &value),
            ("query", None) => msg::add_query_param(text, &name, &value),
            ("body", Some(i)) if span_body => {
                // JSON keys may start or end with spaces.
                let new_name = if f.body_kind == "JSON" {
                    raw_name.as_str()
                } else {
                    name.as_str()
                };
                let edits = field_edits(
                    &f,
                    self.body_of(text),
                    i,
                    &edit.old_name,
                    new_name,
                    &edit.old_value,
                    &value,
                )?;
                apply_body_edits(text, self.frame, &edits)
            }
            ("body", None) if span_body => {
                let edit = field_add(&f, self.body_of(text), &name, &value)?;
                apply_body_edits(text, self.frame, &[edit])
            }
            ("body", Some(i)) => msg::set_form_param(text, i, &name, &value),
            ("body", None) => msg::add_form_param(text, &name, &value),
            ("cookies", Some(i)) if response => msg::set_set_cookie(text, i, &name, &value, &attrs),
            ("cookies", None) if response => {
                msg::add_header(text, "Set-Cookie", &set_cookie_line(&name, &value, &attrs))
            }
            ("cookies", Some(_)) => msg::rename_cookie(text, &edit.old_name, &name, &value),
            ("cookies", None) => msg::set_cookie(text, &name, &value),
            ("headers", Some(i)) => msg::set_header(text, i, &name, &value),
            ("headers", None) => msg::add_header(text, &name, &value),
            _ => text.to_owned(),
        };
        if f.body_kind == "JSON"
            && edit.key == "body"
            && serde_json::from_str::<Value>(self.body_of(&next)).is_err()
        {
            return Err("Not valid JSON after the edit".into());
        }
        Ok(next)
    }

    fn commit_row_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.inspector_editing() {
            self.row_edit = None;
            cx.notify();
            return;
        }
        let Some(edit) = self.row_edit.take() else {
            return;
        };
        let text = self.text(cx);
        match self.row_edit_text(&edit, &text, cx) {
            Ok(next) => {
                self.status = None;
                if next != text {
                    self.apply_inspector_text(next, window, cx);
                }
            }
            Err(e) => {
                self.status = Some(e);
                // Keep the edit open so the input is not lost.
                self.row_edit = Some(edit);
            }
        }
        cx.notify();
    }

    fn remove_row(
        &mut self,
        key: &'static str,
        index: usize,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.inspector_editing() {
            return;
        }
        let text = self.text(cx);
        let facts = self.current_facts(&text);
        let next = match (key, &facts) {
            ("query", _) => Ok(msg::remove_query_param(&text, index)),
            ("body", Ok(f)) if matches!(f.body_kind, "JSON" | "Multipart") => {
                field_remove(f, self.body_of(&text), index)
                    .map(|edit| apply_body_edits(&text, self.frame, &[edit]))
                    .and_then(|next| {
                        if f.body_kind == "JSON"
                            && serde_json::from_str::<Value>(self.body_of(&next)).is_err()
                        {
                            Err("Not valid JSON after the edit".to_owned())
                        } else {
                            Ok(next)
                        }
                    })
            }
            ("body", Ok(f)) if f.body_kind == "Form" => Ok(msg::remove_form_param(&text, index)),
            ("body", Err(e)) => Err(e.clone()),
            ("cookies", Ok(f)) if !f.request && !f.frame => {
                // The `index`-th Set-Cookie line among the headers.
                let header = f
                    .headers
                    .iter()
                    .enumerate()
                    .filter(|(_, (k, _))| k.eq_ignore_ascii_case("set-cookie"))
                    .nth(index)
                    .map(|(i, _)| i);
                header
                    .map(|h| msg::remove_header(&text, h))
                    .ok_or_else(|| "The message changed; try again".to_owned())
            }
            ("cookies", _) => Ok(msg::remove_cookie(&text, &name)),
            ("headers", _) => Ok(msg::remove_header(&text, index)),
            _ => return,
        };
        self.row_edit = None;
        match next {
            Ok(next) => {
                self.status = None;
                self.apply_inspector_text(next, window, cx);
            }
            Err(e) => self.set_status(Some(e), cx),
        }
    }

    /// An Inspector edit: the text changes, previews and facts follow at once.
    fn apply_inspector_text(&mut self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_text(text, window, cx);
        if self.mode != Mode::Raw {
            self.render_text(window, cx);
        }
        self.refresh_facts(window, cx);
    }

    /// Opens the JWT editor on `jwt`.
    fn start_jwt_edit(&mut self, jwt: &Jwt, window: &mut Window, cx: &mut Context<Self>) {
        let editor = |value: &Value, window: &mut Window, cx: &mut Context<Self>| {
            let state = editor_state("json", window, cx);
            let text = serde_json::to_string_pretty(value).unwrap_or_default();
            state.update(cx, |e, cx| e.set_value(text, window, cx));
            state
        };
        let header = editor(&jwt.header, window, cx);
        let payload = editor(&jwt.payload, window, cx);
        let sign = match jwt.alg.as_str() {
            "HS256" => 2,
            "HS384" => 3,
            "HS512" => 4,
            _ => 0,
        };
        self.jwt_edit = Some(JwtEdit {
            token: jwt.token.clone(),
            header,
            payload,
            sign,
            key: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("HMAC key")
                    .masked(true)
            }),
        });
        cx.notify();
    }

    /// Rebuilds the edited JWT (signed as chosen) and puts it in place of the old one.
    fn apply_jwt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(edit) = &self.jwt_edit else { return };
        let parse = |state: &Entity<EditorState>, what: &str| {
            serde_json::from_str::<Value>(&state.read(cx).value())
                .map_err(|e| format!("JWT {what}: {e}"))
        };
        let (mut header, payload) = match (
            parse(&edit.header, "header"),
            parse(&edit.payload, "payload"),
        ) {
            (Ok(h), Ok(p)) => (h, p),
            (Err(e), _) | (_, Err(e)) => return self.set_status(Some(e), cx),
        };
        // Setting `alg` indexes the header, which panics on a non-object.
        if edit.sign != 0 && !header.is_object() {
            return self.set_status(Some("JWT header: expected a JSON object".into()), cx);
        }
        let old = edit.token.clone();
        let signature = old.splitn(3, '.').nth(2).unwrap_or_default().to_owned();
        match edit.sign {
            0 => {
                let new = format!("{}.{}.{signature}", jwt_part(&header), jwt_part(&payload));
                self.replace_jwt(&old, &new, window, cx);
            }
            1 => {
                header["alg"] = json!("none");
                let new = format!("{}.{}.", jwt_part(&header), jwt_part(&payload));
                self.replace_jwt(&old, &new, window, cx);
            }
            sign => {
                header["alg"] = json!(JWT_SIGNS[sign]);
                let key = edit.key.read(cx).value().to_string();
                let data = STANDARD.encode(serde_json::to_vec(&header).unwrap_or_default());
                self.action = Some(shared::request(
                    window,
                    cx,
                    false,
                    "codec.bake",
                    json!({"data": data, "b64": true, "recipe": [["jwt_sign", payload, key]]}),
                    move |view: &mut Self, result: Result<Codec, String>, window, cx| match result
                        .map(|c| c.text().map(str::to_owned))
                    {
                        Ok(Some(new)) => view.replace_jwt(&old, &new, window, cx),
                        Ok(None) => view.set_status(Some("Signing gave no token".into()), cx),
                        Err(e) => view.set_status(Some(e), cx),
                    },
                ));
            }
        }
    }

    fn replace_jwt(&mut self, old: &str, new: &str, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.text(cx);
        if !text.contains(old) {
            return self.set_status(Some("The token is no longer in the message".into()), cx);
        }
        self.jwt_edit = None;
        self.status = None;
        self.apply_inspector_text(text.replace(old, new), window, cx);
    }

    /// The edited decoded selection, encoded again with the decode's recipe, replaces the
    /// selection ("Re-encode & apply").
    fn reencode_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.editing() {
            return;
        }
        let (Some(sel), Some(input)) = (&self.selection, &self.sel_edit) else {
            return;
        };
        let Some(steps) = sel.decoded.as_ref().map(|d| d.steps.clone()) else {
            return;
        };
        let edited = input.read(cx).value().to_string();
        let expected = sel.text.clone();
        let range = self.last_selection.clone();
        let editor = self.editor.clone();
        self.action = Some(shared::request(
            window,
            cx,
            false,
            "codec.unbake",
            json!({"data": STANDARD.encode(edited.as_bytes()), "b64": true, "recipe": steps}),
            move |view: &mut Self, result: Result<Codec, String>, window, cx| match result
                .map(|c| c.text().map(str::to_owned))
            {
                Ok(Some(out)) => view.replace_range(&editor, range, &expected, out, window, cx),
                Ok(None) => view.set_status(Some("The re-encoded value is binary".into()), cx),
                Err(e) => view.set_status(Some(e), cx),
            },
        ));
    }

    /// The message as text: the loaded exchange's, else the editor's.
    fn message_text(&self, cx: &App) -> String {
        match &self.msg {
            Some(msg) => raw_text(msg),
            None => self.text(cx),
        }
    }

    /// An edit in an editable view: previews and facts follow.
    fn text_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mode != Mode::Raw && !self.leave_render(window, cx) {
            self.render_text(window, cx);
        }
        if self.inspector_open {
            self.facts_debounce
                .schedule(window, cx, 300, Self::refresh_facts);
        }
    }

    /// Builds the text for the current mode off the UI thread, then shows it.
    fn render_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.loading_proto = false;
        if self.editable {
            return self.render_preview(window, cx);
        }
        if self.diffing() {
            return self.render_diff(window, cx);
        }
        let Some(msg) = self.msg.clone() else { return };
        let mode = self.mode;
        let opts = ViewOpts {
            invisibles: self.invisibles,
            full: self.full,
        };
        let content_type = content_type_of(&msg.headers).to_owned();
        if mode == Mode::Hex
            && msg.binary
            && let Some(id) = self.shown_id()
        {
            let part = self.part.as_str();
            self.status = Some("Loading…".into());
            self.render = Some(shared::spawn(
                window,
                cx,
                move |api| async move {
                    let bytes = shared::read_blob(api, id, part, opts.hex_max()).await?;
                    Ok(hex_text(&msg.head, &bytes, msg.body_total, opts))
                },
                move |view: &mut Self, result, window, cx| {
                    view.status = None;
                    match result {
                        Ok(text) => {
                            view.cut = false;
                            view.set_editor(text, window, cx)
                        }
                        Err(e) => view.status = Some(e),
                    }
                },
            ));
            return;
        }
        if mode == Mode::Pretty
            && let Some(id) = self.shown_id()
            && is_protobuf(&content_type)
        {
            self.ensure_proto_type(window, cx);
            let part = self.part.as_str();
            let ct = content_type.to_ascii_lowercase();
            let bare = !ct.starts_with("application/grpc");
            // A gRPC-Web text body is base64 already; the daemon decodes it as such.
            let text_body = ct.starts_with("application/grpc-web-text");
            // Frames are compressed per `grpc-encoding`, which the blob read does not undo.
            let encoding = msg
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("grpc-encoding"))
                .map(|(_, v)| v.trim().to_owned());
            let schema = match (&self.proto_schema, self.proto_type_text(cx)) {
                (Some(path), ty) if !ty.is_empty() => Some((path.clone(), ty)),
                _ => None,
            };
            self.status = Some("Loading…".into());
            self.loading_proto = true;
            self.render = Some(shared::spawn(
                window,
                cx,
                move |mut api| async move {
                    let head = head_text(&msg.head);
                    let outcome = async {
                        let bytes = shared::read_blob(api.clone(), id, part, PROTO_MAX)
                            .await
                            .map_err(|e| (e, None))?;
                        let body = if text_body {
                            String::from_utf8_lossy(&bytes).into_owned()
                        } else {
                            STANDARD.encode(&bytes)
                        };
                        let mut typed_error = None;
                        let typed = if let Some((path, msg_type)) = schema {
                            let args = grpc_decode_args(
                                body.clone(),
                                bare,
                                encoding.clone(),
                                Some((&path, &msg_type)),
                            );
                            match live::call::<Value>(&mut api, true, "grpc.decode", args).await {
                                Ok(value) => match proto_decode_error(&value) {
                                    Some(err) => {
                                        typed_error = Some(err);
                                        None
                                    }
                                    None => Some(value),
                                },
                                Err(err) => {
                                    typed_error = Some(err);
                                    None
                                }
                            }
                        } else {
                            None
                        };
                        // Keep the schemaless view available when typed decode fails.
                        let value = match typed {
                            Some(value) => value,
                            None => {
                                let args = grpc_decode_args(body, bare, encoding, None);
                                live::call::<Value>(&mut api, true, "grpc.decode", args)
                                    .await
                                    .map_err(|e| (e, typed_error.clone()))?
                            }
                        };
                        Ok::<_, (String, Option<String>)>((value, typed_error))
                    }
                    .await;
                    Ok(match outcome {
                        Ok((value, typed_error)) => {
                            let json = serde_json::to_string_pretty(&value).unwrap_or_default();
                            let (body, cut) = capped(&json, json.len(), opts);
                            let err =
                                typed_error.map(|e| format!("{e}. Showing schemaless fields."));
                            (format!("{head}\n\n{body}"), cut, err)
                        }
                        Err((e, typed_error)) => (
                            format!(
                                "{head}\n\n{}\n[protobuf decode failed: {e}]",
                                binary_note(&msg)
                            ),
                            false,
                            typed_error.or(Some(e)),
                        ),
                    })
                },
                move |view: &mut Self,
                      result: Result<(String, bool, Option<String>), String>,
                      window,
                      cx| {
                    view.status = None;
                    view.loading_proto = false;
                    match result {
                        Ok((text, cut, proto_error)) => {
                            view.cut = cut;
                            view.proto_error = proto_error;
                            view.set_editor(text, window, cx)
                        }
                        Err(e) => view.status = Some(e),
                    }
                },
            ));
            return;
        }
        // Leaving Hex drops a pending blob read: its "Loading…" goes with it.
        self.status = None;
        let frame = self
            .frame
            .then(|| self.frame_bytes.clone().unwrap_or_default());
        let warm =
            frame.is_none() && mode != Mode::Hex && mode != Mode::Render && self.language == "http";
        let job = cx.global::<Shared>().runtime.spawn_blocking(move || {
            let out = match frame {
                Some(bytes) => frame_text(&msg, &bytes, mode, opts),
                None => view_text(&msg, mode, opts),
            };
            if warm {
                let _ = highlight::lex(highlight::Lang::Http, &out.0);
            }
            out
        });
        self.render = Some(cx.spawn_in(window, async move |view, cx| {
            let Ok((text, cut)) = job.await else { return };
            let _ = view.update_in(cx, |view, window, cx| {
                view.cut = cut;
                view.set_editor(text, window, cx)
            });
        }));
    }

    /// Compares both versions of the loaded message off the UI thread, then shows the diff.
    fn render_diff(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(loaded) = self.msg.clone() else {
            return;
        };
        let (part, mode) = (self.part, self.mode);
        let apart = Shown::apart_version(part);
        let opts = ViewOpts {
            invisibles: self.invisibles,
            full: false,
        };
        let frame_bytes = self.frame_bytes.clone();
        let (exchange, frame_of) = (self.exchange.clone(), self.frame_of.clone());
        self.status = Some("Loading…".into());
        self.render = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let frame = frame_of.is_some();
                let (loaded, other) = if let Some((socket, seq)) = frame_of {
                    let args = json!({"id": exchange_at(&socket, Some(apart)), "seq": seq});
                    let m: WsMsg = live::call(&mut api, true, "ws.message", args).await?;
                    let (other, bytes) = frame_message(&m);
                    let loaded = DiffInput {
                        msg: loaded,
                        bytes: frame_bytes.map(|b| b.to_vec()),
                    };
                    let other = DiffInput {
                        msg: Arc::new(other),
                        bytes: Some(bytes),
                    };
                    (loaded, other)
                } else {
                    let id = exchange.unwrap_or_default();
                    let other = read_message(api.clone(), id.clone(), part, Some(apart)).await?;
                    let hex = loaded.binary || other.binary;
                    let side = async |msg: Arc<Message>, version| {
                        let bytes = if hex {
                            let id = exchange_at(&id, version);
                            let body =
                                shared::read_blob(api.clone(), id, part.as_str(), DIFF_HEX_MAX);
                            Some(body.await?)
                        } else {
                            None
                        };
                        Ok::<_, String>(DiffInput { msg, bytes })
                    };
                    (
                        side(loaded, None).await?,
                        side(Arc::new(other), Some(apart)).await?,
                    )
                };
                tokio::task::spawn_blocking(move || match part {
                    Part::Req => compare(&other, &loaded, frame, mode, opts),
                    Part::Resp => compare(&loaded, &other, frame, mode, opts),
                })
                .await
                .map_err(|e| e.to_string())?
            },
            |view: &mut Self, result: Result<Compared, String>, _, cx| {
                view.status = None;
                match result {
                    Ok(c) => {
                        let state = match view.diff.take() {
                            Some(pane) => pane.state,
                            None => cx.new(|cx| {
                                DiffState::new([], cx).with_inline_unit(Some(DiffInlineUnit::Word))
                            }),
                        };
                        state.update(cx, |d, cx| d.set_files(c.files, cx));
                        view.diff = Some(DiffPane {
                            state,
                            equal: c.equal,
                            partial: c.partial,
                        });
                    }
                    Err(e) => view.status = Some(e),
                }
            },
        ));
    }

    /// Pretty or Hex of the edited text, in the preview editor.
    fn render_preview(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mode == Mode::Raw {
            self.render = None;
            return;
        }
        let lang = if matches!(self.mode, Mode::Hex | Mode::Render) {
            "text"
        } else {
            self.language
        };
        let invisibles = self.invisibles;
        let hex = self.mode == Mode::Hex;
        let render = self.mode == Mode::Render;
        let preview = match &self.preview {
            Some(preview) => preview.clone(),
            None => {
                let preview = editor_state(lang, window, cx);
                self._subscriptions.push(cx.observe_in(
                    &preview,
                    window,
                    |view, editor, window, cx| view.selection_moved(&editor, window, cx),
                ));
                self.preview = Some(preview.clone());
                preview
            }
        };
        preview.update(cx, |e, cx| {
            e.set_highlighter(lang, cx);
            e.set_soft_wrap(!hex, window, cx);
            e.set_show_whitespaces(invisibles, window, cx);
        });
        let text = self.text(cx);
        let update_length = self.update_length();
        let json = self.language == "json";
        let binary_frame = self.frame && self.frame_binary;
        let warm = !hex && !render && self.language == "http";
        let job = cx.global::<Shared>().runtime.spawn_blocking(move || {
            let out = if render {
                pretty::html_text(view_prefix(msg::split(&text).1))
            } else if hex && binary_frame {
                // A binary frame is typed as base64: its decoded bytes.
                match STANDARD.decode(text.trim()) {
                    Ok(bytes) => hexdump(&bytes),
                    Err(_) => "[not valid base64]".to_owned(),
                }
            } else if hex && json {
                // A JSON message (WebSocket) has no HTTP head to rebuild: its bytes as they are.
                hexdump(text.as_bytes())
            } else if hex {
                hex_pairs(msg::to_wire_with(&text, update_length).as_bytes())
            } else if json {
                pretty::pretty_body("application/json", &text).unwrap_or(text)
            } else {
                pretty::pretty_message(&text)
            };
            if warm {
                let _ = highlight::lex(highlight::Lang::Http, &out);
            }
            out
        });
        let target = preview.clone();
        self.render = Some(cx.spawn_in(window, async move |view, cx| {
            let Ok(text) = job.await else { return };
            let _ = target.update_in(cx, |e, window, cx| {
                e.set_value(SharedString::from(text), window, cx)
            });
            let _ = view.update_in(cx, |view, window, cx| view.find_target_replaced(window, cx));
        }));
        if let Some(find) = &self.find {
            find.update(cx, |f, cx| f.set_target(preview, false, window, cx));
        }
    }

    fn set_mode(&mut self, mode: Mode, window: &mut Window, cx: &mut Context<Self>) {
        if self.mode == mode {
            return;
        }
        self.row_edit = None;
        self.mode = mode;
        if !self.editable {
            let lang = if matches!(mode, Mode::Hex | Mode::Render) {
                "text"
            } else {
                self.language
            };
            self.editor.update(cx, |e, cx| {
                e.set_highlighter(lang, cx);
                e.set_soft_wrap(mode != Mode::Hex, window, cx);
            });
        } else if mode == Mode::Raw
            && let Some(find) = &self.find
        {
            let editor = self.editor.clone();
            find.update(cx, |f, cx| f.set_target(editor, true, window, cx));
        }
        self.render_text(window, cx);
        cx.notify();
    }

    fn toggle_invisibles(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.invisibles = on;
        self.line_ends.set(on && self.language == "http");
        let editable = self.editable;
        self.editor.update(cx, |e, cx| {
            e.set_show_whitespaces(on, window, cx);
            if editable {
                // Refetch the line-end hints now rather than on the next edit.
                e.refresh(cx);
            }
        });
        if let Some(preview) = &self.preview {
            preview.update(cx, |e, cx| e.set_show_whitespaces(on, window, cx));
        }
        if !self.editable {
            self.render_text(window, cx);
        }
        cx.notify();
    }

    fn open_find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Find searches the editor, which the diff replaces.
        if self.diffing() {
            return;
        }
        let target = self.shown_editor().clone();
        let editing = self.editing();
        let find = match &self.find {
            Some(find) => find.clone(),
            None => {
                let find = cx.new(|cx| FindBar::new(target.clone(), editing, window, cx));
                self._subscriptions.push(cx.subscribe_in(
                    &find,
                    window,
                    |view, _, _: &FindClosed, window, cx| view.close_find(window, cx),
                ));
                self.find = Some(find.clone());
                find
            }
        };
        find.update(cx, |f, cx| {
            f.set_target(target, editing, window, cx);
            f.focus(window, cx);
        });
        cx.notify();
    }

    fn close_find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(find) = self.find.take() {
            find.update(cx, |f, cx| f.close(cx));
        }
        let editor = self.shown_editor().clone();
        editor.update(cx, |e, cx| e.focus(window, cx));
        cx.notify();
    }

    fn toggle_inspector(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.inspector_open = !self.inspector_open;
        if self.inspector_open {
            self.refresh_facts(window, cx);
            let editor = self.shown_editor().clone();
            self.last_selection = 0..0;
            self.selection_moved(&editor, window, cx);
        }
        cx.notify();
    }

    /// Recomputes the Inspector's facts off the UI thread.
    fn refresh_facts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.inspector_open {
            return;
        }
        let frame = self.frame.then(|| match (&self.msg, &self.frame_bytes) {
            (Some(msg), Some(bytes)) => (msg.body.clone(), msg.binary.then(|| bytes.to_vec())),
            _ => {
                let text = self.text(cx);
                let bytes = self
                    .frame_binary
                    .then(|| STANDARD.decode(text.trim()).ok())
                    .flatten();
                (text, bytes)
            }
        });
        let text = if frame.is_some() {
            String::new()
        } else {
            self.message_text(cx)
        };
        let job = cx
            .global::<Shared>()
            .runtime
            .spawn_blocking(move || match frame {
                Some((text, bytes)) => (
                    inspector::frame_facts(&text, bytes.as_deref()),
                    text_hash(&text),
                ),
                None => (inspector::facts(&text), text_hash(&text)),
            });
        self.facts_task = Some(cx.spawn_in(window, async move |view, cx| {
            let Ok((facts, hash)) = job.await else { return };
            let _ = view.update(cx, |view, cx| {
                view.facts = Some(Arc::new(facts));
                view.facts_hash = hash;
                cx.notify();
            });
        }));
    }

    /// The editor notified: a changed selection is decoded for the Inspector.
    fn selection_moved(
        &mut self,
        editor: &Entity<EditorState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.inspector_open {
            return;
        }
        let range = editor.read(cx).selected_range();
        if range == self.last_selection {
            return;
        }
        self.last_selection = range;
        self.selection_debounce
            .schedule(window, cx, 250, Self::decode_selection);
    }

    fn decode_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.shown_editor().read(cx).selected_value().to_string();
        if text.is_empty() || text.len() > SELECTION_MAX {
            self.selection = None;
            self.selection_task = None;
            cx.notify();
            return;
        }
        self.selection = Some(SelectionInfo {
            text: text.clone(),
            ..SelectionInfo::default()
        });
        self.sel_edit = None;
        self.selection_task = Some(shared::request(
            window,
            cx,
            false,
            "codec.decode",
            json!({"data": STANDARD.encode(text.as_bytes()), "b64": true}),
            move |view: &mut Self, result: Result<Codec, String>, window, cx| {
                let editable = view.editing();
                let Some(sel) = view.selection.as_mut().filter(|s| s.text == text) else {
                    return;
                };
                if let Ok(codec) = result
                    && !codec.recipe.is_empty()
                {
                    let decoded = codec.text().map(str::to_owned);
                    sel.decoded = Some(Decoded {
                        text: decoded.clone(),
                        recipe: codec.recipe_names(),
                        steps: codec.recipe.clone(),
                    });
                    if editable && let Some(decoded) = decoded {
                        let input = cx.new(|cx| InputState::new(window, cx));
                        super::fill(&input, decoded, window, cx);
                        view.sel_edit = Some(input);
                    }
                }
            },
        ));
        cx.notify();
    }

    /// Runs `op` (a `codec.bake` step, or `smart`) over the selection; replaces it in an
    /// editable Raw view, else shows the result in the Inspector.
    fn convert(&mut self, op: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        let editor = self.shown_editor().clone();
        let range = editor.read(cx).selected_range();
        let selected = editor.read(cx).selected_value().to_string();
        if selected.is_empty() {
            self.set_status(Some("Select some text first".into()), cx);
            return;
        }
        let apply = self.editing();
        let data = STANDARD.encode(selected.as_bytes());
        let (f, args) = if op == "smart" {
            ("codec.decode", json!({"data": data, "b64": true}))
        } else {
            (
                "codec.bake",
                json!({"data": data, "b64": true, "recipe": [op]}),
            )
        };
        self.action = Some(shared::request(
            window,
            cx,
            false,
            f,
            args,
            move |view: &mut Self, result: Result<Codec, String>, window, cx| {
                let codec = match result {
                    Ok(codec) => codec,
                    Err(e) => {
                        view.status = Some(e);
                        return;
                    }
                };
                let Some(out) = codec.text().map(str::to_owned) else {
                    view.status = Some("Result is binary — open it in Decoder".into());
                    return;
                };
                if !apply {
                    if !view.inspector_open {
                        view.inspector_open = true;
                        view.refresh_facts(window, cx);
                    }
                    // The same selection is not decoded again over this result.
                    view.last_selection = range;
                    let sel = view.selection.get_or_insert_with(SelectionInfo::default);
                    sel.text = selected;
                    sel.result = Some(out);
                    return;
                }
                view.replace_range(&editor, range, &selected, out, window, cx);
            },
        ));
    }

    /// Replaces `range` with `with` when it still holds `expected`.
    fn replace_range(
        &mut self,
        editor: &Entity<EditorState>,
        range: Range<usize>,
        expected: &str,
        with: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let unchanged = editor
            .read(cx)
            .value()
            .get(range.clone())
            .is_some_and(|t| t == expected);
        if !unchanged {
            self.status = Some("The selection changed; nothing replaced".into());
            cx.notify();
            return;
        }
        editor.update(cx, |e, cx| {
            e.set_selected_range(range, cx);
            e.replace(with, window, cx);
        });
    }

    /// The decoded selection replaces it ("Apply decoded").
    fn apply_decoded(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.editing() {
            return;
        }
        let Some(sel) = &self.selection else { return };
        let Some(decoded) = sel.decoded.as_ref().and_then(|d| d.text.clone()) else {
            return;
        };
        let expected = sel.text.clone();
        let editor = self.editor.clone();
        let range = editor.read(cx).selected_range();
        self.replace_range(&editor, range, &expected, decoded, window, cx);
    }

    /// The edited request's absolute URL, from the origin and the request line.
    fn edited_url(&self, cx: &App) -> Option<String> {
        let origin = self.origin.as_deref()?;
        let text = self.text(cx);
        Some(msg::target_url(
            origin,
            text.lines().next().unwrap_or_default(),
        ))
    }

    fn emit(&self, event: ToolEvent, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(send) = self.send.clone() {
            send(event, window, cx);
        }
    }

    /// "Send to Repeater / Intruder": the edited request, or the loaded exchange.
    fn send_request(&mut self, tool: Tool, window: &mut Window, cx: &mut Context<Self>) {
        if self.editable {
            match self.edited_url(cx) {
                Some(url) => {
                    let text = self.text(cx);
                    self.emit(
                        ToolEvent::SendTo(tool, Handoff::Request { text, url }),
                        window,
                        cx,
                    );
                }
                None => self.set_status(Some("Set a target first".into()), cx),
            }
            return;
        }
        match (self.shown_id(), self.url.clone()) {
            (Some(id), Some(url)) => self.emit(
                ToolEvent::SendTo(tool, Handoff::Exchange { id, url }),
                window,
                cx,
            ),
            (Some(_), None) => self.set_status(Some("The request is not loaded".into()), cx),
            (None, _) => {}
        }
    }

    /// ⌘R / ⌘I: the recorded request on screen; elsewhere the view around this one sends its
    /// selection.
    fn send_shown(&mut self, tool: Tool, window: &mut Window, cx: &mut Context<Self>) {
        let request = !self.editable && self.part == Part::Req && self.exchange.is_some();
        if request && self.send.is_some() {
            self.send_request(tool, window, cx);
        } else {
            cx.propagate();
        }
    }

    fn send_text(
        &mut self,
        tool: Tool,
        selection: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if selection {
            let selected = self.shown_editor().read(cx).selected_value().to_string();
            if !selected.is_empty() {
                self.emit(ToolEvent::SendTo(tool, Handoff::Text(selected)), window, cx);
                return;
            }
        }
        if !self.editable {
            let recorded = self.exchange.is_some() || self.frame_of.is_some();
            if recorded && self.msg.is_none() {
                return self.set_status(Some("The message is not loaded".into()), cx);
            }
            if self.frame
                && let Some(bytes) = &self.frame_bytes
            {
                self.emit(
                    ToolEvent::SendTo(tool, Handoff::Bytes((**bytes).clone())),
                    window,
                    cx,
                );
                return;
            }
            if let (Some(id), Some(msg)) = (self.shown_id(), self.msg.as_ref())
                && (msg.binary || msg.truncated || msg.non_utf8)
            {
                let part = self.part.as_str();
                self.action = Some(shared::spawn(
                    window,
                    cx,
                    move |api| shared::read_raw_message(api, id, part, HANDOFF_MAX),
                    move |view: &mut Self, result: Result<Vec<u8>, String>, window, cx| match result
                    {
                        Ok(bytes) => {
                            view.emit(ToolEvent::SendTo(tool, Handoff::Bytes(bytes)), window, cx)
                        }
                        Err(e) => view.status = Some(e),
                    },
                ));
                return;
            }
        }
        let text = self.message_text(cx);
        self.emit(ToolEvent::SendTo(tool, Handoff::Text(text)), window, cx);
    }

    fn copy_as(&mut self, kind: Snippet, window: &mut Window, cx: &mut Context<Self>) {
        let done = format!("Copied as {}", kind.label());
        if !self.editable {
            let Some(id) = self.shown_id() else {
                return;
            };
            let mut args = json!({"id": id, "format": kind.format()});
            if let Some(version) = self.version() {
                args["version"] = version.into();
            }
            #[derive(Deserialize)]
            struct Text {
                text: String,
            }
            self.action = Some(shared::request(
                window,
                cx,
                true,
                "export.snippet",
                args,
                move |view: &mut Self, result: Result<Text, String>, _, cx| match result {
                    Ok(t) => {
                        cx.write_to_clipboard(ClipboardItem::new_string(t.text));
                        view.status = Some(done);
                    }
                    Err(e) => view.status = Some(e),
                },
            ));
            return;
        }
        let Some(url) = self.edited_url(cx) else {
            self.set_status(Some("Set a target first".into()), cx);
            return;
        };
        let text = msg::snippet(&self.text(cx), &url, kind, self.update_length());
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.set_status(Some(done), cx);
    }

    /// Copies the URL of the request on screen.
    fn copy_url(&mut self, cx: &mut Context<Self>) {
        let url = if self.editable {
            self.edited_url(cx)
        } else {
            self.url.clone()
        };
        match url {
            Some(url) => cx.write_to_clipboard(ClipboardItem::new_string(url)),
            None if self.editable => self.set_status(Some("Set a target first".into()), cx),
            None => self.set_status(Some("The request is not loaded".into()), cx),
        }
    }

    /// Inserts `text` at the cursor, then selects `select` (a byte range inside it).
    fn insert(
        &mut self,
        text: &'static str,
        select: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.editing() {
            return;
        }
        self.editor.update(cx, |e, cx| {
            let start = e.selected_range().start;
            e.replace(text, window, cx);
            if let Some(r) = select {
                e.set_selected_range(start + r.start..start + r.end, cx);
            }
            e.focus(window, cx);
        });
    }

    /// "Load full": the body up to `FULL_MAX`.
    fn load_full(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(id), Some(msg)) = (self.shown_id(), self.msg.clone()) else {
            return;
        };
        if msg.binary {
            // Raw and Pretty only name a binary body; Hex reads the blob up to `FULL_MAX`.
            self.full = true;
            self.render_text(window, cx);
            cx.notify();
            return;
        }
        let part = self.part.as_str();
        self.status = Some("Loading…".into());
        self.loading_full = true;
        self.full_task = Some(shared::spawn(
            window,
            cx,
            move |api| async move { shared::read_blob(api, id, part, FULL_MAX).await },
            move |view: &mut Self, result: Result<Vec<u8>, String>, window, cx| {
                view.status = None;
                view.loading_full = false;
                match result {
                    Ok(bytes) => {
                        let mut full = (*msg).clone();
                        full.body_total = full.body_total.max(bytes.len() as u64);
                        let content_type = msg
                            .headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map_or("", |(_, v)| v.as_str());
                        full.body = kage_charset::decode(content_type, &bytes).into_owned();
                        full.truncated = false;
                        view.msg = Some(Arc::new(full));
                        view.full = true;
                        view.render_text(window, cx);
                        view.refresh_facts(window, cx);
                    }
                    Err(e) => view.status = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// "Save body…": streams the whole body into a file the user picks.
    fn save_body(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(id), Some(msg)) = (self.shown_id(), self.msg.clone()) else {
            return;
        };
        let part = self.part.as_str();
        let name = format!(
            "kage-{}-{part}{}.{}",
            plain_id(&id),
            self.version().map(|v| format!("-{v}")).unwrap_or_default(),
            body_extension(content_type_of(&msg.headers))
        );
        let choice = cx.prompt_for_new_path(&downloads_dir(), Some(&name));
        let runtime = cx.global::<Shared>().runtime.clone();
        let api = cx.global::<Shared>().api.clone();
        self.action = Some(cx.spawn_in(window, async move |view, cx| {
            let Ok(Ok(Some(path))) = choice.await else {
                return;
            };
            let _ = view.update(cx, |view, cx| view.set_status(Some("Saving…".into()), cx));
            let result = match api {
                None => Err("Not connected to kaged".to_owned()),
                Some(api) => {
                    let target = path.clone();
                    runtime
                        .spawn(shared::save_blob(api, id, part, target))
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|r| r)
                }
            };
            let _ = view.update(cx, |view, cx| {
                view.status = Some(match result {
                    Ok(n) => format!("Saved {n} bytes to {}", path.display()),
                    Err(e) => format!("Cannot save the body: {e}"),
                });
                cx.notify();
            });
        }));
    }

    /// The right-click menu of the shown editor.
    fn context_menu(&self, menu: NativeMenu, cx: &App) -> NativeMenu {
        let editor = self.shown_editor().read(cx);
        let has_selection = !editor.selected_range().is_empty();
        let editing = self.editing();
        let can_send = self.send.is_some();
        // A WebSocket frame is no HTTP request.
        let has_request = !self.frame && (self.editable || self.exchange.is_some());
        let request = self.part == Part::Req;
        // Read-only views show the result in the Inspector; native submenus cannot be
        // disabled, so without a selection the entry is a plain disabled item.
        let mut menu = if has_selection {
            let mut convert = NativeMenu::new();
            for (label, op) in CONVERTS {
                convert = convert.menu(label, convert_action(op));
            }
            menu.submenu("Convert selection", convert)
        } else {
            menu.menu_with_disabled("Convert selection", true, Box::new(SmartDecode))
        }
        .separator();
        menu = menu
            .menu_with_disabled(
                "Send to Repeater",
                !(can_send && has_request && request),
                Box::new(SendToRepeaterMsg),
            )
            .menu_with_disabled(
                "Send to Intruder",
                !(can_send && has_request && request),
                Box::new(SendToIntruderMsg),
            );
        if !self.frame && !self.editable && request && self.shown_id().is_some() {
            menu = menu.menu_with_disabled(
                "Test hook on this exchange",
                !(can_send && self.url.is_some()),
                Box::new(TestHookOnExchange),
            );
        }
        menu = menu
            .menu_with_disabled(
                "Send selection to Decoder",
                !can_send,
                Box::new(SendToDecoder),
            )
            .menu_with_disabled(
                "Send to Comparer",
                !can_send || self.frame,
                Box::new(SendToComparer),
            );
        if has_request && request {
            menu = menu.submenu(
                "Copy as",
                NativeMenu::new()
                    .menu("cURL", Box::new(CopyAsCurl))
                    .menu("Python requests", Box::new(CopyAsPython))
                    .menu("Raw HTTP", Box::new(CopyAsRaw)),
            );
            menu = menu.menu("Copy URL", Box::new(CopyUrl));
        }
        if editing {
            menu = menu.submenu(
                "Insert",
                NativeMenu::new()
                    .menu("OAST placeholder {{oast}}", Box::new(InsertOast))
                    .menu(
                        "Secret placeholder {{secret:LABEL}}",
                        Box::new(InsertSecret),
                    )
                    .menu(
                        "Account placeholder {{acct:NAME.password}}",
                        Box::new(InsertAccount),
                    ),
            );
        }
        default_context_menu(menu.separator(), editor.context_menu_capabilities())
    }

    /// The right-click menu of the diff: hands on the version kaged keeps as the message (the
    /// request the server got, the response it gave).
    fn diff_menu(view: &WeakEntity<Self>, menu: PopupMenu, cx: &App) -> PopupMenu {
        let Some(this) = view.upgrade() else {
            return menu;
        };
        let this = this.read(cx);
        let can_send = this.send.is_some();
        let item =
            |label: String, enabled: bool, act: fn(&mut Self, &mut Window, &mut Context<Self>)| {
                let view = view.clone();
                PopupMenuItem::new(label)
                    .disabled(!enabled)
                    .on_click(move |_, window, cx| {
                        let _ = view.update(cx, |v, cx| act(v, window, cx));
                    })
            };
        let mut menu = menu;
        if !this.frame && this.part == Part::Req {
            menu = menu
                .item(item("Send to Repeater".into(), can_send, |v, w, cx| {
                    v.send_request(Tool::Repeater, w, cx)
                }))
                .item(item("Send to Intruder".into(), can_send, |v, w, cx| {
                    v.send_request(Tool::Intruder, w, cx)
                }));
            if !this.editable && this.shown_id().is_some() {
                menu = menu.item(item(
                    "Test hook on this exchange".into(),
                    can_send && this.url.is_some(),
                    |v, w, cx| v.send_request(Tool::Scripts, w, cx),
                ));
            }
        }
        menu = menu.item(item("Send to Decoder".into(), can_send, |v, w, cx| {
            v.send_text(Tool::Decoder, false, w, cx)
        }));
        if !this.frame {
            menu = menu.item(item("Send to Comparer".into(), can_send, |v, w, cx| {
                v.send_text(Tool::Comparer, false, w, cx)
            }));
            if this.part == Part::Req {
                menu = menu
                    .separator()
                    .item(item("Copy as cURL".into(), true, |v, w, cx| {
                        v.copy_as(Snippet::Curl, w, cx)
                    }))
                    .item(item("Copy as Python requests".into(), true, |v, w, cx| {
                        v.copy_as(Snippet::Python, w, cx)
                    }))
                    .item(item("Copy as Raw HTTP".into(), true, |v, w, cx| {
                        v.copy_as(Snippet::Raw, w, cx)
                    }))
                    .item(item("Copy URL".into(), true, |v, _, cx| v.copy_url(cx)));
            }
        }
        menu
    }

    /// The diff of an edited message's versions.
    fn diff_body(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let body = div().id("message-diff").size_full();
        let Some(diff) = &self.diff else {
            return body;
        };
        if !diff.equal {
            return body.child(
                DiffElement::new(&diff.state)
                    .line_number(true)
                    .header_visible(false)
                    .soft_wrap(true),
            );
        }
        let text = if diff.partial {
            "No difference in the part compared."
        } else {
            "Both versions have the same text."
        };
        body.child(widgets::empty("Identical", text, cx))
    }

    /// Below the header of an edited or dropped message: the version selector, who did it and
    /// what is shown.
    fn versions_strip(&self, cx: &mut Context<Self>) -> Option<Div> {
        let edits = self.edits.as_ref()?;
        let t = cx.theme();
        let (muted, border) = (t.muted_foreground, t.border);
        let part = self.part;
        let choices = Shown::choices(part);
        let noun = match (self.frame, part) {
            (true, _) => "message",
            (false, Part::Req) => "request",
            (false, Part::Resp) => "response",
        };
        let by = edits.by.iter().enumerate().map(|(i, e)| {
            let sep = if i == 0 { "by " } else { ", " };
            h_flex()
                .flex_none()
                .child(div().text_color(muted).whitespace_nowrap().child(sep))
                .child(
                    div()
                        .id(("edited-by", i))
                        .whitespace_nowrap()
                        .child(e.label())
                        .when_some(e.changed(), |el, changed| {
                            el.tooltip(move |window, cx| {
                                Tooltip::new(changed.clone()).build(window, cx)
                            })
                        }),
                )
        });
        let mut note = edits.note(part, self.shown, noun);
        if self.diff.as_ref().is_some_and(|d| d.partial) {
            note.push_str("; only the start of the bodies was compared");
        }
        Some(
            h_flex()
                .flex_none()
                .flex_wrap()
                .px_3()
                .py_1()
                .gap_2()
                .border_t_1()
                .border_b_1()
                .border_color(border)
                .when(edits.choosable(), |el| {
                    let labels = choices.map(|c| edits.choice_label(part, c).into());
                    let selected = choices.iter().position(|&c| c == self.shown).unwrap_or(0);
                    el.child(widgets::tabs(
                        "message-version",
                        &labels,
                        selected,
                        true,
                        cx,
                        move |view: &mut Self, i, window, cx| {
                            view.show_version(choices[i], window, cx)
                        },
                    ))
                })
                .child(widgets::badge(edits.badge(), t.warning))
                .children(by)
                .child(div().min_w_0().truncate().text_color(muted).child(note))
                .when_some(self.diff.as_ref().filter(|_| self.diffing()), |el, d| {
                    el.child(
                        h_flex()
                            .ml_auto()
                            .gap_1()
                            .children(diff_controls(&d.state, d.equal, cx)),
                    )
                }),
        )
    }

    /// Schema picker and message type controls above a Protobuf/gRPC body.
    fn proto_strip(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.is_protobuf_view() {
            return None;
        }
        let t = cx.theme();
        let (muted, border, danger) = (t.muted_foreground, t.border, t.danger);
        let input = self.proto_type.as_ref()?;
        let schema = self.proto_schema.clone();
        let error = self.proto_error.clone();
        let row = h_flex()
            .flex_none()
            .flex_wrap()
            .gap_2()
            .child(
                widgets::button("proto-schema", "Schema (.pb)…", cx)
                    .tooltip(
                        match cx.global::<Shared>().site.as_ref().and_then(Site::ssh) {
                            Some(ssh) => {
                                format!("Pick a FileDescriptorSet (.pb) to copy to {}", ssh.host)
                            }
                            None => "Pick a FileDescriptorSet (.pb) inside the project folder"
                                .to_owned(),
                        },
                    )
                    .on_click(
                        cx.listener(|view, _, window, cx| view.pick_proto_schema(window, cx)),
                    ),
            )
            .when_some(schema.clone(), |el, path| {
                let full = path.clone();
                el.child(
                    div()
                        .id("proto-schema-path")
                        .max_w(px(220.))
                        .truncate()
                        .text_color(muted)
                        .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
                        .child(path),
                )
            })
            .child(widgets::label("Message type", cx))
            .child(div().w(px(220.)).min_w(px(140.)).child(widgets::input(
                input,
                "Message type",
                cx,
            )))
            .child(
                widgets::button("proto-decode", "Decode", cx)
                    .disabled(self.loading_proto)
                    .loading(self.loading_proto)
                    .tooltip("Decode with the selected schema and message type")
                    .on_click(
                        cx.listener(|view, _, window, cx| view.apply_proto_schema(window, cx)),
                    ),
            )
            .when(schema.is_some(), |el| {
                el.child(
                    widgets::button("proto-clear", "Schemaless", cx)
                        .ghost()
                        .tooltip("Clear the schema and show numbered protobuf fields")
                        .on_click(
                            cx.listener(|view, _, window, cx| view.clear_proto_schema(window, cx)),
                        ),
                )
            });
        Some(
            v_flex()
                .flex_none()
                .px_3()
                .py_1()
                .gap_1()
                .border_t_1()
                .border_b_1()
                .border_color(border)
                .child(row)
                .when_some(error, |el, err| {
                    el.child(widgets::banner(err, danger).mx_0())
                }),
        )
    }

    /// The Inspector rail.
    fn rail(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let facts = self.facts.clone();
        let mut sections: Vec<AnyElement> = Vec::new();
        sections.push(self.selection_section(cx).into_any_element());
        if let Some(f) = facts {
            let attrs: Vec<(String, String)> = f
                .attrs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect();
            let title = if f.frame {
                "Frame attributes".to_owned()
            } else if f.request {
                "Request attributes".to_owned()
            } else {
                "Response attributes".to_owned()
            };
            let mut groups: Vec<Section<'_>> = vec![("attrs", title, &attrs)];
            if f.request && !f.frame {
                groups.push((
                    "query",
                    format!("Query parameters ({})", f.query.len()),
                    &f.query,
                ));
            }
            let body_title = if f.body_kind.is_empty() {
                format!("Body parameters ({})", f.body.len())
            } else {
                format!("Body parameters ({}) · {}", f.body.len(), f.body_kind)
            };
            groups.push(("body", body_title, &f.body));
            if !f.frame {
                groups.push((
                    "cookies",
                    format!("Cookies ({})", f.cookies.len()),
                    &f.cookies,
                ));
                groups.push((
                    "headers",
                    format!("Headers ({})", f.headers.len()),
                    &f.headers,
                ));
            }
            let all = RowCaps {
                edit: true,
                add: true,
                remove: true,
            };
            let spans = f.fields.len() == f.body.len();
            for (key, title, rows) in groups {
                let caps = if !self.inspector_editing() {
                    RowCaps::default()
                } else {
                    match key {
                        "attrs" if !f.frame => RowCaps {
                            edit: true,
                            ..RowCaps::default()
                        },
                        "query" | "headers" | "cookies" if !f.frame => all,
                        "body" => match f.body_kind {
                            "Form" => all,
                            "JSON" | "Multipart" if spans => all,
                            "XML" if spans => RowCaps {
                                edit: true,
                                ..RowCaps::default()
                            },
                            _ => RowCaps::default(),
                        },
                        _ => RowCaps::default(),
                    }
                };
                sections.push(self.section(key, title, rows, caps, cx).into_any_element());
                if key == "cookies" && !f.jwts.is_empty() {
                    sections.push(self.jwt_section(&f.jwts, cx).into_any_element());
                }
            }
            if f.frame && !f.jwts.is_empty() {
                sections.push(self.jwt_section(&f.jwts, cx).into_any_element());
            }
        }
        div()
            .id("inspector-rail")
            .size_full()
            .overflow_y_scroll()
            .border_l_1()
            .border_color(cx.theme().border)
            .child(v_flex().p_2().gap_2().children(sections))
    }

    fn section_header(
        &self,
        key: &'static str,
        title: String,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let open = !self.collapsed.contains(key);
        h_flex()
            .id(key)
            .gap_1()
            .font_weight(FontWeight::SEMIBOLD)
            .child(if open { "▾" } else { "▸" })
            .child(title)
            .on_click(cx.listener(move |view, _, _, cx| {
                if !view.collapsed.remove(key) {
                    view.collapsed.insert(key);
                }
                cx.notify();
            }))
    }

    fn section(
        &self,
        key: &'static str,
        title: String,
        rows: &[(String, String)],
        caps: RowCaps,
        cx: &mut Context<Self>,
    ) -> Div {
        let open = !self.collapsed.contains(key);
        let muted = cx.theme().muted_foreground;
        let editing = caps
            .edit
            .then_some(self.row_edit.as_ref())
            .flatten()
            .filter(|e| e.key == key);
        let edit_row =
            |edit: &RowEdit, cx: &mut Context<Self>| {
                h_flex()
                    .gap_1()
                    .min_w_0()
                    .child(div().w(px(100.)).flex_none().map(|el| {
                        if edit.rename {
                            el.child(widgets::input(&edit.name, "Name", cx))
                        } else {
                            el.truncate().text_color(muted).child(edit.old_name.clone())
                        }
                    }))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(widgets::input(&edit.value, "Value", cx)),
                    )
                    .when_some(edit.extra.as_ref(), |el, extra| {
                        el.child(div().w(px(120.)).flex_none().child(widgets::input(
                            extra,
                            "Attributes",
                            cx,
                        )))
                    })
                    .child(widgets::button("row-save", "Save", cx).xsmall().on_click(
                        cx.listener(|view, _, window, cx| view.commit_row_edit(window, cx)),
                    ))
                    .child(
                        widgets::button("row-cancel", "Cancel", cx)
                            .ghost()
                            .xsmall()
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.row_edit = None;
                                cx.notify();
                            })),
                    )
            };
        let mut items: Vec<AnyElement> = Vec::new();
        for (i, (name, value)) in rows.iter().enumerate() {
            if let Some(edit) = editing.filter(|e| e.index == Some(i)) {
                items.push(edit_row(edit, cx).into_any_element());
                continue;
            }
            let full = SharedString::from(format!("{name}: {value}"));
            let copy = value.clone();
            let mut row = h_flex()
                .id((key, i))
                .gap_2()
                .min_w_0()
                .child(
                    div()
                        .flex_none()
                        .w(px(110.))
                        .truncate()
                        .text_color(muted)
                        .child(name.clone()),
                )
                .child(div().flex_1().min_w_0().truncate().child(value.clone()))
                .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
                .on_click(move |_, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()))
                });
            if caps.edit {
                let (n, v) = (name.clone(), value.clone());
                row = row.child(
                    widgets::button(
                        ElementId::Name(format!("{key}-edit-{i}").into()),
                        "Edit",
                        cx,
                    )
                    .ghost()
                    .xsmall()
                    .on_click(cx.listener(move |view, _, window, cx| {
                        cx.stop_propagation();
                        view.start_row_edit(key, Some(i), n.clone(), v.clone(), window, cx)
                    })),
                );
            }
            if caps.remove {
                let rm = name.clone();
                row = row.child(
                    Button::new(ElementId::Name(format!("{key}-rm-{i}").into()))
                        .ghost()
                        .xsmall()
                        .icon(IconName::Close)
                        .tooltip("Remove")
                        .on_click(cx.listener(move |view, _, window, cx| {
                            cx.stop_propagation();
                            view.remove_row(key, i, rm.clone(), window, cx)
                        })),
                );
            }
            items.push(row.into_any_element());
        }
        if caps.add {
            match editing.filter(|e| e.index.is_none()) {
                Some(edit) => items.push(edit_row(edit, cx).into_any_element()),
                None => items.push(
                    widgets::button(ElementId::Name(format!("{key}-add").into()), "Add", cx)
                        .ghost()
                        .xsmall()
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.start_row_edit(key, None, String::new(), String::new(), window, cx)
                        }))
                        .into_any_element(),
                ),
            }
        }
        v_flex()
            .gap_1()
            .child(self.section_header(key, title, cx))
            .when(open, |el| el.children(items))
    }

    /// The message's JWTs: where each sits, its claims, copy and (editable views) edit.
    fn jwt_section(&self, jwts: &[Jwt], cx: &mut Context<Self>) -> Div {
        let open = !self.collapsed.contains("jwt");
        let t = cx.theme();
        let (muted, border) = (t.muted_foreground, t.border);
        let now = super::events::now();
        let can_edit = self.inspector_editing();
        let mut items: Vec<AnyElement> = Vec::new();
        for (j, jwt) in jwts.iter().enumerate() {
            let alg = if jwt.alg.is_empty() {
                "—"
            } else {
                jwt.alg.as_str()
            };
            let (token, decoded) = (
                jwt.token.clone(),
                serde_json::to_string_pretty(
                    &json!({"header": jwt.header, "payload": jwt.payload}),
                )
                .unwrap_or_default(),
            );
            let edit_of = jwt.clone();
            let mut block = v_flex().gap_1().min_w_0().child(
                h_flex()
                    .gap_1()
                    .min_w_0()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(muted)
                            .child(format!("{} · alg {alg}", jwt.place)),
                    )
                    .child(
                        widgets::button(
                            ElementId::Name(format!("jwt-copy-{j}").into()),
                            "Copy",
                            cx,
                        )
                        .ghost()
                        .xsmall()
                        .tooltip("Copy the token")
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(token.clone()))
                        }),
                    )
                    .child(
                        widgets::button(
                            ElementId::Name(format!("jwt-json-{j}").into()),
                            "JSON",
                            cx,
                        )
                        .ghost()
                        .xsmall()
                        .tooltip("Copy the decoded header and payload")
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(decoded.clone()))
                        }),
                    )
                    .when(can_edit, |el| {
                        el.child(
                            widgets::button(
                                ElementId::Name(format!("jwt-edit-{j}").into()),
                                "Edit…",
                                cx,
                            )
                            .ghost()
                            .xsmall()
                            .on_click(cx.listener(
                                move |view, _, window, cx| {
                                    view.start_jwt_edit(&edit_of, window, cx)
                                },
                            )),
                        )
                    }),
            );
            for (k, v) in jwt.payload.as_object().into_iter().flatten() {
                block = block.child(
                    h_flex()
                        .gap_2()
                        .min_w_0()
                        .child(
                            div()
                                .flex_none()
                                .w(px(110.))
                                .truncate()
                                .text_color(muted)
                                .child(k.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .child(claim_text(k, v, now)),
                        ),
                );
            }
            if let Some(edit) = self.jwt_edit.as_ref().filter(|e| e.token == jwt.token) {
                let pane = |state: &Entity<EditorState>, h: f32, label: &'static str| {
                    div()
                        .h(px(h))
                        .border_1()
                        .border_color(border)
                        .overflow_hidden()
                        .child(
                            Editor::new(state)
                                .bordered(false)
                                .aria_label(label)
                                .h(relative(1.)),
                        )
                };
                block = block
                    .child(div().text_color(muted).child("Header"))
                    .child(pane(&edit.header, 90., "JWT header"))
                    .child(div().text_color(muted).child("Payload"))
                    .child(pane(&edit.payload, 140., "JWT payload"))
                    .child(widgets::choice_list(
                        "jwt-sign",
                        JWT_SIGNS.map(SharedString::from).to_vec(),
                        edit.sign,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            if let Some(e) = view.jwt_edit.as_mut() {
                                e.sign = i;
                            }
                            cx.notify();
                        },
                    ))
                    .when(edit.sign >= 2, |el| {
                        el.child(widgets::input(&edit.key, "HMAC key", cx))
                    })
                    .child(
                        h_flex()
                            .gap_1()
                            .child(widgets::button("jwt-apply", "Apply", cx).xsmall().on_click(
                                cx.listener(|view, _, window, cx| view.apply_jwt(window, cx)),
                            ))
                            .child(
                                widgets::button("jwt-cancel", "Cancel", cx)
                                    .ghost()
                                    .xsmall()
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        view.jwt_edit = None;
                                        cx.notify();
                                    })),
                            ),
                    );
            }
            items.push(block.into_any_element());
        }
        v_flex()
            .gap_1()
            .child(self.section_header("jwt", format!("JWT ({})", jwts.len()), cx))
            .when(open, |el| el.children(items))
    }

    fn selection_section(&self, cx: &mut Context<Self>) -> Div {
        let open = !self.collapsed.contains("selection");
        let editing = self.editing();
        let muted = cx.theme().muted_foreground;
        let body = match &self.selection {
            None => v_flex().child(
                div()
                    .text_color(muted)
                    .child("Select text to decode or convert it"),
            ),
            Some(sel) => {
                let preview: String = sel.text.chars().take(200).collect();
                let mut el = v_flex()
                    .gap_1()
                    .child(div().text_color(muted).truncate().child(preview));
                if let Some(decoded) = &sel.decoded {
                    let shown = decoded.text.as_deref().unwrap_or("(binary)");
                    el = el
                        .child(div().child(format!("Decoded: {shown}")))
                        .child(div().text_color(muted).child(decoded.recipe.join(" → ")));
                }
                let mut buttons = h_flex().flex_wrap().gap_1();
                for (label, op) in CONVERTS.iter().take(6) {
                    let op: &'static str = op;
                    buttons =
                        buttons.child(
                            widgets::button(*label, *label, cx)
                                .ghost()
                                .xsmall()
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.convert(op, window, cx)
                                })),
                        );
                }
                if editing {
                    let can_apply = sel.decoded.as_ref().is_some_and(|d| d.text.is_some());
                    buttons = buttons.child(
                        widgets::button("apply-decoded", "Apply decoded", cx)
                            .xsmall()
                            .disabled(!can_apply)
                            .on_click(
                                cx.listener(|view, _, window, cx| view.apply_decoded(window, cx)),
                            ),
                    );
                }
                el = el.child(buttons);
                if editing && let Some(input) = &self.sel_edit {
                    el = el.child(
                        h_flex()
                            .gap_1()
                            .min_w_0()
                            .child(div().flex_1().min_w_0().child(widgets::input(input, "Decoded value", cx)))
                            .child(
                                widgets::button("reencode-apply", "Re-encode & apply", cx)
                                    .xsmall()
                                    .tooltip("Encodes the edited value with the decode's recipe and replaces the selection")
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.reencode_selection(window, cx)
                                    })),
                            ),
                    );
                }
                if let Some(result) = sel.result.clone() {
                    let copy = result.clone();
                    el = el.child(
                        h_flex()
                            .gap_2()
                            .min_w_0()
                            .child(div().flex_1().min_w_0().truncate().child(result))
                            .child(
                                widgets::button("copy-result", "Copy", cx)
                                    .ghost()
                                    .xsmall()
                                    .on_click(move |_, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy.clone(),
                                        ))
                                    }),
                            ),
                    );
                }
                el
            }
        };
        v_flex()
            .gap_1()
            .child(self.section_header("selection", "Selection".into(), cx))
            .when(open, |el| el.child(body))
    }

    fn header(&self, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let m = cx.global::<Shared>().metrics;
        let modes = self.modes(cx);
        let can_open_in_browser = self.mode == Mode::Render && modes.contains(&Mode::Render);
        let labels: Vec<SharedString> = modes.iter().map(|m| m.label().into()).collect();
        let selected = modes.iter().position(|&x| x == self.mode).unwrap_or(0);
        let hex_editing = self.hex_editing();
        let status = self.status.clone().or_else(|| {
            (self.editable && self.mode != Mode::Raw && !hex_editing)
                .then(|| "Preview — switch to Raw to edit".to_owned())
        });
        let status_color = match self.status.as_deref() {
            Some("Loading…") | Some("Saving…") | None => t.muted_foreground,
            Some(s) if s.starts_with("Copied") || s.starts_with("Saved") => t.muted_foreground,
            Some(_) => t.danger,
        };
        let large = self.msg.as_ref().filter(|_| self.exchange.is_some());
        let can_load_full = !self.full
            && !self.diffing()
            && large.is_some_and(|m| m.truncated || m.body_total > VIEW_MAX as u64 || self.cut);
        let can_save = large.is_some_and(|m| m.body_total > 0);
        let invisibles_tip = if self.editable && self.language == "http" {
            "Show non-printable characters — line ends are sent as CRLF"
        } else {
            "Show non-printable characters"
        };
        // The controls after the mode tabs right-align as one group and wrap onto a second line
        // when the pane is narrow, instead of painting over the neighbouring pane.
        let controls = h_flex()
            .ml_auto()
            .min_w_0()
            .gap_2()
            .flex_wrap()
            .justify_end()
            .when_some(status, |el, status| {
                el.child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_color(status_color)
                        .child(status),
                )
            })
            // A WebSocket frame has no Content-Length.
            .when(self.length_toggle && !self.frame, |el| {
                el.child(
                    widgets::toggle("update-length", self.update_length, cx)
                        .label("Update Content-Length")
                        .tooltip(
                            "Set Content-Length to the body when sending (Intruder may still fix \
                             lengths per payload)",
                        )
                        .on_click(cx.listener(|view, on: &bool, window, cx| {
                            view.update_length = *on;
                            cx.emit(Edited);
                            if view.mode == Mode::Hex {
                                view.render_text(window, cx);
                            }
                            cx.notify();
                        })),
                )
            })
            .when_some(self.encoding_toggle.clone(), |el, coding| {
                el.child(
                    widgets::toggle("reencode", self.reencode, cx)
                        .label(format!("Re-encode ({coding})"))
                        .tooltip(
                            "Compress an edited body with its original Content-Encoding (off: \
                             it goes out decoded)",
                        )
                        .on_click(cx.listener(|view, on: &bool, _, cx| {
                            view.reencode = *on;
                            cx.emit(Edited);
                            cx.notify();
                        })),
                )
            })
            .child(
                widgets::toggle("invisibles", self.invisibles, cx)
                    .label("\\n")
                    .tooltip(invisibles_tip)
                    .on_click(cx.listener(|view, on: &bool, window, cx| {
                        view.toggle_invisibles(*on, window, cx)
                    })),
            )
            .when(!self.diffing(), |el| {
                el.child(
                    widgets::toggle("find", self.find.is_some(), cx)
                        .icon(IconName::Search)
                        .tooltip(by_os!("Find (⌘F)", "Find (Ctrl+F)"))
                        .on_click(cx.listener(|view, on: &bool, window, cx| {
                            if *on {
                                view.open_find(window, cx)
                            } else {
                                view.close_find(window, cx)
                            }
                        })),
                )
            })
            .child(
                widgets::toggle("inspector", self.inspector_open, cx)
                    .label("Inspector")
                    .tooltip("Query, body and cookie parameters, headers, selection decoding")
                    .on_click(
                        cx.listener(|view, _: &bool, window, cx| view.toggle_inspector(window, cx)),
                    ),
            )
            .when(hex_editing, |el| {
                el.child(
                    widgets::button("hex-apply", "Apply", cx)
                        .tooltip("Replace the request with the edited bytes")
                        .on_click(cx.listener(|view, _, window, cx| view.apply_hex(window, cx))),
                )
            })
            .when(can_open_in_browser, |el| {
                el.child(
                    widgets::button("render-open", "Open in browser (runs page scripts)", cx)
                        .ghost()
                        .on_click(cx.listener(|view, _, _, cx| view.open_in_browser(cx))),
                )
            })
            .when(can_load_full, |el| {
                el.child(
                    widgets::button("load-full", "Load full", cx)
                        .ghost()
                        .disabled(self.loading_full)
                        .on_click(cx.listener(|view, _, window, cx| view.load_full(window, cx))),
                )
            })
            .when(can_save, |el| {
                el.child(
                    widgets::button("save-body", "Save body…", cx)
                        .ghost()
                        .on_click(cx.listener(|view, _, window, cx| view.save_body(window, cx))),
                )
            });
        h_flex()
            .flex_none()
            .min_h(m.control + px(10.))
            .py_1()
            .px_3()
            .gap_2()
            .flex_wrap()
            .child(widgets::heading(self.title, cx))
            .child(widgets::tabs(
                "message-mode",
                &labels,
                selected,
                true,
                cx,
                move |view: &mut Self, i, window, cx| {
                    if let Some(&mode) = modes.get(i) {
                        view.set_mode(mode, window, cx)
                    }
                },
            ))
            .child(controls)
    }

    fn actions(&self, el: Div, cx: &mut Context<Self>) -> Div {
        let mut el = el.key_context("KageMessage");
        for (_, op) in CONVERTS {
            el = match op {
                "url_encode" => el.on_action(
                    cx.listener(|v, _: &UrlEncode, w, cx| v.convert("url_encode", w, cx)),
                ),
                "url_decode" => el.on_action(
                    cx.listener(|v, _: &UrlDecode, w, cx| v.convert("url_decode", w, cx)),
                ),
                "base64_encode" => el.on_action(
                    cx.listener(|v, _: &Base64Encode, w, cx| v.convert("base64_encode", w, cx)),
                ),
                "base64_decode" => el.on_action(
                    cx.listener(|v, _: &Base64Decode, w, cx| v.convert("base64_decode", w, cx)),
                ),
                "html_encode" => el.on_action(
                    cx.listener(|v, _: &HtmlEncode, w, cx| v.convert("html_encode", w, cx)),
                ),
                "html_decode" => el.on_action(
                    cx.listener(|v, _: &HtmlDecode, w, cx| v.convert("html_decode", w, cx)),
                ),
                _ => {
                    el.on_action(cx.listener(|v, _: &SmartDecode, w, cx| v.convert("smart", w, cx)))
                }
            };
        }
        el.on_action(
            cx.listener(|v, _: &SendToRepeaterMsg, w, cx| v.send_request(Tool::Repeater, w, cx)),
        )
        .on_action(
            cx.listener(|v, _: &SendToIntruderMsg, w, cx| v.send_request(Tool::Intruder, w, cx)),
        )
        .on_action(
            cx.listener(|v, _: &TestHookOnExchange, w, cx| v.send_request(Tool::Scripts, w, cx)),
        )
        .on_action(
            cx.listener(|v, _: &SendToDecoder, w, cx| v.send_text(Tool::Decoder, true, w, cx)),
        )
        .on_action(
            cx.listener(|v, _: &SendToComparer, w, cx| v.send_text(Tool::Comparer, false, w, cx)),
        )
        .on_action(cx.listener(|v, _: &SendToRepeater, w, cx| v.send_shown(Tool::Repeater, w, cx)))
        .on_action(cx.listener(|v, _: &SendToIntruder, w, cx| v.send_shown(Tool::Intruder, w, cx)))
        .on_action(cx.listener(|v, _: &CopyUrl, _, cx| v.copy_url(cx)))
        .on_action(cx.listener(|v, _: &CopyAsCurl, w, cx| v.copy_as(Snippet::Curl, w, cx)))
        .on_action(cx.listener(|v, _: &CopyAsPython, w, cx| v.copy_as(Snippet::Python, w, cx)))
        .on_action(cx.listener(|v, _: &CopyAsRaw, w, cx| v.copy_as(Snippet::Raw, w, cx)))
        .on_action(cx.listener(|v, _: &InsertOast, w, cx| v.insert("{{oast}}", None, w, cx)))
        .on_action(cx.listener(|v, _: &InsertSecret, w, cx| {
            v.insert("{{secret:LABEL}}", Some(9..14), w, cx)
        }))
        .on_action(cx.listener(|v, _: &InsertAccount, w, cx| {
            v.insert("{{acct:NAME.password}}", Some(7..11), w, cx)
        }))
        .on_action(cx.listener(|v, _: &FindInEditor, w, cx| v.open_find(w, cx)))
    }
}

impl Render for MessageView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let shown = self.shown_editor().clone();
        let readonly = !self.editing() && !self.hex_editing();
        let view = cx.weak_entity();
        let editor = Editor::new(&shown)
            .bordered(false)
            .readonly(readonly)
            .aria_label(self.title)
            .h(relative(1.))
            .context_menu(move |menu, _, cx| match view.upgrade() {
                Some(view) => view.read(cx).context_menu(menu, cx),
                None => menu,
            });
        let focus_target = shown.clone();
        let menu_view = cx.weak_entity();
        let editor = if self.diffing() {
            self.diff_body(cx)
                .context_menu(move |menu, _, cx| Self::diff_menu(&menu_view, menu, cx))
                .into_any_element()
        } else {
            div()
                .size_full()
                .min_h_0()
                .on_mouse_down(MouseButton::Right, move |_, window, cx| {
                    focus_target.update(cx, |e, cx| e.focus(window, cx));
                })
                .child(editor)
                .into_any_element()
        };
        let width = window.viewport_size().width;
        let body = if self.inspector_open {
            div().flex_1().min_h_0().child(
                h_resizable(("message-split", cx.entity_id().as_u64() as usize))
                    .child(resizable_panel().child(editor))
                    .child(
                        resizable_panel()
                            .size(px(300.))
                            .size_range(px(220.)..px(520.).min(width))
                            .child(self.rail(cx)),
                    ),
            )
        } else {
            div().flex_1().min_h_0().child(editor)
        };
        let root = v_flex()
            .size_full()
            .min_h_0()
            .child(self.header(cx))
            .children(self.versions_strip(cx))
            .children(self.proto_strip(cx))
            .when_some(self.find.clone(), |el, find| el.child(find))
            .child(body);
        self.actions(root, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    /// `text` after editing body field `i` of its facts.
    fn edit_field(text: &str, i: usize, name: &str, value: &str) -> Result<String, String> {
        let f = inspector::facts(text);
        let (old_name, old_value) = f.body[i].clone();
        let edits = field_edits(
            &f,
            msg::split(text).1,
            i,
            &old_name,
            name,
            &old_value,
            value,
        )?;
        Ok(apply_body_edits(text, false, &edits))
    }

    #[test]
    fn json_fields_edit_in_place_and_keep_order() {
        let text =
            "POST / HTTP/1.1\nContent-Type: application/json\n\n{\"b\": \"x\", \"a\": {\"n\": 1}}";
        let out = edit_field(text, 0, "b", "y\"z").expect("string");
        assert!(out.ends_with(r#"{"b": "y\"z", "a": {"n": 1}}"#), "{out}");
        let out = edit_field(text, 1, "a.n", "2.5").expect("number");
        assert!(out.ends_with(r#"{"b": "x", "a": {"n": 2.5}}"#), "{out}");
        let out = edit_field(text, 1, "a.m", "1").expect("rename");
        assert!(out.ends_with(r#"{"b": "x", "a": {"m": 1}}"#), "{out}");
        // A non-JSON value for a number field becomes a string.
        let out = edit_field(text, 1, "a.n", "abc").expect("to string");
        assert!(out.ends_with(r#""n": "abc"}}"#), "{out}");

        let f = inspector::facts(text);
        let body = msg::split(text).1;
        let add = field_add(&f, body, "c", "true").expect("add");
        let added = apply_body_edits(text, false, &[add]);
        assert!(
            added.ends_with(r#"{"b": "x", "a": {"n": 1},"c":true}"#),
            "{added}"
        );
        let rm = field_remove(&f, body, 0).expect("remove first");
        let removed = apply_body_edits(text, false, &[rm]);
        assert!(removed.ends_with(r#"{"a": {"n": 1}}"#), "{removed}");
        let rm = field_remove(&f, body, 1).expect("remove a nested member");
        let removed = apply_body_edits(text, false, &[rm]);
        assert!(removed.ends_with(r#"{"b": "x", "a": {}}"#), "{removed}");
        let two = "POST / HTTP/1.1\nContent-Type: application/json\n\n{\"a\": 1, \"b\": 2}";
        let f2 = inspector::facts(two);
        let rm = field_remove(&f2, msg::split(two).1, 1).expect("remove the last member");
        let removed = apply_body_edits(two, false, &[rm]);
        assert!(removed.ends_with(r#"{"a": 1}"#), "{removed}");

        let empty = "POST / HTTP/1.1\nContent-Type: application/json\n\n{ }";
        let f = inspector::facts(empty);
        let add = field_add(&f, msg::split(empty).1, "k", "v").expect("add to empty");
        assert!(apply_body_edits(empty, false, &[add]).ends_with(r#"{"k":"v" }"#));

        let arr = "POST / HTTP/1.1\nContent-Type: application/json\n\n[1,2]";
        assert!(
            edit_field(arr, 0, "renamed", "1").is_err(),
            "array items have no name"
        );
    }

    #[test]
    fn json_rename_keeps_dots_in_keys() {
        let text = "POST / HTTP/1.1\nContent-Type: application/json\n\n{\"m\":{\"user.id\":\"x\"}}";
        let i = inspector::facts(text)
            .body
            .iter()
            .position(|(path, _)| path == "m.user.id")
            .expect("field m.user.id");
        let out = edit_field(text, i, "m.user.email", "x").expect("rename");
        assert!(out.ends_with(r#"{"m":{"user.email":"x"}}"#), "{out}");
    }

    #[test]
    fn multipart_and_xml_fields_edit_in_place() {
        let text = "POST / HTTP/1.1\nContent-Type: multipart/form-data; boundary=XX\n\n\
             --XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n\
             --XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\n\r\n1234\r\n--XX--\r\n";
        let out = edit_field(text, 1, "f", "evil.php").expect("rename file");
        assert!(out.contains("name=\"f\"; filename=\"evil.php\""), "{out}");
        let out = edit_field(text, 0, "b", "bye").expect("name and value");
        assert!(out.contains("name=\"b\"\r\n\r\nbye\r\n"), "{out}");
        let f = inspector::facts(text);
        let body = msg::split(text).1;
        let add = field_add(&f, body, "c", "3").expect("add part");
        let added = apply_body_edits(text, false, &[add]);
        assert!(
            added.ends_with(
                "--XX\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n3\r\n--XX--\r\n"
            ),
            "{added}"
        );
        assert_eq!(inspector::facts(&added).body.len(), 3);
        let rm = field_remove(&f, body, 0).expect("remove part");
        assert_eq!(
            inspector::facts(&apply_body_edits(text, false, &[rm]))
                .body
                .len(),
            1
        );

        let xml = "POST / HTTP/1.1\nContent-Type: text/xml\n\n<a id=\"7\"><b>x</b></a>";
        let out = edit_field(xml, 0, "a@id", "8\"<").expect("attribute");
        assert!(out.ends_with("<a id=\"8&quot;&lt;\"><b>x</b></a>"), "{out}");
        let out = edit_field(xml, 1, "a/b", "y & z").expect("text");
        assert!(out.ends_with("<b>y &amp; z</b></a>"), "{out}");
    }

    #[test]
    fn inspector_helpers() {
        assert_eq!(start_field(true, "Path"), Some(1));
        assert_eq!(start_field(false, "Protocol"), Some(0));
        assert_eq!(start_field(false, "Reason"), Some(2));
        assert_eq!(set_cookie_line("a", "1", " Path=/ "), "a=1; Path=/");
        assert_eq!(set_cookie_line("a", "1", ""), "a=1");
        assert_eq!(
            claim_text("exp", &json!(0), 10),
            "1970-01-01 00:00:00 UTC (expired)"
        );
        assert_eq!(claim_text("iat", &json!(0), 10), "1970-01-01 00:00:00 UTC");
        assert_eq!(claim_text("sub", &json!("a"), 10), "a");
        assert_eq!(json_key("a.b", "b", "a.c"), "c");
        assert_eq!(json_key("a", "a", "z"), "z");
        assert_eq!(
            json_key("match.user.id", "user.id", "match.user.email"),
            "user.email"
        );
        let frame = r#"{"op":"sub"}"#;
        let f = inspector::frame_facts(frame, None);
        let edits = field_edits(&f, frame, 0, "op", "op", "sub", "pub").expect("frame");
        assert_eq!(apply_body_edits(frame, true, &edits), r#"{"op":"pub"}"#);
    }

    #[test]
    fn raw_text_joins_head_and_body() {
        let msg = Message {
            head: "HTTP/1.1 200 OK\r\nA: b\r\n\r\n".into(),
            body: "hi".into(),
            ..Message::default()
        };
        assert_eq!(raw_text(&msg), "HTTP/1.1 200 OK\nA: b\n\nhi");
        assert_eq!(
            view_text(
                &msg,
                Mode::Raw,
                ViewOpts {
                    invisibles: true,
                    full: false
                }
            )
            .0,
            "HTTP/1.1 200 OK␍␊\nA: b␍␊\n␍␊\nhi"
        );
    }

    #[test]
    fn hex_edits_become_text_or_say_why_not() {
        let text = "GET / HTTP/1.1\r\n\r\n";
        assert_eq!(
            hex_to_text(&hex_pairs(text.as_bytes())).expect("round trip"),
            text
        );
        assert_eq!(
            hex_to_text("41 4g").unwrap_err(),
            "hex: invalid digit at byte 1"
        );
        assert_eq!(
            hex_to_text("ff fe").unwrap_err(),
            "the edited bytes are not UTF-8; the request editor holds text"
        );
    }

    fn big(body: String) -> Message {
        Message {
            head: "HTTP/1.1 200 OK\r\n\r\n".into(),
            body_total: body.len() as u64,
            body,
            ..Message::default()
        }
    }

    #[test]
    fn raw_view_is_capped() {
        let msg = big("a".repeat(300 * 1024));
        let text = view_text(&msg, Mode::Raw, ViewOpts::default()).0;
        assert!(text.ends_with("[showing the first 256 KiB of 307200 bytes]"));
        let body = text
            .strip_prefix("HTTP/1.1 200 OK\n\n")
            .and_then(|t| t.split("\n\n[showing").next())
            .expect("raw text is head, blank line, body, note");
        assert_eq!(body.len(), VIEW_MAX);
        let full = ViewOpts {
            full: true,
            ..ViewOpts::default()
        };
        assert!(!view_text(&msg, Mode::Raw, full).0.contains("[showing"));
        let mut huge = big("a".repeat(1024));
        huge.body_total = FULL_MAX + 1;
        assert!(view_text(&huge, Mode::Raw, full).0.ends_with(&format!(
            "[showing the first 32 MiB of {} bytes — use Save body]",
            FULL_MAX + 1
        )));
    }

    #[test]
    fn cap_respects_char_boundaries() {
        let msg = big("é".repeat(200 * 1024));
        for mode in [Mode::Raw, Mode::Pretty] {
            assert!(
                view_text(&msg, mode, ViewOpts::default())
                    .0
                    .ends_with("of 409600 bytes]")
            );
        }
    }

    #[test]
    fn pretty_growth_offers_load_full() {
        let items = vec!["1"; 100 * 1024].join(",");
        let mut msg = big(format!("{{\"a\":[{items}]}}"));
        msg.headers = vec![("Content-Type".into(), "application/json".into())];
        assert!(msg.body_total <= VIEW_MAX as u64, "the body itself fits");
        assert!(view_text(&msg, Mode::Pretty, ViewOpts::default()).1);
        let full = ViewOpts {
            full: true,
            ..ViewOpts::default()
        };
        assert!(!view_text(&msg, Mode::Pretty, full).1);
    }

    #[test]
    fn frame_views_have_no_head() {
        let msg = Message {
            body: r#"{"a":1}"#.into(),
            body_total: 7,
            ..Message::default()
        };
        let bytes = msg.body.as_bytes().to_vec();
        let opts = ViewOpts::default();
        let (pretty, _) = frame_text(&msg, &bytes, Mode::Pretty, opts);
        assert_eq!(pretty, "{\n  \"a\": 1\n}");
        let (raw, _) = frame_text(&msg, &bytes, Mode::Raw, opts);
        assert_eq!(raw, r#"{"a":1}"#);
        let plain = Message {
            body: "not json".into(),
            ..Message::default()
        };
        assert_eq!(
            frame_text(&plain, b"not json", Mode::Pretty, opts).0,
            "not json"
        );
    }

    #[test]
    fn binary_frames_hex_the_decoded_bytes() {
        let msg = Message {
            body: "AP8=".into(),
            binary: true,
            body_total: 2,
            ..Message::default()
        };
        let opts = ViewOpts::default();
        let (hex, _) = frame_text(&msg, &[0x00, 0xff], Mode::Hex, opts);
        assert_eq!(hex, hexdump(&[0x00, 0xff]));
        assert_eq!(
            frame_text(&msg, &[0x00, 0xff], Mode::Pretty, opts).0,
            "[binary frame, 2 bytes — see Hex]"
        );
        assert_eq!(frame_text(&msg, &[0x00, 0xff], Mode::Raw, opts).0, "AP8=");
    }

    #[test]
    fn hex_view_is_capped() {
        let msg = big("a".repeat(300 * 1024));
        let text = view_text(&msg, Mode::Hex, ViewOpts::default()).0;
        assert!(text.ends_with("[showing the first 256 KiB of 307200 bytes]"));
        // 19 head bytes ("HTTP/1.1 200 OK\r\n\r\n") + 256 KiB of body, then the note line.
        let dumped = 19 + VIEW_MAX;
        assert_eq!(text.lines().count(), dumped.div_ceil(16) + 1);
    }

    #[test]
    fn diffs_run_from_the_original_to_the_edited_version() {
        let side = |head: &str| DiffInput {
            msg: Arc::new(Message {
                head: head.into(),
                body: "same".into(),
                body_total: 4,
                ..Message::default()
            }),
            bytes: None,
        };
        let c = compare(
            &side("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
            &side("GET /b HTTP/1.1\r\nHost: x\r\n\r\n"),
            false,
            Mode::Raw,
            ViewOpts::default(),
        )
        .expect("a diff");
        assert!(!c.equal && !c.partial);
        let line = |side: component::diff::DiffSide| {
            c.files[0]
                .source_lines()
                .find(|(at, _)| at.side() == side)
                .map(|(_, text)| text.to_string())
        };
        assert_eq!(
            line(component::diff::DiffSide::Original).as_deref(),
            Some("GET /a HTTP/1.1")
        );
        assert_eq!(
            line(component::diff::DiffSide::Modified).as_deref(),
            Some("GET /b HTTP/1.1")
        );
    }

    #[test]
    fn a_changed_binary_body_of_the_same_size_is_a_difference() {
        let side = |bytes: &[u8]| DiffInput {
            msg: Arc::new(Message {
                head: "HTTP/1.1 200 OK\r\n\r\n".into(),
                binary: true,
                body_total: bytes.len() as u64,
                ..Message::default()
            }),
            bytes: Some(bytes.to_vec()),
        };
        for mode in [Mode::Pretty, Mode::Raw, Mode::Hex] {
            let c = compare(
                &side(&[0, 1, 0xff]),
                &side(&[0, 2, 0xff]),
                false,
                mode,
                ViewOpts::default(),
            )
            .expect("a diff");
            assert!(!c.equal, "{}", mode.label());
        }
    }

    #[test]
    fn render_mode_respects_binary_guard() {
        let msg = Message {
            head: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".into(),
            headers: vec![("Content-Type".into(), "text/html".into())],
            body: "<p>corrupted\u{fffd}</p>".into(),
            binary: true,
            body_total: 42,
            ..Message::default()
        };
        let (text, cut) = view_text(&msg, Mode::Render, ViewOpts::default());
        assert!(!cut);
        assert!(
            text.starts_with("HTTP/1.1 200 OK\nContent-Type: text/html\n\n"),
            "{text}"
        );
        assert!(text.contains("[binary body, 42 bytes — see Hex]"), "{text}");
    }

    #[test]
    fn is_html_head_matches_full_text_including_long_heads() {
        let full = |text: &str| {
            kage_query::mime::mime_class(
                content_type_of(&msg::parse(msg::split(text).0).headers),
                "",
            ) == kage_query::mime::Mime::Html
        };
        let long_headers = "X-Pad: 0123456789abcdef\r\n".repeat(250);
        let samples = [
            "GET / HTTP/1.1\nHost: a.test\n\n<html></html>".to_owned(),
            "POST / HTTP/1.1\nContent-Type: text/html; charset=utf-8\n\n<p>hi</p>".to_owned(),
            "POST / HTTP/1.1\nContent-Type: application/json\n\nContent-Type: text/html\n"
                .to_owned(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>ok</p>".to_owned(),
            "HTTP/1.1 200 OK\nContent-Type: text/html\r\n\n<p>ok</p>".to_owned(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\n\r\n<p>ok</p>".to_owned(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n<h1>no</h1>".to_owned(),
            format!(
                "HTTP/1.1 200 OK\r\n{long_headers}Content-Type: text/html\r\n\r\n{}",
                "body ".repeat(2000)
            ),
            format!(
                "POST /submit HTTP/1.1\r\n{long_headers}Content-Type: text/plain\r\n\r\n{}",
                "Content-Type: text/html\r\n".repeat(200)
            ),
            "GET / HTTP/1.1\r\nX-A: 1\r\n\rX-B: 2\r\nContent-Type: text/html\r\n\r\nbody"
                .to_owned(),
            "HTTP/1.1 200 OK\r\nX-No-Body: 1\r\nContent-Type: text/html".to_owned(),
            format!(
                "GET / HTTP/1.1\nX-Utf8: {}\nContent-Type: text/html\n\nbody",
                "é".repeat(12)
            ),
            String::new(),
        ];
        for sample in &samples {
            let rope = Rope::from(sample.as_str());
            let want = full(sample);
            for initial in [16, 32, HEAD_SLICE] {
                assert_eq!(
                    is_html_head(&head_slice(&rope, initial)),
                    want,
                    "initial={initial} sample={:?}",
                    &sample[..sample.len().min(80)]
                );
            }
        }
        // A bare \r landing right at the first slice boundary must not stop head scanning early.
        let bare_cr = "GET / HTTP/1.1\r\nX-A: 1\r\n\rX-B: 2\r\nContent-Type: text/html\r\n\r\n";
        let cut = bare_cr.find("\rX-B").expect("bare cr") + 1;
        assert!(is_html_head(&head_slice(&Rope::from(bare_cr), cut)));
    }

    #[test]
    fn grpc_decode_args_and_error_helpers() {
        let bare = grpc_decode_args("AA==".into(), true, Some("gzip".into()), None);
        assert_eq!(bare["base64"], "AA==");
        assert_eq!(bare["bare"], true);
        assert_eq!(bare["encoding"], "gzip");
        assert!(bare.get("descriptor_set").is_none());
        assert!(bare.get("message_type").is_none());

        let typed = grpc_decode_args(
            "AA==".into(),
            false,
            None,
            Some(("schemas/app.pb", "acme.v1.Order")),
        );
        assert_eq!(typed["descriptor_set"], "schemas/app.pb");
        assert_eq!(typed["message_type"], "acme.v1.Order");
        assert!(typed.get("encoding").is_none());

        assert_eq!(
            proto_decode_error(&json!({"messages": [{"id": 1}, {"$error": "message not found"}]})),
            Some("message not found".to_owned())
        );
        assert_eq!(proto_decode_error(&json!({"messages": [{"id": 1}]})), None);
    }

    #[test]
    fn decoded_selection_distinguishes_binary_from_literal_text() {
        let binary_codec = Codec {
            data: json!({"$b64": "H4sI"}),
            binary: true,
            recipe: vec![json!("base64_decode")],
        };
        let binary_decoded = Decoded {
            text: binary_codec.text().map(str::to_owned),
            recipe: binary_codec.recipe_names(),
            steps: binary_codec.recipe.clone(),
        };
        assert_eq!(binary_decoded.text, None);
        assert_eq!(
            binary_decoded.text.as_deref().unwrap_or("(binary)"),
            "(binary)"
        );

        let literal_codec = Codec {
            data: json!("(binary)"),
            binary: false,
            recipe: vec![json!("base64_decode")],
        };
        let literal_decoded = Decoded {
            text: literal_codec.text().map(str::to_owned),
            recipe: literal_codec.recipe_names(),
            steps: literal_codec.recipe.clone(),
        };
        assert_eq!(literal_decoded.text.as_deref(), Some("(binary)"));
    }
}
