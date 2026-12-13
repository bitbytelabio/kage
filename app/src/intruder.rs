//! Intruder: `§`-marked request (or WebSocket frame) positions, payload sets and processing,
//! attack results.

use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Sizable,
        button::{Button, ButtonVariants},
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        menu::{DropdownMenu, PopupMenuItem},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    api_client::header_lines,
    field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    history::table::sender,
    httpx, identity,
    live::Job,
    message::{Message, MessageView, Part, raw_text},
    shared::{self, Debounce, Handoff, Items, JobRow, JobRows, ToolEvent},
    theme::{CAPTION, Typeset},
    websocket::{WsHandoff, WsMsg},
    widgets,
    ws_transcript::WsTranscript,
};

const MODES: [&str; 3] = ["Classic", "Turbo Script (Rhai)", "WebSocket"];
const SCRIPT_MODE: usize = 1;
/// Payloads go into one frame sent over a new connection per request (`ws_intruder`).
const WS_MODE: usize = 2;
/// The script a new Turbo Script attack starts with.
const SCRIPT_TEMPLATE: &str = r#"// Every line of the Payloads list into the %s of the base request.
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5 });
    for word in wordlists.payloads { engine.queue(target.req, word); }
}
fn handle_response(req, interesting) { table.add(req); }
"#;

/// An `intruder.examples` script.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Example {
    name: String,
    doc: String,
    source: String,
}

const ATTACKS: &[&str] = &[
    "Sniper attack",
    "Battering ram attack",
    "Pitchfork attack",
    "Cluster bomb attack",
];
const ATTACK_KEYS: [&str; 4] = ["sniper", "battering_ram", "pitchfork", "cluster_bomb"];
const PAYLOAD_TYPES: &[&str] = &[
    "Simple list",
    "Numbers",
    "Null payloads",
    "URL bypass",
    "XSS cheat sheet",
];
/// `xss:` generator categories (the daemon rejects an unknown one with the real list).
const XSS_CATEGORIES: &[&str] = &[
    "all",
    "angularjs",
    "classic",
    "consuming-tags",
    "content-types",
    "dangling-markup",
    "encodings",
    "events",
    "file-uploads",
    "frameworks",
    "hoisting",
    "math-ml",
    "obfuscation",
    "polyglot",
    "protocols",
    "prototype-pollution",
    "response-content-types",
    "restricted-characters",
    "special-tags",
    "useful-tags",
    "vuejs",
    "waf-bypass-global-obj",
];
const XSS_BROWSERS: &[&str] = &["Any browser", "Chrome", "Firefox", "Safari", "Edge"];
/// `url:` generator lists (the daemon rejects an unknown one with the real list).
const URL_LISTS: &[&str] = &[
    "all",
    "cloud-metadata-endpoints",
    "domain-allow-list-bypass",
    "fake-relative-urls",
    "ipv6",
    "loopback",
    "url-spliting-unicode-characters",
];
const URL_TAGS: &[&str] = &["Any tag", "URL", "HOST", "CORS"];
static POSITIONS: [&str; 20] = [
    "Position 1",
    "Position 2",
    "Position 3",
    "Position 4",
    "Position 5",
    "Position 6",
    "Position 7",
    "Position 8",
    "Position 9",
    "Position 10",
    "Position 11",
    "Position 12",
    "Position 13",
    "Position 14",
    "Position 15",
    "Position 16",
    "Position 17",
    "Position 18",
    "Position 19",
    "Position 20",
];
const RULES: &[&str] = &[
    "Add prefix",
    "Add suffix",
    "Match/replace",
    "Encode",
    "Hash",
    "Upper",
    "Lower",
    "Reverse",
];
const ENCODINGS: &[&str] = &["url", "urlall", "base64", "base64url", "hex", "html"];
const HASHES: &[&str] = &["md5", "sha1", "sha256"];

/// A processing rule as `job.start` takes it (`prefix:X`, `encode:url`, …).
fn rule_spec(kind: usize, arg: &str, arg2: &str, pick: usize) -> Result<String, String> {
    let need = |s: &str| {
        if s.is_empty() {
            Err("Enter the rule's value.".to_owned())
        } else {
            Ok(())
        }
    };
    Ok(match RULES[kind] {
        "Add prefix" => {
            need(arg)?;
            format!("prefix:{arg}")
        }
        "Add suffix" => {
            need(arg)?;
            format!("suffix:{arg}")
        }
        "Match/replace" => {
            need(arg)?;
            format!("replace:{arg}=>{arg2}")
        }
        "Encode" => format!("encode:{}", ENCODINGS[pick.min(ENCODINGS.len() - 1)]),
        "Hash" => format!("hash:{}", HASHES[pick.min(HASHES.len() - 1)]),
        "Upper" => "upper".into(),
        "Lower" => "lower".into(),
        _ => "reverse".into(),
    })
}

/// The payload list of a Simple list: one payload per non-empty line.
fn list_items(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn positions(text: &str) -> usize {
    text.matches('§').count() / 2
}

/// The persona keys a "Persona" dropdown offers (Intruder, Discover, Sequencer); the view loads
/// them when the daemon answers, and the dropdown reloads them each time it opens.
#[derive(Default)]
pub(super) struct Personas {
    keys: Vec<String>,
    error: Option<String>,
    task: Option<Task<()>>,
}

impl Personas {
    /// Reloads the keys; `of` finds this list in the view when `persona.ls` answers.
    pub(super) fn load<V: 'static>(
        &mut self,
        of: fn(&mut V) -> &mut Self,
        window: &Window,
        cx: &mut Context<V>,
    ) {
        self.task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move { identity::names(&mut api, "persona.ls", "key").await },
            move |view: &mut V, result: Result<Vec<String>, String>, _, _| {
                let list = of(view);
                list.task = None;
                match result {
                    Ok(keys) => {
                        list.keys = keys;
                        list.error = None;
                    }
                    Err(e) => list.error = Some(e),
                }
            },
        ));
    }

    /// Adds `persona` to `job.start` args; "" (No persona) adds nothing.
    pub(super) fn arg(args: &mut Value, persona: &str) {
        if !persona.is_empty() {
            args["persona"] = json!(persona);
        }
    }

    /// A dropdown showing `chosen` ("" = No persona) that offers No persona and every key;
    /// picking one calls `on` with its key, "" for none. Opening it reloads the keys (`of` as
    /// in [`Self::load`]), which the next opening shows.
    pub(super) fn dropdown<V: 'static>(
        &self,
        id: &'static str,
        chosen: &str,
        of: fn(&mut V) -> &mut Self,
        cx: &Context<V>,
        on: impl Fn(&mut V, String, &mut Window, &mut Context<V>) + 'static,
    ) -> impl IntoElement {
        let on = Rc::new(on);
        let view = cx.weak_entity();
        let reload = view.clone();
        let label = if chosen.is_empty() {
            SharedString::from("No persona")
        } else {
            SharedString::from(chosen.to_owned())
        };
        let chosen = chosen.to_owned();
        let keys = self.keys.clone();
        let error = self.error.clone();
        widgets::button(id, label, cx)
            .ghost()
            .bg(widgets::metrics(cx).input_bg)
            .border_1()
            .border_color(cx.theme().input)
            .tooltip("Send the requests as this persona (Identity › Personas)")
            .child(Icon::new(IconName::ChevronDown).xsmall())
            .dropdown_menu(move |mut menu, _, _| {
                if keys.len() > 15 {
                    menu = menu.scrollable(true).max_h(px(360.));
                }
                let options = std::iter::once(String::new()).chain(keys.iter().cloned());
                for key in options {
                    let (on, view) = (on.clone(), view.clone());
                    let label = if key.is_empty() {
                        SharedString::from("No persona")
                    } else {
                        SharedString::from(key.clone())
                    };
                    menu = menu.item(PopupMenuItem::new(label).checked(key == chosen).on_click(
                        move |_, window, cx| {
                            let key = key.clone();
                            let _ = view.update(cx, |v, cx| on(v, key, window, cx));
                        },
                    ));
                }
                match &error {
                    Some(e) => menu.item(PopupMenuItem::new(e.clone()).disabled(true)),
                    None if keys.is_empty() => menu.item(
                        PopupMenuItem::new("No personas yet: add them in Identity › Personas")
                            .disabled(true),
                    ),
                    None => menu,
                }
            })
            .on_open_change(move |open, window, cx| {
                if *open {
                    let _ = reload.update(cx, |v, cx| of(v).load(of, window, cx));
                }
            })
    }
}

struct PayloadSet {
    kind: usize,
    list: Entity<EditorState>,
    from: Entity<InputState>,
    to: Entity<InputState>,
    step: Entity<InputState>,
    count: Entity<InputState>,
    /// Index into [`URL_LISTS`].
    url_list: usize,
    /// Index into [`URL_TAGS`].
    url_tag: usize,
    attacker: Entity<InputState>,
    allowed: Entity<InputState>,
    /// Index into [`XSS_CATEGORIES`].
    xss_category: usize,
    /// Index into [`XSS_BROWSERS`].
    xss_browser: usize,
    /// Only vectors that run without user interaction.
    xss_no_interaction: bool,
}

/// The `xss:` generator for the picked category, browser (0 = any) and interaction filter.
fn xss_spec(category: usize, browser: usize, no_interaction: bool) -> String {
    let browser = if browser == 0 {
        String::new()
    } else {
        XSS_BROWSERS[browser].to_ascii_lowercase()
    };
    format!(
        "xss:{}:{browser}:{}",
        XSS_CATEGORIES[category],
        if no_interaction { "none" } else { "" }
    )
}

impl PayloadSet {
    fn new(window: &mut Window, cx: &mut App) -> Self {
        let number =
            |placeholder: &'static str, value: &'static str, window: &mut Window, cx: &mut App| {
                let f = field(placeholder, window, cx);
                fill(&f, value, window, cx);
                f
            };
        Self {
            kind: 0,
            list: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(true)
                    .placeholder("One payload per line")
            }),
            from: number("From", "1", window, cx),
            to: number("To", "10", window, cx),
            step: number("Step", "1", window, cx),
            count: number("Count", "10", window, cx),
            url_list: 0,
            url_tag: 0,
            attacker: field("Attacker host", window, cx),
            allowed: field("Allowed host", window, cx),
            xss_category: 0,
            xss_browser: 0,
            xss_no_interaction: true,
        }
    }

    /// The set as `job.start` takes it: an array, or a `num:` / `null:` / `url:` / `xss:`
    /// generator.
    fn spec(&self, cx: &App) -> Result<Value, String> {
        let int = |f: &Entity<InputState>, name: &str| {
            f.read(cx)
                .value()
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("{name} must be a whole number."))
        };
        match self.kind {
            0 => {
                let items = list_items(&self.list.read(cx).value());
                if items.is_empty() {
                    return Err("The payload list is empty.".into());
                }
                Ok(json!(items))
            }
            1 => {
                let (from, to, step) = (
                    int(&self.from, "From")?,
                    int(&self.to, "To")?,
                    int(&self.step, "Step")?,
                );
                if step <= 0 {
                    return Err("Step must be positive.".into());
                }
                Ok(json!(format!("num:{from}..{to}:{step}")))
            }
            2 => {
                let n = int(&self.count, "Count")?;
                if n <= 0 {
                    return Err("Count must be positive.".into());
                }
                Ok(json!(format!("null:{n}")))
            }
            3 => {
                let attacker = self.attacker.read(cx).value();
                let allowed = self.allowed.read(cx).value();
                let (attacker, allowed) = (attacker.trim(), allowed.trim());
                // `:` separates the generator's fields; only ALLOWED (the last) may hold one.
                if attacker.contains(':') {
                    return Err("Attacker host cannot contain ':'.".into());
                }
                let tag = if self.url_tag == 0 {
                    ""
                } else {
                    URL_TAGS[self.url_tag]
                };
                Ok(json!(format!(
                    "url:{}:{tag}:{attacker}:{allowed}",
                    URL_LISTS[self.url_list]
                )))
            }
            _ => Ok(json!(xss_spec(
                self.xss_category,
                self.xss_browser,
                self.xss_no_interaction
            ))),
        }
    }
}

struct Attack {
    name: String,
    /// Index into [`MODES`].
    mode: usize,
    script: Entity<EditorState>,
    /// Bound to `wordlists.payloads` in Turbo Script mode.
    script_payloads: Entity<EditorState>,
    /// The Turbo Script payloads editor is shown.
    payloads_open: bool,
    /// The picked example, plus one; 0 = none.
    example: usize,
    /// The script text last validated and its result.
    checked: Option<(String, Result<(), String>)>,
    check_task: Option<Task<()>>,
    target: Entity<InputState>,
    /// The persona key the attack sends as; "" = none.
    persona: String,
    attack: usize,
    editor: Entity<MessageView>,
    sets: Vec<PayloadSet>,
    position: usize,
    process: Vec<String>,
    rule_kind: usize,
    rule_pick: usize,
    rule_arg: Entity<InputState>,
    rule_arg2: Entity<InputState>,
    url_encode: bool,
    job: Option<i64>,
    job_state: String,
    job_progress: (i64, i64),
    rows: Vec<JobRow>,
    results: Entity<TableState<Grid>>,
    result_request: Entity<MessageView>,
    result_response: Entity<MessageView>,
    /// WebSocket mode: the handshake headers, the frames sent before the payload frame, and
    /// how long to wait for replies.
    handshake: Entity<EditorState>,
    prelude: Entity<EditorState>,
    idle: Entity<InputState>,
    /// The proxied handshake exchange the connections copy (`""`: the typed URL and headers).
    ws_from: String,
    /// WebSocket mode: the frames of the selected result's connection.
    transcript: Entity<WsTranscript>,
    selected: Option<i64>,
    rows_task: Option<Task<()>>,
    task: Option<Task<()>>,
    error: Option<String>,
}

pub(super) struct IntruderView {
    attacks: Vec<Attack>,
    active: usize,
    next: usize,
    file_task: Option<Task<()>>,
    /// Coalesces row refreshes of running attacks.
    debounce: Debounce,
    job_check: Option<Task<()>>,
    examples: Vec<Example>,
    examples_task: Option<Task<()>>,
    examples_error: Option<String>,
    personas: Personas,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for IntruderView {}

impl IntruderView {
    pub(super) fn new(_: &mut Window, _: &mut Context<Self>) -> Self {
        Self {
            attacks: Vec::new(),
            active: 0,
            next: 1,
            file_task: None,
            debounce: Debounce::default(),
            job_check: None,
            examples: Vec::new(),
            examples_task: None,
            examples_error: None,
            personas: Personas::default(),
            _subscriptions: Vec::new(),
        }
    }

    /// Initial loads once the daemon answers.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas
            .load(|v: &mut Self| &mut v.personas, window, cx);
    }

    pub(super) fn reset(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.attacks.clear();
        self.active = 0;
        self.next = 1;
        self.file_task = None;
        self.debounce.cancel();
        self.job_check = None;
        self.examples.clear();
        self.examples_task = None;
        self.examples_error = None;
        self.personas = Personas::default();
        self._subscriptions.clear();
        cx.notify();
    }

    fn new_attack(&mut self, target: &str, window: &mut Window, cx: &mut Context<Self>) -> usize {
        let input = field("https://host:443", window, cx);
        fill(&input, target.to_owned(), window, cx);
        let results = grid::state(
            Grid::new(&[
                ("Request", 70.),
                ("Payload", 220.),
                ("Status code", 90.),
                ("Length", 80.),
                ("Words", 70.),
                ("Time ms", 80.),
                ("Anomaly", 80.),
                ("Error", 200.),
            ]),
            window,
            cx,
        );
        let send = sender(cx);
        let editor = cx.new(|cx| {
            let mut v = MessageView::new("Payload positions", Part::Req, true, window, cx);
            v.set_sender(send.clone());
            v.set_length_toggle(true);
            v.set_origin(Some(target.to_owned()));
            v
        });
        let origin_editor = editor.clone();
        self._subscriptions
            .push(cx.subscribe(&input, move |_, input, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    let origin = input.read(cx).value().trim().to_owned();
                    origin_editor.update(cx, |r, _| r.set_origin(Some(origin)));
                }
            }));
        let ix = self.attacks.len();
        self._subscriptions.push(cx.subscribe_in(
            &results,
            window,
            move |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(row) = e
                    && let Some(key) = table.read(cx).delegate().key(*row)
                {
                    view.select_result(ix, key, window, cx);
                }
            },
        ));
        self.attacks.push(Attack {
            name: self.next.to_string(),
            mode: 0,
            script: cx.new(|cx| {
                let mut editor = EditorState::new(window, cx)
                    .line_number(true)
                    .searchable(true)
                    .soft_wrap(false);
                highlight::install(&mut editor, "rhai", cx);
                editor
            }),
            script_payloads: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(true)
                    .soft_wrap(false)
                    .placeholder("One payload per line (optional)")
            }),
            payloads_open: true,
            example: 0,
            checked: None,
            check_task: None,
            target: input,
            persona: String::new(),
            attack: 0,
            editor: editor.clone(),
            sets: vec![PayloadSet::new(window, cx)],
            position: 0,
            process: Vec::new(),
            rule_kind: 0,
            rule_pick: 0,
            rule_arg: field("Value", window, cx),
            rule_arg2: field("Replacement", window, cx),
            url_encode: true,
            job: None,
            job_state: String::new(),
            job_progress: (0, 0),
            rows: Vec::new(),
            results,
            result_request: cx.new(|cx| {
                let mut v = MessageView::new("Request", Part::Req, false, window, cx);
                v.set_sender(send.clone());
                v
            }),
            result_response: cx.new(|cx| {
                let mut v = MessageView::new("Response", Part::Resp, false, window, cx);
                v.set_sender(send.clone());
                v
            }),
            handshake: cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("Handshake headers, one per line")
            }),
            prelude: cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("Frames sent before the payload frame, one per line")
            }),
            idle: {
                let idle = field("1000", window, cx);
                fill(&idle, "1000", window, cx);
                idle
            },
            ws_from: String::new(),
            transcript: cx.new(|cx| WsTranscript::new(window, cx)),
            selected: None,
            rows_task: None,
            task: None,
            error: None,
        });
        self.next += 1;
        self.active = ix;
        cx.notify();
        ix
    }

    pub(super) fn open(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        match handoff {
            Handoff::RepeaterTab(_) => {}
            Handoff::WebSocket(h) => self.open_ws(h, window, cx),
            Handoff::Text(text) => {
                let ix = self.new_attack("", window, cx);
                self.attacks[ix]
                    .editor
                    .update(cx, |e, cx| e.set_text(&text, window, cx));
            }
            Handoff::Request { text, url } => {
                let ix = self.new_attack(httpx::origin(&url), window, cx);
                self.attacks[ix]
                    .editor
                    .update(cx, |e, cx| e.set_text(&text, window, cx));
            }
            Handoff::Exchange { id, url } => {
                let ix = self.new_attack(httpx::origin(&url), window, cx);
                let editor = self.attacks[ix].editor.clone();
                editor.update(cx, |e, cx| e.set_status(Some("Loading…".into()), cx));
                self.attacks[ix].task = Some(shared::request(
                    window,
                    cx,
                    true,
                    "history.message",
                    json!({"id": id, "part": "req", "reveal": true}),
                    move |view: &mut Self, result: Result<Message, String>, window, cx| {
                        match result {
                            Ok(msg) => {
                                editor.update(cx, |e, cx| e.set_text(&raw_text(&msg), window, cx))
                            }
                            Err(e) => editor.update(cx, |ed, cx| ed.set_status(Some(e), cx)),
                        }
                        if let Some(a) = view.attacks.get_mut(ix) {
                            a.task = None;
                        }
                    },
                ));
            }
        }
    }

    /// A WebSocket attack on `h`'s socket; with `h.seq`, that message is the frame to mark.
    fn open_ws(&mut self, h: WsHandoff, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.new_attack(&h.url, window, cx);
        self.set_mode(WS_MODE, window, cx);
        self.attacks[ix].ws_from = h.id.clone();
        let Some(seq) = h.seq else {
            return;
        };
        let editor = self.attacks[ix].editor.clone();
        editor.update(cx, |e, cx| e.set_status(Some("Loading…".into()), cx));
        self.attacks[ix].task = Some(shared::request(
            window,
            cx,
            false,
            "ws.message",
            json!({"id": h.id, "seq": seq}),
            move |view: &mut Self, result: Result<WsMsg, String>, window, cx| {
                match result {
                    Ok(m) => editor.update(cx, |e, cx| {
                        e.set_status(None, cx);
                        e.set_text(&m.data, window, cx)
                    }),
                    Err(e) => editor.update(cx, |ed, cx| ed.set_status(Some(e), cx)),
                }
                if let Some(a) = view.attacks.get_mut(ix) {
                    a.task = None;
                }
            },
        ));
    }

    fn edit_text(
        &mut self,
        f: impl FnOnce(&str, std::ops::Range<usize>) -> String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(a) = self.attacks.get(self.active) else {
            return;
        };
        let editor = a.editor.clone();
        let (text, range) = {
            let e = editor.read(cx);
            (e.text(cx), e.selected_range(cx))
        };
        let new = f(&text, range);
        editor.update(cx, |e, cx| e.set_text(&new, window, cx));
        cx.notify();
    }

    fn ensure_sets(&mut self, ix: usize, n: usize, window: &mut Window, cx: &mut Context<Self>) {
        while self.attacks[ix].sets.len() < n {
            let set = PayloadSet::new(window, cx);
            self.attacks[ix].sets.push(set);
        }
    }

    fn multi(attack: usize) -> bool {
        attack >= 2
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let Some(a) = self.attacks.get(ix) else {
            return;
        };
        if a.mode == SCRIPT_MODE {
            return self.start_script(window, cx);
        }
        if a.mode == WS_MODE {
            return self.start_ws(window, cx);
        }
        let text = a.editor.read(cx).text(cx);
        let update_length = a.editor.read(cx).update_length();
        let target = a.target.read(cx).value().trim().to_owned();
        let prepared = (|| {
            if !target.starts_with("http://") && !target.starts_with("https://") {
                return Err("Enter the target as http(s)://host[:port].".to_owned());
            }
            let (raw, offsets) = httpx::wire_positions(&text, update_length)?;
            if offsets.is_empty() {
                return Err(
                    "Mark the values to attack with § (select a value, then Add §, or Auto §)."
                        .to_owned(),
                );
            }
            Ok((raw, offsets))
        })();
        let (raw, offsets) = match prepared {
            Ok(p) => p,
            Err(e) => {
                self.attacks[ix].error = Some(e);
                cx.notify();
                return;
            }
        };
        let Some(sets) = self.set_specs(ix, offsets.len(), window, cx) else {
            return;
        };
        let a = &self.attacks[ix];
        let mut process = a.process.clone();
        if a.url_encode {
            process.push("encode:url".into());
        }
        let url = httpx::target_url(&target, raw.lines().next().unwrap_or_default());
        let offsets: Vec<[usize; 2]> = offsets.iter().map(|r| [r.start, r.end]).collect();
        let args = json!({
            "kind": "intruder",
            "raw": raw,
            "url": url,
            "offsets": offsets,
            "sets": sets,
            "attack": ATTACK_KEYS[a.attack],
            "process": process,
            "label": format!("Intruder {}", a.name),
        });
        self.launch(ix, args, window, cx);
    }

    /// The payload sets of attack `ix` for `positions` marked values, or the error shown.
    fn set_specs(
        &mut self,
        ix: usize,
        positions: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Vec<Value>> {
        let n_sets = if Self::multi(self.attacks[ix].attack) {
            positions
        } else {
            1
        };
        self.ensure_sets(ix, n_sets, window, cx);
        let a = &self.attacks[ix];
        match a.sets[..n_sets].iter().map(|s| s.spec(cx)).collect() {
            Ok(sets) => Some(sets),
            Err(e) => {
                self.attacks[ix].error = Some(e);
                cx.notify();
                None
            }
        }
    }

    /// WebSocket mode: payloads at the frame's `§` positions, one connection per request.
    fn start_ws(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let a = &self.attacks[ix];
        let text = a.editor.read(cx).text(cx);
        let target = a.target.read(cx).value().trim().to_owned();
        let prepared = (|| {
            let scheme = target
                .split_once("://")
                .map(|(s, _)| s.to_ascii_lowercase());
            if !matches!(scheme.as_deref(), Some("ws" | "wss" | "http" | "https"))
                || target.ends_with("://")
            {
                return Err("Enter the target as ws(s)://host/path.".to_owned());
            }
            let (message, offsets) = httpx::plain_positions(&text)?;
            if offsets.is_empty() {
                return Err(
                    "Mark the values to attack with § (select a value, then Add §, or Auto §)."
                        .to_owned(),
                );
            }
            let idle: i64 = a
                .idle
                .read(cx)
                .value()
                .trim()
                .parse()
                .ok()
                .filter(|ms| (1..=30_000).contains(ms))
                .ok_or_else(|| "Idle wait must be 1 to 30000 ms.".to_owned())?;
            Ok((message, offsets, idle))
        })();
        let (message, offsets, idle) = match prepared {
            Ok(p) => p,
            Err(e) => {
                self.attacks[ix].error = Some(e);
                cx.notify();
                return;
            }
        };
        let Some(sets) = self.set_specs(ix, offsets.len(), window, cx) else {
            return;
        };
        let a = &self.attacks[ix];
        let offsets: Vec<[usize; 2]> = offsets.iter().map(|r| [r.start, r.end]).collect();
        let mut args = json!({
            "kind": "ws_intruder",
            "url": target,
            "message": message,
            "offsets": offsets,
            "sets": sets,
            "attack": ATTACK_KEYS[a.attack],
            "process": a.process,
            "idle_ms": idle,
            "label": format!("Intruder {}", a.name),
        });
        let headers = header_lines(&a.handshake.read(cx).value());
        if !headers.is_empty() {
            args["set_header"] = json!(headers);
        }
        if !a.ws_from.is_empty() {
            args["from"] = json!(a.ws_from);
        }
        let prelude = list_items(&a.prelude.read(cx).value());
        if !prelude.is_empty() {
            args["prelude"] = json!(prelude);
        }
        self.launch(ix, args, window, cx);
    }

    /// Turbo Script mode: the base request with `%s` slots, run by the Rhai script.
    fn start_script(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let Some(a) = self.attacks.get(ix) else {
            return;
        };
        let text = a.editor.read(cx).text(cx);
        let target = a.target.read(cx).value().trim().to_owned();
        let src = a.script.read(cx).value().to_string();
        let payloads = list_items(&a.script_payloads.read(cx).value());
        let error = if !target.starts_with("http://") && !target.starts_with("https://") {
            Some("Enter the target as http(s)://host[:port].")
        } else if text.contains('§') {
            Some("Turbo Script mode uses %s, not § markers: click § → %s.")
        } else if src.trim().is_empty() {
            Some("Write a script or pick an example.")
        } else {
            None
        };
        if let Some(e) = error {
            self.attacks[ix].error = Some(e.to_owned());
            cx.notify();
            return;
        }
        let raw = httpx::to_wire_with(&text, a.editor.read(cx).update_length());
        let url = httpx::target_url(&target, raw.lines().next().unwrap_or_default());
        let mut args = json!({
            "kind": "intruder",
            "raw": raw,
            "url": url,
            "script": src,
            "label": format!("Intruder {}", a.name),
        });
        if !payloads.is_empty() {
            args["payloads"] = json!(payloads);
        }
        self.launch(ix, args, window, cx);
    }

    /// Starts attack `ix` as a `job.start` with `args` and the attack's persona.
    fn launch(&mut self, ix: usize, mut args: Value, window: &mut Window, cx: &mut Context<Self>) {
        let a = &mut self.attacks[ix];
        Personas::arg(&mut args, &a.persona);
        a.error = None;
        a.rows.clear();
        a.selected = None;
        a.rows_task = None;
        a.task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                let Some(a) = view.attacks.get_mut(ix) else {
                    return;
                };
                a.task = None;
                match result {
                    Ok(v) => {
                        a.job = v["job"].as_str().and_then(shared::job_number);
                        a.job_state = v["state"].as_str().unwrap_or("running").to_owned();
                        a.job_progress = (0, v["planned"].as_i64().unwrap_or(0));
                        view.load_rows(ix, window, cx);
                        view.check_job(ix, window, cx);
                    }
                    Err(e) => a.error = Some(e),
                }
            },
        ));
        self.update_results(ix, cx);
        cx.notify();
    }

    fn control(&mut self, f: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let Some(job) = self.attacks.get(ix).and_then(|a| a.job) else {
            return;
        };
        self.attacks[ix].task = Some(shared::request(
            window,
            cx,
            true,
            f,
            json!({"job": job.to_string()}),
            move |view: &mut Self, result: Result<Value, String>, _, _| {
                let Some(a) = view.attacks.get_mut(ix) else {
                    return;
                };
                a.task = None;
                match result {
                    Ok(v) => {
                        if let Some(state) = v["state"].as_str() {
                            a.job_state = state.to_owned();
                        }
                    }
                    Err(e) => a.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// The job list changed: refresh the rows of attacks whose job moved.
    pub(super) fn jobs(&mut self, jobs: &[Job], window: &mut Window, cx: &mut Context<Self>) {
        let mut running = false;
        for ix in 0..self.attacks.len() {
            let a = &mut self.attacks[ix];
            let Some(job) = a.job.and_then(|id| jobs.iter().find(|j| j.id == id)) else {
                continue;
            };
            let progress = (job.done, job.planned);
            if job.state == a.job_state && progress == a.job_progress {
                continue;
            }
            a.job_state = job.state.clone();
            a.job_progress = progress;
            if job.state == "running" {
                running = true;
            } else {
                // Paused, cancelled or done: rows of requests in flight still land.
                self.load_rows(ix, window, cx);
            }
        }
        if running {
            self.debounce
                .schedule(window, cx, 500, |view: &mut Self, window, cx| {
                    for ix in 0..view.attacks.len() {
                        if view.attacks[ix].job_state == "running" {
                            view.load_rows(ix, window, cx);
                        }
                    }
                });
        }
        cx.notify();
    }

    /// Reads attack `ix`'s job once: a job that ended before its id was known emits no
    /// later job list.
    fn check_job(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.attacks.get(ix).and_then(|a| a.job) else {
            return;
        };
        self.job_check = Some(shared::request(
            window,
            cx,
            false,
            "job.show",
            json!({"job": job.to_string()}),
            |view: &mut Self, result: Result<Job, String>, window, cx| {
                if let Ok(job) = result {
                    view.jobs(&[job], window, cx);
                }
            },
        ));
    }

    fn load_rows(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.attacks.get(ix).and_then(|a| a.job) else {
            return;
        };
        self.attacks[ix].rows_task = Some(shared::request(
            window,
            cx,
            false,
            "job.rows",
            json!({"job": job.to_string(), "sort": "n", "limit": 5000}),
            move |view: &mut Self, result: Result<JobRows, String>, _, cx| {
                let Some(a) = view.attacks.get_mut(ix) else {
                    return;
                };
                a.rows_task = None;
                match result {
                    Ok(rows) => {
                        a.rows = rows.items;
                        view.update_results(ix, cx);
                    }
                    Err(e) => a.error = Some(e),
                }
            },
        ));
    }

    fn update_results(&mut self, ix: usize, cx: &mut Context<Self>) {
        let a = &self.attacks[ix];
        let t = cx.theme();
        let rows: Vec<GridRow> = a
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| {
                GridRow::new(
                    i,
                    [
                        r.n.to_string(),
                        r.words_text(),
                        if r.status == 0 {
                            String::new()
                        } else {
                            r.status.to_string()
                        },
                        r.len.to_string(),
                        r.wc.to_string(),
                        r.ms.to_string(),
                        format!("{:.2}", r.anomaly),
                        r.error.clone(),
                    ],
                )
                .tone((!r.error.is_empty()).then_some(t.danger))
            })
            .collect();
        let selected = a
            .selected
            .and_then(|n| a.rows.iter().position(|r| r.n == n));
        a.results.update(cx, |table, cx| {
            table.delegate_mut().set_rows(rows);
            match selected.and_then(|key| table.delegate().index_of(key)) {
                Some(row) => table.set_selected_row(row, cx),
                None => cx.notify(),
            }
        });
    }

    fn select_result(
        &mut self,
        ix: usize,
        key: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(a) = self.attacks.get_mut(ix) else {
            return;
        };
        let Some(row) = a.rows.get(key) else { return };
        if a.selected == Some(row.n) {
            return;
        }
        a.selected = Some(row.n);
        let x = (!row.x.is_empty()).then(|| row.x.clone());
        a.result_request
            .update(cx, |v, cx| v.load(x.clone(), window, cx));
        if a.mode == WS_MODE {
            // The handshake on the left, the connection's frames on the right.
            let id = x.map(|x| x.trim_start_matches("kage://ex/").to_owned());
            a.transcript.update(cx, |t, cx| t.load(id, window, cx));
        } else {
            a.result_response.update(cx, |v, cx| v.load(x, window, cx));
        }
    }

    fn payloads(&self, a: &Attack, cx: &Context<Self>) -> Stateful<Div> {
        let t = cx.theme();
        let text_positions = positions(&a.editor.read(cx).text(cx));
        let multi = Self::multi(a.attack);
        let set_count = if multi { text_positions.max(1) } else { 1 };
        let position = a.position.min(set_count - 1).min(POSITIONS.len() - 1);
        let set = a.sets.get(position);
        let kind = set.map_or(0, |s| s.kind);
        let set_body = match (set, kind) {
            (None, _) => div()
                .text_color(t.muted_foreground)
                .child("This position's payload set is created when you edit it.")
                .into_any_element(),
            (Some(set), 0) => {
                let count = list_items(&set.list.read(cx).value()).len();
                v_flex()
                    .gap_2()
                    .child(
                        div()
                            .h(px(170.))
                            .border_1()
                            .border_color(t.border)
                            .rounded(px(6.))
                            .overflow_hidden()
                            .child(
                                Editor::new(&set.list)
                                    .bordered(false)
                                    .aria_label("Payload list")
                                    .h(relative(1.)),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .flex_wrap()
                            .child(widgets::button("payload-paste", "Paste", cx).on_click(
                                cx.listener(move |view, _, window, cx| {
                                    let text = cx
                                        .read_from_clipboard()
                                        .and_then(|c| c.text())
                                        .unwrap_or_default();
                                    view.with_list(position, window, cx, |old| {
                                        format!("{}{text}", with_newline(old))
                                    });
                                }),
                            ))
                            .child(widgets::button("payload-load", "Load…", cx).on_click(
                                cx.listener(move |view, _, window, cx| {
                                    view.file_task = Some(shared::pick_file(
                                        window,
                                        cx,
                                        move |view: &mut Self, result, window, cx| match result {
                                            Ok(bytes) => {
                                                let text =
                                                    String::from_utf8_lossy(&bytes).into_owned();
                                                view.with_list(position, window, cx, |old| {
                                                    format!("{}{text}", with_newline(old))
                                                });
                                            }
                                            Err(e) => {
                                                if let Some(a) = view.attacks.get_mut(view.active) {
                                                    a.error = Some(e);
                                                }
                                            }
                                        },
                                    ));
                                }),
                            ))
                            .child(
                                widgets::button("payload-clear", "Clear", cx)
                                    .ghost()
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.with_list(position, window, cx, |_| String::new())
                                    })),
                            )
                            .child(
                                widgets::button("payload-dedup", "Deduplicate", cx)
                                    .ghost()
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.with_list(position, window, cx, |old| {
                                            let mut seen = std::collections::HashSet::new();
                                            list_items(old)
                                                .into_iter()
                                                .filter(|p| seen.insert(p.clone()))
                                                .collect::<Vec<_>>()
                                                .join("\n")
                                        })
                                    })),
                            ),
                    )
                    .child(widgets::label(format!("Payload count: {count}"), cx))
                    .into_any_element()
            }
            (Some(set), 1) => h_flex()
                .gap_2()
                .child(widgets::label("From", cx))
                .child(
                    div()
                        .w(px(70.))
                        .child(widgets::input(&set.from, "From", cx)),
                )
                .child(widgets::label("To", cx))
                .child(div().w(px(70.)).child(widgets::input(&set.to, "To", cx)))
                .child(widgets::label("Step", cx))
                .child(
                    div()
                        .w(px(60.))
                        .child(widgets::input(&set.step, "Step", cx)),
                )
                .into_any_element(),
            (Some(set), 2) => h_flex()
                .gap_2()
                .child(widgets::label("Generate", cx))
                .child(
                    div()
                        .w(px(80.))
                        .child(widgets::input(&set.count, "Count", cx)),
                )
                .child(widgets::label("null payloads", cx))
                .into_any_element(),
            (Some(set), 3) => v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .flex_wrap()
                        .child(widgets::label("List", cx))
                        .child(widgets::choice(
                            "url-list",
                            URL_LISTS,
                            set.url_list,
                            cx,
                            move |view: &mut Self, i, _, cx| {
                                let ix = view.active;
                                if let Some(s) =
                                    view.attacks.get_mut(ix).and_then(|a| a.sets.get_mut(position))
                                {
                                    s.url_list = i;
                                }
                                cx.notify();
                            },
                        ))
                        .child(widgets::label("Tag", cx))
                        .child(widgets::choice(
                            "url-tag",
                            URL_TAGS,
                            set.url_tag,
                            cx,
                            move |view: &mut Self, i, _, cx| {
                                let ix = view.active;
                                if let Some(s) =
                                    view.attacks.get_mut(ix).and_then(|a| a.sets.get_mut(position))
                                {
                                    s.url_tag = i;
                                }
                                cx.notify();
                            },
                        )),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .flex_wrap()
                        .child(
                            div()
                                .w(px(160.))
                                .child(widgets::input(&set.attacker, "Attacker host", cx)),
                        )
                        .child(
                            div()
                                .w(px(160.))
                                .child(widgets::input(&set.allowed, "Allowed host", cx)),
                        ),
                )
                .child(widgets::label(
                    "Empty hosts keep <attacker>/<allowed>; PortSwigger URL validation bypass cheat sheet.",
                    cx,
                ))
                .into_any_element(),
            (Some(set), _) => v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .flex_wrap()
                        .child(widgets::label("Category", cx))
                        .child(widgets::choice(
                            "xss-category",
                            XSS_CATEGORIES,
                            set.xss_category,
                            cx,
                            move |view: &mut Self, i, _, cx| {
                                let ix = view.active;
                                if let Some(s) =
                                    view.attacks.get_mut(ix).and_then(|a| a.sets.get_mut(position))
                                {
                                    s.xss_category = i;
                                }
                                cx.notify();
                            },
                        ))
                        .child(widgets::label("Browser", cx))
                        .child(widgets::choice(
                            "xss-browser",
                            XSS_BROWSERS,
                            set.xss_browser,
                            cx,
                            move |view: &mut Self, i, _, cx| {
                                let ix = view.active;
                                if let Some(s) =
                                    view.attacks.get_mut(ix).and_then(|a| a.sets.get_mut(position))
                                {
                                    s.xss_browser = i;
                                }
                                cx.notify();
                            },
                        )),
                )
                .child(
                    Checkbox::new("xss-no-interaction")
                        .label("Only vectors that need no user interaction")
                        .checked(set.xss_no_interaction)
                        .on_click(cx.listener(move |view, on: &bool, _, cx| {
                            let ix = view.active;
                            if let Some(s) =
                                view.attacks.get_mut(ix).and_then(|a| a.sets.get_mut(position))
                            {
                                s.xss_no_interaction = *on;
                            }
                            cx.notify();
                        })),
                )
                .child(widgets::label(
                    "PortSwigger XSS cheat sheet; CR/LF are sent as %0D/%0A.",
                    cx,
                ))
                .into_any_element(),
        };
        let rules = a.process.iter().enumerate().map(|(i, rule)| {
            let last = a.process.len() - 1;
            h_flex()
                .h(widgets::metrics(cx).row)
                .gap_1()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(t.mono_font_family.clone())
                        .child(rule.clone()),
                )
                .child(
                    Button::new(("rule-up", i))
                        .ghost()
                        .xsmall()
                        .icon(IconName::ArrowUp)
                        .accessibility_label("Move rule up")
                        .disabled(i == 0)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            if let Some(a) = view.attacks.get_mut(view.active) {
                                a.process.swap(i, i - 1);
                            }
                            cx.notify();
                        })),
                )
                .child(
                    Button::new(("rule-down", i))
                        .ghost()
                        .xsmall()
                        .icon(IconName::ArrowDown)
                        .accessibility_label("Move rule down")
                        .disabled(i == last)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            if let Some(a) = view.attacks.get_mut(view.active) {
                                a.process.swap(i, i + 1);
                            }
                            cx.notify();
                        })),
                )
                .child(
                    Button::new(("rule-rm", i))
                        .ghost()
                        .xsmall()
                        .icon(IconName::Close)
                        .accessibility_label("Remove rule")
                        .on_click(cx.listener(move |view, _, _, cx| {
                            if let Some(a) = view.attacks.get_mut(view.active) {
                                a.process.remove(i);
                            }
                            cx.notify();
                        })),
                )
        });
        let rule_kind = RULES[a.rule_kind];
        v_flex()
            .id("intruder-payloads")
            .size_full()
            .overflow_y_scroll()
            .p_3()
            .gap_2()
            .child(widgets::heading("Payloads", cx))
            .when(multi, |el| {
                el.child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Payload position", cx))
                        .child(widgets::choice(
                            "payload-position",
                            &POSITIONS[..set_count.min(POSITIONS.len())],
                            position,
                            cx,
                            |view: &mut Self, i, window, cx| {
                                let ix = view.active;
                                if ix >= view.attacks.len() {
                                    return;
                                }
                                view.ensure_sets(ix, i + 1, window, cx);
                                view.attacks[ix].position = i;
                                cx.notify();
                            },
                        )),
                )
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::label("Payload type", cx))
                    .child(widgets::choice(
                        "payload-type",
                        PAYLOAD_TYPES,
                        kind,
                        cx,
                        move |view: &mut Self, i, window, cx| {
                            let ix = view.active;
                            if ix >= view.attacks.len() {
                                return;
                            }
                            view.ensure_sets(ix, position + 1, window, cx);
                            view.attacks[ix].sets[position].kind = i;
                            cx.notify();
                        },
                    )),
            )
            .child(set_body)
            .child(div().my_1().h(px(1.)).bg(t.border))
            .child(widgets::heading("Payload processing", cx))
            .when(a.process.is_empty(), |el| {
                el.child(widgets::label("No rules: payloads are sent as listed.", cx))
            })
            .children(rules)
            .child(
                h_flex()
                    .gap_1()
                    .flex_wrap()
                    .child(widgets::choice(
                        "rule-kind",
                        RULES,
                        a.rule_kind,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            if let Some(a) = view.attacks.get_mut(view.active) {
                                a.rule_kind = i;
                                a.rule_pick = 0;
                            }
                            cx.notify();
                        },
                    ))
                    .when(
                        matches!(rule_kind, "Add prefix" | "Add suffix" | "Match/replace"),
                        |el| {
                            el.child(div().w(px(110.)).child(widgets::input(
                                &a.rule_arg,
                                "Rule value",
                                cx,
                            )))
                        },
                    )
                    .when(rule_kind == "Match/replace", |el| {
                        el.child(div().w(px(110.)).child(widgets::input(
                            &a.rule_arg2,
                            "Replacement",
                            cx,
                        )))
                    })
                    .when(rule_kind == "Encode", |el| {
                        el.child(widgets::choice(
                            "rule-encode",
                            ENCODINGS,
                            a.rule_pick,
                            cx,
                            |view: &mut Self, i, _, cx| {
                                if let Some(a) = view.attacks.get_mut(view.active) {
                                    a.rule_pick = i;
                                }
                                cx.notify();
                            },
                        ))
                    })
                    .when(rule_kind == "Hash", |el| {
                        el.child(widgets::choice(
                            "rule-hash",
                            HASHES,
                            a.rule_pick,
                            cx,
                            |view: &mut Self, i, _, cx| {
                                if let Some(a) = view.attacks.get_mut(view.active) {
                                    a.rule_pick = i;
                                }
                                cx.notify();
                            },
                        ))
                    })
                    .child(widgets::button("rule-add", "Add", cx).on_click(cx.listener(
                        |view, _, window, cx| {
                            let Some(a) = view.attacks.get_mut(view.active) else {
                                return;
                            };
                            let arg = a.rule_arg.read(cx).value().to_string();
                            let arg2 = a.rule_arg2.read(cx).value().to_string();
                            match rule_spec(a.rule_kind, &arg, &arg2, a.rule_pick) {
                                Ok(rule) => {
                                    a.process.push(rule);
                                    a.error = None;
                                    let (r1, r2) = (a.rule_arg.clone(), a.rule_arg2.clone());
                                    fill(&r1, "", window, cx);
                                    fill(&r2, "", window, cx);
                                }
                                Err(e) => a.error = Some(e),
                            }
                            cx.notify();
                        },
                    ))),
            )
            // A WebSocket frame is not URL-encoded: its payloads go in as processed.
            .when(a.mode != WS_MODE, |el| {
                el.child(
                    Checkbox::new("url-encode")
                        .label("URL-encode payloads")
                        .checked(a.url_encode)
                        .on_click(cx.listener(|view, on: &bool, _, cx| {
                            if let Some(a) = view.attacks.get_mut(view.active) {
                                a.url_encode = *on;
                            }
                            cx.notify();
                        })),
                )
            })
    }

    /// Replaces the payload list of set `position` of the active attack.
    fn with_list(
        &mut self,
        position: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
        f: impl FnOnce(&str) -> String,
    ) {
        let ix = self.active;
        if ix >= self.attacks.len() {
            return;
        }
        self.ensure_sets(ix, position + 1, window, cx);
        let list = self.attacks[ix].sets[position].list.clone();
        let old = list.read(cx).value().to_string();
        let new = f(&old);
        list.update(cx, |l, cx| l.set_value(new, window, cx));
        cx.notify();
    }

    // MARK: Turbo Script

    fn set_mode(&mut self, mode: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(a) = self.attacks.get_mut(self.active) else {
            return;
        };
        let was_ws = a.mode == WS_MODE;
        a.mode = mode;
        a.error = None;
        if was_ws != (mode == WS_MODE) {
            let ws = mode == WS_MODE;
            a.editor.update(cx, |e, cx| e.set_frame_mode(ws, cx));
            let placeholder = if ws {
                "wss://host/path"
            } else {
                "https://host:443"
            };
            a.target
                .update(cx, |t, cx| t.set_placeholder(placeholder, window, cx));
        }
        if mode == SCRIPT_MODE {
            let script = a.script.clone();
            if script.read(cx).value().is_empty() {
                script.update(cx, |s, cx| s.set_value(SCRIPT_TEMPLATE, window, cx));
            }
            if self.examples.is_empty() && self.examples_task.is_none() {
                self.examples_error = None;
                self.examples_task = Some(shared::request(
                    window,
                    cx,
                    false,
                    "intruder.examples",
                    json!({}),
                    |view: &mut Self, result: Result<Items<Example>, String>, _, _| {
                        view.examples_task = None;
                        match result {
                            Ok(list) => view.examples = list.items,
                            Err(e) => view.examples_error = Some(e),
                        }
                    },
                ));
            }
        }
        cx.notify();
    }

    /// Turns the base request's `§…§` pairs into `%s`.
    fn markers_to_slots(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(a) = self.attacks.get_mut(self.active) else {
            return;
        };
        let editor = a.editor.clone();
        match httpx::markers_to_placeholders(&editor.read(cx).text(cx)) {
            Ok(text) => {
                a.error = None;
                editor.update(cx, |e, cx| e.set_text(&text, window, cx));
            }
            Err(e) => a.error = Some(e),
        }
        cx.notify();
    }

    /// Puts example `i` (plus one) into the script editor.
    fn pick_example(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(example) = i.checked_sub(1).and_then(|i| self.examples.get(i)) else {
            return;
        };
        let source = example.source.clone();
        let Some(a) = self.attacks.get_mut(self.active) else {
            return;
        };
        a.example = i;
        a.checked = None;
        a.script.update(cx, |s, cx| s.set_value(source, window, cx));
        cx.notify();
    }

    fn validate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let Some(a) = self.attacks.get_mut(ix) else {
            return;
        };
        let src = a.script.read(cx).value().to_string();
        a.check_task = Some(shared::request(
            window,
            cx,
            false,
            "intruder.check",
            json!({"script": src}),
            move |view: &mut Self, result: Result<Value, String>, _, _| {
                if let Some(a) = view.attacks.get_mut(ix) {
                    a.check_task = None;
                    a.checked = Some((src, result.map(|_| ())));
                }
            },
        ));
        cx.notify();
    }

    /// WebSocket mode's top-left panel: handshake headers, prelude frames, idle wait and the
    /// payload frame.
    fn ws_settings(&self, a: &Attack, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let small_editor = |state: &Entity<EditorState>, label: &'static str, h: f32| {
            div()
                .flex_none()
                .h(px(h))
                .border_b_1()
                .border_color(t.border)
                .child(
                    Editor::new(state)
                        .bordered(false)
                        .aria_label(label)
                        .h(relative(1.)),
                )
        };
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(widgets::heading("Handshake headers", cx))
                    .when(!a.ws_from.is_empty(), |el| {
                        el.child(widgets::label(
                            "Copied from the recorded handshake; lines here override",
                            cx,
                        ))
                    })
                    .child(div().flex_1())
                    .child(widgets::label("Idle wait (ms)", cx))
                    .child(
                        div()
                            .w(px(80.))
                            .child(widgets::input(&a.idle, "Idle wait (ms)", cx)),
                    ),
            )
            .child(small_editor(&a.handshake, "Handshake headers", 64.))
            .child(widgets::toolbar(cx).child(widgets::heading("Prelude frames", cx)))
            .child(small_editor(&a.prelude, "Prelude frames", 52.))
            .child(div().flex_1().min_h_0().child(a.editor.clone()))
    }

    /// The right panel in Turbo Script mode: example, script, payloads.
    fn script_panel(&self, a: &Attack, cx: &Context<Self>) -> Stateful<Div> {
        let t = cx.theme();
        let m = widgets::metrics(cx);
        let src = a.script.read(cx).value();
        let mut names: Vec<SharedString> = vec!["Load example…".into()];
        names.extend(
            self.examples
                .iter()
                .map(|e| SharedString::from(e.name.clone())),
        );
        let doc = a
            .example
            .checked_sub(1)
            .and_then(|i| self.examples.get(i))
            .map(|e| e.doc.clone());
        let checked = a
            .checked
            .as_ref()
            .filter(|(checked, _)| checked.as_str() == src.as_ref())
            .map(|(_, result)| result);
        let status = checked.map(|result| match result {
            Ok(()) => div().text_color(t.success).child("✓ Compiles"),
            Err(_) => div().text_color(t.danger).child("✕ Does not compile"),
        });
        let check_error = checked.and_then(|r| r.as_ref().err()).cloned();
        let boxed = |editor: &Entity<EditorState>, name: &'static str| {
            div()
                .mx_3()
                .rounded(t.radius)
                .border_1()
                .border_color(t.border)
                .bg(m.input_bg)
                .overflow_hidden()
                .child(
                    Editor::new(editor)
                        .bordered(false)
                        .aria_label(name)
                        .h(relative(1.)),
                )
        };
        let lines = list_items(&a.script_payloads.read(cx).value()).len();
        let open = a.payloads_open;
        v_flex()
            .id("intruder-script")
            .size_full()
            .min_h_0()
            .child(
                widgets::toolbar(cx)
                    .child(widgets::heading("Turbo Script", cx))
                    .child(
                        div()
                            .px_1p5()
                            .rounded(px(4.))
                            .bg(t.secondary_active)
                            .typeset(CAPTION)
                            .child("Rhai"),
                    )
                    .child(div().flex_1())
                    .child(widgets::choice_list(
                        "script-example",
                        names,
                        a.example,
                        cx,
                        |view: &mut Self, i, window, cx| view.pick_example(i, window, cx),
                    ))
                    .child(
                        widgets::button("script-validate", "Validate", cx)
                            .ghost()
                            .icon(IconName::Check)
                            .disabled(a.check_task.is_some())
                            .tooltip("Compile the script without sending anything")
                            .on_click(cx.listener(|view, _, window, cx| view.validate(window, cx))),
                    )
                    .children(status),
            )
            .when_some(doc, |el, doc| {
                el.child(
                    div()
                        .px_3()
                        .pt_2()
                        .typeset(CAPTION)
                        .text_color(t.muted_foreground)
                        .line_clamp(2)
                        .child(doc),
                )
            })
            .when_some(self.examples_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(check_error, |el, e| el.child(widgets::banner(e, t.danger)))
            .child(
                boxed(&a.script, "Rhai script")
                    .flex_1()
                    .min_h(px(160.))
                    .my_2(),
            )
            .child(
                h_flex()
                    .flex_none()
                    .px_3()
                    .gap_2()
                    .child(
                        Button::new("script-payloads-toggle")
                            .ghost()
                            .xsmall()
                            .icon(if open {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            })
                            .accessibility_label(if open {
                                "Hide payloads"
                            } else {
                                "Show payloads"
                            })
                            .on_click(cx.listener(|view, _, _, cx| {
                                if let Some(a) = view.attacks.get_mut(view.active) {
                                    a.payloads_open = !a.payloads_open;
                                    cx.notify();
                                }
                            })),
                    )
                    .child(div().font_weight(FontWeight::SEMIBOLD).child("Payloads"))
                    .child(
                        div()
                            .typeset(CAPTION)
                            .text_color(t.muted_foreground)
                            .child(format!("{lines} lines")),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .typeset(CAPTION)
                            .font_family(t.mono_font_family.clone())
                            .text_color(t.muted_foreground)
                            .child("wordlists.payloads"),
                    ),
            )
            .when(open, |el| {
                el.child(
                    boxed(&a.script_payloads, "Script payloads")
                        .flex_none()
                        .h(px(120.))
                        .mt_1(),
                )
            })
            .child(
                div()
                    .flex_none()
                    .px_3()
                    .py_2()
                    .typeset(CAPTION)
                    .text_color(t.muted_foreground)
                    .truncate()
                    .child("fn queue_requests(target, wordlists) · fn handle_response(req, interesting) · %s = payload slot"),
            )
    }
}

/// Auto § for a WebSocket frame: the values of a JSON frame; other text stays as is.
fn auto_frame_markers(text: &str) -> String {
    if text.contains('§') || !text.trim_start().starts_with(['{', '[']) {
        return text.to_owned();
    }
    httpx::mark_json(text)
}

fn with_newline(text: &str) -> String {
    if text.is_empty() || text.ends_with('\n') {
        text.to_owned()
    } else {
        format!("{text}\n")
    }
}

impl Render for IntruderView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let labels: Vec<SharedString> = self
            .attacks
            .iter()
            .map(|a| SharedString::from(a.name.clone()))
            .collect();
        let strip = h_flex()
            .flex_none()
            .px_2()
            .py_1()
            .gap_2()
            .child(widgets::tabs(
                "intruder-tab",
                &labels,
                self.active,
                true,
                cx,
                |view: &mut Self, i, _, cx| {
                    view.active = i;
                    cx.notify();
                },
            ))
            .child(
                Button::new("intruder-new")
                    .ghost()
                    .small()
                    .icon(IconName::Plus)
                    .tooltip("New attack")
                    .accessibility_label("New Intruder attack")
                    .on_click(cx.listener(|view, _, window, cx| {
                        let ix = view.new_attack("", window, cx);
                        view.attacks[ix].editor.update(cx, |e, cx| {
                            e.set_text("GET /?q=§x§ HTTP/1.1\nHost: \n\n", window, cx)
                        });
                    })),
            );
        let Some(a) = self.attacks.get(self.active) else {
            return widgets::island(cx).child(strip).child(widgets::empty(
                "No attacks",
                "Send a request here from Proxy, Logger or Target (⌘I), then mark the payload positions with §.",
                cx,
            ));
        };
        let text = a.editor.read(cx).text(cx);
        let marks = positions(&text);
        let busy = a.task.is_some();
        let running = a.job_state == "running";
        let paused = a.job_state == "paused";
        let height = window.viewport_size().height;
        let width = window.viewport_size().width;
        let script_mode = a.mode == SCRIPT_MODE;
        let ws_mode = a.mode == WS_MODE;
        let modes: Vec<SharedString> = MODES.map(SharedString::from).into();
        let left = v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(widgets::tabs(
                        "intruder-mode",
                        &modes,
                        a.mode,
                        true,
                        cx,
                        |view: &mut Self, i, window, cx| view.set_mode(i, window, cx),
                    ))
                    .when(!script_mode, |el| {
                        el.child(
                            widgets::button("marker-add", "Add §", cx)
                                .tooltip("Mark the selection as a payload position")
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.edit_text(httpx::add_marker, window, cx)
                                })),
                        )
                        .child(
                            widgets::button("marker-clear", "Clear §", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.edit_text(|t, _| httpx::clear_markers(t), window, cx)
                                })),
                        )
                        .child(
                            widgets::button("marker-auto", "Auto §", cx)
                                .ghost()
                                .tooltip("Mark query, form, JSON and cookie values")
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    if ws_mode {
                                        view.edit_text(|t, _| auto_frame_markers(t), window, cx)
                                    } else {
                                        view.edit_text(|t, _| httpx::auto_markers(t), window, cx)
                                    }
                                })),
                        )
                        .child(widgets::choice(
                            "attack-type",
                            ATTACKS,
                            a.attack,
                            cx,
                            |view: &mut Self, i, _, cx| {
                                if let Some(a) = view.attacks.get_mut(view.active) {
                                    a.attack = i;
                                    a.position = 0;
                                }
                                cx.notify();
                            },
                        ))
                    })
                    .when(script_mode, |el| {
                        el.child(
                            widgets::button("placeholder-insert", "Insert %s", cx)
                                .tooltip("Replace the selection with a payload slot")
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.edit_text(httpx::insert_placeholder, window, cx)
                                })),
                        )
                        .child(
                            widgets::button("placeholder-convert", "§ → %s", cx)
                                .ghost()
                                .tooltip("Turn § markers into %s payload slots")
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.markers_to_slots(window, cx)
                                })),
                        )
                    })
                    // Label and field wrap as one.
                    .child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Target:", cx))
                            .child(div().w(px(220.)).child(widgets::input(&a.target, "Target", cx))),
                    )
                    .child(self.personas.dropdown(
                        "intruder-persona",
                        &a.persona,
                        |v: &mut Self| &mut v.personas,
                        cx,
                        |view: &mut Self, key, _, cx| {
                            if let Some(a) = view.attacks.get_mut(view.active) {
                                a.persona = key;
                            }
                            cx.notify();
                        },
                    ))
                    .child(
                        div().ml_auto().child(
                            widgets::button("attack-start", "Start attack", cx)
                                .primary()
                                .disabled(busy || running)
                                .on_click(cx.listener(|view, _, window, cx| view.start(window, cx))),
                        ),
                    ),
            )
            .when_some(a.error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .child(
                div().flex_1().min_h_0().overflow_hidden().child(
                    v_resizable("intruder-left")
                        .child(
                            resizable_panel()
                                .size(height * if ws_mode { 0.42 } else { 0.32 })
                                .size_range(px(120.)..height * 0.8)
                                .child(if ws_mode {
                                    self.ws_settings(a, cx).into_any_element()
                                } else {
                                    a.editor.clone().into_any_element()
                                }),
                        )
                        .child(
                            resizable_panel().child(
                                v_flex()
                                    .size_full()
                                    .border_t_1()
                                    .border_color(t.border)
                                    .child(
                                        widgets::toolbar(cx)
                                            .child(widgets::heading("Results", cx))
                                            .when_some(a.job, |el, job| {
                                                el.child(widgets::label(
                                                    format!(
                                                        "job #{job} · {} · {} / {}",
                                                        a.job_state, a.job_progress.0, a.job_progress.1
                                                    ),
                                                    cx,
                                                ))
                                            })
                                            .child(div().flex_1())
                                            .child(
                                                widgets::button("attack-pause", if paused { "Resume" } else { "Pause" }, cx)
                                                    .ghost()
                                                    .disabled(!(running || paused) || busy)
                                                    .on_click(cx.listener(move |view, _, window, cx| {
                                                        view.control(if paused { "job.resume" } else { "job.pause" }, window, cx)
                                                    })),
                                            )
                                            .child(
                                                widgets::button("attack-cancel", "Cancel", cx)
                                                    .ghost()
                                                    .disabled(!(running || paused) || busy)
                                                    .on_click(cx.listener(|view, _, window, cx| {
                                                        view.control("job.cancel", window, cx)
                                                    })),
                                            ),
                                    )
                                    .child(
                                        div().flex_1().min_h_0().overflow_hidden().child(
                                            v_resizable("intruder-results")
                                                .child(
                                                    resizable_panel()
                                                        .size(height * 0.2)
                                                        .child(if a.job.is_none() {
                                                            widgets::empty(
                                                                "No attack yet",
                                                                "Start the attack to see one row per request.",
                                                                cx,
                                                            )
                                                            .into_any_element()
                                                        } else {
                                                            grid::table(&a.results, cx)
                                                                .accessibility_label("Attack results")
                                                                .into_any_element()
                                                        }),
                                                )
                                                .child(
                                                    resizable_panel().child(
                                                        div().size_full().overflow_hidden().border_t_1().border_color(t.border).child(
                                                            h_resizable("intruder-result-split")
                                                                .child(
                                                                    resizable_panel()
                                                                        .size(width * 0.3)
                                                                        .child(a.result_request.clone()),
                                                                )
                                                                .child(resizable_panel().child(
                                                                    div()
                                                                        .size_full()
                                                                        .border_l_1()
                                                                        .border_color(t.border)
                                                                        .child(if ws_mode {
                                                                            a.transcript.clone().into_any_element()
                                                                        } else {
                                                                            a.result_response.clone().into_any_element()
                                                                        }),
                                                                )),
                                                        ),
                                                    ),
                                                ),
                                        ),
                                    ),
                            ),
                        ),
                ),
            )
            .child(
                h_flex()
                    .flex_none()
                    .h(widgets::metrics(cx).status)
                    .bg(t.background)
                    .border_t_1()
                    .border_color(t.border)
                    .px_3()
                    .typeset(CAPTION)
                    .text_color(t.muted_foreground)
                    .child(if script_mode {
                        format!(
                            "{} %s positions · Length: {}",
                            text.matches("%s").count(),
                            text.len()
                        )
                    } else {
                        format!("{marks} payload positions · Length: {}", text.len())
                    }),
            );
        widgets::island(cx).child(strip).child(
            div().flex_1().min_h_0().child(
                h_resizable("intruder-split")
                    .child(resizable_panel().size(width * 0.66).child(left))
                    .child(resizable_panel().size_range(px(280.)..width * 0.5).child(
                        div().size_full().border_l_1().border_color(t.border).child(
                            if script_mode {
                                self.script_panel(a, cx)
                            } else {
                                self.payloads(a, cx)
                            },
                        ),
                    )),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn rules_and_lists() {
        assert_eq!(rule_spec(0, "x", "", 0).unwrap(), "prefix:x");
        assert_eq!(rule_spec(2, "a", "b", 0).unwrap(), "replace:a=>b");
        assert_eq!(rule_spec(3, "", "", 2).unwrap(), "encode:base64");
        assert_eq!(rule_spec(4, "", "", 9).unwrap(), "hash:sha256");
        assert_eq!(rule_spec(7, "", "", 0).unwrap(), "reverse");
        assert!(rule_spec(1, "", "", 0).is_err());
        assert_eq!(list_items("a\r\n\nb\n"), ["a", "b"]);
        assert_eq!(positions("a§1§b§2§"), 2);
        assert_eq!(with_newline("a"), "a\n");
        assert_eq!(xss_spec(7, 1, true), "xss:events:chrome:none");
        assert_eq!(xss_spec(0, 0, false), "xss:all::");
    }
}
