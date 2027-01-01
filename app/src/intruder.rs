//! Intruder: `§`-marked request (or WebSocket frame) positions, payload sets and processing,
//! attack results.

use std::{
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex},
};

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Sizable,
        button::{Button, ButtonVariants},
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        menu::{DropdownMenu, PopupMenu, PopupMenuItem},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use kage_http::msg;
use kage_query::url::contains_ci;

use super::{
    api_client::{Edited, header_lines},
    comparer::{DiffView, diff_lines, diff_view},
    field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    history::table::sender,
    identity,
    live::{self, Job},
    message::{Message, MessageView, Part, raw_text},
    preferences::Tool,
    shared::{self, Debounce, Handoff, Items, JobRow, MAX_ROWS, Shared, ToolEvent},
    tab_strip::{self, Chip, Close, GroupMeta, RenameTarget, TabHost, TabLike},
    theme::{CAPTION, Typeset},
    transfer::csv_line,
    websocket::{WsHandoff, WsMsg},
    widgets::{self, Help},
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

/// What a Turbo Script defines and sees.
static TURBO_HELP: Help = Help {
    title: "Turbo Script",
    text: &[
        "Define fn queue_requests(target, wordlists) to queue requests and fn handle_response(req, interesting) to handle each response.",
        "%s in the base request marks the payload slot.",
    ],
    terms: &[
        ("target.req", "The base request"),
        ("target.endpoint", "Its endpoint"),
        ("target.base_input", "The Base input text"),
        ("wordlists.payloads", "The Payloads list"),
        (
            "request_engine(#{…})",
            "An engine: endpoint, concurrent_connections, …",
        ),
        ("engine.queue(req, word)", "Queue req with word in the slot"),
        ("table.add(req)", "Add a row to the results"),
        (
            "req.status · req.length · req.time · req.word_count · req.response",
            "Response facts in handle_response",
        ),
    ],
    example: Some(SCRIPT_TEMPLATE),
};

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
    "Runtime file",
    "Dates",
    "Brute forcer",
    "Bundled wordlist",
];
/// Index of "Bundled wordlist" in [`PAYLOAD_TYPES`].
const WORDLIST_KIND: usize = 8;
/// Brute forcer sets larger than this are refused before the attack starts.
const MAX_BRUTE: u64 = 1_000_000;
const REDIRECT_MODES: &[&str] = &["Never", "On-site only", "In-scope only", "Always"];
const REDIRECT_KEYS: [&str; 4] = ["never", "on_site", "in_scope", "always"];
/// The Grep - Extract pattern of a redirect's target.
const LOCATION_EXTRACT: &str = "(?im)^location:[ \\t]*([^\\r\\n]*)";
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
    "Skip if matches regex",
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
        "Reverse" => "reverse".into(),
        _ => {
            need(arg)?;
            regex::Regex::new(arg).map_err(|e| format!("Skip regex: {e}"))?;
            format!("skip:{arg}")
        }
    })
}

/// Payloads `chars:CHARSET:LEN` makes: `None` past `u64`.
fn brute_count(charset: &str, length: u32) -> Option<u64> {
    (charset.chars().count() as u64).checked_pow(length)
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
    /// Runtime file: a path the daemon reads (a hosted file's).
    path: Entity<InputState>,
    date_from: Entity<InputState>,
    date_to: Entity<InputState>,
    date_format: Entity<InputState>,
    date_step: Entity<InputState>,
    charset: Entity<InputState>,
    length: Entity<InputState>,
    /// Numbers: zero-padded to this many digits (0 = none).
    width: Entity<InputState>,
    /// This set's processing rules, in order.
    process: Vec<String>,
    /// Bundled wordlist: its name (`intruder.wordlists`).
    wordlist: String,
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
            path: field("Hosted file path", window, cx),
            date_from: number("From (YYYY-MM-DD)", "2024-01-01", window, cx),
            date_to: number("To (YYYY-MM-DD)", "2024-01-31", window, cx),
            date_format: number("YYYY-MM-DD", "YYYY-MM-DD", window, cx),
            date_step: number("Days", "1", window, cx),
            charset: number(
                "Characters",
                "abcdefghijklmnopqrstuvwxyz0123456789",
                window,
                cx,
            ),
            length: number("Length", "4", window, cx),
            width: number("Width", "0", window, cx),
            process: Vec::new(),
            wordlist: String::new(),
        }
    }

    /// The set as saved with the project (and copied by Duplicate).
    fn saved(&self, cx: &App) -> SavedSet {
        let text = |f: &Entity<InputState>| f.read(cx).value().to_string();
        SavedSet {
            kind: self.kind,
            list: self.list.read(cx).value().to_string(),
            from: text(&self.from),
            to: text(&self.to),
            step: text(&self.step),
            count: text(&self.count),
            url_list: self.url_list,
            url_tag: self.url_tag,
            attacker: text(&self.attacker),
            allowed: text(&self.allowed),
            xss_category: self.xss_category,
            xss_browser: self.xss_browser,
            xss_no_interaction: self.xss_no_interaction,
            path: text(&self.path),
            date_from: text(&self.date_from),
            date_to: text(&self.date_to),
            date_format: text(&self.date_format),
            date_step: text(&self.date_step),
            charset: text(&self.charset),
            length: text(&self.length),
            width: text(&self.width),
            process: self.process.clone(),
            wordlist: self.wordlist.clone(),
        }
    }

    /// A set from its saved form.
    fn from_saved(s: &SavedSet, window: &mut Window, cx: &mut App) -> Self {
        let mut out = Self::new(window, cx);
        for (to, value) in [
            (&out.from, &s.from),
            (&out.to, &s.to),
            (&out.step, &s.step),
            (&out.count, &s.count),
            (&out.attacker, &s.attacker),
            (&out.allowed, &s.allowed),
            (&out.path, &s.path),
            (&out.date_from, &s.date_from),
            (&out.date_to, &s.date_to),
            (&out.date_format, &s.date_format),
            (&out.date_step, &s.date_step),
            (&out.charset, &s.charset),
            (&out.length, &s.length),
            (&out.width, &s.width),
        ] {
            fill(to, value.clone(), window, cx);
        }
        let list = s.list.clone();
        out.list.update(cx, |l, cx| l.set_value(list, window, cx));
        out.kind = s.kind.min(PAYLOAD_TYPES.len() - 1);
        out.url_list = s.url_list.min(URL_LISTS.len() - 1);
        out.url_tag = s.url_tag.min(URL_TAGS.len() - 1);
        out.xss_category = s.xss_category.min(XSS_CATEGORIES.len() - 1);
        out.xss_browser = s.xss_browser.min(XSS_BROWSERS.len() - 1);
        out.xss_no_interaction = s.xss_no_interaction;
        out.process = s.process.clone();
        out.wordlist = s.wordlist.clone();
        out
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
                let (from, to, step, width) = (
                    int(&self.from, "From")?,
                    int(&self.to, "To")?,
                    int(&self.step, "Step")?,
                    int(&self.width, "Width")?,
                );
                if step <= 0 {
                    return Err("Step must be positive.".into());
                }
                if width > 0 {
                    Ok(json!(format!("num:{from}..{to}:{step}:{width}")))
                } else {
                    Ok(json!(format!("num:{from}..{to}:{step}")))
                }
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
            4 => Ok(json!(xss_spec(
                self.xss_category,
                self.xss_browser,
                self.xss_no_interaction
            ))),
            5 => {
                let path = self.path.read(cx).value().trim().to_owned();
                if path.is_empty() {
                    return Err("Pick a file.".into());
                }
                Ok(json!(format!("file:{path}")))
            }
            WORDLIST_KIND => {
                if self.wordlist.is_empty() {
                    return Err("Pick a bundled wordlist.".into());
                }
                Ok(json!(format!("wordlist:{}", self.wordlist)))
            }
            6 => {
                let text = |f: &Entity<InputState>| f.read(cx).value().trim().to_owned();
                let (from, to, format) = (
                    text(&self.date_from),
                    text(&self.date_to),
                    text(&self.date_format),
                );
                let step = int(&self.date_step, "Step")?;
                if step <= 0 {
                    return Err("Step must be positive.".into());
                }
                if from.is_empty() || to.is_empty() {
                    return Err("Enter the first and last dates as YYYY-MM-DD.".into());
                }
                let format = if format.is_empty() {
                    "YYYY-MM-DD".to_owned()
                } else {
                    format
                };
                Ok(json!(format!("date:{from}..{to}:{format}/{step}d")))
            }
            _ => {
                let charset = self.charset.read(cx).value().to_string();
                let length = int(&self.length, "Length")?;
                if charset.is_empty() || charset.contains(':') {
                    return Err("Enter the characters (no ':').".into());
                }
                let length = u32::try_from(length)
                    .ok()
                    .filter(|l| (1..=32).contains(l))
                    .ok_or_else(|| "Length must be 1 to 32.".to_owned())?;
                if brute_count(&charset, length).is_none_or(|n| n > MAX_BRUTE) {
                    return Err(format!(
                        "More than {MAX_BRUTE} payloads: shorten the length or the characters."
                    ));
                }
                Ok(json!(format!("chars:{charset}:{length}")))
            }
        }
    }
}

/// Builds `set_process` lists from each set's rules, appending `"encode:url"` last when
/// `url_encode` is enabled so URL-encoding runs after per-set processing rules.
fn build_set_process<'a>(
    sets: impl IntoIterator<Item = &'a [String]>,
    url_encode: bool,
) -> Vec<Vec<String>> {
    sets.into_iter()
        .map(|rules| {
            let mut out = rules.to_vec();
            if url_encode {
                out.push("encode:url".to_owned());
            }
            out
        })
        .collect()
}

/// Parses an optional RPS input: blank means unset, otherwise a finite number above 0.
fn parse_rps(raw: &str) -> Result<Option<f64>, &'static str> {
    let rps = raw.trim();
    if rps.is_empty() {
        return Ok(None);
    }
    rps.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(Some)
        .ok_or("RPS must be a number above 0.")
}

/// Attacks a closing window hands back to the main window: none for a persisting view, all
/// shown attacks for a detached one.
fn hand_back_attacks(persist: bool, attacks: Vec<SavedAttack>) -> Vec<SavedAttack> {
    if persist { Vec::new() } else { attacks }
}

/// Appends unshown adopted attacks after the main window's shown attacks, preserving order.
fn merge_adopted(mut shown: Vec<SavedAttack>, adopted: &[SavedAttack]) -> Vec<SavedAttack> {
    shown.extend(adopted.iter().cloned());
    shown
}

/// Whether a live job update changes the attack's cached state, progress, or surfaced error.
fn job_needs_update(
    job_state: &str,
    job_progress: (i64, i64),
    job_error: &str,
    cached_state: &str,
    cached_progress: (i64, i64),
    cached_error: Option<&str>,
) -> bool {
    job_state != cached_state
        || job_progress != cached_progress
        || (!job_error.is_empty() && cached_error != Some(job_error))
}

/// The saved attacks, under the project's data directory.
pub(super) const ATTACKS_FILE: &str = "_desktop/intruder.json";
const ATTACKS_VERSION: u64 = 1;

/// The attacks file: `{"version":1,"active","next","groups","attacks":[…]}`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct SavedAttacks {
    version: u64,
    active: usize,
    next: usize,
    groups: Vec<GroupMeta>,
    attacks: Vec<SavedAttack>,
}

/// An attack as saved with the project: its tab, configuration and last job (whose results
/// load again from the daemon).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct SavedAttack {
    name: String,
    color: String,
    group: String,
    pinned: bool,
    mode: usize,
    attack: usize,
    target: String,
    request: String,
    update_length: bool,
    script: String,
    script_payloads: String,
    payloads_open: bool,
    example: usize,
    persona: String,
    sets: Vec<SavedSet>,
    position: usize,
    url_encode: bool,
    grep: String,
    extract: String,
    redirects: usize,
    max_hops: String,
    retries: String,
    max_requests: String,
    timeout: String,
    max_ops: String,
    concurrency: String,
    rps: String,
    /// The resource pool's name (`""`: default).
    pool: String,
    fingerprint: String,
    base_input: String,
    base_open: bool,
    handshake: String,
    prelude: String,
    idle: String,
    ws_from: String,
    settings_open: bool,
    job: Option<i64>,
    viewed: bool,
    baseline: Option<String>,
}

/// A payload set as saved (see [`PayloadSet`]).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct SavedSet {
    kind: usize,
    list: String,
    from: String,
    to: String,
    step: String,
    count: String,
    url_list: usize,
    url_tag: usize,
    attacker: String,
    allowed: String,
    xss_category: usize,
    xss_browser: usize,
    xss_no_interaction: bool,
    path: String,
    date_from: String,
    date_to: String,
    date_format: String,
    date_step: String,
    charset: String,
    length: String,
    width: String,
    process: Vec<String>,
    wordlist: String,
}

struct Attack {
    /// Stable identity: callbacks find the attack by it after tabs close or move.
    key: usize,
    name: String,
    /// A `widgets::HIGHLIGHTS` name, `""` for none.
    color: String,
    /// The tab group, `""` for none.
    group: String,
    pinned: bool,
    /// A restored attack's pool name, until the pool list loads.
    pool_wanted: Option<String>,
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
    rule_kind: usize,
    rule_pick: usize,
    rule_arg: Entity<InputState>,
    rule_arg2: Entity<InputState>,
    url_encode: bool,
    /// Settings: Grep - Match and Grep - Extract patterns, one per line.
    grep: Entity<EditorState>,
    extract: Entity<EditorState>,
    /// Index into [`REDIRECT_MODES`].
    redirects: usize,
    max_hops: Entity<InputState>,
    retries: Entity<InputState>,
    /// Request cap (HTTP modes), Turbo Script time and operation budgets, connections, pacing,
    /// resource pool (index into the view's pools + 1; 0 = default) and TLS fingerprint.
    max_requests: Entity<InputState>,
    timeout: Entity<InputState>,
    max_ops: Entity<InputState>,
    concurrency: Entity<InputState>,
    rps: Entity<InputState>,
    pool: usize,
    fingerprint: String,
    /// Turbo Script: `target.base_input`, and whether its editor shows.
    base_input: Entity<EditorState>,
    base_open: bool,
    /// The job's log (`job.show` result.log) and error.
    log: Entity<EditorState>,
    log_task: Option<Task<()>>,
    settings_open: bool,
    job: Option<i64>,
    /// `job` was opened from the job list, not started here: closing the tab leaves it
    /// running for whoever started it.
    viewed: bool,
    job_state: String,
    job_progress: (i64, i64),
    rows: Vec<JobRow>,
    /// The last row read while the job runs (`job.rows --after`).
    rows_after: Option<i64>,
    /// Every row was read after the job ended (anomaly scores settle then).
    rows_complete: bool,
    results: Entity<TableState<Grid>>,
    /// Results filter: status and payload substrings, grep hits only, errors hidden, a
    /// minimum anomaly score.
    filter_status: Entity<InputState>,
    filter_payload: Entity<InputState>,
    filter_anomaly: Entity<InputState>,
    grep_only: bool,
    hide_errors: bool,
    /// The exchange rows are compared against (Diff vs baseline).
    baseline: Option<String>,
    /// 0 request and response, 1 diff vs baseline.
    detail: usize,
    diff: Option<DiffView>,
    diff_task: Option<Task<()>>,
    export_task: Option<Task<()>>,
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

impl Attack {
    /// Whether closing the tab stops its job.
    fn closing_cancels(&self) -> bool {
        !self.viewed && matches!(self.job_state.as_str(), "running" | "paused")
    }
}

/// Whether `job` has result rows an attack tab can show.
pub(super) fn is_attack(job: &Job) -> bool {
    matches!(job.kind.as_str(), "intruder" | "ws_intruder")
}

/// The attacks among `jobs`, newest first, without those Discover runs and lists.
fn attack_jobs(jobs: &[Job]) -> Vec<&Job> {
    let mut found: Vec<&Job> = jobs
        .iter()
        .filter(|j| is_attack(j) && !j.label.starts_with(super::discover::PREFIX))
        .collect();
    found.sort_by_key(|j| std::cmp::Reverse(j.id));
    found
}

impl TabLike for Attack {
    fn key(&self) -> usize {
        self.key
    }
    fn group(&self) -> &str {
        &self.group
    }
    fn set_group(&mut self, g: String) {
        self.group = g;
    }
    fn pinned(&self) -> bool {
        self.pinned
    }
    fn set_pinned(&mut self, p: bool) {
        self.pinned = p;
    }
}

/// A `file.ls` row (Runtime file payloads).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct HostedFile {
    name: String,
    path: String,
}

pub(super) struct IntruderView {
    attacks: Vec<Attack>,
    active: usize,
    next: usize,
    next_key: usize,
    renaming: Option<tab_strip::Rename>,
    /// The tab groups' colours and folds.
    groups: Vec<GroupMeta>,
    /// Saves the attacks with the project (the main window's Intruder).
    persist: bool,
    /// The attacks file the attacks were loaded from and are saved to.
    file: Option<PathBuf>,
    /// The attacks changed since they were last saved.
    dirty: bool,
    save_debounce: Debounce,
    load_task: Option<Task<()>>,
    save_task: Option<Task<()>>,
    /// Numbers the saved snapshots.
    generation: u64,
    /// The snapshot last written.
    written: Arc<Mutex<u64>>,
    /// The attacks as last loaded or written: a quit writes them when they differ.
    saved: Option<SavedAttacks>,
    /// Attacks of Intruder windows closed with no window to show them in (quit, project
    /// switch): saved after the shown attacks.
    adopted: Vec<SavedAttack>,
    /// The attacks file could not be read or written.
    notice: Option<String>,
    /// Every job the job list reported, for attacks restored after it came.
    seen_jobs: Vec<Job>,
    hosted: Vec<HostedFile>,
    hosted_task: Option<Task<()>>,
    file_task: Option<Task<()>>,
    /// Coalesces row refreshes of running attacks.
    debounce: Debounce,
    job_check: Option<Task<()>>,
    examples: Vec<Example>,
    examples_task: Option<Task<()>>,
    examples_error: Option<String>,
    personas: Personas,
    /// Bundled wordlists (`intruder.wordlists`): name and entry count.
    wordlists: Vec<(String, i64)>,
    wordlists_task: Option<Task<()>>,
    /// Resource pools (`pool.ls`) the Pool choice offers.
    pools: Vec<String>,
    /// `pool.ls` when the Pool choice opens.
    pools_task: Option<Task<()>>,
    /// Browser profiles the Fingerprint choice offers (`http.profiles`).
    profiles: Vec<shared::Profile>,
    profiles_task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for IntruderView {}

impl IntruderView {
    pub(super) fn new(_: &mut Window, _: &mut Context<Self>) -> Self {
        Self {
            attacks: Vec::new(),
            active: 0,
            next: 1,
            next_key: 0,
            renaming: None,
            groups: Vec::new(),
            persist: false,
            file: None,
            dirty: false,
            save_debounce: Debounce::default(),
            load_task: None,
            save_task: None,
            generation: 0,
            written: Arc::new(Mutex::new(0)),
            saved: None,
            adopted: Vec::new(),
            notice: None,
            seen_jobs: Vec::new(),
            hosted: Vec::new(),
            hosted_task: None,
            file_task: None,
            debounce: Debounce::default(),
            job_check: None,
            examples: Vec::new(),
            examples_task: None,
            examples_error: None,
            personas: Personas::default(),
            wordlists: Vec::new(),
            wordlists_task: None,
            pools: Vec::new(),
            pools_task: None,
            profiles: Vec::new(),
            profiles_task: None,
            _subscriptions: Vec::new(),
        }
    }

    /// Initial loads once the daemon answers.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas
            .load(|v: &mut Self| &mut v.personas, window, cx);
        self.load_hosted(window, cx);
        self.profiles_task = Some(shared::load_profiles(window, cx, |view: &mut Self, p| {
            view.profiles_task = None;
            view.profiles = p;
        }));
        self.wordlists_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                let lists: Items<Value> =
                    live::call(&mut api, false, "intruder.wordlists", json!({})).await?;
                let pools = super::identity::names(&mut api, "pool.ls", "name").await?;
                Ok((lists.items, pools))
            },
            |view: &mut Self, result: Result<(Vec<Value>, Vec<String>), String>, _, cx| {
                view.wordlists_task = None;
                if let Ok((lists, pools)) = result {
                    view.wordlists = lists
                        .iter()
                        .filter_map(|w| {
                            Some((
                                w["name"].as_str()?.to_owned(),
                                w["count"].as_i64().unwrap_or(0),
                            ))
                        })
                        .collect();
                    view.set_pools(pools);
                }
                cx.notify();
            },
        ));
        if self.persist {
            self.load(window, cx);
        }
    }

    /// Lists the hosted files (Runtime file payloads).
    fn load_hosted(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hosted_task = Some(shared::request(
            window,
            cx,
            false,
            "file.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<HostedFile>, String>, _, cx| {
                view.hosted_task = None;
                if let Ok(list) = result {
                    view.hosted = list.items;
                }
                cx.notify();
            },
        ));
    }

    /// The pool an attack's Pool choice `ix` names (0 = default: none).
    fn pool_name(&self, ix: usize) -> Option<&String> {
        ix.checked_sub(1)
            .and_then(|i| self.pools.iter().filter(|p| *p != "default").nth(i))
    }

    /// Replaces the pool list; each attack keeps the pool it named (default when it is gone).
    fn set_pools(&mut self, pools: Vec<String>) {
        let named: Vec<Option<String>> = self
            .attacks
            .iter_mut()
            .map(|a| a.pool_wanted.take())
            .collect::<Vec<_>>()
            .into_iter()
            .zip(&self.attacks)
            .map(|(wanted, a)| wanted.or_else(|| self.pool_name(a.pool).cloned()))
            .collect();
        self.pools = pools;
        let choices: Vec<&String> = self.pools.iter().filter(|p| *p != "default").collect();
        for (a, name) in self.attacks.iter_mut().zip(named) {
            a.pool = name
                .and_then(|n| choices.iter().position(|p| **p == n))
                .map_or(0, |i| i + 1);
        }
    }

    /// Reloads the pools (the Pool choice opened).
    fn reload_pools(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.pools_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move { super::identity::names(&mut api, "pool.ls", "name").await },
            |view: &mut Self, result: Result<Vec<String>, String>, _, cx| {
                view.pools_task = None;
                if let Ok(pools) = result {
                    view.set_pools(pools);
                    cx.notify();
                }
            },
        ));
    }

    fn attack_mut(&mut self, key: usize) -> Option<&mut Attack> {
        self.attacks.iter_mut().find(|a| a.key == key)
    }

    pub(super) fn reset(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.flush(cx);
        self.adopted.clear();
        self.attacks.clear();
        self.active = 0;
        self.next = 1;
        self.renaming = None;
        self.groups.clear();
        self.file = None;
        self.load_task = None;
        self.saved = None;
        self.notice = None;
        self.seen_jobs.clear();
        self.hosted.clear();
        self.hosted_task = None;
        self.pools.clear();
        self.pools_task = None;
        self.wordlists_task = None;
        self.profiles_task = None;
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
        let key = self.next_key;
        self.next_key += 1;
        let send = sender(cx);
        let menu_send = send.clone();
        let view = cx.weak_entity();
        let results = grid::state(
            Grid::new(&[
                ("Request", 70.),
                ("Payload", 220.),
                ("Status code", 90.),
                ("Length", 80.),
                ("Words", 70.),
                ("Lines", 70.),
                ("Time ms", 80.),
                ("Anomaly", 80.),
                ("Grep", 160.),
                ("Extract", 200.),
                ("Redirects", 80.),
                ("Error", 200.),
            ])
            .menu(Rc::new(move |row, mut menu, _, cx| {
                let Some(this) = view.upgrade() else {
                    return menu;
                };
                let this = this.read(cx);
                let Some(a) = this.attacks.iter().find(|a| a.key == key) else {
                    return menu;
                };
                let Some(r) = a.rows.get(row) else {
                    return menu;
                };
                let (x, words) = (r.x.clone(), r.words_text());
                let url = a.target.read(cx).value().to_string();
                for tool in [Tool::Repeater, Tool::Comparer] {
                    let send = menu_send.clone();
                    let handoff = Handoff::Exchange {
                        id: x.clone(),
                        url: url.clone(),
                    };
                    menu = menu.item(
                        PopupMenuItem::new(format!("Send to {}", tool.label()))
                            .disabled(x.is_empty())
                            .on_click(move |_, window, cx| {
                                send(ToolEvent::SendTo(tool, handoff.clone()), window, cx)
                            }),
                    );
                }
                let is_base = a.baseline.as_deref() == Some(x.as_str());
                let (v1, v2, base) = (view.clone(), view.clone(), x.clone());
                menu = menu
                    .separator()
                    .item(
                        PopupMenuItem::new("Set as baseline")
                            .disabled(x.is_empty() || is_base)
                            .on_click(move |_, window, cx| {
                                let base = base.clone();
                                let _ = v1.update(cx, |v, cx| {
                                    v.set_baseline(key, Some(base), window, cx)
                                });
                            }),
                    )
                    .item(
                        PopupMenuItem::new("Clear baseline")
                            .disabled(a.baseline.is_none())
                            .on_click(move |_, window, cx| {
                                let _ =
                                    v2.update(cx, |v, cx| v.set_baseline(key, None, window, cx));
                            }),
                    )
                    .separator();
                let x2 = x.clone();
                menu.item(
                    PopupMenuItem::new("Copy payload").on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(words.clone()));
                    }),
                )
                .item(
                    PopupMenuItem::new("Copy exchange id")
                        .disabled(x.is_empty())
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(x2.clone()));
                        }),
                )
            })),
            window,
            cx,
        );
        let editor = cx.new(|cx| {
            let mut v = MessageView::new("Payload positions", Part::Req, true, window, cx);
            v.set_sender(send.clone());
            v.set_length_toggle(true);
            v.set_origin(Some(target.to_owned()));
            v
        });
        let origin_editor = editor.clone();
        self._subscriptions.push(cx.subscribe_in(
            &input,
            window,
            move |view, input, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    let origin = input.read(cx).value().trim().to_owned();
                    origin_editor.update(cx, |r, _| r.set_origin(Some(origin)));
                    view.changed(window, cx);
                }
            },
        ));
        self._subscriptions.push(cx.subscribe_in(
            &editor,
            window,
            |view, _, _: &Edited, window, cx| view.changed(window, cx),
        ));
        let ix = self.attacks.len();
        self._subscriptions.push(cx.subscribe_in(
            &results,
            window,
            move |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(row) = e
                    && let Some(row) = table.read(cx).delegate().key(*row)
                {
                    view.select_result(key, row, window, cx);
                }
            },
        ));
        let filters: Vec<Entity<InputState>> = ["Status", "Payload", "Min anomaly"]
            .into_iter()
            .map(|p| field(p, window, cx))
            .collect();
        for f in &filters {
            self._subscriptions
                .push(cx.subscribe(f, move |view, _, e: &InputEvent, cx| {
                    if matches!(e, InputEvent::Change) {
                        view.update_results(key, cx);
                    }
                }));
        }
        let number = |placeholder: &'static str,
                      value: &'static str,
                      window: &mut Window,
                      cx: &mut Context<Self>| {
            let f = field(placeholder, window, cx);
            fill(&f, value, window, cx);
            f
        };
        let patterns = |placeholder: &'static str, window: &mut Window, cx: &mut Context<Self>| {
            cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(false)
                    .soft_wrap(false)
                    .placeholder(placeholder)
            })
        };
        self.attacks.push(Attack {
            key,
            name: self.next.to_string(),
            color: String::new(),
            group: String::new(),
            pinned: false,
            pool_wanted: None,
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
            rule_kind: 0,
            rule_pick: 0,
            rule_arg: field("Value", window, cx),
            rule_arg2: field("Replacement", window, cx),
            url_encode: true,
            grep: patterns("Regex per line: rows show which match", window, cx),
            extract: patterns("Regex per line: rows show group 1", window, cx),
            redirects: 0,
            max_hops: number("Max hops", "10", window, cx),
            retries: number("Retries", "3", window, cx),
            max_requests: number("Max requests", "10000", window, cx),
            timeout: field("Seconds (default 86400)", window, cx),
            max_ops: field("Operations (default 50000000)", window, cx),
            concurrency: number("Connections", "5", window, cx),
            rps: field("RPS", window, cx),
            pool: 0,
            fingerprint: String::new(),
            base_input: cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("target.base_input (optional)")
            }),
            base_open: false,
            log_task: None,
            log: cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("The job's log shows here")
            }),
            settings_open: false,
            job: None,
            viewed: false,
            job_state: String::new(),
            job_progress: (0, 0),
            rows: Vec::new(),
            rows_after: None,
            rows_complete: false,
            results,
            filter_status: filters[0].clone(),
            filter_payload: filters[1].clone(),
            filter_anomaly: filters[2].clone(),
            grep_only: false,
            hide_errors: false,
            baseline: None,
            detail: 0,
            diff: None,
            diff_task: None,
            export_task: None,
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
        self.changed(window, cx);
        cx.notify();
        ix
    }

    pub(super) fn open(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        match handoff {
            Handoff::RepeaterTab(_) | Handoff::Bytes(_) => {}
            Handoff::WebSocket(h) => self.open_ws(h, window, cx),
            Handoff::Text(text) => {
                let ix = self.new_attack("", window, cx);
                self.attacks[ix]
                    .editor
                    .update(cx, |e, cx| e.set_text(&text, window, cx));
            }
            Handoff::Request { text, url } => {
                let ix = self.new_attack(msg::origin(&url), window, cx);
                self.attacks[ix]
                    .editor
                    .update(cx, |e, cx| e.set_text(&text, window, cx));
            }
            Handoff::Exchange { id, url } => {
                let ix = self.new_attack(msg::origin(&url), window, cx);
                let editor = self.attacks[ix].editor.clone();
                let key = self.attacks[ix].key;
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
                        if let Some(a) = view.attack_mut(key) {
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
        let key = self.attacks[ix].key;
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
                if let Some(a) = view.attack_mut(key) {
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
        if a.task.is_some() || matches!(a.job_state.as_str(), "running" | "queued" | "paused") {
            return;
        }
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
            let (raw, offsets) = msg::wire_positions(&text, update_length)?;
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
        let url = msg::target_url(&target, raw.lines().next().unwrap_or_default());
        let offsets: Vec<[usize; 2]> = offsets.iter().map(|r| [r.start, r.end]).collect();
        let mut args = json!({
            "kind": "intruder",
            "raw": raw,
            "url": url,
            "offsets": offsets,
            "sets": sets,
            "set_process": Self::set_process(a, sets.len(), a.url_encode),
            "attack": ATTACK_KEYS[a.attack],
            "label": format!("Intruder {}", a.name),
        });
        if let Err(e) = Self::settings_args(a, &mut args, true, cx)
            .and_then(|()| self.pacing_args(a, &mut args, cx))
        {
            self.attacks[ix].error = Some(e);
            cx.notify();
            return;
        }
        self.launch(ix, args, window, cx);
    }

    /// Each used set's processing rules, in set order (`set_process`).
    fn set_process(a: &Attack, sets: usize, url_encode: bool) -> Vec<Vec<String>> {
        build_set_process(
            a.sets.iter().take(sets).map(|s| s.process.as_slice()),
            url_encode,
        )
    }

    /// The Settings section's `grep` and `extract`, and with `http` the redirect and retry
    /// options, added to `args`.
    fn settings_args(a: &Attack, args: &mut Value, http: bool, cx: &App) -> Result<(), String> {
        let grep = list_items(&a.grep.read(cx).value());
        let extract = list_items(&a.extract.read(cx).value());
        for re in grep.iter().chain(&extract) {
            regex::Regex::new(re).map_err(|e| format!("Settings regex {re:?}: {e}"))?;
        }
        if !grep.is_empty() {
            args["grep"] = json!(grep);
        }
        if !extract.is_empty() {
            args["extract"] = json!(extract);
        }
        if !http {
            return Ok(());
        }
        let int = |f: &Entity<InputState>, name: &str, range: std::ops::RangeInclusive<i64>| {
            f.read(cx)
                .value()
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|n| range.contains(n))
                .ok_or_else(|| format!("{name} must be {} to {}.", range.start(), range.end()))
        };
        if a.redirects > 0 {
            args["follow_redirects"] = json!(REDIRECT_KEYS[a.redirects]);
            args["max_redirects"] = json!(int(&a.max_hops, "Max hops", 1..=10)?);
        }
        let script = args.get("script").is_some();
        if !script {
            args["retries"] = json!(int(&a.retries, "Retries", 0..=10)?);
            args["concurrency"] = json!(int(&a.concurrency, "Concurrency", 1..=64)?);
        }
        args["max_requests"] = json!(int(&a.max_requests, "Max requests", 1..=10_000_000)?);
        if script {
            let optional =
                |f: &Entity<InputState>, name: &str, range: std::ops::RangeInclusive<i64>| {
                    if f.read(cx).value().trim().is_empty() {
                        Ok(None)
                    } else {
                        int(f, name, range).map(Some)
                    }
                };
            if let Some(t) = optional(&a.timeout, "Timeout", 1..=86_400)? {
                args["timeout"] = json!(t);
            }
            if let Some(n) = optional(&a.max_ops, "Max ops", 1..=50_000_000)? {
                args["max_ops"] = json!(n);
            }
        }
        if !a.fingerprint.is_empty() {
            args["fingerprint"] = json!(a.fingerprint);
        }
        Ok(())
    }

    /// Pacing shared by every mode: `rps` and the resource pool.
    fn pacing_args(&self, a: &Attack, args: &mut Value, cx: &App) -> Result<(), String> {
        if let Some(n) = parse_rps(&a.rps.read(cx).value())? {
            args["rps"] = json!(n);
        }
        // A restored attack names its pool before the pool list has loaded.
        let pool = a
            .pool_wanted
            .as_ref()
            .filter(|p| !p.is_empty() && *p != "default")
            .or_else(|| self.pool_name(a.pool));
        if let Some(pool) = pool {
            args["pool"] = json!(pool);
        }
        Ok(())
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
            let (message, offsets) = msg::plain_positions(&text)?;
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
            "set_process": Self::set_process(a, sets.len(), false),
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
        let ws_concurrency = a
            .concurrency
            .read(cx)
            .value()
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|n| (1..=32).contains(n))
            .ok_or_else(|| "Concurrency must be 1 to 32 in WebSocket mode.".to_owned());
        if let Err(e) = Self::settings_args(a, &mut args, false, cx)
            .and_then(|()| ws_concurrency.map(|n| args["concurrency"] = json!(n)))
            .and_then(|()| self.pacing_args(a, &mut args, cx))
        {
            self.attacks[ix].error = Some(e);
            cx.notify();
            return;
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
        let raw = msg::to_wire_with(&text, a.editor.read(cx).update_length());
        let url = msg::target_url(&target, raw.lines().next().unwrap_or_default());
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
        let base_input = a.base_input.read(cx).value().to_string();
        if !base_input.trim().is_empty() {
            args["base_input"] = json!(base_input);
        }
        if let Err(e) = Self::settings_args(a, &mut args, true, cx)
            .and_then(|()| self.pacing_args(a, &mut args, cx))
        {
            self.attacks[ix].error = Some(e);
            cx.notify();
            return;
        }
        self.launch(ix, args, window, cx);
    }

    /// Starts attack `ix` as a `job.start` with `args` and the attack's persona.
    fn launch(&mut self, ix: usize, mut args: Value, window: &mut Window, cx: &mut Context<Self>) {
        let a = &mut self.attacks[ix];
        let key = a.key;
        Personas::arg(&mut args, &a.persona);
        a.error = None;
        a.job = None;
        a.viewed = false;
        a.job_state.clear();
        a.job_progress = (0, 0);
        a.rows.clear();
        a.rows_after = None;
        a.rows_complete = false;
        a.selected = None;
        a.rows_task = None;
        a.diff = None;
        a.diff_task = None;
        a.log_task = None;
        a.log.update(cx, |e, cx| e.set_value("", window, cx));
        a.result_request
            .update(cx, |v, cx| v.load(None, window, cx));
        a.result_response
            .update(cx, |v, cx| v.load(None, window, cx));
        a.transcript.update(cx, |t, cx| t.load(None, window, cx));
        a.task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                let Some(a) = view.attack_mut(key) else {
                    return;
                };
                a.task = None;
                match result {
                    Ok(v) => {
                        a.job = v["job"].as_str().and_then(shared::job_number);
                        a.job_state = v["state"].as_str().unwrap_or("running").to_owned();
                        a.job_progress = (0, v["planned"].as_i64().unwrap_or(0));
                        view.load_rows(key, window, cx);
                        view.check_job(key, window, cx);
                        view.changed(window, cx);
                    }
                    Err(e) => a.error = Some(e),
                }
            },
        ));
        self.update_results(key, cx);
        cx.notify();
    }

    fn control(&mut self, f: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(key) = self.attacks.get(self.active).map(|a| a.key) else {
            return;
        };
        self.control_key(key, f, window, cx);
    }

    fn control_key(
        &mut self,
        key: usize,
        f: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(job) = self.attack_mut(key).and_then(|a| a.job) else {
            return;
        };
        let task = shared::request(
            window,
            cx,
            true,
            f,
            json!({"job": job.to_string()}),
            move |view: &mut Self, result: Result<Value, String>, _, _| {
                let Some(a) = view.attack_mut(key) else {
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
        );
        match self.attack_mut(key) {
            Some(a) => a.task = Some(task),
            // A closed attack's cancel still runs to the end.
            None => task.detach(),
        }
        cx.notify();
    }

    /// The job list changed: refresh the rows of attacks whose job moved.
    pub(super) fn jobs(&mut self, jobs: &[Job], window: &mut Window, cx: &mut Context<Self>) {
        for job in jobs {
            match self.seen_jobs.iter_mut().find(|j| j.id == job.id) {
                Some(seen) => seen.clone_from(job),
                None => self.seen_jobs.push(job.clone()),
            }
        }
        let mut running = false;
        let mut reload = Vec::new();
        for a in &mut self.attacks {
            let Some(job) = a.job.and_then(|id| jobs.iter().find(|j| j.id == id)) else {
                continue;
            };
            let progress = (job.done, job.planned);
            if !job_needs_update(
                &job.state,
                progress,
                &job.error,
                &a.job_state,
                a.job_progress,
                a.error.as_deref(),
            ) {
                continue;
            }
            a.job_state = job.state.clone();
            a.job_progress = progress;
            if !job.error.is_empty() {
                a.error = Some(job.error.clone());
            }
            if job.state == "running" {
                running = true;
            } else {
                // Paused, cancelled or done: rows of requests in flight still land.
                reload.push(a.key);
            }
        }
        for key in reload {
            self.load_rows(key, window, cx);
            self.refresh_log(key, window, cx);
        }
        if running {
            self.debounce
                .schedule(window, cx, 500, |view: &mut Self, window, cx| {
                    let keys: Vec<usize> = view
                        .attacks
                        .iter()
                        .filter(|a| a.job_state == "running")
                        .map(|a| a.key)
                        .collect();
                    for key in keys {
                        view.load_rows(key, window, cx);
                    }
                });
        }
        cx.notify();
    }

    /// Reads attack `key`'s job log again (the job paused or ended).
    fn refresh_log(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.attack_mut(key).and_then(|a| a.job) else {
            return;
        };
        let task = shared::request(
            window,
            cx,
            false,
            "job.show",
            json!({"job": job.to_string()}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                if let (Ok(v), Some(a)) = (result, view.attack_mut(key)) {
                    let log = job_log(&v);
                    a.log.update(cx, |e, cx| e.set_value(log, window, cx));
                }
            },
        );
        if let Some(a) = self.attack_mut(key) {
            a.log_task = Some(task);
        }
    }

    /// Reads attack `key`'s job once: a job that ended before its id was known emits no
    /// later job list.
    fn check_job(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.attack_mut(key).and_then(|a| a.job) else {
            return;
        };
        self.job_check = Some(shared::request(
            window,
            cx,
            false,
            "job.show",
            json!({"job": job.to_string()}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                let Ok(v) = result else {
                    return;
                };
                if let Some(a) = view.attack_mut(key) {
                    let log = job_log(&v);
                    a.log.update(cx, |e, cx| e.set_value(log, window, cx));
                }
                if let Ok(job) = serde_json::from_value::<Job>(v) {
                    view.jobs(&[job], window, cx);
                }
            },
        ));
    }

    /// Reads attack `key`'s new rows while its job runs; once it ended, every row again (the
    /// anomaly scores settle at the end).
    fn load_rows(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(a) = self.attack_mut(key) else {
            return;
        };
        let Some(job) = a.job else {
            return;
        };
        let ended = !matches!(a.job_state.as_str(), "running" | "paused" | "");
        if ended && a.rows_complete {
            return;
        }
        let after = if ended { None } else { a.rows_after };
        a.rows_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let rows = shared::fetch_job_rows(&mut api, job, after).await?;
                Ok((rows, ended))
            },
            move |view: &mut Self, result: Result<(Vec<JobRow>, bool), String>, _, cx| {
                let Some(a) = view.attack_mut(key) else {
                    return;
                };
                a.rows_task = None;
                match result {
                    Ok((rows, full)) => {
                        if full {
                            a.rows = rows;
                            a.rows_complete = true;
                        } else {
                            a.rows.extend(rows);
                            a.rows.truncate(MAX_ROWS);
                        }
                        a.rows_after = a.rows.last().map(|r| r.n).or(a.rows_after);
                        view.update_results(key, cx);
                    }
                    Err(e) => a.error = Some(e),
                }
            },
        ));
    }

    fn update_results(&mut self, key: usize, cx: &mut Context<Self>) {
        let Some(a) = self.attacks.iter().find(|a| a.key == key) else {
            return;
        };
        let danger = cx.theme().danger;
        let filter = RowFilter::of(a, cx);
        let rows: Vec<GridRow> = a
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| filter.keeps(r))
            .map(|(i, r)| {
                GridRow::new(i, result_cells(r))
                    .sort_key(0, r.n)
                    .sort_key(2, r.status)
                    .sort_key(3, r.len)
                    .sort_key(4, r.wc)
                    .sort_key(5, r.lc)
                    .sort_key(6, r.ms)
                    .sort_key(7, (r.anomaly * 1000.) as i64)
                    .sort_key(10, r.extra["redirects"].as_i64().unwrap_or(0))
                    .tone((!r.error.is_empty()).then_some(danger))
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
        cx.notify();
    }

    fn select_result(
        &mut self,
        key: usize,
        row: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(a) = self.attack_mut(key) else {
            return;
        };
        let Some(r) = a.rows.get(row) else { return };
        if a.selected == Some(r.n) {
            return;
        }
        a.selected = Some(r.n);
        let x = (!r.x.is_empty()).then(|| r.x.clone());
        a.result_request
            .update(cx, |v, cx| v.load(x.clone(), window, cx));
        if a.mode == WS_MODE {
            // The handshake on the left, the connection's frames on the right.
            let id = x.map(|x| x.trim_start_matches("kage://ex/").to_owned());
            a.transcript.update(cx, |t, cx| t.load(id, window, cx));
        } else {
            a.result_response.update(cx, |v, cx| v.load(x, window, cx));
        }
        self.load_diff(key, window, cx);
    }

    /// Compares rows against `base` (an exchange), or stops comparing.
    fn set_baseline(
        &mut self,
        key: usize,
        base: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(a) = self.attack_mut(key) else {
            return;
        };
        a.detail = usize::from(base.is_some());
        a.baseline = base;
        a.diff = None;
        self.load_diff(key, window, cx);
        cx.notify();
    }

    /// The selected row's response against the baseline's.
    fn load_diff(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(a) = self.attack_mut(key) else {
            return;
        };
        a.diff = None;
        let x = a
            .selected
            .and_then(|n| a.rows.iter().find(|r| r.n == n))
            .map(|r| r.x.clone())
            .filter(|x| !x.is_empty());
        let (Some(base), Some(x)) = (a.baseline.clone(), x) else {
            a.diff_task = None;
            return;
        };
        a.diff_task = Some(shared::request(
            window,
            cx,
            false,
            "diff",
            json!({"a": base, "b": x, "side": "res", "text_diff": "line", "context": 3}),
            move |view: &mut Self, result: Result<Value, String>, _, cx| {
                let Some(a) = view.attack_mut(key) else {
                    return;
                };
                a.diff_task = None;
                match result {
                    Ok(v) => a.diff = Some(diff_view(&v)),
                    Err(e) => a.error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    /// Export CSV… / Export JSON…: every row of the active attack's job.
    fn export(&mut self, csv: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(a) = self.attacks.get(self.active) else {
            return;
        };
        let (key, Some(job)) = (a.key, a.job) else {
            return;
        };
        let name = format!(
            "intruder-{}.{}",
            shared::hosted_name(&a.name),
            if csv { "csv" } else { "json" }
        );
        let task = shared::save_as(
            window,
            cx,
            &name,
            move |mut api| async move {
                let rows = shared::fetch_job_rows(&mut api, job, None).await?;
                Ok(if csv {
                    rows_csv(&rows)
                } else {
                    rows_json(&rows)
                })
            },
            move |view: &mut Self, result, _, cx| {
                if let Some(a) = view.attack_mut(key) {
                    a.export_task = None;
                    if let Err(e) = result {
                        a.error = Some(format!("Export: {e}"));
                    }
                }
                cx.notify();
            },
        );
        if let Some(a) = self.attack_mut(key) {
            a.export_task = Some(task);
        }
        cx.notify();
    }

    // MARK: Tabs

    fn start_rename(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(key) = self.attacks.get(ix).map(|a| a.key) {
            self.strip_rename(RenameTarget::Tab(key), window, cx);
        }
    }

    fn start_new_group(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(key) = self.attacks.get(ix).map(|a| a.key) {
            self.strip_rename(RenameTarget::NewGroup(key), window, cx);
        }
    }

    /// Ends the rename: `commit` takes the typed name (blank keeps the old one).
    fn finish_rename(&mut self, commit: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(rename) = self.renaming.take() else {
            return;
        };
        let name = rename.input.read(cx).value().trim().to_owned();
        cx.notify();
        if !commit || name.is_empty() {
            return;
        }
        match rename.target {
            RenameTarget::Tab(key) => {
                if let Some(a) = self.attack_mut(key) {
                    a.name = name;
                    self.changed(window, cx);
                }
            }
            RenameTarget::NewGroup(key) => {
                if let Some(ix) = self.attacks.iter().position(|a| a.key == key) {
                    self.set_group(ix, &name, window, cx);
                }
            }
            RenameTarget::Group(old) => self.group_op(
                |v| {
                    tab_strip::rename_group(
                        &mut v.attacks,
                        &mut v.active,
                        &mut v.groups,
                        &old,
                        &name,
                    )
                },
                window,
                cx,
            ),
        }
    }

    /// Runs a strip operation, then saves.
    fn group_op(
        &mut self,
        op: impl FnOnce(&mut Self),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        op(self);
        tab_strip::sync_groups(&self.attacks, &mut self.groups);
        self.changed(window, cx);
        cx.notify();
    }

    /// Puts attack `ix` in `group` (`""`: none).
    fn set_group(&mut self, ix: usize, group: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.group_op(
            |v| tab_strip::assign_group(&mut v.attacks, &mut v.active, &mut v.groups, ix, group),
            window,
            cx,
        );
    }

    fn set_color(&mut self, ix: usize, color: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(a) = self.attacks.get_mut(ix) {
            a.color = color.to_owned();
            self.changed(window, cx);
            cx.notify();
        }
    }

    fn pin(&mut self, ix: usize, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.group_op(
            |v| tab_strip::pin(&mut v.attacks, &mut v.active, ix, on),
            window,
            cx,
        );
    }

    fn move_by(&mut self, ix: usize, step: isize, window: &mut Window, cx: &mut Context<Self>) {
        if tab_strip::move_by(&mut self.attacks, &mut self.active, ix, step) {
            self.changed(window, cx);
            cx.notify();
        }
    }

    /// Closes the attacks with these keys (cancelling their jobs).
    fn close_keys(&mut self, keys: Vec<usize>, window: &mut Window, cx: &mut Context<Self>) {
        for key in keys {
            if let Some(ix) = self.attacks.iter().position(|a| a.key == key) {
                self.close_attack(ix, window, cx);
            }
        }
    }

    /// A new attack with the default request.
    fn new_blank_attack(&mut self, window: &mut Window, cx: &mut Context<Self>) -> usize {
        let ix = self.new_attack("", window, cx);
        self.attacks[ix].editor.update(cx, |e, cx| {
            e.set_text("GET /?q=§x§ HTTP/1.1\nHost: \n\n", window, cx)
        });
        ix
    }

    /// Attack `ix` as saved with the project.
    fn saved_attack(&self, ix: usize, cx: &App) -> Option<SavedAttack> {
        let a = self.attacks.get(ix)?;
        let input = |f: &Entity<InputState>| f.read(cx).value().to_string();
        let editor = |e: &Entity<EditorState>| e.read(cx).value().to_string();
        let request = a.editor.read(cx);
        Some(SavedAttack {
            name: a.name.clone(),
            color: a.color.clone(),
            group: a.group.clone(),
            pinned: a.pinned,
            mode: a.mode,
            attack: a.attack,
            target: input(&a.target),
            request: request.text(cx),
            update_length: request.update_length(),
            script: editor(&a.script),
            script_payloads: editor(&a.script_payloads),
            payloads_open: a.payloads_open,
            example: a.example,
            persona: a.persona.clone(),
            sets: a.sets.iter().map(|s| s.saved(cx)).collect(),
            position: a.position,
            url_encode: a.url_encode,
            grep: editor(&a.grep),
            extract: editor(&a.extract),
            redirects: a.redirects,
            max_hops: input(&a.max_hops),
            retries: input(&a.retries),
            max_requests: input(&a.max_requests),
            timeout: input(&a.timeout),
            max_ops: input(&a.max_ops),
            concurrency: input(&a.concurrency),
            rps: input(&a.rps),
            pool: a
                .pool_wanted
                .clone()
                .or_else(|| self.pool_name(a.pool).cloned())
                .unwrap_or_default(),
            fingerprint: a.fingerprint.clone(),
            base_input: editor(&a.base_input),
            base_open: a.base_open,
            handshake: editor(&a.handshake),
            prelude: editor(&a.prelude),
            idle: input(&a.idle),
            ws_from: a.ws_from.clone(),
            settings_open: a.settings_open,
            job: a.job,
            viewed: a.viewed,
            baseline: a.baseline.clone(),
        })
    }

    /// A new attack from its saved form; returns its index.
    fn restore_attack(
        &mut self,
        s: SavedAttack,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> usize {
        let ix = self.new_attack(&s.target, window, cx);
        self.set_mode(s.mode.min(MODES.len() - 1), window, cx);
        let sets: Vec<PayloadSet> = s
            .sets
            .iter()
            .map(|set| PayloadSet::from_saved(set, window, cx))
            .collect();
        let pool = (!s.pool.is_empty()).then(|| {
            self.pools
                .iter()
                .filter(|p| *p != "default")
                .position(|p| *p == s.pool)
        });
        let pools_loaded = !self.pools.is_empty();
        let a = &mut self.attacks[ix];
        if !s.name.is_empty() {
            a.name = s.name;
        }
        a.color = s.color;
        a.group = s.group;
        a.pinned = s.pinned;
        a.attack = s.attack.min(ATTACKS.len() - 1);
        a.persona = s.persona;
        a.url_encode = s.url_encode;
        a.redirects = s.redirects.min(REDIRECT_MODES.len() - 1);
        a.ws_from = s.ws_from;
        if !sets.is_empty() {
            a.sets = sets;
        }
        a.position = s.position;
        a.payloads_open = s.payloads_open;
        a.example = s.example;
        a.base_open = s.base_open;
        a.settings_open = s.settings_open;
        match pool {
            Some(found) if pools_loaded => a.pool = found.map_or(0, |i| i + 1),
            Some(_) => a.pool_wanted = Some(s.pool),
            None => a.pool = 0,
        }
        a.fingerprint = s.fingerprint;
        a.job = s.job;
        a.viewed = s.viewed;
        a.baseline = s.baseline;
        let inputs = [
            (a.max_hops.clone(), s.max_hops),
            (a.retries.clone(), s.retries),
            (a.max_requests.clone(), s.max_requests),
            (a.timeout.clone(), s.timeout),
            (a.max_ops.clone(), s.max_ops),
            (a.concurrency.clone(), s.concurrency),
            (a.rps.clone(), s.rps),
            (a.idle.clone(), s.idle),
        ];
        let editors = [
            (a.script.clone(), s.script),
            (a.script_payloads.clone(), s.script_payloads),
            (a.grep.clone(), s.grep),
            (a.extract.clone(), s.extract),
            (a.base_input.clone(), s.base_input),
            (a.handshake.clone(), s.handshake),
            (a.prelude.clone(), s.prelude),
        ];
        let (editor, update_length, request) = (a.editor.clone(), s.update_length, s.request);
        editor.update(cx, |e, cx| {
            e.set_update_length(update_length);
            e.set_text(&request, window, cx)
        });
        for (f, v) in inputs {
            fill(&f, v, window, cx);
        }
        for (e, v) in editors {
            e.update(cx, |e, cx| e.set_value(v, window, cx));
        }
        ix
    }

    /// A new attack beside attack `ix` with its request, target, mode and settings (no
    /// results).
    fn duplicate(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(mut s) = self.saved_attack(ix, cx) else {
            return;
        };
        s.name.clear();
        s.job = None;
        s.viewed = false;
        s.baseline = None;
        s.pinned = false;
        let copy = self.restore_attack(s, window, cx);
        let a = self.attacks.remove(copy);
        self.attacks.insert(ix + 1, a);
        self.active = ix + 1;
        self.group_op(
            |v| tab_strip::normalize(&mut v.attacks, &mut v.active),
            window,
            cx,
        );
    }

    /// Closes attack `ix`, cancelling its job when it runs and was started here; the last one
    /// closed leaves an empty attack.
    fn close_attack(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(a) = self.attacks.get(ix) else {
            return;
        };
        let key = a.key;
        if a.closing_cancels() {
            self.control_key(key, "job.cancel", window, cx);
        }
        if self.renaming.as_ref().is_some_and(
            |r| matches!(r.target, RenameTarget::Tab(k) | RenameTarget::NewGroup(k) if k == key),
        ) {
            self.renaming = None;
        }
        self.attacks.remove(ix);
        if self.active > ix {
            self.active -= 1;
        }
        self.active = self.active.min(self.attacks.len().saturating_sub(1));
        tab_strip::sync_groups(&self.attacks, &mut self.groups);
        if self.attacks.is_empty() {
            self.new_blank_attack(window, cx);
        }
        self.changed(window, cx);
        cx.notify();
    }

    // MARK: Saving

    /// Saves the attacks in the project and restores them when it opens (the main window's
    /// Intruder only: two views must not write one file).
    pub(super) fn set_persist(&mut self, on: bool) {
        self.persist = on;
    }

    /// Restores the attacks saved in the project, once per project; attacks opened before
    /// stay, before them.
    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let shared = cx.global::<Shared>();
        let Some(path) = shared.files().map(|d| d.join(ATTACKS_FILE)) else {
            return;
        };
        if self.file.as_ref() == Some(&path) || self.load_task.is_some() {
            return;
        }
        let read = path.clone();
        let job = shared.runtime.spawn_blocking(move || {
            tab_strip::read_versioned::<SavedAttacks>(&read, ATTACKS_VERSION)
        });
        self.load_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update_in(cx, |view, window, cx| {
                view.load_task = None;
                view.file = Some(path);
                // Attacks opened while the file loaded were not marked to save then.
                let opened = !view.attacks.is_empty();
                match result {
                    Ok(Some(saved)) => view.restore(saved, window, cx),
                    Ok(None) => (),
                    Err(e) => {
                        view.notice = Some(format!(
                            "Couldn't load the saved Intruder attacks: {e}. Changing the attacks here replaces that file."
                        ))
                    }
                }
                if opened {
                    view.changed(window, cx);
                } else {
                    view.dirty = false;
                    view.saved = Some(view.snapshot(cx));
                }
                cx.notify();
            });
        }));
    }

    fn restore(&mut self, saved: SavedAttacks, window: &mut Window, cx: &mut Context<Self>) {
        let opened = self.attacks.len();
        let active = self.active;
        self.groups = saved.groups;
        let mut with_job = Vec::new();
        for s in saved.attacks {
            let ix = self.restore_attack(s, window, cx);
            if self.attacks[ix].job.is_some() {
                with_job.push(self.attacks[ix].key);
            }
        }
        self.next = self.next.max(saved.next);
        self.active = if opened == 0 {
            saved.active.min(self.attacks.len().saturating_sub(1))
        } else {
            active
        };
        tab_strip::normalize(&mut self.attacks, &mut self.active);
        tab_strip::sync_groups(&self.attacks, &mut self.groups);
        // The results of the last attacks come back from the daemon; the job list gives
        // their state.
        let seen = std::mem::take(&mut self.seen_jobs);
        self.jobs(&seen, window, cx);
        for key in with_job {
            if self.attack_mut(key).is_some_and(|a| a.job_state.is_empty()) {
                self.load_rows(key, window, cx);
            }
            self.refresh_log(key, window, cx);
        }
    }

    /// The attacks changed: saved within a second (when saved with the project).
    fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.file.is_some() {
            self.dirty = true;
            self.save_debounce.schedule(window, cx, 1000, Self::save);
        }
    }

    /// Every attack a closing detached window hands back to the main window; empty for a
    /// persisting view, which already owns the project's file.
    pub(super) fn saved_attacks(&self, cx: &App) -> Vec<SavedAttack> {
        let attacks = (0..self.attacks.len())
            .filter_map(|ix| self.saved_attack(ix, cx))
            .collect();
        hand_back_attacks(self.persist, attacks)
    }

    /// Attacks of an Intruder window that closed: shown here, after the others, and queued
    /// to save with the project.
    pub(super) fn adopt(
        &mut self,
        attacks: Vec<SavedAttack>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if attacks.is_empty() {
            return;
        }
        let mut with_job = Vec::new();
        for s in attacks {
            let ix = self.restore_attack(s, window, cx);
            if self.attacks[ix].job.is_some() {
                with_job.push(self.attacks[ix].key);
            }
        }
        tab_strip::normalize(&mut self.attacks, &mut self.active);
        tab_strip::sync_groups(&self.attacks, &mut self.groups);
        let seen = self.seen_jobs.clone();
        self.jobs(&seen, window, cx);
        for key in with_job {
            if self.attack_mut(key).is_some_and(|a| a.job_state.is_empty()) {
                self.load_rows(key, window, cx);
            }
            self.refresh_log(key, window, cx);
        }
        self.changed(window, cx);
        cx.notify();
    }

    /// "Open results": shows `job`'s rows in its tab, or in a new one when it was started
    /// elsewhere (the CLI, an agent) or its tab was closed.
    pub(super) fn open_job(&mut self, job: &Job, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ix) = self.attacks.iter().position(|a| a.job == Some(job.id)) {
            self.strip_activate(ix, window, cx);
            return;
        }
        let ix = self.new_attack("", window, cx);
        if job.kind == "ws_intruder" {
            self.set_mode(WS_MODE, window, cx);
        }
        let a = &mut self.attacks[ix];
        a.name = match job.label.trim() {
            "" => format!("Job {}", job.id),
            label => label.to_owned(),
        };
        a.job = Some(job.id);
        a.viewed = true;
        let (key, note) = (
            a.key,
            format!(
                "Only the results of job #{} show here: it was started outside this tab.",
                job.id
            ),
        );
        a.editor.update(cx, |e, cx| e.set_status(Some(note), cx));
        self.jobs(std::slice::from_ref(job), window, cx);
        // An ended job's rows are being read by now.
        if self.attack_mut(key).is_some_and(|a| a.rows_task.is_none()) {
            self.load_rows(key, window, cx);
        }
        self.changed(window, cx);
    }

    /// Attacks of an Intruder window closed with no window to show them in (quit, project
    /// switch): saved with the others.
    pub(super) fn adopt_unshown(&mut self, attacks: Vec<SavedAttack>, _: &mut Context<Self>) {
        if attacks.is_empty() {
            return;
        }
        self.adopted.extend(attacks);
        self.dirty |= self.file.is_some();
    }

    fn snapshot(&self, cx: &App) -> SavedAttacks {
        let shown = (0..self.attacks.len())
            .filter_map(|ix| self.saved_attack(ix, cx))
            .collect();
        SavedAttacks {
            version: ATTACKS_VERSION,
            active: self.active,
            next: self.next,
            groups: self.groups.clone(),
            attacks: merge_adopted(shown, &self.adopted),
        }
    }

    /// Save As also needs edits that do not mark the tab dirty, just like `flush`.
    pub(super) fn snapshot_for_copy(
        &self,
        detached: Vec<SavedAttack>,
        cx: &App,
    ) -> Option<SavedAttacks> {
        self.file.as_ref()?;
        let mut snapshot = self.snapshot(cx);
        snapshot.attacks.extend(detached);
        (self.dirty || self.save_task.is_some() || self.saved.as_ref() != Some(&snapshot))
            .then_some(snapshot)
    }

    /// Writes the attacks off the UI thread.
    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.dirty {
            return;
        }
        let Some(path) = self.file.clone() else {
            return;
        };
        self.dirty = false;
        self.generation += 1;
        let snapshot = self.snapshot(cx);
        self.saved = Some(snapshot.clone());
        let (generation, written) = (self.generation, self.written.clone());
        let job = cx
            .global::<Shared>()
            .runtime
            .spawn_blocking(move || tab_strip::write_json(&path, &snapshot, generation, &written));
        self.save_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update(cx, |view, cx| {
                view.save_task = None;
                match result {
                    Ok(()) => view.notice = None,
                    Err(e) => {
                        // Not on disk: make `flush` write it on quit.
                        view.saved = None;
                        view.notice = Some(format!("Couldn't save the Intruder attacks: {e}"));
                    }
                }
                cx.notify();
            });
        }));
    }

    /// Writes the attacks now when they changed (the project is closing): edits that
    /// marked nothing (payload lists, settings) are caught by comparing with the last save.
    pub(super) fn flush(&mut self, cx: &mut Context<Self>) {
        self.save_debounce.cancel();
        let saving = self.save_task.take().is_some();
        let Some(path) = self.file.clone() else {
            return;
        };
        let snapshot = self.snapshot(cx);
        if std::mem::take(&mut self.dirty) || self.saved.as_ref() != Some(&snapshot) {
            self.generation += 1;
        } else if !saving {
            return;
        }
        // An in-flight save must land before switching projects. Its generation makes
        // this a no-op when the background writer got there first.
        match tab_strip::write_json(&path, &snapshot, self.generation, &self.written) {
            Ok(()) => self.saved = Some(snapshot),
            Err(e) => cx.emit(ToolEvent::Error(format!(
                "Couldn't save the Intruder attacks: {e}"
            ))),
        }
    }

    fn payloads(&self, a: &Attack, cx: &Context<Self>) -> Stateful<Div> {
        let t = cx.theme();
        let text_positions = positions(&a.editor.read(cx).text(cx));
        let multi = Self::multi(a.attack);
        let set_count = if multi { text_positions.max(1) } else { 1 };
        let position = a.position.min(set_count - 1).min(POSITIONS.len() - 1);
        // Callbacks resolve the attack by key: the active tab may change before they run.
        let key = a.key;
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
                                    view.with_list(key, position, window, cx, |old| {
                                        format!("{}{text}", with_newline(old))
                                    });
                                }),
                            ))
                            .child(widgets::button("payload-load", "Load…", cx).on_click(
                                cx.listener(move |view, _, window, cx| {
                                    view.file_task = Some(shared::pick_file(
                                        window,
                                        cx,
                                        move |view: &mut Self, result, window, cx| {
                                            view.file_task = None;
                                            match result {
                                                Ok(Some(bytes)) => {
                                                    let text = String::from_utf8_lossy(&bytes)
                                                        .into_owned();
                                                    view.with_list(key, position, window, cx, |old| {
                                                        format!("{}{text}", with_newline(old))
                                                    });
                                                }
                                                Ok(None) => {}
                                                Err(e) => {
                                                    if let Some(a) = view.attack_mut(key) {
                                                        a.error = Some(e);
                                                    }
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
                                        view.with_list(key, position, window, cx, |_| String::new())
                                    })),
                            )
                            .child(
                                widgets::button("payload-dedup", "Deduplicate", cx)
                                    .ghost()
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.with_list(key, position, window, cx, |old| {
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
                .child(widgets::label("Width", cx))
                .child(
                    div()
                        .w(px(50.))
                        .child(widgets::input(&set.width, "Zero-pad width", cx)),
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
                        )
                        .child(widgets::help_text(
                            "payload-bypass-help",
                            "URL validation bypass",
                            "Payloads come from the PortSwigger URL validation bypass cheat sheet. Empty hosts keep the <attacker> and <allowed> placeholders.",
                        )),
                )
                .into_any_element(),
            (Some(set), 5) => {
                let names: Vec<SharedString> = std::iter::once(SharedString::from("Hosted files…"))
                    .chain(self.hosted.iter().map(|f| SharedString::from(f.name.clone())))
                    .collect();
                let chosen = set.path.read(cx).value();
                let picked = self
                    .hosted
                    .iter()
                    .position(|f| f.path == chosen.as_ref())
                    .map_or(0, |i| i + 1);
                v_flex()
                    .gap_2()
                    .child(
                        h_flex()
                            .gap_2()
                            .flex_wrap()
                            .child(widgets::choice_list(
                                "runtime-file",
                                names,
                                picked,
                                cx,
                                move |view: &mut Self, i, window, cx| {
                                    let Some(path) = i.checked_sub(1).and_then(|i| view.hosted.get(i)).map(|f| f.path.clone())
                                    else {
                                        return;
                                    };
                                    if let Some(s) = view
                                        .attacks
                                        .iter()
                                        .find(|a| a.key == key)
                                        .and_then(|a| a.sets.get(position))
                                    {
                                        fill(&s.path, path, window, cx);
                                    }
                                    cx.notify();
                                },
                            ))
                            .child(widgets::button("runtime-browse", "Browse…", cx).on_click(cx.listener(
                                move |view, _, window, cx| {
                                    view.file_task = Some(shared::pick_path(window, cx, "Upload", move |view: &mut Self, path, window, cx| {
                                        view.file_task = None;
                                        let Some(path) = path else {
                                            return;
                                        };
                                        view.file_task = Some(shared::upload_hosted(window, cx, path, move |view: &mut Self, result: Result<Value, String>, window, cx| {
                                            view.file_task = None;
                                            match result {
                                                Ok(v) => {
                                                    let path = v["path"].as_str().unwrap_or_default().to_owned();
                                                    if let Some(s) = view.attacks.iter().find(|a| a.key == key).and_then(|a| a.sets.get(position)) {
                                                        fill(&s.path, path, window, cx);
                                                    }
                                                    view.load_hosted(window, cx);
                                                }
                                                Err(e) => {
                                                    if let Some(a) = view.attack_mut(key) {
                                                        a.error = Some(e);
                                                    }
                                                }
                                            }
                                        }));
                                    }));
                                },
                            )))
                            .child(
                                widgets::button("runtime-reload", "Reload list", cx)
                                    .ghost()
                                    .on_click(cx.listener(|view, _, window, cx| view.load_hosted(window, cx))),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .child(div().flex_1().min_w_0().child(widgets::input(&set.path, "File path", cx)))
                            .child(widgets::help_text(
                                "payload-file-help",
                                "Payload file",
                                "kaged reads the file line by line when the attack starts (Scripts › Files hosts them).",
                            )),
                    )
                    .into_any_element()
            }
            (Some(set), 6) => v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("From", cx))
                        .child(div().w(px(110.)).child(widgets::input(&set.date_from, "First date", cx)))
                        .child(widgets::label("To", cx))
                        .child(div().w(px(110.)).child(widgets::input(&set.date_to, "Last date", cx))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Format", cx))
                        .child(div().w(px(130.)).child(widgets::input(&set.date_format, "Date format", cx)))
                        .child(widgets::label("Every", cx))
                        .child(div().w(px(50.)).child(widgets::input(&set.date_step, "Step in days", cx)))
                        .child(widgets::label("days", cx))
                        .child(widgets::help_text(
                            "payload-date-help",
                            "Date format",
                            "Format tokens: YYYY, MM, DD, e.g. DD/MM/YYYY.",
                        )),
                )
                .into_any_element(),
            (Some(set), 7) => {
                let charset = set.charset.read(cx).value().to_string();
                let length = set.length.read(cx).value().trim().parse::<u32>().ok();
                let count = match length.and_then(|l| brute_count(&charset, l)) {
                    Some(n) if n > MAX_BRUTE => format!("{n} payloads: more than {MAX_BRUTE}, refused"),
                    Some(n) => format!("{n} payloads"),
                    None => "Too many payloads".to_owned(),
                };
                v_flex()
                    .gap_2()
                    .child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Characters", cx))
                            .child(div().flex_1().child(widgets::input(&set.charset, "Character set", cx))),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Length", cx))
                            .child(div().w(px(60.)).child(widgets::input(&set.length, "Length", cx)))
                            .child(widgets::label(count, cx)),
                    )
                    .into_any_element()
            }
            (Some(set), WORDLIST_KIND) => {
                let names: Vec<SharedString> = std::iter::once(SharedString::from("Choose a wordlist…"))
                    .chain(self.wordlists.iter().map(|(n, c)| SharedString::from(format!("{n} ({c})"))))
                    .collect();
                let picked = self
                    .wordlists
                    .iter()
                    .position(|(n, _)| *n == set.wordlist)
                    .map_or(0, |i| i + 1);
                v_flex()
                    .gap_2()
                    .child(h_flex().gap_1().child(widgets::choice_list(
                        "bundled-wordlist",
                        names,
                        picked,
                        cx,
                        move |view: &mut Self, i, _, cx| {
                            let Some(name) = i.checked_sub(1).and_then(|i| view.wordlists.get(i)).map(|(n, _)| n.clone())
                            else {
                                return;
                            };
                            if let Some(s) = view.attacks.get_mut(view.active).and_then(|a| a.sets.get_mut(position)) {
                                s.wordlist = name;
                            }
                            cx.notify();
                        },
                    )).child(widgets::help_text(
                        "payload-wordlist-help",
                        "Bundled wordlist",
                        "kaged expands the bundled list when the attack starts.",
                    )))
                    .into_any_element()
            }
            (Some(_), 9..) => div().into_any_element(),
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
                    h_flex()
                        .gap_1()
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
                        .child(widgets::help_text(
                            "payload-xss-help",
                            "XSS payloads",
                            "Payloads come from the PortSwigger XSS cheat sheet. CR and LF are sent as %0D and %0A.",
                        )),
                )
                .into_any_element(),
        };
        let process: Vec<String> = set.map(|s| s.process.clone()).unwrap_or_default();
        let rules = process.iter().enumerate().map(|(i, rule)| {
            let last = process.len() - 1;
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
                        .tooltip("Move rule up")
                        .accessibility_label("Move rule up")
                        .disabled(i == 0)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.with_process(position, window, cx, |p| p.swap(i, i - 1));
                        })),
                )
                .child(
                    Button::new(("rule-down", i))
                        .ghost()
                        .xsmall()
                        .icon(IconName::ArrowDown)
                        .tooltip("Move rule down")
                        .accessibility_label("Move rule down")
                        .disabled(i == last)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.with_process(position, window, cx, |p| p.swap(i, i + 1));
                        })),
                )
                .child(
                    Button::new(("rule-rm", i))
                        .ghost()
                        .xsmall()
                        .icon(IconName::Close)
                        .tooltip("Remove rule")
                        .accessibility_label("Remove rule")
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.with_process(position, window, cx, |p| {
                                p.remove(i);
                            });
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
            .child(widgets::heading(
                if multi {
                    format!("Payload processing · position {}", position + 1)
                } else {
                    "Payload processing".to_owned()
                },
                cx,
            ))
            .when(process.is_empty(), |el| {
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
                        matches!(
                            rule_kind,
                            "Add prefix" | "Add suffix" | "Match/replace" | "Skip if matches regex"
                        ),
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
                        move |view, _, window, cx| {
                            let Some(a) = view.attacks.get_mut(view.active) else {
                                return;
                            };
                            let arg = a.rule_arg.read(cx).value().to_string();
                            let arg2 = a.rule_arg2.read(cx).value().to_string();
                            match rule_spec(a.rule_kind, &arg, &arg2, a.rule_pick) {
                                Ok(rule) => {
                                    a.error = None;
                                    let (r1, r2) = (a.rule_arg.clone(), a.rule_arg2.clone());
                                    fill(&r1, "", window, cx);
                                    fill(&r2, "", window, cx);
                                    view.with_process(position, window, cx, |p| p.push(rule));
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
            .child(self.settings(a, cx))
    }

    /// Edits the processing rules of set `position` of the active attack.
    fn with_process(
        &mut self,
        position: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
        f: impl FnOnce(&mut Vec<String>),
    ) {
        let ix = self.active;
        if ix >= self.attacks.len() {
            return;
        }
        self.ensure_sets(ix, position + 1, window, cx);
        f(&mut self.attacks[ix].sets[position].process);
        cx.notify();
    }

    /// Above the results: filters, the shown count and (with a baseline) the detail view.
    fn filter_bar(&self, a: &Attack, cx: &Context<Self>) -> Div {
        let filter = RowFilter::of(a, cx);
        let shown = a.rows.iter().filter(|r| filter.keeps(r)).count();
        let details: [SharedString; 2] = ["Request & response".into(), "Diff vs baseline".into()];
        widgets::toolbar(cx)
            .flex_wrap()
            .py_1()
            .child(
                div()
                    .w(px(80.))
                    .child(widgets::input(&a.filter_status, "Status contains", cx).cleanable(true)),
            )
            .child(
                div().w(px(140.)).child(
                    widgets::input(&a.filter_payload, "Payload contains", cx).cleanable(true),
                ),
            )
            .child(
                div()
                    .w(px(90.))
                    .child(widgets::input(&a.filter_anomaly, "Minimum anomaly", cx)),
            )
            .child(
                Checkbox::new("filter-grep")
                    .label("Grep hits only")
                    .checked(a.grep_only)
                    .on_click(cx.listener(|view, on: &bool, _, cx| {
                        if let Some(a) = view.attacks.get_mut(view.active) {
                            a.grep_only = *on;
                            let key = a.key;
                            view.update_results(key, cx);
                        }
                    })),
            )
            .child(
                Checkbox::new("filter-errors")
                    .label("Hide errors")
                    .checked(a.hide_errors)
                    .on_click(cx.listener(|view, on: &bool, _, cx| {
                        if let Some(a) = view.attacks.get_mut(view.active) {
                            a.hide_errors = *on;
                            let key = a.key;
                            view.update_results(key, cx);
                        }
                    })),
            )
            .child(widgets::label(format!("{shown} of {}", a.rows.len()), cx))
            .child(div().flex_1())
            .when(a.baseline.is_some() && a.mode != WS_MODE, |el| {
                el.child(widgets::tabs(
                    "intruder-detail",
                    &details,
                    a.detail,
                    true,
                    cx,
                    |view: &mut Self, i, _, cx| {
                        if let Some(a) = view.attacks.get_mut(view.active) {
                            a.detail = i;
                        }
                        cx.notify();
                    },
                ))
            })
    }

    /// The selected row's response against the baseline's (`diff`).
    fn diff_panel(&self, a: &Attack, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let body = match (&a.diff, a.selected) {
            (_, None) => widgets::empty(
                "No row selected",
                "Select a row to compare it with the baseline.",
                cx,
            )
            .into_any_element(),
            (None, Some(_)) => widgets::empty(
                "Comparing…",
                "The line diff against the baseline response.",
                cx,
            )
            .into_any_element(),
            (Some(d), Some(_)) if d.lines.is_empty() => {
                widgets::empty("Same body", "The response body equals the baseline's.", cx)
                    .into_any_element()
            }
            (Some(d), Some(_)) => {
                diff_lines("intruder-diff", d.lines.clone(), cx).into_any_element()
            }
        };
        v_flex()
            .size_full()
            .border_t_1()
            .border_color(t.border)
            .child(
                widgets::toolbar(cx)
                    .child(widgets::heading("Diff vs baseline", cx))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_color(t.muted_foreground)
                            .child(format!(
                                "{} · baseline {}",
                                a.diff
                                    .as_ref()
                                    .map(|d| d.header.clone())
                                    .unwrap_or_default(),
                                a.baseline.clone().unwrap_or_default()
                            )),
                    ),
            )
            .child(div().flex_1().min_h_0().child(body))
    }

    /// Settings: Grep - Match, Grep - Extract, Redirections and Retries.
    fn settings(&self, a: &Attack, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let open = a.settings_open;
        let ws = a.mode == WS_MODE;
        let boxed = |e: &Entity<EditorState>, name: &'static str| {
            div()
                .h(px(72.))
                .border_1()
                .border_color(t.border)
                .rounded(px(6.))
                .overflow_hidden()
                .child(
                    Editor::new(e)
                        .bordered(false)
                        .aria_label(name)
                        .h(relative(1.)),
                )
        };
        v_flex()
            .gap_2()
            .child(div().my_1().h(px(1.)).bg(t.border))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("settings-toggle")
                            .ghost()
                            .xsmall()
                            .icon(if open {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            })
                            .tooltip(if open {
                                "Hide settings"
                            } else {
                                "Show settings"
                            })
                            .accessibility_label(if open {
                                "Hide settings"
                            } else {
                                "Show settings"
                            })
                            .on_click(cx.listener(|view, _, _, cx| {
                                if let Some(a) = view.attacks.get_mut(view.active) {
                                    a.settings_open = !a.settings_open;
                                }
                                cx.notify();
                            })),
                    )
                    .child(widgets::heading("Settings", cx)),
            )
            .when(open, |el| {
                el.child(
                    h_flex()
                        .gap_1()
                        .child(widgets::label("Grep - Match", cx))
                        .child(widgets::help_text(
                            "grep-match-help",
                            "Grep - Match",
                            "Flags responses matching a regex; one pattern per line.",
                        )),
                )
                .child(boxed(&a.grep, "Grep - Match"))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            h_flex()
                                .gap_1()
                                .child(widgets::label("Grep - Extract", cx))
                                .child(widgets::help_text(
                                    "grep-extract-help",
                                    "Grep - Extract",
                                    "Extracts capture group 1 of each regex into a column; one pattern per line.",
                                )),
                        )
                        .child(div().flex_1())
                        .child(
                            widgets::button("extract-location", "+ Location header", cx)
                                .ghost()
                                .small()
                                .on_click(cx.listener(|view, _, window, cx| {
                                    let Some(a) = view.attacks.get(view.active) else {
                                        return;
                                    };
                                    let e = a.extract.clone();
                                    let text = format!(
                                        "{}{LOCATION_EXTRACT}",
                                        with_newline(&e.read(cx).value())
                                    );
                                    e.update(cx, |e, cx| e.set_value(text, window, cx));
                                })),
                        ),
                )
                .child(boxed(&a.extract, "Grep - Extract"))
                .when(!ws, |el| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .flex_wrap()
                            .child(widgets::label("Redirections", cx))
                            .child(widgets::choice(
                                "redirects",
                                REDIRECT_MODES,
                                a.redirects,
                                cx,
                                |view: &mut Self, i, _, cx| {
                                    if let Some(a) = view.attacks.get_mut(view.active) {
                                        a.redirects = i;
                                    }
                                    cx.notify();
                                },
                            ))
                            .child(widgets::label("Max hops", cx))
                            .child(div().w(px(50.)).child(widgets::input(
                                &a.max_hops,
                                "Max hops",
                                cx,
                            ))),
                    )
                    .when(a.mode != SCRIPT_MODE, |el| {
                        el.child(
                            h_flex()
                                .gap_2()
                                .child(widgets::label("Retries per failed request", cx))
                                .child(
                                    div()
                                        .w(px(50.))
                                        .child(widgets::input(&a.retries, "Retries", cx)),
                                ),
                        )
                    })
                    .child(
                        h_flex()
                            .gap_2()
                            .flex_wrap()
                            .child(widgets::label("Max requests", cx))
                            .child(div().w(px(80.)).child(widgets::input(
                                &a.max_requests,
                                "Max requests",
                                cx,
                            )))
                            .when(a.mode == SCRIPT_MODE, |el| {
                                el.child(widgets::label("Timeout s", cx))
                                    .child(div().w(px(80.)).child(widgets::input(
                                        &a.timeout,
                                        "Timeout seconds",
                                        cx,
                                    )))
                                    .child(widgets::label("Max ops", cx))
                                    .child(
                                        div()
                                            .w(px(110.))
                                            .child(widgets::input(&a.max_ops, "Max ops", cx)),
                                    )
                            }),
                    )
                    .child({
                        let (labels, values) = shared::fingerprint_choices(&self.profiles, false);
                        let at = values.iter().position(|v| *v == a.fingerprint).unwrap_or(0);
                        h_flex()
                            .gap_2()
                            .child(widgets::label("TLS fingerprint", cx))
                            .child(widgets::choice_list(
                                "intruder-fingerprint",
                                labels.into_iter().map(SharedString::from).collect(),
                                at,
                                cx,
                                move |view: &mut Self, i, _, cx| {
                                    if let Some(a) = view.attacks.get_mut(view.active) {
                                        a.fingerprint = values.get(i).cloned().unwrap_or_default();
                                    }
                                    cx.notify();
                                },
                            ))
                    })
                })
                .child({
                    let pools: Vec<SharedString> = std::iter::once(SharedString::from("default"))
                        .chain(
                            self.pools
                                .iter()
                                .filter(|p| *p != "default")
                                .map(|p| p.clone().into()),
                        )
                        .collect();
                    h_flex()
                        .gap_2()
                        .flex_wrap()
                        .when(a.mode != SCRIPT_MODE, |el| {
                            el.child(widgets::label(
                                if ws {
                                    "Concurrency (1–32)"
                                } else {
                                    "Concurrency (1–64)"
                                },
                                cx,
                            ))
                            .child(
                                div().w(px(50.)).child(widgets::input(
                                    &a.concurrency,
                                    "Concurrency",
                                    cx,
                                )),
                            )
                        })
                        .child(widgets::label("RPS", cx))
                        .child(div().w(px(60.)).child(widgets::input(
                            &a.rps,
                            "Requests per second",
                            cx,
                        )))
                        .child(widgets::label("Pool", cx))
                        .child({
                            // Opening reloads the pools under the open menu: a pick resolves
                            // the name it showed against the current list.
                            let (shown, key) = (pools.clone(), a.key);
                            widgets::choice_list_opts(
                                "intruder-pool",
                                pools,
                                a.pool,
                                false,
                                Some(Rc::new(
                                    |view: &mut Self, window: &mut Window, cx: &mut Context<Self>| {
                                        view.reload_pools(window, cx)
                                    },
                                )),
                                cx,
                                move |view: &mut Self, i, _, cx| {
                                    let pool = shown
                                        .get(i)
                                        .filter(|_| i > 0)
                                        .and_then(|name| {
                                            view.pools
                                                .iter()
                                                .filter(|p| *p != "default")
                                                .position(|p| p.as_str() == name.as_ref())
                                        })
                                        .map_or(0, |ix| ix + 1);
                                    if let Some(a) = view.attack_mut(key) {
                                        a.pool = pool;
                                    }
                                    cx.notify();
                                },
                            )
                        })
                })
            })
    }

    /// Replaces the payload list of set `position` of attack `key`.
    fn with_list(
        &mut self,
        key: usize,
        position: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
        f: impl FnOnce(&str) -> String,
    ) {
        let Some(ix) = self.attacks.iter().position(|a| a.key == key) else {
            return;
        };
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
        self.changed(window, cx);
        let Some(a) = self.attacks.get_mut(self.active) else {
            return;
        };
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
        match msg::markers_to_placeholders(&editor.read(cx).text(cx)) {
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
        let Some(a) = self.attacks.get_mut(self.active) else {
            return;
        };
        let key = a.key;
        let src = a.script.read(cx).value().to_string();
        a.check_task = Some(shared::request(
            window,
            cx,
            false,
            "intruder.check",
            json!({"script": src}),
            move |view: &mut Self, result: Result<Value, String>, _, _| {
                if let Some(a) = view.attack_mut(key) {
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
                        el.child(widgets::help_text(
                            "ws-handshake-help",
                            "Handshake headers",
                            "Copied from the recorded handshake; lines here override them.",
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
                    .child(widgets::help("turbo-help", &TURBO_HELP))
                    .child(div().flex_1())
                    .child(widgets::choice_list(
                        "script-example",
                        names,
                        a.example,
                        cx,
                        |view: &mut Self, i, window, cx| view.pick_example(i, window, cx),
                    ))
                    .when_some(doc, |el, doc| {
                        el.child(widgets::help_text(
                            "script-example-help",
                            "About this example",
                            doc,
                        ))
                    })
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
                            .tooltip(if open {
                                "Hide payloads"
                            } else {
                                "Show payloads"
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
                h_flex()
                    .flex_none()
                    .px_3()
                    .pt_2()
                    .gap_2()
                    .child(
                        Button::new("script-base-toggle")
                            .ghost()
                            .xsmall()
                            .icon(if a.base_open {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            })
                            .tooltip(if a.base_open {
                                "Hide base input"
                            } else {
                                "Show base input"
                            })
                            .accessibility_label(if a.base_open {
                                "Hide base input"
                            } else {
                                "Show base input"
                            })
                            .on_click(cx.listener(|view, _, _, cx| {
                                if let Some(a) = view.attacks.get_mut(view.active) {
                                    a.base_open = !a.base_open;
                                    cx.notify();
                                }
                            })),
                    )
                    .child(div().font_weight(FontWeight::SEMIBOLD).child("Base input"))
                    .child(div().flex_1())
                    .child(
                        div()
                            .typeset(CAPTION)
                            .font_family(t.mono_font_family.clone())
                            .text_color(t.muted_foreground)
                            .child("target.base_input"),
                    ),
            )
            .when(a.base_open, |el| {
                el.child(
                    boxed(&a.base_input, "Base input")
                        .flex_none()
                        .h(px(80.))
                        .mt_1(),
                )
            })
            .when(a.job.is_some(), |el| {
                el.child(div().flex_none().px_3().child(widgets::heading("Log", cx)))
                    .child(
                        div()
                            .mx_3()
                            .flex_none()
                            .h(px(100.))
                            .rounded(t.radius)
                            .border_1()
                            .border_color(t.border)
                            .overflow_hidden()
                            .child(
                                Editor::new(&a.log)
                                    .bordered(false)
                                    .readonly(true)
                                    .aria_label("Job log")
                                    .h(relative(1.)),
                            ),
                    )
            })
            .child(div().flex_none().px_3().pb_2().child(self.settings(a, cx)))
    }
}

/// A `job.show` reply's log lines (`result.log`), the dropped-line note, then its error.
fn job_log(v: &Value) -> String {
    let mut out: Vec<String> = v["result"]["log"]
        .as_array()
        .map(|lines| {
            lines
                .iter()
                .map(|l| l.as_str().map_or_else(|| l.to_string(), str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if let Some(n) = v["result"]["log_dropped"].as_i64().filter(|n| *n > 0) {
        out.push(format!("… {n} earlier lines dropped"));
    }
    if let Some(e) = v["error"].as_str().filter(|e| !e.is_empty()) {
        out.push(format!("error: {e}"));
    }
    out.join("\n")
}

/// The results filter bar's conditions.
struct RowFilter {
    status: String,
    payload: String,
    min_anomaly: Option<f64>,
    grep_only: bool,
    hide_errors: bool,
}

impl RowFilter {
    fn of(a: &Attack, cx: &App) -> Self {
        let text = |f: &Entity<InputState>| f.read(cx).value().trim().to_owned();
        Self {
            status: text(&a.filter_status),
            payload: text(&a.filter_payload),
            min_anomaly: text(&a.filter_anomaly).parse().ok(),
            grep_only: a.grep_only,
            hide_errors: a.hide_errors,
        }
    }

    fn keeps(&self, r: &JobRow) -> bool {
        (self.status.is_empty() || r.status.to_string().contains(&self.status))
            && (self.payload.is_empty() || contains_ci(&r.words_text(), &self.payload))
            && (!self.grep_only || r.extra["grep"].as_array().is_some_and(|g| !g.is_empty()))
            && (!self.hide_errors || r.error.is_empty())
            && self.min_anomaly.is_none_or(|m| r.anomaly >= m)
    }
}

/// `extra[key]`, an array of strings, joined by `sep`.
fn extra_list(r: &JobRow, key: &str, sep: &str) -> String {
    r.extra[key]
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
        .collect::<Vec<_>>()
        .join(sep)
}

/// A results row: Request, Payload, Status, Length, Words, Lines, Time, Anomaly, Grep,
/// Extract, Redirects, Error.
fn result_cells(r: &JobRow) -> [String; 12] {
    let redirects = r.extra["redirects"].as_i64().unwrap_or(0);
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
        r.lc.to_string(),
        r.ms.to_string(),
        format!("{:.2}", r.anomaly),
        extra_list(r, "grep", ", "),
        extra_list(r, "extract", " | "),
        if redirects == 0 {
            String::new()
        } else {
            redirects.to_string()
        },
        r.error.clone(),
    ]
}

const CSV_HEADER: [&str; 13] = [
    "n",
    "payload",
    "status",
    "len",
    "words",
    "lines",
    "ms",
    "anomaly",
    "grep",
    "extract",
    "redirects",
    "error",
    "exchange",
];

fn rows_csv(rows: &[JobRow]) -> String {
    let mut out = csv_line(&CSV_HEADER);
    for r in rows {
        let [
            n,
            payload,
            status,
            len,
            words,
            lines,
            ms,
            anomaly,
            grep,
            extract,
            redirects,
            error,
        ] = result_cells(r);
        out.push_str(&csv_line(&[
            &n, &payload, &status, &len, &words, &lines, &ms, &anomaly, &grep, &extract,
            &redirects, &error, &r.x,
        ]));
    }
    out
}

fn rows_json(rows: &[JobRow]) -> String {
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "n": r.n, "payload": r.words, "status": r.status, "len": r.len, "words": r.wc,
                "lines": r.lc, "ms": r.ms, "anomaly": r.anomaly, "extra": r.extra,
                "error": r.error, "exchange": r.x,
            })
        })
        .collect();
    serde_json::to_string_pretty(&items).unwrap_or_default()
}

/// Auto § for a WebSocket frame: the values of a JSON frame; other text stays as is.
fn auto_frame_markers(text: &str) -> String {
    if text.contains('§') || !text.trim_start().starts_with(['{', '[']) {
        return text.to_owned();
    }
    msg::mark_json(text)
}

fn with_newline(text: &str) -> String {
    if text.is_empty() || text.ends_with('\n') {
        text.to_owned()
    } else {
        format!("{text}\n")
    }
}

impl TabHost for IntruderView {
    const STRIP: &'static str = "intruder";

    fn strip_activate(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if ix < self.attacks.len() {
            self.active = ix;
            self.changed(window, cx);
            cx.notify();
        }
    }

    fn strip_close(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.close_attack(ix, window, cx);
    }

    fn strip_rename(&mut self, target: RenameTarget, window: &mut Window, cx: &mut Context<Self>) {
        // An open rename ends first, so its field's blur cannot end the new one.
        self.finish_rename(true, window, cx);
        let initial = match &target {
            RenameTarget::Tab(key) => match self.attacks.iter().find(|a| a.key == *key) {
                Some(a) => a.name.clone(),
                None => return,
            },
            RenameTarget::NewGroup(_) => String::new(),
            RenameTarget::Group(name) => name.clone(),
        };
        self.renaming = Some(tab_strip::start_rename(target, initial, window, cx));
        cx.notify();
    }

    fn strip_rename_done(&mut self, commit: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.finish_rename(commit, window, cx);
    }

    fn strip_drop(&mut self, key: usize, to: usize, window: &mut Window, cx: &mut Context<Self>) {
        if tab_strip::drop_onto(&mut self.attacks, &mut self.active, key, to) {
            self.group_op(|_| {}, window, cx);
        }
    }

    fn strip_toggle_group(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.group_op(
            |v| tab_strip::toggle_collapsed(&mut v.groups, &name),
            window,
            cx,
        );
    }

    fn tab_menu(
        view: &WeakEntity<Self>,
        ix: usize,
        menu: PopupMenu,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
    ) -> PopupMenu {
        tab_menu(view, ix, menu, window, cx)
    }

    fn group_menu(
        view: &WeakEntity<Self>,
        group: String,
        menu: PopupMenu,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
    ) -> PopupMenu {
        group_menu(view, group, menu, window, cx)
    }
}

type TabFn = fn(&mut IntruderView, usize, &mut Window, &mut Context<IntruderView>);

/// Attack tab `i`'s menu, in Chrome's order.
fn tab_menu(
    view: &WeakEntity<IntruderView>,
    i: usize,
    menu: PopupMenu,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    let Some(entity) = view.upgrade() else {
        return menu;
    };
    let (color, group, pinned, running, groups, left, right) = {
        let v = entity.read(cx);
        let Some(a) = v.attacks.get(i) else {
            return menu;
        };
        (
            a.color.clone(),
            a.group.clone(),
            a.pinned,
            a.closing_cancels(),
            tab_strip::group_names(&v.attacks),
            tab_strip::can_move(&v.attacks, i, -1),
            tab_strip::can_move(&v.attacks, i, 1),
        )
    };
    let item = |label: &'static str, disabled: bool, f: TabFn| {
        let view = view.clone();
        PopupMenuItem::new(label)
            .disabled(disabled)
            .on_click(move |_, window, cx| {
                let _ = view.update(cx, |v, cx| f(v, i, window, cx));
            })
    };
    let pin: TabFn = if pinned {
        |v, i, window, cx| v.pin(i, false, window, cx)
    } else {
        |v, i, window, cx| v.pin(i, true, window, cx)
    };
    let (grouping, colors) = (view.clone(), view.clone());
    let no_group = group.is_empty();
    menu.item(item("Rename…", false, IntruderView::start_rename))
        .item(item(
            if pinned { "Unpin tab" } else { "Pin tab" },
            false,
            pin,
        ))
        .submenu("Add tab to group", window, cx, move |mut menu, _, _| {
            let view = grouping.clone();
            menu = menu.item(
                PopupMenuItem::new("New group…").on_click(move |_, window, cx| {
                    let _ = view.update(cx, |v, cx| v.start_new_group(i, window, cx));
                }),
            );
            if !groups.is_empty() {
                menu = menu.separator();
            }
            for g in &groups {
                let (view, name) = (grouping.clone(), g.clone());
                menu = menu.item(PopupMenuItem::new(g.clone()).checked(*g == group).on_click(
                    move |_, window, cx| {
                        let _ = view.update(cx, |v, cx| v.set_group(i, &name, window, cx));
                    },
                ));
            }
            menu
        })
        .item(item("Remove from group", no_group, |v, i, window, cx| {
            v.set_group(i, "", window, cx)
        }))
        .submenu("Color", window, cx, move |menu, _, _| {
            let view = colors.clone();
            tab_strip::color_menu(menu, &color, true, move |name, window, cx| {
                let _ = view.update(cx, |v, cx| v.set_color(i, name, window, cx));
            })
        })
        .item(item("Duplicate", false, IntruderView::duplicate))
        .separator()
        .item(item("Move left", !left, |v, i, window, cx| {
            v.move_by(i, -1, window, cx)
        }))
        .item(item("Move right", !right, |v, i, window, cx| {
            v.move_by(i, 1, window, cx)
        }))
        .separator()
        .item(item(
            if running {
                "Close (cancels the attack)"
            } else {
                "Close"
            },
            false,
            IntruderView::close_attack,
        ))
        .item(item("Close other tabs", false, |v, i, window, cx| {
            let keys = tab_strip::close_keys(&v.attacks, i, Close::Others);
            v.close_keys(keys, window, cx)
        }))
        .item(item(
            "Close tabs to the right",
            false,
            |v, i, window, cx| {
                let keys = tab_strip::close_keys(&v.attacks, i, Close::Right);
                v.close_keys(keys, window, cx)
            },
        ))
}

type GroupFn = fn(&mut IntruderView, &str, &mut Window, &mut Context<IntruderView>);

/// Group `group`'s label menu.
fn group_menu(
    view: &WeakEntity<IntruderView>,
    group: String,
    menu: PopupMenu,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    let Some(entity) = view.upgrade() else {
        return menu;
    };
    let (color, collapsed) = {
        let v = entity.read(cx);
        let meta = v.groups.iter().find(|g| g.name == group);
        (
            meta.map(|g| g.color.clone()).unwrap_or_default(),
            meta.is_some_and(|g| g.collapsed),
        )
    };
    let item = |label: &'static str, f: GroupFn| {
        let (view, group) = (view.clone(), group.clone());
        PopupMenuItem::new(label).on_click(move |_, window, cx| {
            let _ = view.update(cx, |v, cx| f(v, &group, window, cx));
        })
    };
    let (colors, color_group) = (view.clone(), group.clone());
    menu.item(item("New tab in group", |v, g, window, cx| {
        let ix = v.new_blank_attack(window, cx);
        v.set_group(ix, g, window, cx);
    }))
    .item(item("Rename group…", |v, g, window, cx| {
        v.strip_rename(RenameTarget::Group(g.to_owned()), window, cx)
    }))
    .submenu("Color", window, cx, move |menu, _, _| {
        let (view, group) = (colors.clone(), color_group.clone());
        tab_strip::color_menu(menu, &color, false, move |name, window, cx| {
            let group = group.clone();
            let _ = view.update(cx, |v, cx| {
                v.group_op(
                    |v| tab_strip::set_group_color(&mut v.groups, &group, name),
                    window,
                    cx,
                )
            });
        })
    })
    .item(item(
        if collapsed { "Expand" } else { "Collapse" },
        |v, g, window, cx| v.strip_toggle_group(g.to_owned(), window, cx),
    ))
    .separator()
    .item(item("Ungroup", |v, g, window, cx| {
        v.group_op(
            |v| tab_strip::ungroup(&mut v.attacks, &mut v.groups, g),
            window,
            cx,
        )
    }))
    .item(item("Close group", |v, g, window, cx| {
        let keys = tab_strip::close_keys(&v.attacks, 0, Close::Group(g.to_owned()));
        v.close_keys(keys, window, cx)
    }))
}

impl Render for IntruderView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let chips: Vec<Chip> = self
            .attacks
            .iter()
            .map(|a| {
                let busy = matches!(a.job_state.as_str(), "running" | "paused");
                Chip {
                    key: a.key,
                    name: a.name.clone().into(),
                    color: a.color.clone(),
                    group: a.group.clone(),
                    pinned: a.pinned,
                    busy,
                    close_tip: if a.closing_cancels() {
                        "Close (cancels the attack)".into()
                    } else {
                        "Close".into()
                    },
                }
            })
            .collect();
        let strip = h_flex()
            .flex_none()
            .px_2()
            .py_1()
            .gap_2()
            .child(tab_strip::strip(
                &chips,
                &self.groups,
                self.active,
                self.renaming.as_ref(),
                cx,
            ))
            .child(
                Button::new("intruder-new")
                    .ghost()
                    .small()
                    .icon(IconName::Plus)
                    .tooltip("New attack")
                    .accessibility_label("New Intruder attack")
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.new_blank_attack(window, cx);
                    })),
            );
        let strip = v_flex()
            .flex_none()
            .child(strip)
            .when_some(self.notice.clone(), |el, notice| {
                el.child(widgets::banner(notice, t.danger))
            });
        let Some(a) = self.attacks.get(self.active) else {
            let jobs = attack_jobs(&self.seen_jobs);
            let empty = widgets::empty(
                "No attacks",
                by_os!(
                    "Send a request here from Proxy, Logger or Target (⌘I), then mark the payload positions with §.",
                    "Send a request here from Proxy, Logger or Target (Ctrl+I), then mark the payload positions with §."
                ),
                cx,
            )
            .when_some(jobs.first().copied().cloned(), |el, newest| {
                el.child(widgets::label(
                    match jobs.len() {
                        1 => "1 attack of this project was started elsewhere, such as the CLI, or its tab was closed.".to_owned(),
                        n => format!("{n} attacks of this project were started elsewhere, such as the CLI, or their tabs were closed."),
                    },
                    cx,
                ))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            widgets::button("intruder-open-newest", "Open newest results", cx)
                                .primary()
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.open_job(&newest, window, cx)
                                })),
                        )
                        .child(
                            widgets::button("intruder-jobs", "Show all on the Dashboard", cx)
                                .on_click(cx.listener(|_, _, _, cx| {
                                    cx.emit(ToolEvent::Show(Tool::Dashboard))
                                })),
                        ),
                )
            });
            return widgets::island(cx).child(strip).child(empty);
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
                                    view.edit_text(msg::add_marker, window, cx)
                                })),
                        )
                        .child(
                            widgets::button("marker-clear", "Clear §", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.edit_text(|t, _| msg::clear_markers(t), window, cx)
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
                                        view.edit_text(|t, _| msg::auto_markers(t), window, cx)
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
                                    view.edit_text(msg::insert_placeholder, window, cx)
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
                                .disabled(busy || running || paused)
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
                                            .child({
                                                let view = cx.weak_entity();
                                                widgets::button("attack-export", "Export", cx)
                                                    .ghost()
                                                    .loading(a.export_task.is_some())
                                                    .disabled(a.job.is_none() || a.export_task.is_some())
                                                    .child(Icon::new(IconName::ChevronDown).xsmall())
                                                    .dropdown_menu(move |menu, _, _| {
                                                        let (v1, v2) = (view.clone(), view.clone());
                                                        menu.item(PopupMenuItem::new("Export CSV…").on_click(move |_, window, cx| {
                                                            let _ = v1.update(cx, |v, cx| v.export(true, window, cx));
                                                        }))
                                                        .item(PopupMenuItem::new("Export JSON…").on_click(move |_, window, cx| {
                                                            let _ = v2.update(cx, |v, cx| v.export(false, window, cx));
                                                        }))
                                                    })
                                            })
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
                                    .when(a.job.is_some(), |el| el.child(self.filter_bar(a, cx)))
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
                                                        if a.detail == 1 && a.baseline.is_some() && !ws_mode {
                                                            self.diff_panel(a, cx).into_any_element()
                                                        } else {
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
                                                        ).into_any_element()
                                                        },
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

    #[gpui_kit::test]
    async fn a_job_started_elsewhere_opens_once_and_survives_its_tab(
        cx: &mut gpui_kit::TestAppContext,
    ) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        cx.update(|cx| shared::init_test(runtime.handle().clone(), None, cx));
        let (window, view) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    cx.new(|cx| IntruderView::new(window, cx))
                })
            })
            .await
            .unwrap();
        let job = |id: i64, kind: &str, label: &str| Job {
            id,
            kind: kind.into(),
            label: label.into(),
            state: "running".into(),
            planned: 66,
            ..Job::default()
        };
        let listed = [
            job(3, "intruder", "ids"),
            job(4, "scan", ""),
            job(5, "ws_intruder", ""),
            job(6, "intruder", "discover: content https://a.test/"),
        ];
        let found: Vec<i64> = attack_jobs(&listed).iter().map(|j| j.id).collect();
        assert_eq!(found, [5, 3]);

        cx.update_window(window, |_, window, cx| {
            view.update(cx, |v, cx| {
                v.open_job(&listed[0], window, cx);
                v.open_job(&listed[2], window, cx);
                v.open_job(&listed[0], window, cx);
                assert_eq!(v.attacks.len(), 2, "the tab of a job is found again");
                assert_eq!(v.active, 0);
                let [http, ws] = &v.attacks[..] else {
                    panic!("two tabs");
                };
                assert_eq!((http.name.as_str(), http.job_progress), ("ids", (0, 66)));
                assert_eq!((ws.name.as_str(), ws.mode), ("Job 5", WS_MODE));
                assert!(
                    !http.closing_cancels(),
                    "the job goes on for whoever started it"
                );
                let saved = v.saved_attack(0, cx).expect("tab 0");
                assert!(saved.viewed, "also after a restart");
                let dir = crate::desktop::project::Fixture::new("copy-attacks");
                v.file = Some(dir.0.join(ATTACKS_FILE));
                v.saved = Some(v.snapshot(cx));
                assert!(v.snapshot_for_copy(Vec::new(), cx).is_none());
                let copy = v.snapshot_for_copy(vec![saved], cx).unwrap();
                assert_eq!(copy.attacks.len(), 3, "Save As includes detached attacks");
                assert_eq!(v.attacks.len(), 2, "copying did not reattach a window");
                v.file = None;
                v.attacks[0].viewed = false;
                assert!(v.attacks[0].closing_cancels());
            });
        })
        .unwrap();
    }

    #[test]
    fn detached_attacks_hand_back_and_merge_without_dropping() {
        let attack = |name: &str, job: Option<i64>| SavedAttack {
            name: name.into(),
            job,
            ..SavedAttack::default()
        };
        let main = vec![attack("main", Some(1))];
        let detached = vec![attack("d1", Some(2)), attack("d2", None)];
        assert!(hand_back_attacks(true, main.clone()).is_empty());
        assert_eq!(hand_back_attacks(false, detached.clone()), detached);
        assert_eq!(
            merge_adopted(main, &detached),
            vec![
                attack("main", Some(1)),
                attack("d1", Some(2)),
                attack("d2", None),
            ]
        );
    }

    #[test]
    fn attacks_file_round_trips() {
        let set = |list: &str| SavedSet {
            kind: 0,
            list: list.into(),
            from: "1".into(),
            to: "10".into(),
            process: vec!["prefix:a".into()],
            xss_no_interaction: true,
            ..SavedSet::default()
        };
        let saved = SavedAttacks {
            version: ATTACKS_VERSION,
            active: 1,
            next: 4,
            groups: vec![GroupMeta {
                name: "login".into(),
                color: "blue".into(),
                collapsed: false,
            }],
            attacks: vec![
                SavedAttack {
                    name: "Pinned".into(),
                    pinned: true,
                    target: "https://example.com".into(),
                    request: "GET /?q=§x§ HTTP/1.1\nHost: example.com\n\n".into(),
                    sets: vec![set("a\nb"), set("c")],
                    pool: "slow".into(),
                    job: Some(42),
                    baseline: Some("1765000000-1".into()),
                    ..SavedAttack::default()
                },
                SavedAttack {
                    name: "2".into(),
                    group: "login".into(),
                    color: "red".into(),
                    mode: SCRIPT_MODE,
                    script: "fn queue_requests(t, w) {}".into(),
                    ..SavedAttack::default()
                },
            ],
        };
        let bytes = serde_json::to_vec(&saved).expect("serialize");
        let parse = |b: &[u8]| tab_strip::parse_versioned::<SavedAttacks>(b, ATTACKS_VERSION);
        assert_eq!(parse(&bytes).expect("parse"), saved);
        // Missing fields take their defaults.
        let bare = parse(br#"{"version":1,"attacks":[{"name":"1"}]}"#).expect("bare");
        assert_eq!(bare.attacks[0].job, None);
        assert!(bare.attacks[0].sets.is_empty());
        assert!(bare.groups.is_empty());
        assert_eq!(parse(br#"{"version":2}"#), Err("unknown version 2".into()));
    }

    #[test]
    fn job_log_lists_lines_drops_and_error() {
        let v =
            json!({"error": "boom", "result": {"sent": 2, "log": ["a", "b"], "log_dropped": 3}});
        assert_eq!(job_log(&v), "a\nb\n… 3 earlier lines dropped\nerror: boom");
        assert_eq!(job_log(&json!({"result": {"log": []}})), "");
    }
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
        assert_eq!(rule_spec(8, "^a", "", 0).unwrap(), "skip:^a");
        assert!(
            rule_spec(8, "(", "", 0).is_err(),
            "a bad regex is refused here"
        );
        assert_eq!(brute_count("ab", 3), Some(8));
        assert_eq!(brute_count(&"x".repeat(36), 20), None);
    }

    #[test]
    fn result_rows_export_as_csv() {
        let row = JobRow {
            n: 3,
            words: json!("a,b"),
            status: 200,
            lc: 2,
            extra: json!({"grep": ["ok"], "extract": ["x", "y"], "redirects": 1}),
            x: "kage://ex/1".into(),
            ..JobRow::default()
        };
        let cells = result_cells(&row);
        assert_eq!(
            (
                cells[5].as_str(),
                cells[8].as_str(),
                cells[9].as_str(),
                cells[10].as_str()
            ),
            ("2", "ok", "x | y", "1")
        );
        let csv = rows_csv(&[row]);
        let mut lines = csv.lines();
        assert_eq!(
            lines.next(),
            Some(
                "n,payload,status,len,words,lines,ms,anomaly,grep,extract,redirects,error,exchange"
            )
        );
        assert_eq!(
            lines.next(),
            Some("3,\"a,b\",200,0,0,2,0,0.00,ok,x | y,1,,kage://ex/1")
        );
    }

    #[test]
    fn build_set_process_appends_url_encode_last() {
        let s0 = vec!["hash:md5".to_owned(), "prefix:a&b=".to_owned()];
        let s1: Vec<String> = Vec::new();
        assert_eq!(
            build_set_process([s0.as_slice(), s1.as_slice()], true),
            vec![
                vec![
                    "hash:md5".to_owned(),
                    "prefix:a&b=".to_owned(),
                    "encode:url".to_owned(),
                ],
                vec!["encode:url".to_owned()],
            ]
        );
        assert_eq!(
            build_set_process([s0.as_slice(), s1.as_slice()], false),
            vec![s0, s1]
        );
    }

    #[test]
    fn parse_rps_rejects_non_finite_and_non_positive() {
        assert_eq!(parse_rps(""), Ok(None));
        assert_eq!(parse_rps("  "), Ok(None));
        assert_eq!(parse_rps("12.5"), Ok(Some(12.5)));
        for bad in ["0", "-1", "inf", "Infinity", "-inf", "NaN", "abc"] {
            assert!(parse_rps(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn job_needs_update_surfaces_error_with_same_state_and_progress() {
        assert!(!job_needs_update("done", (5, 5), "", "done", (5, 5), None));
        assert!(job_needs_update(
            "failed",
            (5, 5),
            "budget hit",
            "failed",
            (5, 5),
            None
        ));
        assert!(!job_needs_update(
            "failed",
            (5, 5),
            "budget hit",
            "failed",
            (5, 5),
            Some("budget hit")
        ));
        assert!(job_needs_update(
            "failed",
            (5, 5),
            "timeout",
            "failed",
            (5, 5),
            Some("budget hit")
        ));
        assert!(job_needs_update(
            "done",
            (5, 5),
            "",
            "running",
            (5, 5),
            None
        ));
    }
}
