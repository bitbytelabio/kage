//! Decoder: a stack of panels, each the previous one decoded, encoded or hashed.

use base64::Engine as _;
use gpui::{
    component::{
        ActiveTheme, Disableable, Selectable, Sizable,
        button::ButtonVariants,
        h_flex,
        input::{Editor, EditorState, InputEvent, InputState},
        radio::Radio,
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    fill, highlight,
    preferences::Tool,
    shared::{self, Handoff, Items, ToolEvent},
    theme::{CAPTION, Typeset},
    widgets::{self, Help},
};

/// Most body bytes read raw when an exchange is handed to Decoder.
const RAW_MAX: u64 = 4 * 1024 * 1024;

/// What a Decoder script sees and how it runs.
static DECODER_SCRIPT_HELP: Help = Help {
    title: "Decoder script",
    text: &[
        "A bare expression over input, or a script defining fn transform(input).",
        "input is this panel: text, or a blob when the data is not UTF-8.",
        "Every hook codec helper is available (base64_decode, url_encode, jwt_decode, bake, hmac_sha256_hex, aes_*, …). A run may take 2 s at most; a script has no inverse, so Re-encode stops at it.",
    ],
    terms: &[],
    example: Some("input.to_upper()"),
};

/// Friendly names of common recipe helpers; other helpers show their own name.
const LABELS: &[(&str, &str)] = &[
    ("base64_decode", "Base64 decode"),
    ("base64url_decode", "Base64URL decode"),
    ("url_decode", "URL decode"),
    ("html_decode", "HTML decode"),
    ("hex_decode", "Hex decode"),
    ("base32_decode", "Base32 decode"),
    ("unicode_unescape", "Unicode unescape"),
    ("gzip_decompress", "Gzip decompress"),
    ("zlib_decompress", "Zlib decompress"),
    ("brotli_decompress", "Brotli decompress"),
    ("jwt_decode", "JWT decode"),
    ("rot13", "ROT13"),
    ("base64_encode", "Base64 encode"),
    ("base64url_encode", "Base64URL encode"),
    ("url_encode", "URL encode"),
    ("url_encode_all", "URL encode (all characters)"),
    ("html_encode", "HTML encode"),
    ("hex_encode", "Hex encode"),
    ("base32_encode", "Base32 encode"),
    ("unicode_escape", "Unicode escape"),
    ("gzip_compress", "Gzip compress"),
    ("md5_hex", "MD5"),
    ("sha1_hex", "SHA-1"),
    ("sha256_hex", "SHA-256"),
    ("sha512_hex", "SHA-512"),
];

/// Operation menu groups, checked in order: a helper goes to the first that claims it.
const GROUPS: [&str; 7] = [
    "Decode", "Encode", "Hash", "Crypto", "Compress", "Regex", "Other",
];

fn label(name: &str) -> String {
    LABELS
        .iter()
        .find(|(n, _)| *n == name)
        .map_or_else(|| name.to_owned(), |(_, l)| (*l).to_owned())
}

/// The menu group of recipe helper `name` (an index into [`GROUPS`]).
fn group(name: &str) -> usize {
    let any = |words: &[&str]| words.iter().any(|w| name.contains(w));
    if any(&["md5", "sha", "hash", "hmac", "hkdf"]) {
        2
    } else if any(&[
        "encrypt", "decrypt", "sign", "verify", "aes", "des", "rc4", "xor", "chacha", "rsa",
        "ecdsa", "ed25519", "jwt",
    ]) {
        3
    } else if any(&["compress"]) {
        4
    } else if name.ends_with("_decode")
        || name.ends_with("_unescape")
        || name.ends_with("_parse")
        || name == "as_string"
    {
        0
    } else if name.ends_with("_encode") || name.ends_with("_escape") || name == "to_blob" {
        1
    } else if name.starts_with("regex_") {
        5
    } else {
        6
    }
}

/// A step's arguments as typed: a JSON array, else comma-separated strings.
fn step_args(text: &str) -> Result<Vec<Value>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if text.starts_with('[') {
        return match serde_json::from_str::<Value>(text) {
            Ok(Value::Array(a)) => Ok(a),
            _ => Err("Args: a JSON array, or comma-separated values".into()),
        };
    }
    Ok(text
        .split(',')
        .map(|s| Value::String(s.trim().to_owned()))
        .collect())
}

/// A step parameter's value from its field: text for bytes and strings, a number, a switch,
/// or JSON for a map. `None`: an optional field left empty (or a blank `int`/`map`).
fn param_value(kind: &str, text: &str, on: bool, required: bool) -> Result<Option<Value>, String> {
    match kind {
        "bool" => Ok(Some(json!(on))),
        "int" if text.trim().is_empty() => Ok(None),
        "int" => text
            .trim()
            .parse::<i64>()
            .map(|n| Some(json!(n)))
            .map_err(|_| format!("{text:?} is not a whole number")),
        "map" if text.trim().is_empty() => Ok(None),
        "map" => serde_json::from_str::<Value>(text)
            .ok()
            .filter(Value::is_object)
            .map(Some)
            .ok_or_else(|| "a map is a JSON object: {\"k\": \"v\"}".to_owned()),
        _ if !required && text.is_empty() => Ok(None),
        _ => Ok(Some(json!(text))),
    }
}

/// A step's arguments from its fields in parameter order, stopping at the first optional
/// field left empty; the first `required` must be filled.
fn form_args(
    fields: &[(String, String, String, bool)],
    required: usize,
) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for (i, (name, kind, text, on)) in fields.iter().enumerate() {
        match param_value(kind, text, *on, i < required).map_err(|e| format!("{name}: {e}"))? {
            Some(v) => out.push(v),
            None if i < required => return Err(format!("Fill {name}.")),
            None => break,
        }
    }
    Ok(out)
}

/// A saved recipe (`<data>/_desktop/recipes.json`).
#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq)]
struct Recipe {
    name: String,
    steps: Vec<RecipeStep>,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq)]
struct RecipeStep {
    op: String,
    #[serde(default)]
    args: Vec<Value>,
}

impl RecipeStep {
    /// The step as `codec.bake` takes it: a name, or `[name, args…]`.
    fn bake(&self) -> Value {
        if self.args.is_empty() {
            json!(self.op)
        } else {
            let mut s = vec![json!(self.op)];
            s.extend(self.args.iter().cloned());
            Value::Array(s)
        }
    }

    fn of(step: &Value) -> Option<Self> {
        match step {
            Value::String(op) => Some(Self {
                op: op.clone(),
                args: Vec::new(),
            }),
            Value::Array(items) => Some(Self {
                op: items.first()?.as_str()?.to_owned(),
                args: items[1..].to_vec(),
            }),
            _ => None,
        }
    }
}

fn recipes_path(data: &std::path::Path) -> std::path::PathBuf {
    data.join("_desktop").join("recipes.json")
}

fn read_recipes(data: &std::path::Path) -> Vec<Recipe> {
    std::fs::read(recipes_path(data))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_recipes(data: &std::path::Path, recipes: &[Recipe]) -> Result<(), String> {
    let path = recipes_path(data);
    if let Some(dir) = path.parent() {
        kage_rpc::paths::create_dir_0700(dir).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_vec_pretty(recipes).map_err(|e| e.to_string())?;
    kage_rpc::paths::write_atomic_0600(&path, &text).map_err(|e| e.to_string())
}

/// The bytes of a codec result: text, or `{"$b64": …}` for binary output.
pub(super) fn result_bytes(data: &Value) -> Result<Vec<u8>, String> {
    match data {
        Value::String(s) => Ok(s.clone().into_bytes()),
        Value::Object(o) => {
            let b64 = o.get("$b64").and_then(Value::as_str).unwrap_or_default();
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| e.to_string())
        }
        other => Ok(other.to_string().into_bytes()),
    }
}

struct Panel {
    data: Vec<u8>,
    editor: Entity<EditorState>,
    hex: bool,
    /// The recipe steps from the first panel to this one (Re-encode runs them backwards).
    recipe: Vec<Value>,
    /// Arguments of the next step (`[key, iv]` or `key,iv`).
    args: Entity<InputState>,
    args_open: bool,
    /// Why the hex text did not parse.
    status: Option<String>,
    /// The step that produced this panel (`Base64 decoded`, …).
    origin: Option<String>,
    /// The open Rhai script box under the panel, and its change subscription.
    script: Option<(Entity<EditorState>, Subscription)>,
    /// The labelled argument fields of the operation picked for the next step.
    op_form: Option<OpForm>,
    _subscription: Subscription,
}

/// An operation's argument fields: (name, kind, input, switch).
struct OpForm {
    op: String,
    required: usize,
    fields: Vec<(String, String, Entity<InputState>, bool)>,
}

/// One step from a panel to the next.
enum Step {
    Smart,
    /// A recipe helper.
    Recipe(String),
    Script(String),
    /// The recipe that made the panel, backwards.
    Unbake(Vec<Value>),
    /// A recipe step with its arguments (from the operation's fields).
    WithArgs(String, Vec<Value>),
    /// A saved recipe, whole.
    Bake(String, Vec<Value>),
}

/// A `codec.script_examples` item.
#[derive(Deserialize)]
struct Example {
    name: String,
    source: String,
}

pub(super) struct DecoderView {
    panels: Vec<Panel>,
    task: Option<Task<()>>,
    error: Option<String>,
    /// The script last run, prefilled in newly opened script boxes.
    last_script: String,
    /// `codec.script_examples`: (name, source).
    examples: Vec<(String, String)>,
    examples_task: Option<Task<()>>,
    examples_error: Option<String>,
    /// `codec.ops`: every recipe helper and its data argument position.
    ops: Vec<(String, usize)>,
    /// `codec.ops` params of each helper: (name, kind) without `data`, and how many must be
    /// given.
    op_params: Vec<(Vec<(String, String)>, usize)>,
    ops_task: Option<Task<()>>,
    /// Saved recipes, the name "Save recipe as…" uses, and the one loaded last.
    recipes: Vec<Recipe>,
    recipe_name: Entity<InputState>,
    recipe: Option<String>,
}

/// A `codec.ops` item.
#[derive(Deserialize)]
struct Op {
    name: String,
    data_arg: usize,
    #[serde(default)]
    params: Vec<Param>,
    #[serde(default)]
    min_args: usize,
}

#[derive(Deserialize)]
struct Param {
    name: String,
    kind: String,
}

impl EventEmitter<ToolEvent> for DecoderView {}

impl DecoderView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut view = Self {
            panels: Vec::new(),
            task: None,
            error: None,
            last_script: String::new(),
            examples: Vec::new(),
            examples_task: None,
            examples_error: None,
            ops: Vec::new(),
            op_params: Vec::new(),
            ops_task: None,
            recipes: Vec::new(),
            recipe_name: cx.new(|cx| InputState::new(window, cx).placeholder("Recipe name")),
            recipe: None,
        };
        view.push(Vec::new(), None, Vec::new(), window, cx);
        view
    }

    /// Loads the recipe helpers once the daemon answers.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(data) = cx.global::<shared::Shared>().data.clone() {
            self.recipes = read_recipes(&data);
        }
        if !self.ops.is_empty() {
            return;
        }
        self.ops_task = Some(shared::request(
            window,
            cx,
            false,
            "codec.ops",
            json!({}),
            |view: &mut Self, result: Result<Items<Op>, String>, _, cx| {
                view.ops_task = None;
                match result {
                    Ok(r) => {
                        view.op_params = r
                            .items
                            .iter()
                            .map(|o| {
                                let params: Vec<(String, String)> = o
                                    .params
                                    .iter()
                                    .filter(|p| p.name != "data")
                                    .map(|p| (p.name.clone(), p.kind.clone()))
                                    .collect();
                                (params, o.min_args.saturating_sub(1))
                            })
                            .collect();
                        view.ops = r.items.into_iter().map(|o| (o.name, o.data_arg)).collect();
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.task = None;
        self.error = None;
        self.examples_error = None;
        // The new project's recipes load in ready().
        self.recipes.clear();
        self.recipe = None;
        self.last_script.clear();
        fill(&self.recipe_name, "", window, cx);
        self.panels.clear();
        self.push(Vec::new(), None, Vec::new(), window, cx);
    }

    fn push(
        &mut self,
        data: Vec<u8>,
        origin: Option<String>,
        recipe: Vec<Value>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ix = self.panels.len();
        let editor = cx.new(|cx| {
            EditorState::new(window, cx)
                .line_number(false)
                .soft_wrap(true)
                .placeholder("Paste or type text to decode, encode or hash")
        });
        let text = String::from_utf8_lossy(&data).into_owned();
        editor.update(cx, |e, cx| e.set_value(text, window, cx));
        let subscription = cx.subscribe(&editor, move |view, editor, e: &InputEvent, cx| {
            if !matches!(e, InputEvent::Change) {
                return;
            }
            let Some(panel) = view.panels.get_mut(ix) else {
                return;
            };
            let text = editor.read(cx).value();
            if panel.hex {
                // An edited hex dump: the bytes it spells, or where it stops parsing.
                match widgets::parse_hexdump(&text) {
                    Ok(bytes) if bytes == panel.data => {
                        if panel.status.take().is_some() {
                            cx.notify();
                        }
                        return;
                    }
                    Ok(bytes) => {
                        panel.data = bytes;
                        panel.status = None;
                    }
                    Err(line) => {
                        panel.status = Some(format!("Invalid hex at line {line}"));
                        cx.notify();
                        return;
                    }
                }
            } else {
                panel.data = text.as_bytes().to_vec();
                panel.status = None;
            }
            view.panels.truncate(ix + 1);
            // A pending step worked on data that just changed.
            view.task = None;
            cx.notify();
        });
        let args =
            cx.new(|cx| InputState::new(window, cx).placeholder("Args: key, iv or [\"k\", 16]"));
        self.panels.push(Panel {
            data,
            editor,
            hex: false,
            recipe,
            args,
            args_open: false,
            status: None,
            origin,
            script: None,
            op_form: None,
            _subscription: subscription,
        });
        cx.notify();
    }

    pub(super) fn add(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        if let Handoff::WebSocket(_) | Handoff::RepeaterTab(_) = handoff {
            return;
        }
        self.task = None;
        self.error = None;
        self.panels.clear();
        match handoff {
            Handoff::WebSocket(_) | Handoff::RepeaterTab(_) => {}
            Handoff::Bytes(bytes) => {
                let binary = std::str::from_utf8(&bytes).is_err();
                self.push(bytes, None, Vec::new(), window, cx);
                if binary {
                    self.set_hex(0, true, window, cx);
                }
            }
            Handoff::Text(text) | Handoff::Request { text, .. } => {
                self.push(text.into_bytes(), None, Vec::new(), window, cx)
            }
            Handoff::Exchange { id, .. } => {
                self.push(Vec::new(), None, Vec::new(), window, cx);
                self.task = Some(shared::spawn(
                    window,
                    cx,
                    move |api| shared::read_raw_message(api, id, "req", RAW_MAX),
                    |view: &mut Self, result: Result<Vec<u8>, String>, window, cx| {
                        view.task = None;
                        match result {
                            Ok(bytes) => {
                                let binary = std::str::from_utf8(&bytes).is_err();
                                view.panels.clear();
                                view.push(bytes, None, Vec::new(), window, cx);
                                if binary {
                                    view.set_hex(0, true, window, cx);
                                }
                            }
                            Err(e) => view.error = Some(e),
                        }
                    },
                ));
            }
        }
    }

    fn set_hex(&mut self, ix: usize, hex: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.panels.get_mut(ix) else {
            return;
        };
        panel.hex = hex;
        panel.status = None;
        let text = if hex {
            widgets::hexdump(&panel.data)
        } else {
            String::from_utf8_lossy(&panel.data).into_owned()
        };
        panel
            .editor
            .update(cx, |e, cx| e.set_value(text, window, cx));
        cx.notify();
    }

    /// Runs one step on panel `ix`; the result replaces every later panel.
    fn run(&mut self, ix: usize, step: Step, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.panels.get_mut(ix) else {
            return;
        };
        let data = base64::engine::general_purpose::STANDARD.encode(&panel.data);
        let base = panel.recipe.clone();
        let (f, args, label, chain) = match step {
            Step::Recipe(name) => {
                let needs = self
                    .ops
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map_or(0, |(_, d)| *d);
                let args = match step_args(&panel.args.read(cx).value()) {
                    Ok(a) => a,
                    Err(e) => {
                        self.error = Some(e);
                        cx.notify();
                        return;
                    }
                };
                if args.len() < needs {
                    panel.args_open = true;
                    self.error = Some(format!(
                        "{} takes {needs} argument(s) before the data (a key, pattern or IV): fill Args, then pick it again.",
                        label(&name)
                    ));
                    cx.notify();
                    return;
                }
                let step = if args.is_empty() {
                    json!(name)
                } else {
                    let mut s = vec![json!(name)];
                    s.extend(args);
                    Value::Array(s)
                };
                let mut chain = base.clone();
                chain.push(step.clone());
                (
                    "codec.bake",
                    json!({"data": data, "b64": true, "recipe": [step]}),
                    Some(label(&name)),
                    Some(chain),
                )
            }
            Step::Smart => (
                "codec.decode",
                json!({"data": data, "b64": true}),
                None,
                None,
            ),
            Step::Script(src) => (
                "codec.script",
                json!({"script": src, "data": data, "b64": true}),
                Some("Rhai script".to_owned()),
                // A script has no inverse: Re-encode stops here.
                Some(Vec::new()),
            ),
            Step::Unbake(recipe) => (
                "codec.unbake",
                json!({"data": data, "b64": true, "recipe": recipe}),
                Some("Re-encoded".to_owned()),
                Some(Vec::new()),
            ),
            Step::WithArgs(name, args) => {
                let step = RecipeStep {
                    op: name.clone(),
                    args,
                }
                .bake();
                let mut chain = base.clone();
                chain.push(step.clone());
                (
                    "codec.bake",
                    json!({"data": data, "b64": true, "recipe": [step]}),
                    Some(label(&name)),
                    Some(chain),
                )
            }
            Step::Bake(name, steps) => {
                let mut chain = base.clone();
                chain.extend(steps.iter().cloned());
                (
                    "codec.bake",
                    json!({"data": data, "b64": true, "recipe": steps}),
                    Some(format!("Recipe {name}")),
                    Some(chain),
                )
            }
        };
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            false,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                let out = result.and_then(|v| {
                    let bytes = result_bytes(&v["data"])?;
                    let smart: Vec<Value> = v["recipe"].as_array().cloned().unwrap_or_default();
                    let label = label.unwrap_or_else(|| {
                        let names: Vec<String> = smart
                            .iter()
                            .map(|s| s.as_str().map_or_else(|| s.to_string(), str::to_owned))
                            .collect();
                        if names.is_empty() {
                            "Smart decode: nothing to decode".to_owned()
                        } else {
                            format!("Smart decode: {}", names.join(" → "))
                        }
                    });
                    // Smart decode peeled decoders; undoing them re-encodes.
                    let chain = chain.unwrap_or_else(|| {
                        let mut c = base.clone();
                        c.extend(smart);
                        c
                    });
                    Ok((bytes, label, chain, v["binary"].as_bool().unwrap_or(false)))
                });
                match out {
                    Ok(_) if view.panels.len() <= ix => (),
                    Ok((bytes, label, chain, binary)) => {
                        view.panels.truncate(ix + 1);
                        view.push(bytes, Some(label), chain, window, cx);
                        if binary {
                            let last = view.panels.len() - 1;
                            view.set_hex(last, true, window, cx);
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn panel(&self, ix: usize, cx: &Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let panel = &self.panels[ix];
        let hex = panel.hex;
        let busy = self.task.is_some();
        let binary = std::str::from_utf8(&panel.data).is_err();
        let actions = v_flex()
            .w(px(220.))
            .flex_none()
            .gap_2()
            .p_2()
            .child(
                h_flex()
                    .gap_3()
                    .child(
                        Radio::new(("decoder-text", ix))
                            .label("Text")
                            .checked(!hex)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.set_hex(ix, false, window, cx)
                            })),
                    )
                    .child(
                        Radio::new(("decoder-hex", ix))
                            .label("Hex")
                            .checked(hex)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.set_hex(ix, true, window, cx)
                            })),
                    ),
            )
            .child(self.ops_menu(ix, cx))
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        widgets::button(("decoder-args", ix), "Args…", cx)
                            .ghost()
                            .small()
                            .selected(panel.args_open)
                            .tooltip("Arguments of the next step: a key, pattern or IV")
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if let Some(p) = view.panels.get_mut(ix) {
                                    p.args_open = !p.args_open;
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button(("decoder-reencode", ix), "Re-encode", cx)
                            .ghost()
                            .small()
                            .disabled(busy || panel.recipe.is_empty())
                            .tooltip("Run the steps that made this panel backwards")
                            .on_click(cx.listener(move |view, _, window, cx| {
                                if let Some(recipe) = view.panels.get(ix).map(|p| p.recipe.clone())
                                {
                                    view.run(ix, Step::Unbake(recipe), window, cx);
                                }
                            })),
                    ),
            )
            .when(panel.args_open, |el| {
                el.child(widgets::input(&panel.args, "Step arguments", cx))
            })
            .when_some(panel.op_form.as_ref(), |el, form| {
                el.child(self.op_form_view(ix, form, cx))
            })
            .child(
                widgets::button(("script", ix), "Rhai script…", cx)
                    .selected(panel.script.is_some())
                    .disabled(busy)
                    .tooltip("Transform this panel with a Rhai script")
                    .on_click(
                        cx.listener(move |view, _, window, cx| view.toggle_script(ix, window, cx)),
                    ),
            )
            .child(
                widgets::button(("smart", ix), "Smart decode", cx)
                    .disabled(busy || panel.data.is_empty())
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.run(ix, Step::Smart, window, cx)
                    })),
            )
            .child(
                h_flex()
                    .gap_1()
                    .flex_wrap()
                    .children(
                        [(Tool::Repeater, "Repeater"), (Tool::Comparer, "Comparer")].map(
                            |(tool, name)| {
                                widgets::button((name, ix), name, cx)
                                    .ghost()
                                    .small()
                                    .disabled(panel.data.is_empty())
                                    .tooltip(format!("Send to {name}"))
                                    .on_click(cx.listener(move |view, _, _, cx| {
                                        if let Some(panel) = view.panels.get(ix) {
                                            let handoff = if tool == Tool::Comparer {
                                                Handoff::Bytes(panel.data.clone())
                                            } else {
                                                Handoff::Text(
                                                    String::from_utf8_lossy(&panel.data)
                                                        .into_owned(),
                                                )
                                            };
                                            cx.emit(ToolEvent::SendTo(tool, handoff));
                                        }
                                    }))
                            },
                        ),
                    )
                    .child(
                        widgets::button(("decoder-copy", ix), "Copy", cx)
                            .ghost()
                            .small()
                            .disabled(panel.data.is_empty())
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if let Some(panel) = view.panels.get(ix) {
                                    let text = String::from_utf8_lossy(&panel.data).into_owned();
                                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                                }
                            })),
                    ),
            )
            .child(widgets::label(format!("{} bytes", panel.data.len()), cx))
            .when_some(panel.status.clone(), |el, status| {
                el.child(div().text_color(t.danger).child(status))
            });
        v_flex()
            .id(("decoder-panel", ix))
            .flex_none()
            .gap_1()
            .when_some(panel.origin.clone(), |el, origin| {
                el.child(div().px_1().text_color(t.muted_foreground).child(origin))
            })
            .child(
                h_flex()
                    .min_h(px(190.))
                    .items_start()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h(px(190.))
                            .rounded(px(6.))
                            .border_1()
                            .border_color(t.border)
                            .overflow_hidden()
                            .child(
                                Editor::new(&panel.editor)
                                    .bordered(false)
                                    .readonly(binary && !hex)
                                    .aria_label("Decoder panel")
                                    .h(relative(1.)),
                            ),
                    )
                    .child(actions),
            )
            .when_some(panel.script.as_ref(), |el, (script, _)| {
                el.child(self.script_box(ix, script, cx))
            })
    }

    /// Opens or closes the Rhai script box of panel `ix`, loading the examples once.
    fn toggle_script(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.panels.get_mut(ix) else {
            return;
        };
        if panel.script.take().is_none() {
            let editor = cx.new(|cx| {
                let mut editor = EditorState::new(window, cx)
                    .line_number(true)
                    .soft_wrap(false)
                    .placeholder("input.to_upper()   — or fn transform(input) { … }");
                highlight::install(&mut editor, "rhai", cx);
                editor
            });
            let text = self.last_script.clone();
            editor.update(cx, |e, cx| e.set_value(text, window, cx));
            // The Run button follows whether the script is blank.
            let subscription = cx.subscribe(&editor, |_, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    cx.notify();
                }
            });
            panel.script = Some((editor, subscription));
            if self.examples.is_empty() && self.examples_task.is_none() {
                self.examples_task = Some(shared::request(
                    window,
                    cx,
                    false,
                    "codec.script_examples",
                    json!({}),
                    |view: &mut Self, result: Result<Items<Example>, String>, _, cx| {
                        view.examples_task = None;
                        match result {
                            Ok(r) => {
                                view.examples =
                                    r.items.into_iter().map(|e| (e.name, e.source)).collect();
                                view.examples_error = None;
                            }
                            Err(e) => view.examples_error = Some(e),
                        }
                        cx.notify();
                    },
                ));
            }
        }
        cx.notify();
    }

    fn script_box(
        &self,
        ix: usize,
        script: &Entity<EditorState>,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        let t = cx.theme();
        let blank = script.read(cx).value().trim().is_empty();
        let mut names: Vec<SharedString> = vec!["Examples…".into()];
        names.extend(
            self.examples
                .iter()
                .map(|(name, _)| SharedString::from(name.clone())),
        );
        h_flex()
            .h(px(130.))
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .rounded(px(6.))
                    .border_1()
                    .border_color(t.border)
                    .bg(widgets::metrics(cx).input_bg)
                    .overflow_hidden()
                    .child(
                        Editor::new(script)
                            .bordered(false)
                            .aria_label("Decoder Rhai script")
                            .h(relative(1.)),
                    ),
            )
            .child(
                v_flex()
                    .w(px(220.))
                    .flex_none()
                    .gap_2()
                    .px_2()
                    .child(widgets::choice_list(
                        ("script-example", ix),
                        names,
                        0,
                        cx,
                        move |view: &mut Self, i, window, cx| {
                            let source = i
                                .checked_sub(1)
                                .and_then(|i| view.examples.get(i))
                                .map(|(_, source)| source.clone());
                            let editor = view
                                .panels
                                .get(ix)
                                .and_then(|p| p.script.as_ref())
                                .map(|(editor, _)| editor.clone());
                            if let (Some(source), Some(editor)) = (source, editor) {
                                editor.update(cx, |e, cx| e.set_value(source, window, cx));
                                cx.notify();
                            }
                        },
                    ))
                    .child(
                        widgets::button(("script-run", ix), "Run", cx)
                            .primary()
                            .disabled(self.task.is_some() || blank)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                let Some(source) = view
                                    .panels
                                    .get(ix)
                                    .and_then(|p| p.script.as_ref())
                                    .map(|(editor, _)| editor.read(cx).value().to_string())
                                else {
                                    return;
                                };
                                view.last_script = source.clone();
                                view.run(ix, Step::Script(source), window, cx);
                            })),
                    )
                    .child(widgets::help(
                        ("decoder-script-help", ix),
                        &DECODER_SCRIPT_HELP,
                    ))
                    .when_some(self.examples_error.clone(), |el, e| {
                        el.child(div().typeset(CAPTION).text_color(t.danger).child(e))
                    }),
            )
    }

    /// Picks operation `name` for panel `ix`: one taking arguments opens its fields, else it
    /// runs.
    fn pick_op(&mut self, ix: usize, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let at = self.ops.iter().position(|(n, _)| *n == name);
        let params = at.and_then(|i| self.op_params.get(i)).cloned();
        let typed = self
            .panels
            .get(ix)
            .is_some_and(|p| !p.args.read(cx).value().trim().is_empty());
        match params {
            // Args… typed by hand go as they are.
            Some((params, required)) if required > 0 && !typed => {
                let fields = params
                    .into_iter()
                    .enumerate()
                    .map(|(i, (pname, kind))| {
                        let hint = if i < required {
                            pname.clone()
                        } else {
                            format!("{pname} (optional)")
                        };
                        let input = cx.new(|cx| {
                            InputState::new(window, cx).placeholder(format!("{hint} · {kind}"))
                        });
                        (pname, kind, input, false)
                    })
                    .collect();
                if let Some(p) = self.panels.get_mut(ix) {
                    p.op_form = Some(OpForm {
                        op: name,
                        required,
                        fields,
                    });
                }
                cx.notify();
            }
            _ => self.run(ix, Step::Recipe(name), window, cx),
        }
    }

    /// Runs the operation of panel `ix`'s argument fields.
    fn run_op_form(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.panels.get(ix).and_then(|p| p.op_form.as_ref()) else {
            return;
        };
        let values: Vec<(String, String, String, bool)> = form
            .fields
            .iter()
            .map(|(n, k, i, on)| (n.clone(), k.clone(), i.read(cx).value().to_string(), *on))
            .collect();
        let (op, required) = (form.op.clone(), form.required);
        match form_args(&values, required) {
            Ok(args) => {
                if let Some(p) = self.panels.get_mut(ix) {
                    p.op_form = None;
                }
                self.run(ix, Step::WithArgs(op, args), window, cx);
            }
            Err(e) => {
                self.error = Some(e);
                cx.notify();
            }
        }
    }

    fn op_form_view(&self, ix: usize, form: &OpForm, cx: &Context<Self>) -> Div {
        v_flex()
            .gap_1()
            .child(widgets::label(format!("{}:", label(&form.op)), cx))
            .children(
                form.fields
                    .iter()
                    .enumerate()
                    .map(|(f, (name, kind, input, on))| {
                        if kind == "bool" {
                            gpui::component::checkbox::Checkbox::new((
                                "decoder-param",
                                ix * 100 + f,
                            ))
                            .label(name.clone())
                            .checked(*on)
                            .on_click(cx.listener(move |view, on: &bool, _, cx| {
                                if let Some(field) = view
                                    .panels
                                    .get_mut(ix)
                                    .and_then(|p| p.op_form.as_mut())
                                    .and_then(|form| form.fields.get_mut(f))
                                {
                                    field.3 = *on;
                                }
                                cx.notify();
                            }))
                            .into_any_element()
                        } else {
                            widgets::input(input, "Step parameter", cx).into_any_element()
                        }
                    }),
            )
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        widgets::button(("decoder-op-run", ix), "Run", cx)
                            .small()
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.run_op_form(ix, window, cx)
                            })),
                    )
                    .child(
                        widgets::button(("decoder-op-cancel", ix), "Cancel", cx)
                            .ghost()
                            .small()
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if let Some(p) = view.panels.get_mut(ix) {
                                    p.op_form = None;
                                }
                                cx.notify();
                            })),
                    ),
            )
    }

    /// Save recipe as…: the steps that made the last panel, under the typed name.
    fn save_recipe(&mut self, cx: &mut Context<Self>) {
        let name = self.recipe_name.read(cx).value().trim().to_owned();
        let Some(data) = cx.global::<shared::Shared>().data.clone() else {
            return;
        };
        let steps: Vec<RecipeStep> = self
            .panels
            .last()
            .map(|p| p.recipe.iter().filter_map(RecipeStep::of).collect())
            .unwrap_or_default();
        if name.is_empty() || steps.is_empty() {
            self.error = Some("Name the recipe, and run at least one operation first.".into());
            cx.notify();
            return;
        }
        let mut recipes = self.recipes.clone();
        super::preferences::upsert_named(
            &mut recipes,
            Recipe {
                name: name.clone(),
                steps,
            },
            |r| &r.name,
        );
        match write_recipes(&data, &recipes) {
            Ok(()) => {
                self.recipes = recipes;
                self.recipe = Some(name);
                self.error = None;
            }
            Err(e) => self.error = Some(format!("Save recipe: {e}")),
        }
        cx.notify();
    }

    fn load_recipe(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(r) = self.recipes.iter().find(|r| r.name == name).cloned() else {
            return;
        };
        self.recipe = Some(r.name.clone());
        let steps: Vec<Value> = r.steps.iter().map(RecipeStep::bake).collect();
        self.panels.truncate(1);
        self.run(0, Step::Bake(r.name, steps), window, cx);
    }

    fn delete_recipe(&mut self, cx: &mut Context<Self>) {
        let (Some(name), Some(data)) = (
            self.recipe.take(),
            cx.global::<shared::Shared>().data.clone(),
        ) else {
            return;
        };
        let recipes: Vec<Recipe> = self
            .recipes
            .iter()
            .filter(|r| r.name != name)
            .cloned()
            .collect();
        match write_recipes(&data, &recipes) {
            Ok(()) => self.recipes = recipes,
            Err(e) => self.error = Some(format!("Delete recipe: {e}")),
        }
        cx.notify();
    }

    fn recipes_bar(&self, cx: &Context<Self>) -> Div {
        use gpui::component::menu::{DropdownMenu, PopupMenuItem};
        let view = cx.weak_entity();
        let names: Vec<String> = self.recipes.iter().map(|r| r.name.clone()).collect();
        let loaded = self.recipe.clone();
        h_flex()
            .flex_none()
            .px_3()
            .pt_2()
            .gap_2()
            .child(
                widgets::button("decoder-recipes", "Recipes", cx)
                    .ghost()
                    .dropdown_caret(true)
                    .disabled(names.is_empty() && loaded.is_none())
                    .dropdown_menu(move |mut menu, _, _| {
                        for name in &names {
                            let (view, name) = (view.clone(), name.clone());
                            menu = menu.item(
                                PopupMenuItem::new(name.clone())
                                    .checked(loaded.as_deref() == Some(name.as_str()))
                                    .on_click(move |_, window, cx| {
                                        let _ = view
                                            .update(cx, |v, cx| v.load_recipe(&name, window, cx));
                                    }),
                            );
                        }
                        if let Some(name) = &loaded {
                            let view = view.clone();
                            menu = menu.separator().item(
                                PopupMenuItem::new(format!("Delete \"{name}\""))
                                    .danger()
                                    .on_click(move |_, _, cx| {
                                        let _ = view.update(cx, |v, cx| v.delete_recipe(cx));
                                    }),
                            );
                        }
                        menu
                    }),
            )
            .child(
                div()
                    .w(px(160.))
                    .child(widgets::input(&self.recipe_name, "Recipe name", cx)),
            )
            .child(
                widgets::button("decoder-recipe-save", "Save recipe as", cx)
                    .ghost()
                    .on_click(cx.listener(|view, _, _, cx| view.save_recipe(cx))),
            )
    }

    /// The recipe helpers of `codec.ops`, grouped (Decode, Encode, Hash, Crypto, …).
    fn ops_menu(&self, ix: usize, cx: &Context<Self>) -> impl IntoElement {
        use gpui::component::menu::{DropdownMenu, PopupMenuItem};
        let view = cx.weak_entity();
        let mut groups: Vec<Vec<String>> = vec![Vec::new(); GROUPS.len()];
        for (name, _) in &self.ops {
            groups[group(name)].push(name.clone());
        }
        let groups = std::rc::Rc::new(groups);
        widgets::button(("decoder-ops", ix), "Operation …", cx)
            .disabled(self.task.is_some() || self.ops.is_empty())
            .tooltip("Decode, encode, hash, encrypt … this panel")
            .dropdown_menu(move |mut menu, window, cx| {
                for (g, names) in groups.iter().enumerate() {
                    if names.is_empty() {
                        continue;
                    }
                    let (view, names) = (view.clone(), names.clone());
                    menu = menu.submenu(GROUPS[g], window, cx, move |mut sub, _, _| {
                        for name in &names {
                            let (view, name) = (view.clone(), name.clone());
                            sub = sub.item(PopupMenuItem::new(label(&name)).on_click(
                                move |_, window, cx| {
                                    let name = name.clone();
                                    let _ =
                                        view.update(cx, |v, cx| v.pick_op(ix, name, window, cx));
                                },
                            ));
                        }
                        sub
                    });
                }
                menu
            })
    }
}

impl Render for DecoderView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let panels: Vec<_> = (0..self.panels.len())
            .map(|ix| self.panel(ix, cx))
            .collect();
        widgets::island(cx)
            .child(self.recipes_bar(cx))
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                v_flex()
                    .id("decoder-panels")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_3()
                    .gap_3()
                    .children(panels),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn op_fields_and_recipes() {
        let f =
            |n: &str, k: &str, t: &str, on: bool| (n.to_owned(), k.to_owned(), t.to_owned(), on);
        assert_eq!(
            form_args(
                &[
                    f("key", "bytes", "k", false),
                    f("n", "int", "16", false),
                    f("raw", "bool", "", true)
                ],
                1
            )
            .unwrap(),
            [json!("k"), json!(16), json!(true)]
        );
        // Empty required int and map fail with "Fill <name>.".
        assert_eq!(
            form_args(&[f("len", "int", "", false)], 1).unwrap_err(),
            "Fill len."
        );
        assert_eq!(
            form_args(&[f("payload", "map", "   ", false)], 1).unwrap_err(),
            "Fill payload."
        );
        // Required bytes/string fields allow empty and whitespace-only values (AEAD AAD, HKDF
        // salt/info, regex_replace_all replacement).
        assert_eq!(
            form_args(
                &[
                    f("key", "bytes", "0123456789abcdef", false),
                    f("nonce", "bytes", "0123456789ab", false),
                    f("aad", "bytes", "", false),
                ],
                3
            )
            .unwrap(),
            [json!("0123456789abcdef"), json!("0123456789ab"), json!("")]
        );
        assert_eq!(
            form_args(
                &[
                    f("salt", "bytes", "", false),
                    f("info", "bytes", "", false),
                    f("len", "int", "16", false),
                    f("alg", "string", "", false),
                ],
                3
            )
            .unwrap(),
            [json!(""), json!(""), json!(16)]
        );
        assert_eq!(
            form_args(
                &[
                    f("pattern", "string", "\\d+", false),
                    f("replacement", "string", "", false),
                ],
                2
            )
            .unwrap(),
            [json!("\\d+"), json!("")]
        );
        assert_eq!(
            form_args(
                &[
                    f("pattern", "string", "\\d+", false),
                    f("replacement", "string", " ", false),
                ],
                2
            )
            .unwrap(),
            [json!("\\d+"), json!(" ")]
        );
        assert_eq!(
            form_args(&[f("sep", "string", " ", false)], 0).unwrap(),
            [json!(" ")],
            "an optional whitespace separator stays preserved"
        );
        assert_eq!(
            form_args(
                &[
                    f("key", "bytes", "k", false),
                    f("iv", "bytes", "", false),
                    f("n", "int", "3", false)
                ],
                1
            )
            .unwrap(),
            [json!("k")],
            "an empty optional field ends the arguments"
        );
        assert!(form_args(&[f("n", "int", "x", false)], 1).is_err());
        assert!(form_args(&[f("o", "map", "[1]", false)], 1).is_err());
        let step = RecipeStep::of(&json!(["aes_cbc_decrypt", "k", "iv"])).unwrap();
        assert_eq!(step.op, "aes_cbc_decrypt");
        assert_eq!(step.bake(), json!(["aes_cbc_decrypt", "k", "iv"]));
        assert_eq!(
            RecipeStep::of(&json!("base64_decode")).unwrap().bake(),
            json!("base64_decode")
        );
        let dir = std::env::temp_dir().join(format!("kage-recipes-{}", std::process::id()));
        let recipes = vec![Recipe {
            name: "jwt".into(),
            steps: vec![step],
        }];
        write_recipes(&dir, &recipes).unwrap();
        assert_eq!(read_recipes(&dir), recipes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn groups_and_args() {
        assert_eq!(GROUPS[group("sha256_hex")], "Hash");
        assert_eq!(GROUPS[group("aes_cbc_encrypt")], "Crypto");
        assert_eq!(GROUPS[group("gzip_compress")], "Compress");
        assert_eq!(GROUPS[group("base58_decode")], "Decode");
        assert_eq!(GROUPS[group("url_encode")], "Encode");
        assert_eq!(GROUPS[group("regex_find")], "Regex");
        assert_eq!(label("base64_decode"), "Base64 decode");
        assert_eq!(label("base58_encode"), "base58_encode");
        assert_eq!(step_args(" k , iv").unwrap(), [json!("k"), json!("iv")]);
        assert_eq!(step_args(r#"["k", 16]"#).unwrap(), [json!("k"), json!(16)]);
        assert!(step_args("[1").is_err());
        assert!(step_args("").unwrap().is_empty());
    }

    #[test]
    fn codec_results() {
        assert_eq!(result_bytes(&json!("hello")).unwrap(), b"hello");
        assert_eq!(result_bytes(&json!({"$b64": "AAE="})).unwrap(), [0, 1]);
        assert!(result_bytes(&json!({"$b64": "!"})).is_err());
    }
}
