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
use kage_hook::codec_api::{
    RECIPE_GROUPS, Recipe, RecipeStep, form_args, recipe_group, recipe_label, result_bytes,
    step_args,
};
use kage_view::bytes::{hex_pairs, hexdump, parse_hexdump};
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
/// Input cap enforced by `codec.decode`, `codec.bake`, `codec.unbake`, and `codec.script`.
const MAX_INPUT_BYTES: usize = 1 << 20;

/// Human-readable origin label for a Smart decode recipe.
fn smart_decode_label(steps: &[Value]) -> String {
    let names: Vec<String> = steps
        .iter()
        .map(|s| s.as_str().map_or_else(|| s.to_string(), recipe_label))
        .collect();
    if names.is_empty() {
        "Smart decode: nothing to decode".to_owned()
    } else {
        format!("Smart decode: {}", names.join(" → "))
    }
}

/// Rhai `bake(input, …)` snippet reproducing `recipe`.
fn rhai_recipe_snippet(recipe: &[Value]) -> String {
    let steps = serde_json::to_string(recipe).unwrap_or_else(|_| "[]".to_owned());
    format!("bake(input, {steps})")
}

/// Clipboard text for a panel: space-separated hex pairs for binary or hex view, else UTF-8.
fn copy_payload(data: &[u8], as_hex: bool) -> String {
    if as_hex {
        hex_pairs(data)
    } else {
        String::from_utf8_lossy(data).into_owned()
    }
}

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

/// Where saved recipes live: `<data>/_desktop/recipes.json`.
fn recipes_path(data: &std::path::Path) -> std::path::PathBuf {
    data.join("_desktop").join("recipes.json")
}

fn read_recipes(data: &std::path::Path) -> Result<Vec<Recipe>, String> {
    match std::fs::read(recipes_path(data)) {
        Ok(b) => {
            serde_json::from_slice(&b).map_err(|e| format!("recipes.json could not be parsed: {e}"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("recipes.json could not be read: {e}")),
    }
}

fn write_recipes(data: &std::path::Path, recipes: &[Recipe]) -> Result<(), String> {
    let path = recipes_path(data);
    if let Some(dir) = path.parent() {
        kage_rpc::paths::create_dir_0700(dir).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_vec_pretty(recipes).map_err(|e| e.to_string())?;
    kage_rpc::paths::write_atomic_0600(&path, &text).map_err(|e| e.to_string())
}

struct Panel {
    data: Vec<u8>,
    /// Cached `std::str::from_utf8(&data).is_err()` so `render` never scans the buffer.
    binary: bool,
    editor: Entity<EditorState>,
    hex: bool,
    /// The recipe steps from the first panel to this one (Re-encode runs them backwards).
    recipe: Vec<Value>,
    /// Arguments of the next step (`[key, iv]` or `key,iv`).
    args: Entity<InputState>,
    args_open: bool,
    /// Why the hex text did not parse, or a note when invalid hex was reverted.
    status: Option<String>,
    /// Error from the last action run on this panel, shown beside its controls.
    error: Option<String>,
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
    _subscriptions: Vec<Subscription>,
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

/// What Decoder is currently waiting on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveStep {
    LoadingExchange,
    Operation,
    SmartDecode,
    Script,
    Reencode,
    Recipe,
}

impl ActiveStep {
    fn label(self) -> &'static str {
        match self {
            Self::LoadingExchange => "Loading exchange…",
            Self::Operation => "Running operation…",
            Self::SmartDecode => "Decoding…",
            Self::Script => "Running script…",
            Self::Reencode => "Re-encoding…",
            Self::Recipe => "Running recipe…",
        }
    }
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
    /// Panel whose `task` is running (`None` when loading an exchange handoff).
    active_panel: Option<usize>,
    /// Which operation the running `task` belongs to.
    active_step: Option<ActiveStep>,
    /// Global errors (loading `codec.ops` or an exchange handoff).
    error: Option<String>,
    /// Error shown directly under the recipes bar.
    recipe_status: Option<String>,
    /// Recipe awaiting inline delete confirmation.
    confirm_delete_recipe: Option<String>,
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
    /// Saved recipes, the name "Save recipe" uses, and the one loaded last.
    recipes: Vec<Recipe>,
    recipe_name: Entity<InputState>,
    recipe: Option<String>,
    _recipe_name_sub: Subscription,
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
        let recipe_name = cx.new(|cx| InputState::new(window, cx).placeholder("Recipe name"));
        let _recipe_name_sub = cx.subscribe(
            &recipe_name,
            |view: &mut Self, _, e: &InputEvent, cx| match e {
                InputEvent::PressEnter { .. } => view.save_recipe(cx),
                InputEvent::Change => {
                    if view.recipe_status.take().is_some() {
                        cx.notify();
                    }
                }
                _ => {}
            },
        );
        let mut view = Self {
            panels: Vec::new(),
            task: None,
            active_panel: None,
            active_step: None,
            error: None,
            recipe_status: None,
            confirm_delete_recipe: None,
            last_script: String::new(),
            examples: Vec::new(),
            examples_task: None,
            examples_error: None,
            ops: Vec::new(),
            op_params: Vec::new(),
            ops_task: None,
            recipes: Vec::new(),
            recipe_name,
            recipe: None,
            _recipe_name_sub,
        };
        view.push(Vec::new(), None, Vec::new(), window, cx);
        view
    }

    /// Loads the recipe helpers once the daemon answers.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(data) = cx.global::<shared::Shared>().files() {
            self.reread_recipes(&data);
        }
        if self.ops.is_empty() {
            // A load from before a reconnect only fails.
            self.ops_task = None;
            self.load_ops(window, cx);
        }
    }

    /// Reads the saved recipes again: another Decoder window may have changed them, and an
    /// unreadable file may be repaired. Returns whether they could be read.
    fn reread_recipes(&mut self, data: &std::path::Path) -> bool {
        match read_recipes(data) {
            Ok(recipes) => {
                self.recipes = recipes;
                true
            }
            Err(e) => {
                self.recipes.clear();
                self.recipe_status = Some(format!(
                    "{e}. Fix or remove recipes.json before changing recipes."
                ));
                false
            }
        }
    }

    fn load_ops(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.ops_task.is_some() {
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
                        view.error = None;
                    }
                    Err(e) => view.error = Some(format!("Could not load operations: {e}")),
                }
                cx.notify();
            },
        ));
    }

    fn load_examples(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.examples_task.is_some() {
            return;
        }
        self.examples_error = None;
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
                        view.examples = r.items.into_iter().map(|e| (e.name, e.source)).collect();
                        view.examples_error = None;
                    }
                    Err(e) => view.examples_error = Some(format!("Could not load examples: {e}")),
                }
                cx.notify();
            },
        ));
    }

    fn cancel_task(&mut self, cx: &mut Context<Self>) {
        self.task = None;
        self.active_panel = None;
        self.active_step = None;
        cx.notify();
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.task = None;
        self.active_panel = None;
        self.active_step = None;
        self.error = None;
        self.recipe_status = None;
        self.confirm_delete_recipe = None;
        self.examples_error = None;
        self.ops_task = None;
        self.examples_task = None;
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
                match parse_hexdump(&text) {
                    Ok(bytes) if bytes == panel.data => {
                        if panel.status.take().is_some() {
                            cx.notify();
                        }
                        return;
                    }
                    Ok(bytes) => {
                        panel.binary = std::str::from_utf8(&bytes).is_err();
                        panel.data = bytes;
                        panel.status = None;
                        panel.error = None;
                    }
                    Err(line) => {
                        panel.status = Some(format!("Invalid hex at line {line}"));
                        cx.notify();
                        return;
                    }
                }
            } else {
                let bytes = text.as_bytes().to_vec();
                panel.binary = std::str::from_utf8(&bytes).is_err();
                panel.data = bytes;
                panel.status = None;
                panel.error = None;
            }
            view.panels.truncate(ix + 1);
            // A pending step worked on data that just changed.
            if view.active_panel.is_some_and(|p| p >= ix) {
                view.task = None;
                view.active_panel = None;
                view.active_step = None;
            }
            cx.notify();
        });
        let args =
            cx.new(|cx| InputState::new(window, cx).placeholder("Args: key, iv or [\"k\", 16]"));
        let binary = std::str::from_utf8(&data).is_err();
        self.panels.push(Panel {
            data,
            binary,
            editor,
            hex: false,
            recipe,
            args,
            args_open: false,
            status: None,
            error: None,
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
        self.active_panel = None;
        self.active_step = None;
        self.error = None;
        self.confirm_delete_recipe = None;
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
                self.active_step = Some(ActiveStep::LoadingExchange);
                let err_id = id.clone();
                self.task = Some(shared::spawn(
                    window,
                    cx,
                    move |api| shared::read_raw_message(api, id, "req", RAW_MAX),
                    move |view: &mut Self, result: Result<Vec<u8>, String>, window, cx| {
                        view.task = None;
                        view.active_panel = None;
                        view.active_step = None;
                        match result {
                            Ok(bytes) => {
                                let binary = std::str::from_utf8(&bytes).is_err();
                                let oversized = bytes.len() > MAX_INPUT_BYTES;
                                let len = bytes.len();
                                view.panels.clear();
                                view.push(bytes, None, Vec::new(), window, cx);
                                if binary {
                                    view.set_hex(0, true, window, cx);
                                }
                                if oversized && let Some(p) = view.panels.get_mut(0) {
                                    p.error = Some(format!(
                                        "Loaded {len} bytes; Decoder operations accept at most 1 MiB. Trim the input before running an operation."
                                    ));
                                }
                            }
                            Err(e) => {
                                view.error = Some(format!(
                                    "Could not load exchange {err_id}: {e}. Send it again or paste data directly."
                                ));
                            }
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
        let reverted = !hex && panel.hex && panel.status.is_some();
        panel.hex = hex;
        panel.status = reverted.then(|| "Reverted invalid hex to the last valid bytes.".to_owned());
        let text = if hex {
            hexdump(&panel.data)
        } else {
            String::from_utf8_lossy(&panel.data).into_owned()
        };
        panel
            .editor
            .update(cx, |e, cx| e.set_value(text, window, cx));
        cx.notify();
    }

    /// Runs one step on panel `ix`; the result replaces every later panel only once it succeeds.
    fn run(&mut self, ix: usize, step: Step, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = self.panels.get(ix) else {
            return;
        };
        if panel.data.len() > MAX_INPUT_BYTES {
            let len = panel.data.len();
            if let Some(panel) = self.panels.get_mut(ix) {
                panel.error = Some(format!(
                    "Panel is {len} bytes; Decoder operations accept at most 1 MiB (1,048,576 bytes). Trim the input first."
                ));
            }
            cx.notify();
            return;
        }
        let raw_args = panel.args.read(cx).value().to_string();
        let data_empty = panel.data.is_empty();
        let base = panel.recipe.clone();
        let data = base64::engine::general_purpose::STANDARD.encode(&panel.data);
        let mut clear_form = false;
        let (f, args, label, chain, step_text) = match step {
            Step::Recipe(name) => {
                let needs = self
                    .ops
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map_or(0, |(_, d)| *d);
                let args = match step_args(&raw_args) {
                    Ok(a) => a,
                    Err(e) => {
                        if let Some(panel) = self.panels.get_mut(ix) {
                            panel.error = Some(e);
                        }
                        cx.notify();
                        return;
                    }
                };
                if args.len() < needs {
                    if let Some(panel) = self.panels.get_mut(ix) {
                        panel.args_open = true;
                        panel.error = Some(format!(
                            "{} takes {needs} argument(s) before the data (a key, pattern or IV): fill Args, then pick it again.",
                            recipe_label(&name)
                        ));
                    }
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
                    Some(recipe_label(&name)),
                    Some(chain),
                    ActiveStep::Operation,
                )
            }
            Step::Smart => {
                if data_empty {
                    if let Some(panel) = self.panels.get_mut(ix) {
                        panel.error = Some("Enter or paste data to decode first.".to_owned());
                    }
                    cx.notify();
                    return;
                }
                (
                    "codec.decode",
                    json!({"data": data, "b64": true}),
                    None,
                    None,
                    ActiveStep::SmartDecode,
                )
            }
            Step::Script(src) => {
                if src.trim().is_empty() {
                    if let Some(panel) = self.panels.get_mut(ix) {
                        panel.error =
                            Some("Write a Rhai expression or pick an example first.".to_owned());
                    }
                    cx.notify();
                    return;
                }
                (
                    "codec.script",
                    json!({"script": src, "data": data, "b64": true}),
                    Some("Rhai script".to_owned()),
                    // A script has no inverse: Re-encode stops here.
                    Some(Vec::new()),
                    ActiveStep::Script,
                )
            }
            Step::Unbake(recipe) => (
                "codec.unbake",
                json!({"data": data, "b64": true, "recipe": recipe}),
                Some("Re-encoded".to_owned()),
                Some(Vec::new()),
                ActiveStep::Reencode,
            ),
            Step::WithArgs(name, args) => {
                clear_form = true;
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
                    Some(recipe_label(&name)),
                    Some(chain),
                    ActiveStep::Operation,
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
                    ActiveStep::Recipe,
                )
            }
        };
        if let Some(panel) = self.panels.get_mut(ix) {
            panel.error = None;
        }
        self.active_panel = Some(ix);
        self.active_step = Some(step_text);
        self.task = Some(shared::request_abortable(
            window,
            cx,
            false,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                view.active_panel = None;
                view.active_step = None;
                let out = result.and_then(|v| {
                    let bytes = result_bytes(&v["data"])?;
                    let smart: Vec<Value> = v["recipe"].as_array().cloned().unwrap_or_default();
                    let label = label.unwrap_or_else(|| smart_decode_label(&smart));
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
                        if clear_form && let Some(p) = view.panels.get_mut(ix) {
                            p.op_form = None;
                        }
                        view.panels.truncate(ix + 1);
                        view.push(bytes, Some(label), chain, window, cx);
                        if binary {
                            let last = view.panels.len() - 1;
                            view.set_hex(last, true, window, cx);
                        }
                    }
                    Err(e) => {
                        if let Some(p) = view.panels.get_mut(ix) {
                            p.error = Some(e);
                        } else {
                            view.error = Some(e);
                        }
                    }
                }
            },
        ));
        cx.notify();
    }

    fn panel(&self, ix: usize, cx: &Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let panel = &self.panels[ix];
        let hex = panel.hex;
        let binary = panel.binary;
        let busy = self.task.is_some();
        let this_busy = busy && self.active_panel == Some(ix);
        let active_step = this_busy.then_some(self.active_step).flatten();
        let copy_as_hex = binary || hex;
        let oversized = panel.data.len() > MAX_INPUT_BYTES;
        let has_recipe = !panel.recipe.is_empty();
        let stage_header = match &panel.origin {
            Some(origin) => format!("Stage {} · {origin}", ix + 1),
            None => format!("Stage {}", ix + 1),
        };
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
                    .flex_wrap()
                    .child(
                        widgets::button(("decoder-args", ix), "Args", cx)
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
                            .disabled(busy || !has_recipe)
                            .loading(active_step == Some(ActiveStep::Reencode))
                            .tooltip(if has_recipe {
                                "Run the steps that made this panel backwards"
                            } else {
                                "Run a reversible operation first to re-encode"
                            })
                            .on_click(cx.listener(move |view, _, window, cx| {
                                if let Some(recipe) = view.panels.get(ix).map(|p| p.recipe.clone())
                                {
                                    view.run(ix, Step::Unbake(recipe), window, cx);
                                }
                            })),
                    )
                    .when(has_recipe, |el| {
                        el.child(
                            widgets::button(("decoder-copy-recipe", ix), "Copy recipe", cx)
                                .ghost()
                                .small()
                                .tooltip("Copy steps as a Rhai bake() snippet")
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    if let Some(panel) = view.panels.get(ix) {
                                        let snippet = rhai_recipe_snippet(&panel.recipe);
                                        cx.write_to_clipboard(ClipboardItem::new_string(snippet));
                                    }
                                })),
                        )
                    }),
            )
            .when(panel.args_open, |el| {
                el.child(widgets::input(&panel.args, "Step arguments", cx))
            })
            .when_some(panel.op_form.as_ref(), |el, form| {
                el.child(self.op_form_view(ix, form, cx))
            })
            .child(
                widgets::button(("script", ix), "Rhai script", cx)
                    .selected(panel.script.is_some())
                    .disabled(busy)
                    .tooltip("Transform this panel with a Rhai script")
                    .on_click(
                        cx.listener(move |view, _, window, cx| view.toggle_script(ix, window, cx)),
                    ),
            )
            .child(
                widgets::button(("smart", ix), "Smart decode", cx)
                    .disabled(busy)
                    .loading(active_step == Some(ActiveStep::SmartDecode))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.run(ix, Step::Smart, window, cx)
                    })),
            )
            .when_some(active_step, |el, step| {
                el.child(
                    h_flex()
                        .gap_1()
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .typeset(CAPTION)
                                .text_color(t.muted_foreground)
                                .child(step.label()),
                        )
                        .child(
                            widgets::button(("decoder-cancel", ix), "Cancel", cx)
                                .ghost()
                                .small()
                                .on_click(cx.listener(|view, _, _, cx| view.cancel_task(cx))),
                        ),
                )
            })
            .child(
                h_flex()
                    .gap_1()
                    .flex_wrap()
                    .children(
                        [(Tool::Repeater, "Repeater"), (Tool::Comparer, "Comparer")].map(
                            |(tool, name)| {
                                let non_utf8 = tool == Tool::Repeater && binary;
                                let tooltip = if non_utf8 {
                                    "Binary bytes are not valid UTF-8 for Repeater — encode first or send to Comparer".to_owned()
                                } else {
                                    format!("Send to {name}")
                                };
                                widgets::button((name, ix), name, cx)
                                    .ghost()
                                    .small()
                                    .disabled(panel.data.is_empty() || non_utf8)
                                    .tooltip(tooltip)
                                    .on_click(cx.listener(move |view, _, _, cx| {
                                        if let Some(panel) = view.panels.get(ix) {
                                            let handoff = if tool == Tool::Comparer {
                                                Handoff::Bytes(panel.data.clone())
                                            } else if let Ok(text) =
                                                std::str::from_utf8(&panel.data)
                                            {
                                                Handoff::Text(text.to_owned())
                                            } else {
                                                return;
                                            };
                                            cx.emit(ToolEvent::SendTo(tool, handoff));
                                        }
                                    }))
                            },
                        ),
                    )
                    .child(
                        widgets::button(
                            ("decoder-copy", ix),
                            if copy_as_hex { "Copy hex" } else { "Copy" },
                            cx,
                        )
                        .ghost()
                        .small()
                        .disabled(panel.data.is_empty())
                        .tooltip(if copy_as_hex {
                            "Copy space-separated hex bytes"
                        } else {
                            "Copy text"
                        })
                        .on_click(cx.listener(move |view, _, _, cx| {
                            if let Some(panel) = view.panels.get(ix) {
                                let text = copy_payload(&panel.data, copy_as_hex);
                                cx.write_to_clipboard(ClipboardItem::new_string(text));
                            }
                        })),
                    ),
            )
            .child(
                div()
                    .typeset(CAPTION)
                    .text_color(if oversized {
                        t.warning
                    } else {
                        t.muted_foreground
                    })
                    .child(if oversized {
                        format!("{} bytes · over 1 MiB limit", panel.data.len())
                    } else {
                        format!("{} bytes", panel.data.len())
                    }),
            )
            .when_some(panel.status.clone(), |el, status| {
                el.child(div().typeset(CAPTION).text_color(t.danger).child(status))
            });
        v_flex()
            .id(("decoder-panel", ix))
            .flex_none()
            .gap_1()
            .child(
                h_flex()
                    .px_1()
                    .gap_2()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(t.muted_foreground)
                            .child(stage_header),
                    )
                    .when(ix > 0, |el| {
                        el.child(
                            widgets::button(("decoder-remove", ix), "Remove", cx)
                                .ghost()
                                .small()
                                .tooltip("Remove this stage and any later stages")
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.panels.truncate(ix);
                                    if view.active_panel.is_some_and(|p| p >= ix) {
                                        view.task = None;
                                        view.active_panel = None;
                                        view.active_step = None;
                                    }
                                    cx.notify();
                                })),
                        )
                    }),
            )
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
                                    .aria_label(format!("Decoder panel {}", ix + 1))
                                    .h(relative(1.)),
                            ),
                    )
                    .child(actions),
            )
            .when_some(panel.script.as_ref(), |el, (script, _)| {
                el.child(self.script_box(ix, script, cx))
            })
            .when_some(panel.error.clone(), |el, e| {
                el.child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                        .child(
                            widgets::button(("decoder-panel-dismiss", ix), "Dismiss", cx)
                                .ghost()
                                .small()
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    if let Some(p) = view.panels.get_mut(ix) {
                                        p.error = None;
                                    }
                                    cx.notify();
                                })),
                        ),
                )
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
            if self.examples.is_empty() {
                self.load_examples(window, cx);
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
        let running = self.task.is_some()
            && self.active_panel == Some(ix)
            && self.active_step == Some(ActiveStep::Script);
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
                            .disabled(self.task.is_some())
                            .loading(running)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                let Some(source) = view
                                    .panels
                                    .get(ix)
                                    .and_then(|p| p.script.as_ref())
                                    .map(|(editor, _)| editor.read(cx).value().to_string())
                                else {
                                    return;
                                };
                                if !source.trim().is_empty() {
                                    view.last_script = source.clone();
                                }
                                view.run(ix, Step::Script(source), window, cx);
                            })),
                    )
                    .child(widgets::help(
                        ("decoder-script-help", ix),
                        &DECODER_SCRIPT_HELP,
                    ))
                    .when_some(self.examples_error.clone(), |el, e| {
                        el.child(
                            h_flex()
                                .gap_1()
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .typeset(CAPTION)
                                        .text_color(t.danger)
                                        .child(e),
                                )
                                .child(
                                    widgets::button(("script-examples-retry", ix), "Retry", cx)
                                        .ghost()
                                        .small()
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.load_examples(window, cx)
                                        })),
                                ),
                        )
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
            // Args typed by hand go as they are.
            Some((params, required)) if required > 0 && !typed => {
                let mut first_input: Option<Entity<InputState>> = None;
                let mut subscriptions = Vec::new();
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
                        if kind != "bool" {
                            if first_input.is_none() {
                                first_input = Some(input.clone());
                            }
                            subscriptions.push(cx.subscribe_in(
                                &input,
                                window,
                                move |view: &mut Self, _, e: &InputEvent, window, cx| {
                                    if matches!(e, InputEvent::PressEnter { .. }) {
                                        view.run_op_form(ix, window, cx);
                                    }
                                },
                            ));
                        }
                        (pname, kind, input, false)
                    })
                    .collect();
                if let Some(p) = self.panels.get_mut(ix) {
                    p.error = None;
                    p.op_form = Some(OpForm {
                        op: name,
                        required,
                        fields,
                        _subscriptions: subscriptions,
                    });
                }
                if let Some(input) = first_input {
                    input.update(cx, |i, cx| i.focus(window, cx));
                }
                cx.notify();
            }
            _ => self.run(ix, Step::Recipe(name), window, cx),
        }
    }

    /// Runs the operation of panel `ix`'s argument fields; keeps the form open on error.
    fn run_op_form(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if self.task.is_some() {
            return;
        }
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
            Ok(args) => self.run(ix, Step::WithArgs(op, args), window, cx),
            Err(e) => {
                if let Some(p) = self.panels.get_mut(ix) {
                    p.error = Some(e);
                }
                cx.notify();
            }
        }
    }

    fn op_form_view(&self, ix: usize, form: &OpForm, cx: &Context<Self>) -> Div {
        let running = self.task.is_some()
            && self.active_panel == Some(ix)
            && self.active_step == Some(ActiveStep::Operation);
        v_flex()
            .gap_1()
            .child(widgets::label(format!("{}:", recipe_label(&form.op)), cx))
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
                            let caption = if f < form.required {
                                format!("{name} ({kind})")
                            } else {
                                format!("{name} (optional · {kind})")
                            };
                            v_flex()
                                .gap_1()
                                .child(
                                    div()
                                        .typeset(CAPTION)
                                        .text_color(cx.theme().muted_foreground)
                                        .child(caption),
                                )
                                .child(widgets::input(input, "Step parameter", cx))
                                .into_any_element()
                        }
                    }),
            )
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        widgets::button(("decoder-op-run", ix), "Run", cx)
                            .primary()
                            .small()
                            .disabled(self.task.is_some())
                            .loading(running)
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
                                    p.error = None;
                                }
                                cx.notify();
                            })),
                    ),
            )
    }

    /// Saves the steps that made the last panel under the typed recipe name.
    fn save_recipe(&mut self, cx: &mut Context<Self>) {
        let name = self.recipe_name.read(cx).value().trim().to_owned();
        let Some(data) = cx.global::<shared::Shared>().files() else {
            self.recipe_status = Some("Open a project before saving recipes.".into());
            cx.notify();
            return;
        };
        if name.is_empty() {
            self.recipe_status = Some("Enter a recipe name first.".into());
            cx.notify();
            return;
        }
        let steps: Vec<RecipeStep> = self
            .panels
            .last()
            .map(|p| p.recipe.iter().filter_map(RecipeStep::of).collect())
            .unwrap_or_default();
        if steps.is_empty() {
            self.recipe_status = Some("Run at least one operation before saving a recipe.".into());
            cx.notify();
            return;
        }
        if !self.reread_recipes(&data) {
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
                self.recipe_status = None;
                self.confirm_delete_recipe = None;
            }
            Err(e) => self.recipe_status = Some(format!("Save recipe failed: {e}")),
        }
        cx.notify();
    }

    fn load_recipe(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(r) = self.recipes.iter().find(|r| r.name == name).cloned() else {
            return;
        };
        self.confirm_delete_recipe = None;
        self.recipe_status = None;
        // Also when its steps fail on this input: the menu offers to delete the picked one.
        self.recipe = Some(r.name.clone());
        let steps: Vec<Value> = r.steps.iter().map(RecipeStep::bake).collect();
        self.run(0, Step::Bake(r.name, steps), window, cx);
    }

    fn delete_recipe(&mut self, cx: &mut Context<Self>) {
        let (Some(name), Some(data)) = (
            self.confirm_delete_recipe.take(),
            cx.global::<shared::Shared>().files(),
        ) else {
            return;
        };
        if !self.reread_recipes(&data) {
            cx.notify();
            return;
        }
        let recipes: Vec<Recipe> = self
            .recipes
            .iter()
            .filter(|r| r.name != name)
            .cloned()
            .collect();
        match write_recipes(&data, &recipes) {
            Ok(()) => {
                self.recipes = recipes;
                if self.recipe.as_deref() == Some(name.as_str()) {
                    self.recipe = None;
                }
                self.recipe_status = None;
            }
            Err(e) => self.recipe_status = Some(format!("Delete recipe failed: {e}")),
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
                    .tooltip("Load or delete a saved recipe")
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
                            let (view, target) = (view.clone(), name.clone());
                            menu = menu.separator().item(
                                PopupMenuItem::new(format!("Delete \"{name}\"…"))
                                    .danger()
                                    .on_click(move |_, _, cx| {
                                        let _ = view.update(cx, |v, cx| {
                                            v.confirm_delete_recipe = Some(target.clone());
                                            cx.notify();
                                        });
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
                widgets::button("decoder-recipe-save", "Save recipe", cx)
                    .ghost()
                    .tooltip("Save the steps that produced the last stage")
                    .on_click(cx.listener(|view, _, _, cx| view.save_recipe(cx))),
            )
    }

    /// The recipe helpers of `codec.ops`, grouped (Decode, Encode, Hash, Crypto, …).
    fn ops_menu(&self, ix: usize, cx: &Context<Self>) -> impl IntoElement {
        use gpui::component::menu::{DropdownMenu, PopupMenuItem};
        let view = cx.weak_entity();
        let mut groups: Vec<Vec<String>> = vec![Vec::new(); RECIPE_GROUPS.len()];
        for (name, _) in &self.ops {
            groups[recipe_group(name)].push(name.clone());
        }
        let groups = std::rc::Rc::new(groups);
        widgets::button(("decoder-ops", ix), "Operation…", cx)
            .disabled(self.task.is_some() || self.ops.is_empty())
            .tooltip(if self.ops.is_empty() {
                "Waiting for kaged to list operations"
            } else {
                "Decode, encode, hash, encrypt, or compress this stage"
            })
            .dropdown_menu(move |mut menu, window, cx| {
                for (g, names) in groups.iter().enumerate() {
                    if names.is_empty() {
                        continue;
                    }
                    let (view, names) = (view.clone(), names.clone());
                    menu = menu.submenu(RECIPE_GROUPS[g], window, cx, move |mut sub, _, _| {
                        if names.len() > 16 {
                            sub = sub.scrollable(true).max_h(px(360.));
                        }
                        for name in &names {
                            let (view, name) = (view.clone(), name.clone());
                            sub = sub.item(PopupMenuItem::new(recipe_label(&name)).on_click(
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
        let loading_handoff = self
            .active_panel
            .is_none()
            .then_some(self.active_step)
            .flatten()
            .filter(|_| self.task.is_some());
        let can_retry_ops = self.ops.is_empty() && self.ops_task.is_none();
        widgets::island(cx)
            .child(self.recipes_bar(cx))
            .when_some(self.confirm_delete_recipe.clone(), |el, name| {
                el.child(
                    h_flex()
                        .flex_none()
                        .mx_3()
                        .mt_1()
                        .px_3()
                        .py_2()
                        .gap_2()
                        .items_center()
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.danger.alpha(0.5))
                        .child(div().flex_1().min_w_0().child(format!(
                            "Delete saved recipe \"{name}\"? This cannot be undone."
                        )))
                        .child(
                            widgets::button("decoder-recipe-del-cancel", "Cancel", cx)
                                .ghost()
                                .small()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.confirm_delete_recipe = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            widgets::button("decoder-recipe-del-confirm", "Delete", cx)
                                .danger()
                                .small()
                                .on_click(cx.listener(|view, _, _, cx| view.delete_recipe(cx))),
                        ),
                )
            })
            .when_some(self.recipe_status.clone(), |el, e| {
                el.child(
                    h_flex()
                        .flex_none()
                        .pr_2()
                        .gap_1()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                        .child(
                            widgets::button("decoder-recipe-dismiss", "Dismiss", cx)
                                .ghost()
                                .small()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.recipe_status = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when_some(loading_handoff, |el, step| {
                el.child(
                    h_flex()
                        .flex_none()
                        .px_3()
                        .pt_1()
                        .gap_2()
                        .items_center()
                        .child(widgets::label(step.label(), cx))
                        .child(
                            widgets::button("decoder-load-cancel", "Cancel", cx)
                                .ghost()
                                .small()
                                .on_click(cx.listener(|view, _, _, cx| view.cancel_task(cx))),
                        ),
                )
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(
                    h_flex()
                        .flex_none()
                        .pr_2()
                        .gap_1()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                        .when(can_retry_ops, |el| {
                            el.child(
                                widgets::button("decoder-ops-retry", "Retry", cx)
                                    .ghost()
                                    .small()
                                    .on_click(
                                        cx.listener(|view, _, window, cx| {
                                            view.load_ops(window, cx)
                                        }),
                                    ),
                            )
                        })
                        .child(
                            widgets::button("decoder-error-dismiss", "Dismiss", cx)
                                .ghost()
                                .small()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.error = None;
                                    cx.notify();
                                })),
                        ),
                )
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
    fn recipes_round_trip_on_disk() {
        let dir = std::env::temp_dir().join(format!("kage-recipes-{}", std::process::id()));
        let recipes = vec![Recipe {
            name: "jwt".into(),
            steps: vec![RecipeStep {
                op: "aes_cbc_decrypt".into(),
                args: vec![json!("k"), json!("iv")],
            }],
        }];
        write_recipes(&dir, &recipes).unwrap();
        assert_eq!(read_recipes(&dir).unwrap(), recipes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two Decoder windows share `recipes.json`, and a broken file may be repaired meanwhile.
    #[gpui_kit::test]
    async fn saving_a_recipe_keeps_those_saved_elsewhere(cx: &mut gpui_kit::TestAppContext) {
        let dir = crate::desktop::project::Fixture::new("decoder-recipes");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        cx.update(|cx| {
            shared::init_test(runtime.handle().clone(), Some(dir.0.clone()), cx);
        });
        let (window, view) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    cx.new(|cx| DecoderView::new(window, cx))
                })
            })
            .await
            .unwrap();
        let recipe = |name: &str| Recipe {
            name: name.into(),
            steps: vec![RecipeStep {
                op: "base64_encode".into(),
                args: Vec::new(),
            }],
        };
        let names = || -> Vec<String> {
            let recipes = read_recipes(&dir.0).unwrap();
            recipes.into_iter().map(|r| r.name).collect()
        };
        std::fs::create_dir(dir.0.join("_desktop")).unwrap();
        std::fs::write(recipes_path(&dir.0), b"{broken").unwrap();
        cx.update_window(window, |_, window, cx| {
            view.update(cx, |v, cx| {
                v.ready(window, cx);
                v.panels[0].recipe = vec![json!("base64_encode")];
                fill(&v.recipe_name, "mine", window, cx);
                v.save_recipe(cx);
                assert!(v.recipe_status.is_some(), "the broken file is not replaced");

                write_recipes(&dir.0, &[recipe("theirs")]).unwrap();
                v.save_recipe(cx);
                assert_eq!(v.recipe_status, None);
                assert_eq!(names(), ["theirs", "mine"]);

                write_recipes(&dir.0, &[recipe("mine"), recipe("later")]).unwrap();
                v.confirm_delete_recipe = Some("mine".into());
                v.delete_recipe(cx);
                assert_eq!(names(), ["later"]);
            });
        })
        .unwrap();
    }

    #[test]
    fn corrupt_recipes_file_reports_error_instead_of_empty() {
        let dir = std::env::temp_dir().join(format!("kage-recipes-bad-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("_desktop")).unwrap();
        std::fs::write(recipes_path(&dir), b"{not json").unwrap();
        assert!(
            read_recipes(&dir).is_err(),
            "corrupt recipes.json must surface an error instead of returning an empty list"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn helpers_format_labels_snippets_and_binary_copy() {
        assert_eq!(
            smart_decode_label(&[json!("base64_decode"), json!("url_decode")]),
            "Smart decode: Base64 decode → URL decode"
        );
        assert_eq!(smart_decode_label(&[]), "Smart decode: nothing to decode");
        assert_eq!(
            rhai_recipe_snippet(&[json!("base64_decode"), json!(["xor", "k"])]),
            r#"bake(input, ["base64_decode",["xor","k"]])"#
        );
        assert_eq!(copy_payload(b"\x00\xff", true), "00 ff");
        assert_eq!(copy_payload(b"hello", false), "hello");
    }
}
