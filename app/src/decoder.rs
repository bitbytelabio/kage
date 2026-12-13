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
    highlight,
    message::{Message, raw_text},
    preferences::Tool,
    shared::{self, Handoff, Items, ToolEvent},
    theme::{CAPTION, Typeset},
    widgets,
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
    _subscription: Subscription,
}

/// One step from a panel to the next.
enum Step {
    Smart,
    /// A recipe helper.
    Recipe(String),
    Script(String),
    /// The recipe that made the panel, backwards.
    Unbake(Vec<Value>),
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
    ops_task: Option<Task<()>>,
}

/// A `codec.ops` item.
#[derive(Deserialize)]
struct Op {
    name: String,
    data_arg: usize,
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
            ops_task: None,
        };
        view.push(Vec::new(), None, Vec::new(), window, cx);
        view
    }

    /// Loads the recipe helpers once the daemon answers.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
                    Ok(r) => view.ops = r.items.into_iter().map(|o| (o.name, o.data_arg)).collect(),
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
                    Ok(bytes) if bytes == panel.data => return,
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
            Handoff::Text(text) | Handoff::Request { text, .. } => {
                self.push(text.into_bytes(), None, Vec::new(), window, cx)
            }
            Handoff::Exchange { id, .. } => {
                self.push(Vec::new(), None, Vec::new(), window, cx);
                self.task = Some(shared::request(
                    window,
                    cx,
                    false,
                    "history.message",
                    json!({"id": id, "part": "req"}),
                    |view: &mut Self, result: Result<Message, String>, window, cx| {
                        view.task = None;
                        match result {
                            Ok(msg) => {
                                view.panels.clear();
                                view.push(
                                    raw_text(&msg).into_bytes(),
                                    None,
                                    Vec::new(),
                                    window,
                                    cx,
                                );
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
                                            let text =
                                                String::from_utf8_lossy(&panel.data).into_owned();
                                            cx.emit(ToolEvent::SendTo(tool, Handoff::Text(text)));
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
                        "script-example",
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
                    .child(
                        div()
                            .typeset(CAPTION)
                            .text_color(t.muted_foreground)
                            .child("input = this panel (text, or a blob when binary)"),
                    )
                    .when_some(self.examples_error.clone(), |el, e| {
                        el.child(div().typeset(CAPTION).text_color(t.danger).child(e))
                    }),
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
                                    let _ = view.update(cx, |v, cx| {
                                        v.run(ix, Step::Recipe(name), window, cx)
                                    });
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
