//! Decoder: a stack of panels, each the previous one decoded, encoded or hashed.

use base64::Engine as _;
use gpui::{
    component::{
        ActiveTheme, Disableable, Selectable,
        button::ButtonVariants,
        h_flex,
        input::{Editor, EditorState, InputEvent},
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

const DECODE: &[&str] = &[
    "Base64",
    "Base64URL",
    "URL",
    "HTML",
    "Hex",
    "Base32",
    "Unicode escapes",
    "Gzip",
    "Zlib",
    "Brotli",
    "JWT",
    "ROT13",
];
const DECODE_FNS: [&str; 12] = [
    "base64_decode",
    "base64url_decode",
    "url_decode",
    "html_decode",
    "hex_decode",
    "base32_decode",
    "unicode_unescape",
    "gzip_decompress",
    "zlib_decompress",
    "brotli_decompress",
    "jwt_decode",
    "rot13",
];
const ENCODE: &[&str] = &[
    "Base64",
    "Base64URL",
    "URL",
    "URL (all characters)",
    "HTML",
    "Hex",
    "Base32",
    "Unicode escapes",
    "Gzip",
];
const ENCODE_FNS: [&str; 9] = [
    "base64_encode",
    "base64url_encode",
    "url_encode",
    "url_encode_all",
    "html_encode",
    "hex_encode",
    "base32_encode",
    "unicode_escape",
    "gzip_compress",
];
const HASH: &[&str] = &["MD5", "SHA-1", "SHA-256", "SHA-512"];
const HASH_FNS: [&str; 4] = ["md5_hex", "sha1_hex", "sha256_hex", "sha512_hex"];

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
    /// The step that produced this panel (`Base64 decoded`, …).
    origin: Option<String>,
    /// The open Rhai script box under the panel, and its change subscription.
    script: Option<(Entity<EditorState>, Subscription)>,
    _subscription: Subscription,
}

/// One step from a panel to the next.
enum Step {
    Smart,
    /// A recipe helper and the label of its result.
    Recipe(&'static str, String),
    Script(String),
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
        };
        view.push(Vec::new(), None, window, cx);
        view
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.task = None;
        self.error = None;
        self.examples_error = None;
        self.panels.clear();
        self.push(Vec::new(), None, window, cx);
    }

    fn push(
        &mut self,
        data: Vec<u8>,
        origin: Option<String>,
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
            if matches!(e, InputEvent::Change)
                && let Some(panel) = view.panels.get_mut(ix)
                && !panel.hex
            {
                panel.data = editor.read(cx).value().as_bytes().to_vec();
                view.panels.truncate(ix + 1);
                // A pending step worked on text that just changed.
                view.task = None;
                cx.notify();
            }
        });
        self.panels.push(Panel {
            data,
            editor,
            hex: false,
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
                self.push(text.into_bytes(), None, window, cx)
            }
            Handoff::Exchange { id, .. } => {
                self.push(Vec::new(), None, window, cx);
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
                                view.push(raw_text(&msg).into_bytes(), None, window, cx);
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
        let Some(panel) = self.panels.get(ix) else {
            return;
        };
        let data = base64::engine::general_purpose::STANDARD.encode(&panel.data);
        let (f, args, label) = match step {
            Step::Recipe(name, label) => (
                "codec.bake",
                json!({"data": data, "b64": true, "recipe": [name]}),
                Some(label),
            ),
            Step::Smart => ("codec.decode", json!({"data": data, "b64": true}), None),
            Step::Script(src) => (
                "codec.script",
                json!({"script": src, "data": data, "b64": true}),
                Some("Rhai script".to_owned()),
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
                    let label = label.unwrap_or_else(|| {
                        let recipe: Vec<String> = v["recipe"]
                            .as_array()
                            .map(|r| {
                                r.iter()
                                    .map(|s| {
                                        s.as_str().map_or_else(|| s.to_string(), str::to_owned)
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        if recipe.is_empty() {
                            "Smart decode: nothing to decode".to_owned()
                        } else {
                            format!("Smart decode: {}", recipe.join(" → "))
                        }
                    });
                    Ok((bytes, label, v["binary"].as_bool().unwrap_or(false)))
                });
                match out {
                    Ok(_) if view.panels.len() <= ix => (),
                    Ok((bytes, label, binary)) => {
                        view.panels.truncate(ix + 1);
                        view.push(bytes, Some(label), window, cx);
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
            .child(self.step_menu(
                ("decode", ix),
                "Decode as …",
                DECODE,
                &DECODE_FNS,
                "decoded",
                ix,
                cx,
            ))
            .child(self.step_menu(
                ("encode", ix),
                "Encode as …",
                ENCODE,
                &ENCODE_FNS,
                "encoded",
                ix,
                cx,
            ))
            .child(self.step_menu(("hash", ix), "Hash …", HASH, &HASH_FNS, "hash", ix, cx))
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
                widgets::button(("decoder-compare", ix), "Send to Comparer", cx)
                    .ghost()
                    .disabled(panel.data.is_empty())
                    .on_click(cx.listener(move |view, _, _, cx| {
                        if let Some(panel) = view.panels.get(ix) {
                            let text = String::from_utf8_lossy(&panel.data).into_owned();
                            cx.emit(ToolEvent::SendTo(Tool::Comparer, Handoff::Text(text)));
                        }
                    })),
            )
            .child(widgets::label(format!("{} bytes", panel.data.len()), cx));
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
                                    .readonly(hex || binary)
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

    #[allow(clippy::too_many_arguments)]
    fn step_menu(
        &self,
        id: (&'static str, usize),
        title: &'static str,
        labels: &'static [&'static str],
        fns: &'static [&'static str],
        verb: &'static str,
        ix: usize,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        use gpui::component::menu::{DropdownMenu, PopupMenuItem};
        let view = cx.weak_entity();
        widgets::button(id, title, cx)
            .disabled(self.task.is_some())
            .dropdown_menu(move |mut menu, _, _| {
                for (i, label) in labels.iter().enumerate() {
                    let view = view.clone();
                    let name = fns[i];
                    let step = if verb == "hash" {
                        format!("{label} hash")
                    } else {
                        format!("{label} {verb}")
                    };
                    menu = menu.item(PopupMenuItem::new(*label).on_click(move |_, window, cx| {
                        let step = step.clone();
                        let _ = view
                            .update(cx, |v, cx| v.run(ix, Step::Recipe(name, step), window, cx));
                    }));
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
    fn codec_results() {
        assert_eq!(result_bytes(&json!("hello")).unwrap(), b"hello");
        assert_eq!(result_bytes(&json!({"$b64": "AAE="})).unwrap(), [0, 1]);
        assert!(result_bytes(&json!({"$b64": "!"})).is_err());
    }
}
