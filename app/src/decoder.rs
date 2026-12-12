//! Decoder: a stack of panels, each the previous one decoded, encoded or hashed.

use base64::Engine as _;
use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        h_flex,
        input::{Editor, EditorState, InputEvent},
        radio::Radio,
        v_flex,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::{
    message::{Message, raw_text},
    preferences::Tool,
    shared::{self, Handoff, ToolEvent},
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
    _subscription: Subscription,
}

pub(super) struct DecoderView {
    panels: Vec<Panel>,
    task: Option<Task<()>>,
    error: Option<String>,
}

impl EventEmitter<ToolEvent> for DecoderView {}

impl DecoderView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut view = Self {
            panels: Vec::new(),
            task: None,
            error: None,
        };
        view.push(Vec::new(), None, window, cx);
        view
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.task = None;
        self.error = None;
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
            _subscription: subscription,
        });
        cx.notify();
    }

    pub(super) fn add(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        self.task = None;
        self.error = None;
        self.panels.clear();
        match handoff {
            Handoff::Text(text) => self.push(text.into_bytes(), None, window, cx),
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

    /// Runs one recipe step (`None`: smart decode) on panel `ix`; the result replaces every
    /// later panel.
    fn run(
        &mut self,
        ix: usize,
        step: Option<(&'static str, String)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(panel) = self.panels.get(ix) else {
            return;
        };
        let data = base64::engine::general_purpose::STANDARD.encode(&panel.data);
        let (f, args, label) = match step {
            Some((name, label)) => (
                "codec.bake",
                json!({"data": data, "b64": true, "recipe": [name]}),
                Some(label),
            ),
            None => ("codec.decode", json!({"data": data, "b64": true}), None),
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
                widgets::button(("smart", ix), "Smart decode", cx)
                    .disabled(busy || panel.data.is_empty())
                    .on_click(
                        cx.listener(move |view, _, window, cx| view.run(ix, None, window, cx)),
                    ),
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
            .flex_none()
            .gap_1()
            .when_some(panel.origin.clone(), |el, origin| {
                el.child(div().px_1().text_color(t.muted_foreground).child(origin))
            })
            .child(
                h_flex()
                    .h(px(190.))
                    .items_start()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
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
                        let _ = view.update(cx, |v, cx| v.run(ix, Some((name, step)), window, cx));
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
