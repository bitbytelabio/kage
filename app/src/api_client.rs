//! Repeater's API client tabs: gRPC (`grpc.ls`, `grpc.describe`, `grpc.call`, offline from a
//! descriptor set too) and GraphQL (`graphql.query`, `graphql.introspect`, `graphql.recover`,
//! `graphql.fingerprint`), each with a schema browser.

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Sizable,
        button::Button,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        list::ListItem,
        resizable_panel,
        tree::{TreeItem, TreeState, tree},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    field, fill,
    find::{FindBar, FindClosed},
    highlight,
    message::FindInEditor,
    repeater, shared, transfer, widgets,
};

const WIRES: &[&str] = &["grpc", "grpc-web", "grpc-web-text", "connect"];
const TRANSPORTS: &[&str] = &["post-json", "get", "post-form", "batch"];
const GQL_TABS: [&str; 3] = ["Query", "Variables", "Headers"];
/// `grpc.call --encoding`: request message compression.
const ENCODINGS: &[&str] = &["identity", "gzip", "deflate", "zstd"];

/// A client tab's form changed (the Repeater saves its tabs).
pub(super) struct Edited;

/// Emits [`Edited`] whenever `state`'s text changes.
pub(super) fn watch<V, S>(state: &Entity<S>, cx: &mut Context<V>) -> Subscription
where
    V: EventEmitter<Edited>,
    S: EventEmitter<InputEvent>,
{
    cx.subscribe(state, |_, _, e: &InputEvent, cx| {
        if matches!(e, InputEvent::Change) {
            cx.emit(Edited);
        }
    })
}

/// The index of `name` in `options`, else 0.
fn index_of(options: &[&str], name: &str) -> usize {
    options.iter().position(|&o| o == name).unwrap_or(0)
}

/// The non-empty, trimmed lines of a headers editor (`Name: value` each).
pub(super) fn header_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn editor<V: 'static>(
    lang: &'static str,
    placeholder: &'static str,
    window: &mut Window,
    cx: &mut Context<V>,
) -> Entity<EditorState> {
    cx.new(|cx| {
        let mut editor = EditorState::new(window, cx)
            .line_number(lang != "text")
            .searchable(false)
            .soft_wrap(true)
            .placeholder(placeholder);
        highlight::install(&mut editor, lang, cx);
        editor
    })
}

fn set_text(editor: &Entity<EditorState>, text: String, window: &mut Window, cx: &mut App) {
    editor.update(cx, |e, cx| e.set_value(text, window, cx));
}

/// A read-only response editor (⌘F searches it).
fn response_editor<V: 'static>(window: &mut Window, cx: &mut Context<V>) -> Entity<EditorState> {
    cx.new(|cx| {
        let mut editor = EditorState::new(window, cx)
            .line_number(true)
            .soft_wrap(true);
        highlight::install(&mut editor, "json", cx);
        editor
    })
}

/// A response pane's text and highlighting (`json`, `proto` or `graphql`).
fn show_text(
    editor: &Entity<EditorState>,
    find: Option<&Entity<FindBar>>,
    lang: &'static str,
    text: String,
    window: &mut Window,
    cx: &mut App,
) {
    editor.update(cx, |e, cx| {
        e.set_highlighter(lang, cx);
        e.set_value(text, window, cx);
    });
    // `set_value` sends no edit event: an open find bar recomputes its matches.
    if let Some(find) = find {
        find.update(cx, |f, cx| f.target_replaced(window, cx));
    }
}

/// A schema tree row: a folder (service, root type) or a leaf (method, field).
fn tree_row(
    ix: usize,
    entry: &gpui::component::tree::TreeEntry,
    selected: bool,
    icon: Hsla,
) -> ListItem {
    let chevron = match (entry.is_folder(), entry.is_expanded()) {
        (false, _) => None,
        (true, true) => Some(IconName::ChevronDown),
        (true, false) => Some(IconName::ChevronRight),
    };
    ListItem::new(ix).selected(selected).child(
        h_flex()
            .gap_1()
            .pl(px(12. * entry.depth() as f32))
            .child(
                div()
                    .w(px(14.))
                    .flex_none()
                    .children(chevron.map(|c| Icon::new(c).xsmall().text_color(icon))),
            )
            .child(div().truncate().child(entry.item().label.clone())),
    )
}

/// The tree pane of a client: a heading and the schema, or a hint while it is empty.
fn tree_pane(state: &Entity<TreeState>, empty: bool, hint: &'static str, cx: &App) -> Div {
    let icon = cx.theme().muted_foreground;
    v_flex()
        .size_full()
        .child(h_flex().px_3().py_1().child(widgets::heading("Schema", cx)))
        .child(div().flex_1().min_h_0().child(if empty {
            div().px_3().text_color(icon).child(hint).into_any_element()
        } else {
            tree(state, move |ix, entry, selected, _, _| {
                tree_row(ix, entry, selected, icon)
            })
            .into_any_element()
        }))
}

/// The response side: heading, find bar and the read-only editor.
fn response_pane<V: 'static>(
    response: &Entity<EditorState>,
    find: Option<&Entity<FindBar>>,
    border: Hsla,
    cx: &mut Context<V>,
    open_find: fn(&mut V, &mut Window, &mut Context<V>),
) -> Div {
    v_flex()
        .size_full()
        .border_l_1()
        .border_color(border)
        .key_context("KageMessage")
        .on_action(cx.listener(move |v, _: &FindInEditor, window, cx| open_find(v, window, cx)))
        .child(
            h_flex()
                .px_3()
                .py_1()
                .child(widgets::heading("Response", cx)),
        )
        .children(find.cloned())
        .child(pane(response, true, "Response"))
}

/// Field signature `name(a: T, b: U): R` → the operation text it starts.
fn field_template(op: &str, sig: &str) -> String {
    let name = sig.split(['(', ':']).next().unwrap_or_default().trim();
    let args: Vec<&str> = sig
        .split_once('(')
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(args, _)| {
            args.split(',')
                .filter_map(|a| a.split(':').next().map(str::trim))
                .filter(|a| !a.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if args.is_empty() {
        format!("{op} {{\n  {name}\n}}\n")
    } else {
        let filled: Vec<String> = args.iter().map(|a| format!("{a}: ")).collect();
        format!("{op} {{\n  {name}({})\n}}\n", filled.join(", "))
    }
}

fn pane(state: &Entity<EditorState>, readonly: bool, label: &'static str) -> Div {
    div().flex_1().min_h_0().child(
        Editor::new(state)
            .bordered(false)
            .readonly(readonly)
            .aria_label(label)
            .h(relative(1.)),
    )
}

fn status_line(error: Option<&str>, summary: Option<&str>, cx: &App) -> Option<(String, Hsla)> {
    let t = cx.theme();
    error
        .map(|e| (e.to_owned(), t.danger))
        .or_else(|| summary.map(|s| (s.to_owned(), t.muted_foreground)))
}

/// A gRPC tab's form, as saved with the project.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct GrpcForm {
    pub endpoint: String,
    pub method: String,
    /// One of [`WIRES`].
    pub wire: String,
    pub raw: bool,
    pub http3: bool,
    pub headers: String,
    pub message: String,
    /// A FileDescriptorSet inside the project (copied there when picked outside it).
    pub descriptor_set: String,
    /// One of [`ENCODINGS`]; empty is identity.
    pub encoding: String,
}

pub(super) struct GrpcClient {
    endpoint: Entity<InputState>,
    method: Entity<InputState>,
    wire: usize,
    raw: bool,
    http3: bool,
    encoding: usize,
    descriptor_set: String,
    headers: Entity<EditorState>,
    message: Entity<EditorState>,
    response: Entity<EditorState>,
    find: Option<Entity<FindBar>>,
    /// Methods `grpc.ls` listed.
    methods: Vec<String>,
    tree: Entity<TreeState>,
    tree_open: bool,
    /// The method the tree last opened (its selection is observed on every change).
    tree_pick: Option<String>,
    task: Option<Task<()>>,
    stage_task: Option<Task<()>>,
    summary: Option<String>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<Edited> for GrpcClient {}

impl GrpcClient {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let message = editor("json", "{}", window, cx);
        set_text(&message, "{}".into(), window, cx);
        let endpoint = field("https://host:443", window, cx);
        let method = field("pkg.Service/Method", window, cx);
        let headers = editor("text", "Name: value (one per line)", window, cx);
        let tree = cx.new(|cx| TreeState::new(cx));
        let subscriptions = vec![
            watch(&endpoint, cx),
            watch(&method, cx),
            watch(&headers, cx),
            watch(&message, cx),
            cx.observe_in(&tree, window, |view, tree, window, cx| {
                let Some(id) = tree.read(cx).selected_item().map(|i| i.id.to_string()) else {
                    return;
                };
                let Some(method) = id.strip_prefix("m:") else {
                    return;
                };
                if view.tree_pick.as_deref() == Some(method) {
                    return;
                }
                view.tree_pick = Some(method.to_owned());
                let method = method.to_owned();
                view.method
                    .update(cx, |s, cx| s.set_value(method, window, cx));
                cx.emit(Edited);
                view.describe(window, cx);
            }),
        ];
        Self {
            endpoint,
            method,
            wire: 0,
            raw: false,
            http3: false,
            encoding: 0,
            descriptor_set: String::new(),
            headers,
            message,
            response: response_editor(window, cx),
            find: None,
            methods: Vec::new(),
            tree,
            tree_open: true,
            tree_pick: None,
            task: None,
            stage_task: None,
            summary: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    /// The form as saved with the project.
    pub(super) fn form(&self, cx: &App) -> GrpcForm {
        GrpcForm {
            endpoint: self.endpoint.read(cx).value().to_string(),
            method: self.method.read(cx).value().to_string(),
            wire: WIRES[self.wire].to_owned(),
            raw: self.raw,
            http3: self.http3,
            headers: self.headers.read(cx).value().to_string(),
            message: self.message.read(cx).value().to_string(),
            descriptor_set: self.descriptor_set.clone(),
            encoding: if self.encoding == 0 {
                String::new()
            } else {
                ENCODINGS[self.encoding].to_owned()
            },
        }
    }

    /// Fills the form from a saved one.
    pub(super) fn restore(&mut self, form: GrpcForm, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.endpoint, form.endpoint, window, cx);
        fill(&self.method, form.method, window, cx);
        self.wire = index_of(WIRES, &form.wire);
        self.raw = form.raw;
        self.http3 = form.http3;
        self.descriptor_set = form.descriptor_set;
        self.encoding = index_of(ENCODINGS, &form.encoding);
        set_text(&self.headers, form.headers, window, cx);
        set_text(&self.message, form.message, window, cx);
        cx.notify();
    }

    /// The arguments every call shares; with `offline` (a descriptor set picked) no endpoint.
    fn base_args(&self, offline: bool, cx: &App) -> Value {
        let mut args = json!({
            "wire": WIRES[self.wire],
            "headers": header_lines(&self.headers.read(cx).value()),
            "http3": self.http3,
        });
        if !self.descriptor_set.is_empty() {
            args["descriptor_set"] = json!(self.descriptor_set);
        }
        if !offline {
            args["endpoint"] = json!(self.endpoint.read(cx).value().trim());
        }
        args
    }

    fn call(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, Value, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if args.get("endpoint").is_some() && self.endpoint.read(cx).value().trim().is_empty() {
            self.error = Some("Enter the endpoint, e.g. https://host:443".into());
            cx.notify();
            return;
        }
        self.error = None;
        self.summary = Some("Sending…".into());
        self.task = Some(shared::request_abortable(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                view.summary = None;
                match result {
                    Ok(v) => done(view, v, window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Stops the call in flight.
    fn cancel(&mut self, cx: &mut Context<Self>) {
        if self.task.take().is_some() {
            self.summary = Some("Cancelled".into());
            cx.notify();
        }
    }

    fn show(
        &mut self,
        lang: &'static str,
        text: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        show_text(&self.response, self.find.as_ref(), lang, text, window, cx);
    }

    fn list(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let offline = !self.descriptor_set.is_empty();
        let args = self.base_args(offline, cx);
        self.call("grpc.ls", args, window, cx, |view, v, window, cx| {
            let services: Vec<(String, Vec<String>)> = v["services"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| {
                    let methods = s["methods"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|m| m.as_str().map(str::to_owned))
                        .collect();
                    (s["name"].as_str().unwrap_or_default().to_owned(), methods)
                })
                .collect();
            view.methods = services.iter().flat_map(|(_, m)| m.clone()).collect();
            let items: Vec<TreeItem> = services
                .iter()
                .map(|(name, methods)| {
                    TreeItem::new(format!("s:{name}"), name.clone())
                        .children(methods.iter().map(|m| {
                            let short = m.rsplit('/').next().unwrap_or(m).to_owned();
                            TreeItem::new(format!("m:{m}"), short)
                        }))
                        .expanded(true)
                })
                .collect();
            view.tree_pick = None;
            view.tree.update(cx, |t, cx| t.set_items(items, cx));
            view.summary = Some(format!(
                "{} services · {} methods{}",
                services.len(),
                view.methods.len(),
                if v["schema"] == "descriptor_set" {
                    " (schema file)"
                } else {
                    ""
                }
            ));
            view.show(
                "json",
                serde_json::to_string_pretty(&v).unwrap_or_default(),
                window,
                cx,
            );
        });
    }

    fn describe(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let method = self.method.read(cx).value().trim().to_owned();
        let symbol = method
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        if symbol.is_empty() {
            self.error = Some("Enter a method (pkg.Service/Method)".into());
            cx.notify();
            return;
        }
        let offline = !self.descriptor_set.is_empty();
        let mut args = self.base_args(offline, cx);
        args["symbol"] = json!(symbol);
        self.call(
            "grpc.describe",
            args,
            window,
            cx,
            |view, v, window, cx| match v["proto"].as_str() {
                Some(proto) => view.show("proto", proto.to_owned(), window, cx),
                None => view.show(
                    "json",
                    serde_json::to_string_pretty(&v).unwrap_or_default(),
                    window,
                    cx,
                ),
            },
        );
    }

    pub(super) fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.task.is_some() {
            return;
        }
        let method = self.method.read(cx).value().trim().to_owned();
        if method.is_empty() {
            self.error = Some("Enter a method (pkg.Service/Method)".into());
            cx.notify();
            return;
        }
        let text = self.message.read(cx).value().to_string();
        let message: Value = if text.trim().is_empty() {
            json!({})
        } else {
            match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(e) => {
                    self.error = Some(format!("Message is not valid JSON: {e}"));
                    cx.notify();
                    return;
                }
            }
        };
        let mut args = self.base_args(false, cx);
        args["method"] = json!(method);
        args["message"] = message;
        args["raw"] = json!(self.raw);
        args["timeout"] = json!(30);
        if self.encoding > 0 {
            args["encoding"] = json!(ENCODINGS[self.encoding]);
        }
        self.call("grpc.call", args, window, cx, |view, v, window, cx| {
            view.summary = Some(format!(
                "{} ({}) · {} ms · {} messages",
                v["grpc_status_name"].as_str().unwrap_or("?"),
                v["grpc_status"],
                v["duration_ms"],
                v["messages"].as_array().map_or(0, Vec::len)
            ));
            view.show(
                "json",
                serde_json::to_string_pretty(&v).unwrap_or_default(),
                window,
                cx,
            );
        });
    }

    /// Schema file…: a descriptor set, copied into the project when it is outside, then
    /// listed offline.
    fn pick_schema(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.stage_task = Some(shared::pick_path(
            window,
            cx,
            "Use",
            |view: &mut Self, path, window, cx| {
                view.stage_task = None;
                let Some(path) = path else {
                    return;
                };
                let shared = cx.global::<shared::Shared>();
                let Some(site) = shared.site.clone() else {
                    view.error = Some("Open a project first.".into());
                    return;
                };
                let job = shared.runtime.spawn(transfer::stage(site, path));
                view.stage_task = Some(cx.spawn_in(window, async move |this, cx| {
                    let _abort = shared::AbortOnDrop(job.abort_handle());
                    let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
                    let _ = this.update_in(cx, |view, window, cx| {
                        view.stage_task = None;
                        match result {
                            // The copy stays: the saved tab refers to it.
                            Ok(staged) => {
                                view.descriptor_set = staged.keep().display().to_string();
                                cx.emit(Edited);
                                view.list(window, cx);
                            }
                            Err(e) => view.error = Some(format!("Schema file: {e}")),
                        }
                        cx.notify();
                    });
                }));
            },
        ));
    }

    fn open_find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let find = match &self.find {
            Some(find) => find.clone(),
            None => {
                let find = cx.new(|cx| FindBar::new(self.response.clone(), false, window, cx));
                self._subscriptions.push(cx.subscribe_in(
                    &find,
                    window,
                    |view, _, _: &FindClosed, _, cx| {
                        if let Some(f) = view.find.take() {
                            f.update(cx, |f, cx| f.close(cx));
                        }
                        cx.notify();
                    },
                ));
                self.find = Some(find.clone());
                find
            }
        };
        find.update(cx, |f, cx| f.focus(window, cx));
        cx.notify();
    }
}

impl Render for GrpcClient {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.task.is_some();
        let width = window.viewport_size().width;
        let methods: Vec<SharedString> = if self.methods.is_empty() {
            vec!["Methods".into()]
        } else {
            self.methods.iter().map(|m| m.clone().into()).collect()
        };
        let current = self.method.read(cx).value();
        let picked = self
            .methods
            .iter()
            .position(|m| m.as_str() == current.as_str())
            .unwrap_or(0);
        let status = status_line(self.error.as_deref(), self.summary.as_deref(), cx);
        let border = cx.theme().border;
        let schema_name = std::path::Path::new(&self.descriptor_set)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        let request = v_flex()
            .size_full()
            .child(
                h_flex()
                    .px_3()
                    .py_1()
                    .child(widgets::heading("Headers", cx)),
            )
            .child(
                div()
                    .h(px(96.))
                    .child(pane(&self.headers, false, "Headers")),
            )
            .child(
                h_flex()
                    .px_3()
                    .py_1()
                    .border_t_1()
                    .border_color(border)
                    .child(widgets::heading("Message", cx)),
            )
            .child(pane(&self.message, false, "Message"));
        let response = response_pane(
            &self.response,
            self.find.as_ref(),
            border,
            cx,
            Self::open_find,
        );
        let mut split = h_resizable("grpc-split");
        if self.tree_open {
            split = split.child(resizable_panel().size(px(220.)).child(tree_pane(
                &self.tree,
                self.methods.is_empty(),
                "List services to browse them.",
                cx,
            )));
        }
        split = split
            .child(
                resizable_panel().size(width * 0.36).child(
                    div()
                        .size_full()
                        .border_l_1()
                        .border_color(border)
                        .child(request),
                ),
            )
            .child(resizable_panel().child(response));
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(
                        Button::new("grpc-tree")
                            .ghost()
                            .small()
                            .icon(IconName::PanelLeft)
                            .accessibility_label("Schema browser")
                            .tooltip("Schema browser")
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.tree_open = !v.tree_open;
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("grpc-send", "Send", cx)
                            .primary()
                            .tooltip(by_os!("Send  ⌘↩", "Send  Ctrl+Enter"))
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.send(window, cx))),
                    )
                    .child(
                        widgets::button("grpc-cancel", "Cancel", cx)
                            .ghost()
                            .disabled(!busy)
                            .on_click(cx.listener(|v, _, _, cx| v.cancel(cx))),
                    )
                    .child(widgets::label("Endpoint", cx))
                    .child(
                        div()
                            .w(px(220.))
                            .child(widgets::input(&self.endpoint, "Endpoint", cx)),
                    )
                    .child(widgets::label("Method", cx))
                    .child(
                        div()
                            .w(px(240.))
                            .child(widgets::input(&self.method, "Method", cx)),
                    )
                    .when(!self.methods.is_empty(), |el| {
                        el.child(widgets::choice_list(
                            "grpc-methods",
                            methods,
                            picked,
                            cx,
                            |v: &mut Self, i, window, cx| {
                                if let Some(m) = v.methods.get(i).cloned() {
                                    v.method.update(cx, |s, cx| s.set_value(m, window, cx));
                                    cx.emit(Edited);
                                }
                                cx.notify();
                            },
                        ))
                    })
                    .child(widgets::label("Wire", cx))
                    .child(widgets::choice(
                        "grpc-wire",
                        WIRES,
                        self.wire,
                        cx,
                        |v: &mut Self, i, _, cx| {
                            v.wire = i;
                            cx.emit(Edited);
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("Encoding", cx))
                    .child(widgets::choice(
                        "grpc-encoding",
                        ENCODINGS,
                        self.encoding,
                        cx,
                        |v: &mut Self, i, _, cx| {
                            v.encoding = i;
                            cx.emit(Edited);
                            cx.notify();
                        },
                    ))
                    .child(
                        Checkbox::new("grpc-raw")
                            .label("Schema-less (field numbers)")
                            .checked(self.raw)
                            .on_click(cx.listener(|v, on: &bool, _, cx| {
                                v.raw = *on;
                                cx.emit(Edited);
                                cx.notify();
                            })),
                    )
                    .child(
                        Checkbox::new("grpc-h3")
                            .label("HTTP/3")
                            .checked(self.http3)
                            .on_click(cx.listener(|v, on: &bool, _, cx| {
                                v.http3 = *on;
                                cx.emit(Edited);
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("grpc-schema", "Schema file…", cx)
                            .ghost()
                            .loading(self.stage_task.is_some())
                            .tooltip("A FileDescriptorSet (protoc --include_imports --descriptor_set_out): list and describe offline, encode without reflection")
                            .on_click(cx.listener(|v, _, window, cx| v.pick_schema(window, cx))),
                    )
                    .when_some(schema_name, |el, name| {
                        el.child(widgets::label(name, cx)).child(
                            Button::new("grpc-schema-clear")
                                .ghost()
                                .xsmall()
                                .icon(IconName::Close)
                                .tooltip("Stop using the schema file")
                                .accessibility_label("Stop using the schema file")
                                .on_click(cx.listener(|v, _, _, cx| {
                                    v.descriptor_set.clear();
                                    cx.emit(Edited);
                                    cx.notify();
                                })),
                        )
                    })
                    .child(
                        widgets::button("grpc-ls", "List services", cx)
                            .ghost()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.list(window, cx))),
                    )
                    .child(
                        widgets::button("grpc-describe", "Describe", cx)
                            .ghost()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.describe(window, cx))),
                    )
                    .child(div().flex_1())
                    .when_some(status, |el, (text, color)| {
                        el.child(div().min_w_0().truncate().text_color(color).child(text))
                    }),
            )
            .child(div().flex_1().min_h_0().child(split))
    }
}

pub(super) struct GraphqlClient {
    url: Entity<InputState>,
    transport: usize,
    operation: Entity<InputState>,
    /// Index into [`GQL_TABS`].
    tab: usize,
    query: Entity<EditorState>,
    variables: Entity<EditorState>,
    headers: Entity<EditorState>,
    response: Entity<EditorState>,
    find: Option<Entity<FindBar>>,
    /// The persona key requests are sent as, `""` for none.
    persona: String,
    /// The Persona dropdown's keys (`persona.ls`).
    personas: Vec<String>,
    personas_task: Option<Task<()>>,
    /// Introspection also imports every operation into history.
    import: bool,
    tree: Entity<TreeState>,
    tree_open: bool,
    tree_empty: bool,
    tree_pick: Option<String>,
    /// The Recover schema row is shown.
    recover_open: bool,
    wordlist: Entity<InputState>,
    words: Entity<InputState>,
    max_requests: Entity<InputState>,
    max_depth: Entity<InputState>,
    /// Hosted files (`file.ls`) offered as wordlists: name and path.
    hosted: Vec<(String, String)>,
    hosted_task: Option<Task<()>>,
    task: Option<Task<()>>,
    stage_task: Option<Task<()>>,
    summary: Option<String>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<Edited> for GraphqlClient {}

/// A GraphQL tab's form, as saved with the project.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct GraphqlForm {
    pub url: String,
    /// One of [`TRANSPORTS`].
    pub transport: String,
    pub operation: String,
    pub query: String,
    pub variables: String,
    pub headers: String,
    pub persona: String,
    /// Introspection imports the operations into history.
    pub import: bool,
}

/// `name(a: T, b: U): R` of a `graphql.recover` field.
fn recovered_sig(f: &Value) -> String {
    let name = f["name"].as_str().unwrap_or_default();
    let ty = f["typeref"].as_str().unwrap_or("Unknown");
    let args: Vec<String> = f["args"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            format!(
                "{}: {}",
                a["name"].as_str().unwrap_or_default(),
                a["typeref"].as_str().unwrap_or("Unknown")
            )
        })
        .collect();
    if args.is_empty() {
        format!("{name}: {ty}")
    } else {
        format!("{name}({}): {ty}", args.join(", "))
    }
}

/// The schema tree: Query, Mutation and Subscription with their field signatures.
fn gql_tree(roots: &[(&'static str, &'static str, Vec<String>)]) -> Vec<TreeItem> {
    roots
        .iter()
        .filter(|(_, _, fields)| !fields.is_empty())
        .map(|(op, label, fields)| {
            TreeItem::new(format!("r:{op}"), *label)
                .children(
                    fields
                        .iter()
                        .map(|sig| TreeItem::new(format!("f:{op}:{sig}"), sig.clone())),
                )
                .expanded(true)
        })
        .collect()
}

impl GraphqlClient {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let url = field("https://host/graphql", window, cx);
        let operation = field("Operation name", window, cx);
        let query = editor("graphql", "{ __typename }", window, cx);
        let variables = editor("json", "{\"id\": 1}", window, cx);
        let headers = editor("text", "Name: value (one per line)", window, cx);
        let tree = cx.new(|cx| TreeState::new(cx));
        let number = |value: &'static str, window: &mut Window, cx: &mut Context<Self>| {
            let f = field(value, window, cx);
            fill(&f, value, window, cx);
            f
        };
        let subscriptions = vec![
            watch(&url, cx),
            watch(&operation, cx),
            watch(&query, cx),
            watch(&variables, cx),
            watch(&headers, cx),
            cx.observe_in(&tree, window, |view, tree, window, cx| {
                let Some(id) = tree.read(cx).selected_item().map(|i| i.id.to_string()) else {
                    return;
                };
                let Some((op, sig)) = id.strip_prefix("f:").and_then(|r| r.split_once(':')) else {
                    return;
                };
                if view.tree_pick.as_deref() == Some(id.as_str()) {
                    return;
                }
                let text = field_template(op, sig);
                view.tree_pick = Some(id.clone());
                view.tab = 0;
                set_text(&view.query, text, window, cx);
                cx.emit(Edited);
                cx.notify();
            }),
        ];
        let mut client = Self {
            url,
            transport: 0,
            operation,
            tab: 0,
            query,
            variables,
            headers,
            response: response_editor(window, cx),
            find: None,
            persona: String::new(),
            personas: Vec::new(),
            personas_task: None,
            import: false,
            tree,
            tree_open: true,
            tree_empty: true,
            tree_pick: None,
            recover_open: false,
            wordlist: field("Wordlist path (inside the project)", window, cx),
            words: field("Words: user, users, admin, …", window, cx),
            max_requests: number("300", window, cx),
            max_depth: number("2", window, cx),
            hosted: Vec::new(),
            hosted_task: None,
            task: None,
            stage_task: None,
            summary: None,
            error: None,
            _subscriptions: subscriptions,
        };
        client.refresh_personas(window, cx);
        client
    }

    /// The form as saved with the project.
    pub(super) fn form(&self, cx: &App) -> GraphqlForm {
        GraphqlForm {
            url: self.url.read(cx).value().to_string(),
            transport: TRANSPORTS[self.transport].to_owned(),
            operation: self.operation.read(cx).value().to_string(),
            query: self.query.read(cx).value().to_string(),
            variables: self.variables.read(cx).value().to_string(),
            headers: self.headers.read(cx).value().to_string(),
            persona: self.persona.clone(),
            import: self.import,
        }
    }

    /// Fills the form from a saved one.
    pub(super) fn restore(
        &mut self,
        form: GraphqlForm,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        fill(&self.url, form.url, window, cx);
        self.transport = index_of(TRANSPORTS, &form.transport);
        fill(&self.operation, form.operation, window, cx);
        set_text(&self.query, form.query, window, cx);
        set_text(&self.variables, form.variables, window, cx);
        set_text(&self.headers, form.headers, window, cx);
        self.persona = form.persona;
        self.import = form.import;
        cx.notify();
    }

    fn refresh_personas(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.personas_task.is_none() {
            self.personas_task = Some(repeater::load_personas(
                window,
                cx,
                |v: &mut Self, names| {
                    v.personas_task = None;
                    if let Some(names) = names {
                        v.personas = names;
                    }
                },
            ));
        }
    }

    fn refresh_hosted(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hosted_task = Some(shared::request(
            window,
            cx,
            false,
            "file.ls",
            json!({}),
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.hosted_task = None;
                if let Ok(v) = result {
                    view.hosted = v["items"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|f| {
                            (
                                f["name"].as_str().unwrap_or_default().to_owned(),
                                f["path"].as_str().unwrap_or_default().to_owned(),
                            )
                        })
                        .collect();
                }
                cx.notify();
            },
        ));
    }

    fn call(
        &mut self,
        f: &'static str,
        mut args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, Value, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let url = self.url.read(cx).value().trim().to_owned();
        if url.is_empty() {
            self.error = Some("Enter the GraphQL endpoint URL".into());
            cx.notify();
            return;
        }
        args["url"] = json!(url);
        args["headers"] = json!(header_lines(&self.headers.read(cx).value()));
        if !self.persona.is_empty() {
            args["persona"] = json!(self.persona);
        }
        self.error = None;
        self.summary = Some("Sending…".into());
        self.task = Some(shared::request_abortable(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                view.summary = None;
                match result {
                    Ok(v) => done(view, v, window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Stops the call in flight.
    fn cancel(&mut self, cx: &mut Context<Self>) {
        if self.task.take().is_some() {
            self.summary = Some("Cancelled".into());
            cx.notify();
        }
    }

    fn show(&mut self, v: &Value, window: &mut Window, cx: &mut Context<Self>) {
        let text = serde_json::to_string_pretty(v).unwrap_or_default();
        show_text(&self.response, self.find.as_ref(), "json", text, window, cx);
    }

    fn show_sdl(&mut self, sdl: String, window: &mut Window, cx: &mut Context<Self>) {
        show_text(
            &self.response,
            self.find.as_ref(),
            "graphql",
            sdl,
            window,
            cx,
        );
    }

    fn set_tree(
        &mut self,
        roots: &[(&'static str, &'static str, Vec<String>)],
        cx: &mut Context<Self>,
    ) {
        let items = gql_tree(roots);
        self.tree_empty = items.is_empty();
        self.tree_pick = None;
        self.tree.update(cx, |t, cx| t.set_items(items, cx));
    }

    pub(super) fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.task.is_some() {
            return;
        }
        let query = self.query.read(cx).value().to_string();
        if query.trim().is_empty() {
            self.error = Some("Enter a query".into());
            cx.notify();
            return;
        }
        let mut args = json!({
            "query": query,
            "transport": TRANSPORTS[self.transport],
            "timeout": 30,
        });
        let vars = self.variables.read(cx).value().to_string();
        if !vars.trim().is_empty() {
            match serde_json::from_str::<Value>(&vars) {
                Ok(v) => args["variables"] = v,
                Err(e) => {
                    self.error = Some(format!("Variables are not valid JSON: {e}"));
                    cx.notify();
                    return;
                }
            }
        }
        let op = self.operation.read(cx).value().trim().to_owned();
        if !op.is_empty() {
            args["operation_name"] = json!(op);
        }
        self.call("graphql.query", args, window, cx, |view, v, window, cx| {
            view.summary = Some(format!(
                "HTTP {} · {} errors",
                v["status"],
                v["errors"].as_array().map_or(0, Vec::len)
            ));
            view.show(&v, window, cx);
        });
    }

    fn introspect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let args = json!({"import": self.import});
        self.call(
            "graphql.introspect",
            args,
            window,
            cx,
            |view, v, window, cx| {
                match v["sdl"].as_str() {
                    Some(sdl) => view.show_sdl(sdl.to_owned(), window, cx),
                    None => view.show(&v, window, cx),
                }
                view.summary = Some(introspect_status(&v));
                let list = |key: &str| -> Vec<String> {
                    v["summary"][key]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                };
                let roots = [
                    ("query", "Query", list("queries")),
                    ("mutation", "Mutation", list("mutations")),
                    ("subscription", "Subscription", list("subscriptions")),
                ];
                view.set_tree(&roots, cx);
            },
        );
    }

    /// Recover schema: field suggestions from a wordlist or words.
    fn recover(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let wordlist = self.wordlist.read(cx).value().trim().to_owned();
        let words: Vec<String> = self
            .words
            .read(cx)
            .value()
            .split(',')
            .map(|w| w.trim().to_owned())
            .filter(|w| !w.is_empty())
            .collect();
        if wordlist.is_empty() && words.is_empty() {
            self.error = Some("Pick a wordlist or enter words to try.".into());
            cx.notify();
            return;
        }
        let int = |f: &Entity<InputState>, cx: &App| f.read(cx).value().trim().parse::<i64>().ok();
        let (Some(max_requests), Some(max_depth)) =
            (int(&self.max_requests, cx), int(&self.max_depth, cx))
        else {
            self.error = Some("Max requests and max depth are whole numbers.".into());
            cx.notify();
            return;
        };
        let mut args = json!({"max_requests": max_requests, "max_depth": max_depth});
        if wordlist.is_empty() {
            args["words"] = json!(words);
        } else {
            args["wordlist"] = json!(wordlist);
        }
        self.call(
            "graphql.recover",
            args,
            window,
            cx,
            |view, v, window, cx| {
                view.error = v["error"]
                    .as_str()
                    .filter(|e| !e.is_empty())
                    .map(str::to_owned);
                view.show_sdl(v["sdl"].as_str().unwrap_or_default().to_owned(), window, cx);
                view.summary = Some(format!(
                    "{} fields · {} requests · complete={}",
                    v["fields_found"], v["requests_used"], v["complete"]
                ));
                let fields = |op: &str| -> Vec<String> {
                    let Some(root) = v["roots"][op].as_str() else {
                        return Vec::new();
                    };
                    v["types"][root]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(recovered_sig)
                        .collect()
                };
                let roots = [
                    ("query", "Query", fields("query")),
                    ("mutation", "Mutation", fields("mutation")),
                    ("subscription", "Subscription", fields("subscription")),
                ];
                view.set_tree(&roots, cx);
            },
        );
    }

    /// Browse…: a wordlist, copied into the project when it is outside.
    fn pick_wordlist(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.stage_task = Some(shared::pick_path(
            window,
            cx,
            "Use",
            |view: &mut Self, path, window, cx| {
                view.stage_task = None;
                let Some(path) = path else {
                    return;
                };
                let shared = cx.global::<shared::Shared>();
                let Some(site) = shared.site.clone() else {
                    view.error = Some("Open a project first.".into());
                    return;
                };
                let job = shared.runtime.spawn(transfer::stage(site, path));
                view.stage_task = Some(cx.spawn_in(window, async move |this, cx| {
                    let _abort = shared::AbortOnDrop(job.abort_handle());
                    let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
                    let _ = this.update_in(cx, |view, window, cx| {
                        view.stage_task = None;
                        match result {
                            // The copy stays: the field goes on naming it.
                            Ok(staged) => {
                                let path = staged.keep().display().to_string();
                                fill(&view.wordlist, path, window, cx)
                            }
                            Err(e) => view.error = Some(format!("Wordlist: {e}")),
                        }
                        cx.notify();
                    });
                }));
            },
        ));
    }

    fn fingerprint(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.call(
            "graphql.fingerprint",
            json!({}),
            window,
            cx,
            |view, v, window, cx| {
                view.show(&v, window, cx);
            },
        );
    }

    fn open_find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let find = match &self.find {
            Some(find) => find.clone(),
            None => {
                let find = cx.new(|cx| FindBar::new(self.response.clone(), false, window, cx));
                self._subscriptions.push(cx.subscribe_in(
                    &find,
                    window,
                    |view, _, _: &FindClosed, _, cx| {
                        if let Some(f) = view.find.take() {
                            f.update(cx, |f, cx| f.close(cx));
                        }
                        cx.notify();
                    },
                ));
                self.find = Some(find.clone());
                find
            }
        };
        find.update(cx, |f, cx| f.focus(window, cx));
        cx.notify();
    }

    fn recover_row(&self, cx: &Context<Self>) -> Div {
        let busy = self.task.is_some();
        let names: Vec<SharedString> = std::iter::once(SharedString::from("Hosted files…"))
            .chain(
                self.hosted
                    .iter()
                    .map(|(n, _)| SharedString::from(n.clone())),
            )
            .collect();
        let chosen = self.wordlist.read(cx).value();
        let picked = self
            .hosted
            .iter()
            .position(|(_, p)| p == chosen.as_ref())
            .map_or(0, |i| i + 1);
        widgets::toolbar(cx)
            .flex_wrap()
            .py_1()
            .child(widgets::label("Wordlist", cx))
            .child(
                div()
                    .w(px(220.))
                    .child(widgets::input(&self.wordlist, "Wordlist path", cx).cleanable(true)),
            )
            .child(widgets::choice_list(
                "gql-hosted",
                names,
                picked,
                cx,
                |v: &mut Self, i, window, cx| {
                    if let Some(path) = i
                        .checked_sub(1)
                        .and_then(|i| v.hosted.get(i))
                        .map(|(_, p)| p.clone())
                    {
                        fill(&v.wordlist, path, window, cx);
                    }
                    cx.notify();
                },
            ))
            .child(
                widgets::button("gql-browse", "Browse…", cx)
                    .ghost()
                    .loading(self.stage_task.is_some())
                    .on_click(cx.listener(|v, _, window, cx| v.pick_wordlist(window, cx))),
            )
            .child(widgets::label("or words", cx))
            .child(
                div()
                    .w(px(200.))
                    .child(widgets::input(&self.words, "Words", cx)),
            )
            .child(widgets::label("Max requests", cx))
            .child(
                div()
                    .w(px(60.))
                    .child(widgets::input(&self.max_requests, "Max requests", cx)),
            )
            .child(widgets::label("Max depth", cx))
            .child(
                div()
                    .w(px(40.))
                    .child(widgets::input(&self.max_depth, "Max depth", cx)),
            )
            .child(
                widgets::button("gql-recover-run", "Recover", cx)
                    .primary()
                    .disabled(busy)
                    .on_click(cx.listener(|v, _, window, cx| v.recover(window, cx))),
            )
    }
}

/// The status line of an introspection reply.
fn introspect_status(v: &Value) -> String {
    let used = &v["used"];
    if used.is_null() {
        return format!(
            "Introspection failed ({} attempts)",
            v["attempts"].as_array().map_or(0, Vec::len)
        );
    }
    let mut s = format!(
        "Introspection: {} · {}",
        used["tier"].as_str().unwrap_or("?"),
        used["transport"].as_str().unwrap_or("?")
    );
    if let Some(summary) = v.get("summary") {
        let n = |k: &str| summary[k].as_array().map_or(0, Vec::len);
        s.push_str(&format!(
            " · {} queries, {} mutations",
            n("queries"),
            n("mutations")
        ));
    }
    if let Some(n) = v["imported"]["imported"].as_u64() {
        s.push_str(&format!(" · {n} imported"));
    }
    s
}

impl Render for GraphqlClient {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.task.is_some();
        let width = window.viewport_size().width;
        let status = status_line(self.error.as_deref(), self.summary.as_deref(), cx);
        let border = cx.theme().border;
        let tabs: Vec<SharedString> = GQL_TABS.map(SharedString::from).into();
        let (input, label) = match self.tab {
            1 => (&self.variables, "Variables"),
            2 => (&self.headers, "Headers"),
            _ => (&self.query, "Query"),
        };
        let request = v_flex()
            .size_full()
            .child(h_flex().px_2().py_1().child(widgets::tabs(
                "gql-tab",
                &tabs,
                self.tab,
                true,
                cx,
                |v: &mut Self, i, _, cx| {
                    v.tab = i;
                    cx.notify();
                },
            )))
            .child(pane(input, false, label));
        let response = response_pane(
            &self.response,
            self.find.as_ref(),
            border,
            cx,
            Self::open_find,
        );
        let mut split = h_resizable("gql-split");
        if self.tree_open {
            split = split.child(resizable_panel().size(px(240.)).child(tree_pane(
                &self.tree,
                self.tree_empty,
                "Introspect or recover the schema to browse it.",
                cx,
            )));
        }
        split = split
            .child(
                resizable_panel().size(width * 0.36).child(
                    div()
                        .size_full()
                        .border_l_1()
                        .border_color(border)
                        .child(request),
                ),
            )
            .child(resizable_panel().child(response));
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(
                        Button::new("gql-tree")
                            .ghost()
                            .small()
                            .icon(IconName::PanelLeft)
                            .accessibility_label("Schema browser")
                            .tooltip("Schema browser")
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.tree_open = !v.tree_open;
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("gql-send", "Send", cx)
                            .primary()
                            .tooltip(by_os!("Send  ⌘↩", "Send  Ctrl+Enter"))
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.send(window, cx))),
                    )
                    .child(
                        widgets::button("gql-cancel", "Cancel", cx)
                            .ghost()
                            .disabled(!busy)
                            .on_click(cx.listener(|v, _, _, cx| v.cancel(cx))),
                    )
                    .child(widgets::label("URL", cx))
                    .child(
                        div()
                            .w(px(280.))
                            .child(widgets::input(&self.url, "URL", cx)),
                    )
                    .child(widgets::label("Transport", cx))
                    .child(widgets::choice(
                        "gql-transport",
                        TRANSPORTS,
                        self.transport,
                        cx,
                        |v: &mut Self, i, _, cx| {
                            v.transport = i;
                            cx.emit(Edited);
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("Operation", cx))
                    .child(div().w(px(160.)).child(widgets::input(
                        &self.operation,
                        "Operation",
                        cx,
                    )))
                    .child(repeater::persona_menu(
                        "gql-persona",
                        &self.personas,
                        &self.persona,
                        cx,
                        Self::refresh_personas,
                        |v: &mut Self, key, _, cx| {
                            v.persona = key;
                            cx.emit(Edited);
                            cx.notify();
                        },
                    ))
                    .child(
                        widgets::button("gql-introspect", "Introspect", cx)
                            .ghost()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.introspect(window, cx))),
                    )
                    .child(
                        Checkbox::new("gql-import")
                            .label("Import operations to history")
                            .checked(self.import)
                            .on_click(cx.listener(|v, on: &bool, _, cx| {
                                v.import = *on;
                                cx.emit(Edited);
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("gql-recover", "Recover schema…", cx)
                            .ghost()
                            .on_click(cx.listener(|v, _, window, cx| {
                                v.recover_open = !v.recover_open;
                                if v.recover_open {
                                    v.refresh_hosted(window, cx);
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("gql-fingerprint", "Fingerprint", cx)
                            .ghost()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.fingerprint(window, cx))),
                    )
                    .child(div().flex_1())
                    .when_some(status, |el, (text, color)| {
                        el.child(div().min_w_0().truncate().text_color(color).child(text))
                    }),
            )
            .when(self.recover_open, |el| el.child(self.recover_row(cx)))
            .child(div().flex_1().min_h_0().child(split))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn header_lines_skip_blanks() {
        assert_eq!(
            header_lines("  Authorization: Bearer x \n\n\tX-A: 1\n  "),
            ["Authorization: Bearer x", "X-A: 1"]
        );
        assert!(header_lines("\n \n").is_empty());
    }

    #[test]
    fn field_templates_and_status() {
        assert_eq!(field_template("query", "me: User"), "query {\n  me\n}\n");
        assert_eq!(
            field_template("mutation", "login(user: String!, pass: String!): Token"),
            "mutation {\n  login(user: , pass: )\n}\n"
        );
        assert_eq!(
            recovered_sig(
                &json!({"name": "user", "typeref": "User", "args": [{"name": "id", "typeref": "ID"}]})
            ),
            "user(id: ID): User"
        );
        assert_eq!(
            introspect_status(&json!({"used": null, "attempts": [{}, {}]})),
            "Introspection failed (2 attempts)"
        );
        assert_eq!(
            introspect_status(
                &json!({"used": {"tier": "full", "transport": "post-json"}, "summary": {"queries": ["a", "b"], "mutations": []}})
            ),
            "Introspection: full · post-json · 2 queries, 0 mutations"
        );
    }
}
