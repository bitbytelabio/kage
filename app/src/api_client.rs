//! Repeater's API client tabs: gRPC (`grpc.ls`, `grpc.describe`, `grpc.call`) and GraphQL
//! (`graphql.query`, `graphql.introspect`, `graphql.fingerprint`).

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        resizable_panel, v_flex,
    },
    prelude::*,
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{field, fill, highlight, repeater, shared, widgets};

const WIRES: &[&str] = &["grpc", "grpc-web", "grpc-web-text", "connect"];
const TRANSPORTS: &[&str] = &["post-json", "get", "post-form", "batch"];
const GQL_TABS: [&str; 3] = ["Query", "Variables", "Headers"];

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
}

pub(super) struct GrpcClient {
    endpoint: Entity<InputState>,
    method: Entity<InputState>,
    wire: usize,
    raw: bool,
    http3: bool,
    headers: Entity<EditorState>,
    message: Entity<EditorState>,
    response: Entity<EditorState>,
    /// Methods `grpc.ls` listed.
    methods: Vec<String>,
    task: Option<Task<()>>,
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
        let subscriptions = vec![
            watch(&endpoint, cx),
            watch(&method, cx),
            watch(&headers, cx),
            watch(&message, cx),
        ];
        Self {
            endpoint,
            method,
            wire: 0,
            raw: false,
            http3: false,
            headers,
            message,
            response: editor("json", "", window, cx),
            methods: Vec::new(),
            task: None,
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
        }
    }

    /// Fills the form from a saved one.
    pub(super) fn restore(&mut self, form: GrpcForm, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.endpoint, form.endpoint, window, cx);
        fill(&self.method, form.method, window, cx);
        self.wire = index_of(WIRES, &form.wire);
        self.raw = form.raw;
        self.http3 = form.http3;
        set_text(&self.headers, form.headers, window, cx);
        set_text(&self.message, form.message, window, cx);
        cx.notify();
    }

    fn base_args(&self, cx: &App) -> Value {
        json!({
            "endpoint": self.endpoint.read(cx).value().trim(),
            "wire": WIRES[self.wire],
            "headers": header_lines(&self.headers.read(cx).value()),
            "http3": self.http3,
        })
    }

    fn call(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, Value, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if self.endpoint.read(cx).value().trim().is_empty() {
            self.error = Some("Enter the endpoint, e.g. https://host:443".into());
            cx.notify();
            return;
        }
        self.error = None;
        self.summary = Some("Sending…".into());
        self.task = Some(shared::request(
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

    fn list(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let args = self.base_args(cx);
        self.call("grpc.ls", args, window, cx, |view, v, window, cx| {
            view.methods = v["services"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|s| s["methods"].as_array().cloned().unwrap_or_default())
                .filter_map(|m| m.as_str().map(str::to_owned))
                .collect();
            view.summary = Some(format!("{} methods", view.methods.len()));
            let text = serde_json::to_string_pretty(&v).unwrap_or_default();
            set_text(&view.response, text, window, cx);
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
        let mut args = self.base_args(cx);
        args["symbol"] = json!(symbol);
        self.call("grpc.describe", args, window, cx, |view, v, window, cx| {
            let text = v["proto"].as_str().map_or_else(
                || serde_json::to_string_pretty(&v).unwrap_or_default(),
                str::to_owned,
            );
            set_text(&view.response, text, window, cx);
        });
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
        let mut args = self.base_args(cx);
        args["method"] = json!(method);
        args["message"] = message;
        args["raw"] = json!(self.raw);
        args["timeout"] = json!(30);
        self.call("grpc.call", args, window, cx, |view, v, window, cx| {
            view.summary = Some(format!(
                "{} ({}) · {} ms · {} messages",
                v["grpc_status_name"].as_str().unwrap_or("?"),
                v["grpc_status"],
                v["duration_ms"],
                v["messages"].as_array().map_or(0, Vec::len)
            ));
            let text = serde_json::to_string_pretty(&v).unwrap_or_default();
            set_text(&view.response, text, window, cx);
        });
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
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(
                        widgets::button("grpc-send", "Send", cx)
                            .primary()
                            .tooltip("Send  ⌘↩")
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.send(window, cx))),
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
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("grpc-split")
                        .child(
                            resizable_panel().size(width * 0.48).child(
                                v_flex()
                                    .size_full()
                                    .child(
                                        h_flex()
                                            .px_3()
                                            .py_1()
                                            .child(widgets::heading("Headers", cx)),
                                    )
                                    .child(div().h(px(96.)).child(pane(
                                        &self.headers,
                                        false,
                                        "Headers",
                                    )))
                                    .child(
                                        h_flex()
                                            .px_3()
                                            .py_1()
                                            .border_t_1()
                                            .border_color(border)
                                            .child(widgets::heading("Message", cx)),
                                    )
                                    .child(pane(&self.message, false, "Message")),
                            ),
                        )
                        .child(
                            resizable_panel().child(
                                v_flex()
                                    .size_full()
                                    .border_l_1()
                                    .border_color(border)
                                    .child(
                                        h_flex()
                                            .px_3()
                                            .py_1()
                                            .child(widgets::heading("Response", cx)),
                                    )
                                    .child(pane(&self.response, true, "Response")),
                            ),
                        ),
                ),
            )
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
    /// The persona key requests are sent as, `""` for none.
    persona: String,
    /// The Persona dropdown's keys (`persona.ls`).
    personas: Vec<String>,
    personas_task: Option<Task<()>>,
    task: Option<Task<()>>,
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
}

impl GraphqlClient {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let url = field("https://host/graphql", window, cx);
        let operation = field("Operation name", window, cx);
        let query = editor("text", "{ __typename }", window, cx);
        let variables = editor("json", "{\"id\": 1}", window, cx);
        let headers = editor("text", "Name: value (one per line)", window, cx);
        let subscriptions = vec![
            watch(&url, cx),
            watch(&operation, cx),
            watch(&query, cx),
            watch(&variables, cx),
            watch(&headers, cx),
        ];
        let mut client = Self {
            url,
            transport: 0,
            operation,
            tab: 0,
            query,
            variables,
            headers,
            response: editor("json", "", window, cx),
            persona: String::new(),
            personas: Vec::new(),
            personas_task: None,
            task: None,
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
        self.task = Some(shared::request(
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

    fn show(&mut self, v: &Value, window: &mut Window, cx: &mut Context<Self>) {
        let text = serde_json::to_string_pretty(v).unwrap_or_default();
        set_text(&self.response, text, window, cx);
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
        let args = json!({"import": false});
        self.call(
            "graphql.introspect",
            args,
            window,
            cx,
            |view, v, window, cx| {
                match v["sdl"].as_str() {
                    Some(sdl) => set_text(&view.response, sdl.to_owned(), window, cx),
                    None => view.show(&v, window, cx),
                }
                view.summary = Some(format!("Introspection: {}", v["used"]));
            },
        );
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
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(
                        widgets::button("gql-send", "Send", cx)
                            .primary()
                            .tooltip("Send  ⌘↩")
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.send(window, cx))),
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
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("gql-split")
                        .child(
                            resizable_panel().size(width * 0.48).child(
                                v_flex()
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
                                    .child(pane(input, false, label)),
                            ),
                        )
                        .child(
                            resizable_panel().child(
                                v_flex()
                                    .size_full()
                                    .border_l_1()
                                    .border_color(border)
                                    .child(
                                        h_flex()
                                            .px_3()
                                            .py_1()
                                            .child(widgets::heading("Response", cx)),
                                    )
                                    .child(pane(&self.response, true, "Response")),
                            ),
                        ),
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
    fn header_lines_skip_blanks() {
        assert_eq!(
            header_lines("  Authorization: Bearer x \n\n\tX-A: 1\n  "),
            ["Authorization: Bearer x", "X-A: 1"]
        );
        assert!(header_lines("\n \n").is_empty());
    }
}
