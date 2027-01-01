//! Passkeys: the vault's software passkeys (`passkey.*`): list, create, edit, remove, the
//! WebAuthn register / sign / forge helpers, and export / import.

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{EditorState, InputEvent, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::super::{
    field, fill,
    grid::{self, Grid, GridRow},
    shared::{self, Debounce, Items, ToolEvent},
    widgets,
};
use super::{confirm_box, editor_box, group, side};

/// A `passkey.ls` item.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
struct Passkey {
    handle: String,
    id: Value,
    rp: String,
    /// COSE algorithm number (`-7`), or a name.
    alg: Value,
    credential_id: String,
    sign_count: Option<i64>,
    be: bool,
    bs: bool,
    discoverable: bool,
}

/// An algorithm as `passkey.ls`/`passkey.export` give it (COSE number or name) as text
/// `passkey.import` takes back.
fn alg_arg(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// An algorithm's display name.
fn alg_name(v: &Value) -> String {
    match alg_arg(v).as_str() {
        "-7" => "ES256".to_owned(),
        "-8" => "EdDSA".to_owned(),
        "-257" => "RS256".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

impl Passkey {
    fn id(&self) -> String {
        self.id
            .as_str()
            .map_or_else(|| self.id.to_string(), str::to_owned)
    }

    /// The account, from the handle `kage://acct/<account>/passkey/<id>`.
    fn account(&self) -> &str {
        self.handle
            .strip_prefix("kage://acct/")
            .and_then(|rest| rest.split_once("/passkey/"))
            .map_or("", |(account, _)| account)
    }
}

/// The form shown in the side panel.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Form {
    New,
    Edit,
    Register,
    Sign,
    Forge,
    Import,
}

impl Form {
    fn title(self) -> &'static str {
        match self {
            Form::New => "New passkey",
            Form::Edit => "Edit passkey",
            Form::Register => "Registration response",
            Form::Sign => "Assertion (sign in)",
            Form::Forge => "Forge a signature",
            Form::Import => "Import passkey",
        }
    }

    fn call(self) -> &'static str {
        match self {
            Form::New => "passkey.new",
            Form::Edit => "passkey.set",
            Form::Register => "passkey.register",
            Form::Sign => "passkey.sign",
            Form::Forge => "passkey.forge",
            Form::Import => "passkey.import",
        }
    }

    /// The text fields (key, label) and the switches.
    fn fields(
        self,
    ) -> (
        &'static [(&'static str, &'static str)],
        &'static [&'static str],
    ) {
        match self {
            Form::New => (
                &[
                    ("account", "Account *"),
                    ("rp", "RP id (domain) *"),
                    ("alg", "Algorithm: es256, eddsa, rs256"),
                    ("user_name", "User name"),
                    ("aaguid", "AAGUID (16 bytes hex)"),
                    ("cred_id", "Credential id (hex: or base64url)"),
                    ("user_handle", "User handle (hex: or base64url)"),
                    ("counter", "Initial counter, or none"),
                ],
                &["discoverable", "be", "bs"],
            ),
            Form::Edit => (
                &[
                    ("sign_count", "Sign count (N or none)"),
                    ("rp", "RP id"),
                    ("user_name", "User name"),
                    ("cred_id", "Credential id"),
                    ("user_handle", "User handle"),
                    ("aaguid", "AAGUID"),
                ],
                &["discoverable", "be", "bs"],
            ),
            Form::Register => (
                &[
                    ("origin", "Origin (https://…)"),
                    ("challenge", "Challenge (base64url)"),
                    ("attestation", "Attestation: none or packed"),
                    ("flags", "Flags: UP,UV,BE,BS,AT,ED or 0xNN"),
                    ("rp_id_hash", "rpIdHash override"),
                    ("client_data", "Raw clientDataJSON"),
                    ("type", "Client data type"),
                    ("top_origin", "Top origin"),
                ],
                &["cross_origin"],
            ),
            Form::Sign => (
                &[
                    ("origin", "Origin (https://…)"),
                    ("challenge", "Challenge (base64url)"),
                    ("counter", "Counter: +1, keep or N"),
                    ("flags", "Flags: UP,UV,BE,BS or 0xNN"),
                    ("rp_id_hash", "rpIdHash override"),
                    ("client_data", "Raw clientDataJSON"),
                    ("type", "Client data type"),
                    ("top_origin", "Top origin"),
                    ("user_handle", "Returned userHandle"),
                ],
                &["cross_origin"],
            ),
            Form::Forge => (
                &[
                    ("auth_data", "authenticatorData (hex or base64url) *"),
                    ("client_data_hash", "clientDataHash (32 bytes) *"),
                ],
                &[],
            ),
            Form::Import => (
                &[
                    ("account", "Account *"),
                    ("rp", "RP id *"),
                    ("alg", "Algorithm"),
                    ("cred_id", "Credential id"),
                    ("user_handle", "User handle"),
                    ("counter", "Counter (N or none)"),
                ],
                &[],
            ),
        }
    }

    /// Whether the call names the selected passkey (`passkey`).
    fn on_passkey(self) -> bool {
        !matches!(self, Form::New | Form::Import)
    }
}

/// The call's arguments: filled text fields and every switch.
fn form_args(texts: &[(&str, String)], switches: &[(&str, bool)]) -> Value {
    let mut args = json!({});
    for (key, value) in texts {
        let value = value.trim();
        if !value.is_empty() {
            args[*key] = json!(value);
        }
    }
    for (key, on) in switches {
        args[*key] = json!(on);
    }
    args
}

/// A `passkey.export` (pkcs8) JSON file as `passkey.import` fields: rp, alg, cred_id,
/// user_handle, counter and the key.
/// The form fields (key, value) and the PKCS#8 key of an exported passkey.
type ImportFields = (Vec<(&'static str, String)>, String);

fn import_fields(v: &Value) -> Result<ImportFields, String> {
    let key = v["pkcs8"]
        .as_str()
        .filter(|k| !k.is_empty())
        .ok_or("The file has no pkcs8 key (export it with format pkcs8).")?;
    let text = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    let counter = match &v["sign_count"] {
        Value::Null => "none".to_owned(),
        n => n.to_string(),
    };
    Ok((
        vec![
            ("rp", text("rp_id")),
            ("alg", alg_arg(&v["alg"])),
            ("cred_id", text("credential_id")),
            ("user_handle", text("user_handle")),
            ("counter", counter),
        ],
        key.to_owned(),
    ))
}

pub(in crate::desktop) struct PasskeysPanel {
    items: Vec<Passkey>,
    table: Entity<TableState<Grid>>,
    selected: Option<String>,
    account: Entity<InputState>,
    form: Option<Form>,
    inputs: Vec<(&'static str, Entity<InputState>)>,
    switches: Vec<(&'static str, bool)>,
    /// Import: the PKCS#8 key read from the picked file.
    import_key: Option<String>,
    /// The last register / sign / forge / export reply.
    output: Entity<EditorState>,
    confirm: Option<&'static str>,
    list_task: Option<Task<()>>,
    action_task: Option<Task<()>>,
    file_task: Option<Task<()>>,
    error: Option<String>,
    debounce: Debounce,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for PasskeysPanel {}

impl PasskeysPanel {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[
                ("Account", 140.),
                ("RP", 180.),
                ("Alg", 70.),
                ("Credential id", 220.),
                ("Sign count", 90.),
                ("Flags", 120.),
            ]),
            window,
            cx,
        );
        let account = field("Account (empty: every passkey)", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, _, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                    && let Some(p) = view.items.get(key)
                {
                    view.selected = Some(p.id());
                    if view.form.is_some_and(Form::on_passkey) {
                        view.form = None;
                    }
                    view.confirm = None;
                    cx.notify();
                }
            }),
            cx.subscribe_in(&account, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change | InputEvent::PressEnter { .. }) {
                    view.debounce
                        .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                            view.refresh(window, cx)
                        });
                }
            }),
        ];
        Self {
            items: Vec::new(),
            table,
            selected: None,
            account,
            form: None,
            inputs: Vec::new(),
            switches: Vec::new(),
            import_key: None,
            output: cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("Register, Sign, Forge and Export replies show here")
            }),
            confirm: None,
            list_task: None,
            action_task: None,
            file_task: None,
            error: None,
            debounce: Debounce::default(),
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
    }

    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce
            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                view.refresh(window, cx)
            });
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.items.clear();
        self.selected = None;
        self.form = None;
        self.inputs.clear();
        self.switches.clear();
        self.import_key = None;
        self.confirm = None;
        self.error = None;
        self.list_task = None;
        self.action_task = None;
        self.file_task = None;
        self.debounce.cancel();
        fill(&self.account, "", window, cx);
        self.output.update(cx, |e, cx| e.set_value("", window, cx));
        self.rebuild(cx);
    }

    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let account = self.account.read(cx).value().trim().to_owned();
        let args = if account.is_empty() {
            json!({})
        } else {
            json!({"account": account})
        };
        self.list_task = Some(shared::request(
            window,
            cx,
            false,
            "passkey.ls",
            args,
            |view: &mut Self, result: Result<Items<Passkey>, String>, _, cx| {
                view.list_task = None;
                match result {
                    Ok(list) => {
                        view.items = list.items;
                        view.rebuild(cx);
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn rebuild(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .items
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let flags: Vec<&str> = [(p.discoverable, "resident"), (p.be, "BE"), (p.bs, "BS")]
                    .into_iter()
                    .filter_map(|(on, f)| on.then_some(f))
                    .collect();
                GridRow::new(
                    i,
                    [
                        p.account().to_owned(),
                        p.rp.clone(),
                        alg_name(&p.alg),
                        p.credential_id.clone(),
                        p.sign_count
                            .map_or_else(|| "none".to_owned(), |n| n.to_string()),
                        flags.join(" "),
                    ],
                )
            })
            .collect();
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            cx.notify();
        });
        cx.notify();
    }

    fn selected(&self) -> Option<&Passkey> {
        let id = self.selected.as_ref()?;
        self.items.iter().find(|p| p.id() == *id)
    }

    /// Opens `form`, pre-filled from the selected passkey when editing.
    fn open_form(&mut self, form: Form, window: &mut Window, cx: &mut Context<Self>) {
        let (texts, switches) = form.fields();
        let selected = self.selected().cloned();
        self.inputs = texts
            .iter()
            .map(|(key, label)| (*key, field(label, window, cx)))
            .collect();
        self.switches = switches
            .iter()
            .map(|&key| {
                let on = match (form, &selected) {
                    (Form::Edit, Some(p)) => match key {
                        "be" => p.be,
                        "bs" => p.bs,
                        _ => p.discoverable,
                    },
                    _ => key == "discoverable",
                };
                (key, on)
            })
            .collect();
        if let (Form::Edit, Some(p)) = (form, &selected) {
            let prefill = [
                (
                    "sign_count",
                    p.sign_count
                        .map_or_else(|| "none".to_owned(), |n| n.to_string()),
                ),
                ("rp", p.rp.clone()),
            ];
            for (key, value) in prefill {
                if let Some((_, input)) = self.inputs.iter().find(|(k, _)| *k == key) {
                    fill(input, value, window, cx);
                }
            }
        }
        if let (Form::New | Form::Import, Some(p)) = (form, &selected)
            && let Some((_, input)) = self.inputs.iter().find(|(k, _)| *k == "account")
        {
            fill(input, p.account().to_owned(), window, cx);
        }
        self.import_key = None;
        self.form = Some(form);
        self.confirm = None;
        self.error = None;
        cx.notify();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.form else {
            return;
        };
        let texts: Vec<(&str, String)> = self
            .inputs
            .iter()
            .map(|(k, i)| (*k, i.read(cx).value().to_string()))
            .collect();
        let mut args = form_args(&texts, &self.switches);
        if form.on_passkey() {
            let Some(id) = self.selected.clone() else {
                self.error = Some("Select a passkey first.".into());
                cx.notify();
                return;
            };
            args["passkey"] = json!(id);
        }
        if form == Form::Import {
            match &self.import_key {
                Some(key) => args["pkcs8"] = json!(key),
                None => {
                    self.error = Some("Choose the exported JSON file first.".into());
                    cx.notify();
                    return;
                }
            }
        }
        let shows_output = matches!(form, Form::Register | Form::Sign | Form::Forge);
        self.run(form.call(), args, shows_output, window, cx);
    }

    /// Runs `f`; a reply worth reading shows in the output editor, then the list reloads.
    fn run(
        &mut self,
        f: &'static str,
        args: Value,
        show: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(v) => {
                        if show {
                            let text = serde_json::to_string_pretty(&v).unwrap_or_default();
                            view.output
                                .update(cx, |e, cx| e.set_value(text, window, cx));
                        } else {
                            view.form = None;
                        }
                        cx.emit(ToolEvent::Info(format!("{f}: done")));
                        view.refresh(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// Import: reads an exported passkey JSON file and fills the form from it.
    fn pick_import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.file_task = Some(shared::pick_file(
            window,
            cx,
            |view: &mut Self, result, window, cx| {
                view.file_task = None;
                let bytes = match result {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => return,
                    Err(e) => {
                        view.error = Some(e);
                        cx.notify();
                        return;
                    }
                };
                let parsed =
                    serde_json::from_slice::<Value>(&bytes).map_err(|e| format!("Not JSON: {e}"));
                match parsed.and_then(|v| import_fields(&v)) {
                    Ok((fields, key)) => {
                        for (key, value) in fields {
                            if let Some((_, input)) = view.inputs.iter().find(|(k, _)| *k == key) {
                                fill(input, value, window, cx);
                            }
                        }
                        view.import_key = Some(key);
                        view.error = None;
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn form_view(&self, form: Form, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        v_flex()
            .gap_3()
            .child(widgets::heading(form.title(), cx))
            .when(form == Form::Import, |el| {
                el.child(
                    h_flex()
                        .gap_2()
                        .child(
                            widgets::button("pk-import-file", "Choose JSON…", cx)
                                .on_click(cx.listener(|v, _, w, cx| v.pick_import(w, cx))),
                        )
                        .child(widgets::label(
                            if self.import_key.is_some() {
                                "Key loaded"
                            } else {
                                "A passkey.export (pkcs8) file"
                            },
                            cx,
                        )),
                )
            })
            .children(self.inputs.iter().map(|(key, input)| {
                let label = form
                    .fields()
                    .0
                    .iter()
                    .find(|(k, _)| k == key)
                    .map_or(*key, |(_, l)| *l);
                group(label, widgets::input(input, label, cx), cx)
            }))
            .child(
                h_flex()
                    .gap_3()
                    .children(self.switches.iter().enumerate().map(|(i, (key, on))| {
                        Checkbox::new(("pk-switch", i))
                            .label(*key)
                            .checked(*on)
                            .on_click(cx.listener(move |view, on: &bool, _, cx| {
                                if let Some(s) = view.switches.get_mut(i) {
                                    s.1 = *on;
                                }
                                cx.notify();
                            }))
                    })),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("pk-submit", if busy { "Working…" } else { "Run" }, cx)
                            .primary()
                            .loading(busy)
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, w, cx| v.submit(w, cx))),
                    )
                    .child(
                        widgets::button("pk-cancel", "Cancel", cx).on_click(cx.listener(
                            |v, _, _, cx| {
                                v.form = None;
                                cx.notify();
                            },
                        )),
                    ),
            )
    }

    fn detail(&self, p: &Passkey, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        let id = p.id();
        let action = |label: &'static str, form: Form| {
            widgets::button(SharedString::from(format!("pk-{label}")), label, cx)
                .ghost()
                .disabled(busy)
                .on_click(cx.listener(move |v, _, w, cx| v.open_form(form, w, cx)))
        };
        let confirm = self.confirm.map(|what| {
            let (title, body, f, show) = if what == "export" {
                (
                    "Export this passkey?".to_owned(),
                    "This reveals the private key (audited).",
                    "passkey.export",
                    true,
                )
            } else {
                (
                    "Remove this passkey?".to_owned(),
                    "Sign-ins that use it stop working.",
                    "passkey.rm",
                    false,
                )
            };
            let id = id.clone();
            confirm_box(
                title,
                body,
                widgets::button("pk-confirm-cancel", "Cancel", cx).on_click(cx.listener(
                    |v, _, _, cx| {
                        v.confirm = None;
                        cx.notify();
                    },
                )),
                widgets::button("pk-confirm", if show { "Export" } else { "Remove" }, cx)
                    .danger()
                    .disabled(busy)
                    .on_click(cx.listener(move |v, _, w, cx| {
                        v.confirm = None;
                        let mut args = json!({"passkey": id});
                        if show {
                            args["format"] = json!("pkcs8");
                        }
                        v.run(f, args, show, w, cx)
                    })),
                cx,
            )
        });
        v_flex()
            .gap_3()
            .child(
                v_flex()
                    .gap_1()
                    .child(widgets::prop("Account", p.account().to_owned(), cx))
                    .child(widgets::prop("RP", p.rp.clone(), cx))
                    .child(widgets::prop("Algorithm", alg_name(&p.alg), cx))
                    .child(widgets::prop("Credential id", p.credential_id.clone(), cx))
                    .child(widgets::prop(
                        "Sign count",
                        p.sign_count
                            .map_or_else(|| "none".to_owned(), |n| n.to_string()),
                        cx,
                    )),
            )
            .child(
                h_flex()
                    .gap_1()
                    .flex_wrap()
                    .child(action("Edit…", Form::Edit))
                    .child(action("Register…", Form::Register))
                    .child(action("Sign…", Form::Sign))
                    .child(action("Forge…", Form::Forge)),
            )
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        widgets::button("pk-export", "Export…", cx)
                            .ghost()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.confirm = Some("export");
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("pk-remove", "Remove…", cx)
                            .danger()
                            .icon(IconName::Delete)
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.confirm = Some("remove");
                                cx.notify();
                            })),
                    ),
            )
            .children(confirm)
    }
}

impl Render for PasskeysPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let side_content = match (self.form, self.selected()) {
            (Some(form), _) => self.form_view(form, cx),
            (None, Some(p)) => self.detail(p, cx),
            (None, None) => div()
                .text_color(t.muted_foreground)
                .child("Select a passkey, or create one."),
        };
        let output = self.output.clone();
        let list = if self.items.is_empty() {
            widgets::empty(
                "No passkeys",
                "Create a software passkey for an account or import an exported one.",
                cx,
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("pk-empty-new", "New…", cx)
                            .primary()
                            .on_click(cx.listener(|v, _, w, cx| v.open_form(Form::New, w, cx))),
                    )
                    .child(
                        widgets::button("pk-empty-import", "Import…", cx)
                            .on_click(cx.listener(|v, _, w, cx| v.open_form(Form::Import, w, cx))),
                    ),
            )
            .into_any_element()
        } else {
            grid::table(&self.table, cx)
                .accessibility_label("Passkeys")
                .into_any_element()
        };
        v_flex()
            .size_full()
            .min_h_0()
            .child(
                widgets::toolbar(cx)
                    .child(
                        widgets::button("pk-new", "New…", cx)
                            .primary()
                            .icon(IconName::Plus)
                            .on_click(cx.listener(|v, _, w, cx| v.open_form(Form::New, w, cx))),
                    )
                    .child(
                        widgets::button("pk-import", "Import…", cx)
                            .ghost()
                            .on_click(cx.listener(|v, _, w, cx| v.open_form(Form::Import, w, cx))),
                    )
                    .child(div().w(px(240.)).child(widgets::input(
                        &self.account,
                        "Account filter",
                        cx,
                    )))
                    .child(
                        widgets::button("pk-refresh", "Refresh", cx)
                            .ghost()
                            .icon(IconName::RefreshCw)
                            .disabled(self.list_task.is_some())
                            .on_click(cx.listener(|v, _, w, cx| v.refresh(w, cx))),
                    ),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("passkeys-split")
                        .child(
                            resizable_panel().child(
                                v_flex()
                                    .size_full()
                                    .child(div().flex_1().min_h_0().child(list))
                                    .child(
                                        v_flex()
                                            .flex_none()
                                            .p_2()
                                            .gap_1()
                                            .border_t_1()
                                            .border_color(t.border)
                                            .child(
                                                h_flex()
                                                    .gap_2()
                                                    .child(widgets::prop_label("Output", cx))
                                                    .child(
                                                        widgets::button("pk-copy", "Copy", cx)
                                                            .ghost()
                                                            .on_click(move |_, _, cx| {
                                                                let text = output
                                                                    .read(cx)
                                                                    .value()
                                                                    .to_string();
                                                                cx.write_to_clipboard(
                                                                    ClipboardItem::new_string(text),
                                                                )
                                                            }),
                                                    ),
                                            )
                                            .child(editor_box(
                                                &self.output,
                                                "Passkey output",
                                                140.,
                                                true,
                                                cx,
                                            )),
                                    ),
                            ),
                        )
                        .child(
                            resizable_panel()
                                .size(px(400.))
                                .size_range(px(300.)..px(640.))
                                .child(side("passkeys-side", side_content, cx)),
                        ),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn passkey_forms_and_import_files() {
        let p: Passkey = serde_json::from_value(json!({
            "handle": "kage://acct/alice/passkey/3", "id": 3, "rp": "a.test", "alg": -7,
            "credential_id": "AQ==", "sign_count": null, "be": false, "bs": false, "discoverable": true
        }))
        .unwrap();
        assert_eq!((p.account(), p.id().as_str()), ("alice", "3"));
        assert_eq!(
            alg_name(&p.alg),
            "ES256",
            "passkey.ls gives the COSE number"
        );
        assert_eq!(
            form_args(
                &[("rp", " a.test ".into()), ("alg", String::new())],
                &[("be", true)]
            ),
            json!({"rp": "a.test", "be": true})
        );
        let (fields, key) = import_fields(&json!({
            "format": "pkcs8", "alg": -8, "pkcs8": "KEY", "credential_id": "CID",
            "rp_id": "a.test", "user_handle": "UH", "sign_count": 4
        }))
        .unwrap();
        assert_eq!(key, "KEY");
        assert!(fields.contains(&("counter", "4".to_owned())));
        assert!(fields.contains(&("rp", "a.test".to_owned())));
        assert!(
            fields.contains(&("alg", "-8".to_owned())),
            "EdDSA keys import as EdDSA"
        );
        assert!(import_fields(&json!({"format": "jwk"})).is_err());
    }
}
