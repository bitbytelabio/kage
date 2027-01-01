//! Accounts: the vault's test accounts, their passwords, OTP seeds and recovery codes.

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{EditorState, Input, InputEvent, InputState},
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
    remote::{Site, Via},
    shared::{self, Debounce, Items, Picked, ToolEvent},
    theme::{TITLE, Typeset},
    widgets,
};
use super::{confirm_box, csv, editor_box, group, secret_field, side, when};

/// An `account.ls` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct AccountRow {
    name: String,
    target: String,
    user: String,
    email: String,
    role: String,
    tenant: String,
    mailbox: String,
    profile: String,
    persona: String,
}

/// An `account.get` reply (secrets masked).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Account {
    name: String,
    target: String,
    username: String,
    email: String,
    display_name: String,
    role: String,
    tenant: String,
    status: String,
    mailbox: String,
    browser_profile: String,
    persona: String,
    source: String,
    notes: String,
    tags: Vec<String>,
    created: Value,
    updated: Value,
    secrets: Vec<SecretRef>,
    otp: Option<Otp>,
    passkeys: Vec<Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct SecretRef {
    kind: String,
    label: String,
    value: String,
    /// Recovery codes only.
    used: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Otp {
    kind: String,
    algorithm: String,
    digits: i64,
    period: i64,
    counter: i64,
    issuer: String,
}

impl Account {
    fn has_password(&self) -> bool {
        self.secrets.iter().any(|s| s.label == "password")
    }

    fn has_recovery_code(&self) -> bool {
        self.secrets
            .iter()
            .any(|s| s.kind == "recovery_code" && s.used != Some(true))
    }
}

/// The side panel's form.
enum Form {
    New {
        generate: bool,
        mailbox: bool,
    },
    /// Editing the named account.
    Edit(String),
}

/// The New account form's values.
struct NewAccount<'form> {
    name: &'form str,
    target: &'form str,
    user: &'form str,
    email: &'form str,
    role: &'form str,
    tenant: &'form str,
    password: &'form str,
    /// The length of a generated password; `None` sends `password`.
    generate: Option<u32>,
    mailbox: bool,
    notes: &'form str,
}

/// The `account.new` arguments; empty values are left out.
fn new_args(a: &NewAccount<'_>) -> Value {
    let mut args = json!({"name": a.name});
    for (k, v) in [
        ("target", a.target),
        ("user", a.user),
        ("email", a.email),
        ("role", a.role),
        ("tenant", a.tenant),
        ("notes", a.notes),
    ] {
        let v = v.trim();
        if !v.is_empty() {
            args[k] = json!(v);
        }
    }
    match a.generate {
        Some(n) => args["gen_password"] = json!(n),
        None if !a.password.is_empty() => args["password"] = json!(a.password),
        None => (),
    }
    if a.mailbox {
        args["mailbox"] = json!("new");
    }
    args
}

/// Whether `name` is a valid account name (letters, digits, - _ . @, as the vault checks).
fn valid_account(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// Recovery codes typed whitespace- or comma-separated.
fn codes(text: &str) -> Vec<String> {
    text.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(in crate::desktop) struct AccountsPanel {
    accounts: Vec<AccountRow>,
    table: Entity<TableState<Grid>>,
    /// The selected account's name.
    selected: Option<String>,
    detail: Option<Account>,
    list_task: Option<Task<()>>,
    detail_task: Option<Task<()>>,
    action_task: Option<Task<()>>,
    error: Option<String>,
    list_error: Option<String>,
    confirm_delete: Option<String>,
    form: Option<Form>,
    f_name: Entity<InputState>,
    f_target: Entity<InputState>,
    f_user: Entity<InputState>,
    f_email: Entity<InputState>,
    f_display: Entity<InputState>,
    f_role: Entity<InputState>,
    f_tenant: Entity<InputState>,
    f_status: Entity<InputState>,
    f_tags: Entity<InputState>,
    f_password: Entity<InputState>,
    f_length: Entity<InputState>,
    f_notes: Entity<EditorState>,
    otp: Entity<InputState>,
    recovery: Entity<InputState>,
    /// Edit OTP: open, and its inputs (`OTP_FIELDS` order).
    otp_edit: bool,
    otp_fields: Vec<Entity<InputState>>,
    /// Import SATO: open, its file fields (`SATO_FILES` order), key and task.
    sato: bool,
    sato_files: Vec<Entity<InputState>>,
    /// The files copied to another machine for these fields.
    sato_copies: [Option<Picked>; SATO_FILES.len()],
    sato_key: Entity<InputState>,
    sato_task: Entity<InputState>,
    file_task: Option<Task<()>>,
    debounce: Debounce,
    _subscriptions: Vec<Subscription>,
}

/// `account.otp_set` fields: (key, label, integer).
const OTP_FIELDS: [(&str, &str, bool); 7] = [
    ("counter", "Counter", true),
    ("period", "Period s", true),
    ("digits", "Digits", true),
    ("algorithm", "SHA1, SHA256, SHA512", false),
    ("t0", "T0 (epoch)", true),
    ("kind", "totp, hotp, steam", false),
    ("secret", "New base32 secret", false),
];

/// `vault.import from=sato` file fields: (key, label).
const SATO_FILES: [(&str, &str); 3] = [
    ("accounts", "test_accounts.csv *"),
    ("task_accounts", "task_accounts.csv"),
    ("mailboxes", "mailboxes.csv"),
];

/// `account.otp_set` arguments from the filled fields, or which one is not a number.
fn otp_set_args(name: &str, values: &[String]) -> Result<Value, String> {
    let mut args = json!({"name": name});
    for ((key, label, int), value) in OTP_FIELDS.iter().zip(values) {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        args[*key] = if *int {
            json!(
                value
                    .parse::<i64>()
                    .map_err(|_| format!("{label}: enter a whole number."))?
            )
        } else {
            json!(value)
        };
    }
    if args.as_object().is_some_and(|m| m.len() == 1) {
        return Err("Change at least one OTP field.".to_owned());
    }
    Ok(args)
}

impl EventEmitter<ToolEvent> for AccountsPanel {}

impl AccountsPanel {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[
                ("Name", 140.),
                ("Target", 160.),
                ("User", 140.),
                ("Email", 200.),
                ("Role", 90.),
                ("Tenant", 90.),
                ("Persona", 110.),
                ("Profile", 110.),
                ("Mailbox", 90.),
            ]),
            window,
            cx,
        );
        let otp = secret_field("otpauth://… URI or base32 secret", window, cx);
        let recovery = secret_field("Codes, separated by spaces or commas", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                    && let Some(a) = view.accounts.get(key)
                    && view.selected.as_ref() != Some(&a.name)
                {
                    view.selected = Some(a.name.clone());
                    view.detail = None;
                    view.form = None;
                    view.otp_edit = false;
                    view.close_sato(window, cx);
                    view.confirm_delete = None;
                    for f in view.otp_fields.clone() {
                        fill(&f, "", window, cx);
                    }
                    view.load_detail(window, cx);
                    cx.notify();
                }
            }),
            cx.subscribe_in(&otp, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.add_otp(window, cx);
                }
            }),
            cx.subscribe_in(&recovery, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.add_recovery(window, cx);
                }
            }),
        ];
        Self {
            accounts: Vec::new(),
            table,
            selected: None,
            detail: None,
            list_task: None,
            detail_task: None,
            action_task: None,
            error: None,
            list_error: None,
            confirm_delete: None,
            form: None,
            f_name: field("Account name", window, cx),
            f_target: field("https://t.com", window, cx),
            f_user: field("Username", window, cx),
            f_email: field("Email", window, cx),
            f_display: field("Display name", window, cx),
            f_role: field("admin, user, …", window, cx),
            f_tenant: field("Tenant", window, cx),
            f_status: field("active, locked, …", window, cx),
            f_tags: field("tag1, tag2", window, cx),
            f_password: secret_field("Password", window, cx),
            f_length: field("24", window, cx),
            f_notes: cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("Notes")
            }),
            otp,
            recovery,
            otp_edit: false,
            otp_fields: OTP_FIELDS
                .iter()
                .map(|(key, label, _)| {
                    if *key == "secret" {
                        secret_field(label, window, cx)
                    } else {
                        field(label, window, cx)
                    }
                })
                .collect(),
            sato: false,
            sato_files: SATO_FILES
                .iter()
                .map(|(_, label)| field(label, window, cx))
                .collect(),
            sato_copies: Default::default(),
            sato_key: secret_field(
                "secret.key path or the key (default SATO_SECRET_KEY)",
                window,
                cx,
            ),
            sato_task: field("Only this SATO task id", window, cx),
            file_task: None,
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
        self.accounts.clear();
        self.selected = None;
        self.detail = None;
        self.list_task = None;
        self.detail_task = None;
        self.action_task = None;
        self.error = None;
        self.list_error = None;
        self.confirm_delete = None;
        self.form = None;
        self.otp_edit = false;
        self.close_sato(window, cx);
        self.debounce.cancel();
        for f in self
            .inputs()
            .into_iter()
            .chain(self.otp_fields.clone())
            .chain(self.sato_files.clone())
            .chain([self.sato_key.clone(), self.sato_task.clone()])
        {
            fill(&f, "", window, cx);
        }
        self.f_notes.update(cx, |s, cx| s.set_value("", window, cx));
        self.rebuild_table(cx);
    }

    fn inputs(&self) -> [Entity<InputState>; 13] {
        [
            self.f_name.clone(),
            self.f_target.clone(),
            self.f_user.clone(),
            self.f_email.clone(),
            self.f_display.clone(),
            self.f_role.clone(),
            self.f_tenant.clone(),
            self.f_status.clone(),
            self.f_tags.clone(),
            self.f_password.clone(),
            self.f_length.clone(),
            self.otp.clone(),
            self.recovery.clone(),
        ]
    }

    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_task = Some(shared::request(
            window,
            cx,
            false,
            "account.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<AccountRow>, String>, window, cx| {
                view.list_task = None;
                match result {
                    Ok(list) => {
                        view.list_error = None;
                        view.accounts = list.items;
                        view.rebuild_table(cx);
                        view.load_detail(window, cx);
                    }
                    Err(e) => view.list_error = Some(e),
                }
            },
        ));
    }

    fn rebuild_table(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .accounts
            .iter()
            .enumerate()
            .map(|(i, a)| {
                GridRow::new(
                    i,
                    [
                        &a.name, &a.target, &a.user, &a.email, &a.role, &a.tenant, &a.persona,
                        &a.profile, &a.mailbox,
                    ]
                    .map(Clone::clone),
                )
            })
            .collect();
        let key = self
            .selected
            .as_ref()
            .and_then(|n| self.accounts.iter().position(|a| &a.name == n))
            .or_else(|| (!self.accounts.is_empty()).then_some(0));
        // Set before the table selects, so its SelectRow event is a no-op.
        let prev = self.selected.clone();
        self.selected = key.map(|k| self.accounts[k].name.clone());
        if self.selected != prev {
            self.otp_edit = false;
        }
        if self.detail.as_ref().map(|d| &d.name) != self.selected.as_ref() {
            self.detail = None;
        }
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match key.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn load_detail(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else {
            self.detail = None;
            return;
        };
        self.detail_task = Some(shared::request(
            window,
            cx,
            false,
            "account.get",
            json!({"name": name}),
            move |view: &mut Self, result: Result<Account, String>, _, _| {
                view.detail_task = None;
                if view.selected.as_ref() != Some(&name) {
                    return;
                }
                match result {
                    Ok(a) => view.detail = Some(a),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    /// Runs `f` in the read-write session; `ok` runs on success, then the list and the
    /// detail reload.
    fn action(
        &mut self,
        f: &'static str,
        args: Value,
        ok: impl FnOnce(&mut Self, Value, &mut Window, &mut Context<Self>) + 'static,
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
                        ok(view, v, window, cx);
                        view.refresh(window, cx);
                    }
                    Err(e) => {
                        view.error = Some(e.clone());
                        cx.emit(ToolEvent::Error(e));
                    }
                }
            },
        ));
        cx.notify();
    }

    /// Runs `f` and copies what `pick` takes from the reply: the copied text and the Event
    /// log line. The value never shows in the window.
    fn copy(
        &mut self,
        f: &'static str,
        args: Value,
        pick: impl FnOnce(&Value) -> Option<(String, String)> + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.action(
            f,
            args,
            move |view, reply, _, cx| match pick(&reply) {
                Some((text, info)) => {
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                    cx.emit(ToolEvent::Info(info));
                }
                None => view.error = Some(format!("{f} returned no value.")),
            },
            window,
            cx,
        );
    }

    fn fail(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.error = Some(message.into());
        cx.notify();
    }

    fn copy_password(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.copy(
            "account.reveal",
            json!({"name": name, "field": "password", "kind": "password"}),
            move |r| {
                let value = r["value"].as_str()?.to_owned();
                Some((value, format!("Copied the password of {name}")))
            },
            window,
            cx,
        );
    }

    fn copy_otp(
        &mut self,
        name: String,
        kind: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let hotp = kind == "hotp";
        self.copy(
            if hotp { "account.hotp" } else { "account.totp" },
            json!({"name": name}),
            move |r| {
                let code = r["code"].as_str()?.to_owned();
                let mut info = format!("Copied the {} code of {name}", kind.to_uppercase());
                if !hotp {
                    info.push_str(&format!(" (valid {}s)", r["valid_for"]));
                }
                Some((code, info))
            },
            window,
            cx,
        );
    }

    fn copy_recovery(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.copy(
            "account.recovery_next",
            json!({"name": name, "reveal": true}),
            move |r| {
                let code = r.as_str()?.to_owned();
                Some((code, format!("Copied a recovery code of {name}")))
            },
            window,
            cx,
        );
    }

    fn delete(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        self.action(
            "account.rm",
            json!({"name": name}),
            move |_, _, _, cx| cx.emit(ToolEvent::Info(format!("Deleted account {name}"))),
            window,
            cx,
        );
    }

    fn add_otp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else {
            return;
        };
        if self.action_task.is_some() {
            return;
        }
        let text = self.otp.read(cx).value().trim().to_owned();
        if text.is_empty() {
            return self.fail("Paste an otpauth:// URI or a base32 secret.", cx);
        }
        let args = if text.starts_with("otpauth://") {
            json!({"name": name, "uri": text})
        } else {
            json!({"name": name, "secret": text})
        };
        self.action(
            "account.otp_add",
            args,
            move |view, _, window, cx| {
                fill(&view.otp, "", window, cx);
                cx.emit(ToolEvent::Info(format!("Added OTP to {name}")));
            },
            window,
            cx,
        );
    }

    /// From QR image…: reads the picked image here and sends it as base64.
    fn add_otp_qr(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else {
            return;
        };
        let generation = cx.global::<shared::Shared>().generation;
        self.file_task = Some(shared::pick_file(
            window,
            cx,
            move |view: &mut Self, result, window, cx| {
                view.file_task = None;
                if cx.global::<shared::Shared>().generation != generation
                    || view.selected.as_deref() != Some(name.as_str())
                {
                    return;
                }
                match result {
                    Ok(Some(bytes)) => {
                        use base64::Engine as _;
                        let qr = base64::engine::general_purpose::STANDARD.encode(bytes);
                        let account = name.clone();
                        view.action(
                            "account.otp_add",
                            json!({"name": name, "qr": qr}),
                            move |_, _, _, cx| {
                                cx.emit(ToolEvent::Info(format!(
                                    "Added OTP to {account} from a QR image"
                                )))
                            },
                            window,
                            cx,
                        );
                    }
                    Ok(None) => {}
                    Err(e) => view.fail(e, cx),
                }
            },
        ));
    }

    /// Opens Edit OTP filled from the account's OTP parameters.
    fn open_otp_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(o) = self.detail.as_ref().and_then(|a| a.otp.clone()) else {
            return;
        };
        let values = [
            o.counter.to_string(),
            o.period.to_string(),
            o.digits.to_string(),
            o.algorithm.clone(),
            String::new(),
            o.kind.clone(),
            String::new(),
        ];
        for (f, v) in self.otp_fields.clone().iter().zip(values) {
            fill(f, v, window, cx);
        }
        self.otp_edit = true;
        cx.notify();
    }

    fn save_otp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else {
            return;
        };
        let values: Vec<String> = self
            .otp_fields
            .iter()
            .map(|f| f.read(cx).value().to_string())
            .collect();
        match otp_set_args(&name, &values) {
            Ok(args) => self.action(
                "account.otp_set",
                args,
                move |view, _, _, cx| {
                    view.otp_edit = false;
                    cx.emit(ToolEvent::Info(format!("Saved OTP of {name}")));
                },
                window,
                cx,
            ),
            Err(e) => self.fail(e, cx),
        }
    }

    /// Picks a SATO CSV inside the project (DR-3) into file field `i`.
    fn pick_sato(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let site = cx.global::<shared::Shared>().site.as_ref();
        let remote = site.is_some_and(|s| s.host().is_some());
        self.file_task = Some(shared::pick_import_file(
            window,
            cx,
            move |view: &mut Self, picked, window, cx| {
                view.file_task = None;
                match picked {
                    // Closed meanwhile: dropping the file removes its copy.
                    Ok(Some(_)) if !view.sato => {}
                    Ok(Some(picked)) => {
                        if let Some(f) = view.sato_files.get(i) {
                            fill(f, picked.path().to_owned(), window, cx);
                        }
                        if remote && let Some(copy) = view.sato_copies.get_mut(i) {
                            *copy = Some(picked);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => view.fail(e, cx),
                }
            },
        ));
    }

    /// Closes Import SATO. The files hold credentials, so their copies on another machine are
    /// removed.
    fn close_sato(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.sato = false;
        self.file_task = None;
        for (copy, f) in self.sato_copies.iter_mut().zip(&self.sato_files) {
            // The field would go on naming the removed file.
            if let Some(copy) = copy.take()
                && f.read(cx).value().trim() == copy.path()
            {
                fill(f, "", window, cx);
            }
        }
    }

    fn import_sato(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut args = json!({"from": "sato"});
        for ((key, _), f) in SATO_FILES.iter().zip(&self.sato_files) {
            let v = f.read(cx).value().trim().to_owned();
            if !v.is_empty() {
                args[*key] = json!(v);
            }
        }
        if args.get("accounts").is_none() {
            return self.fail("Choose test_accounts.csv.", cx);
        }
        let key = self.sato_key.read(cx).value().trim().to_owned();
        if !key.is_empty() {
            args["key"] = json!(key);
        }
        let task = self.sato_task.read(cx).value().trim().to_owned();
        if !task.is_empty() {
            match task.parse::<i64>() {
                Ok(n) => args["task"] = json!(n),
                Err(_) => return self.fail("Task: enter a whole number.", cx),
            }
        }
        self.action(
            "vault.import",
            args,
            |view, reply, window, cx| {
                view.close_sato(window, cx);
                cx.emit(ToolEvent::Info(format!("SATO import: {reply}")));
            },
            window,
            cx,
        );
    }

    fn sato_panel(&self, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        let site = cx.global::<shared::Shared>().site.as_ref();
        let files = match site.and_then(Site::via) {
            None => "Files must be inside the project folder.".to_owned(),
            Some(Via::Ssh(ssh)) => format!(
                "Chosen files are copied to {} for the import and removed after it.",
                ssh.host
            ),
            Some(Via::Port(_)) => {
                "Enter paths inside the project folder on the other machine: a control port carries no files."
                    .to_owned()
            }
        };
        v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_1()
                    .child(widgets::heading("Import SATO accounts", cx))
                    .child(widgets::help_text(
                        "sato-help",
                        "SATO import",
                        format!("{files} Existing account names are skipped."),
                    )),
            )
            .children(SATO_FILES.iter().zip(&self.sato_files).enumerate().map(
                |(i, ((_, label), f))| {
                    group(
                        label,
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(widgets::input(f, label, cx)))
                            .child(
                                widgets::button(("sato-pick", i), "Choose…", cx)
                                    .ghost()
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.pick_sato(i, window, cx)
                                    })),
                            ),
                        cx,
                    )
                },
            ))
            .child(group(
                "Key",
                widgets::input(&self.sato_key, "SATO key", cx).mask_toggle(),
                cx,
            ))
            .child(group(
                "Task",
                widgets::input(&self.sato_task, "SATO task", cx),
                cx,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("sato-import", "Import", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(
                                cx.listener(|view, _, window, cx| view.import_sato(window, cx)),
                            ),
                    )
                    .child(
                        widgets::button("sato-cancel", "Cancel", cx).on_click(cx.listener(
                            |view, _, window, cx| {
                                view.close_sato(window, cx);
                                cx.notify();
                            },
                        )),
                    ),
            )
    }

    fn otp_panel(&self, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        v_flex()
            .gap_2()
            .child(widgets::heading("Edit OTP", cx))
            .children(
                OTP_FIELDS
                    .iter()
                    .zip(&self.otp_fields)
                    .map(|((key, label, _), f)| {
                        let input = widgets::input(f, label, cx);
                        group(
                            label,
                            if *key == "secret" {
                                input.mask_toggle()
                            } else {
                                input
                            },
                            cx,
                        )
                    }),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("otp-save", "Save OTP", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.save_otp(window, cx))),
                    )
                    .child(
                        widgets::button("otp-cancel", "Cancel", cx).on_click(cx.listener(
                            |view, _, _, cx| {
                                view.otp_edit = false;
                                cx.notify();
                            },
                        )),
                    ),
            )
    }

    fn add_recovery(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else {
            return;
        };
        if self.action_task.is_some() {
            return;
        }
        let codes = codes(&self.recovery.read(cx).value());
        if codes.is_empty() {
            return self.fail("Enter recovery codes, separated by spaces or commas.", cx);
        }
        self.action(
            "account.recovery_add",
            json!({"name": name, "codes": codes}),
            move |view, reply, window, cx| {
                fill(&view.recovery, "", window, cx);
                cx.emit(ToolEvent::Info(format!(
                    "Added {} recovery codes to {name}",
                    reply["added"]
                )));
            },
            window,
            cx,
        );
    }

    // MARK: Forms

    fn new_account(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.form = Some(Form::New {
            generate: true,
            mailbox: false,
        });
        self.otp_edit = false;
        self.close_sato(window, cx);
        self.confirm_delete = None;
        for f in self.inputs() {
            fill(&f, "", window, cx);
        }
        fill(&self.f_length, "24", window, cx);
        self.f_notes.update(cx, |s, cx| s.set_value("", window, cx));
        self.f_name.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(a) = self.detail.clone() else { return };
        self.otp_edit = false;
        self.close_sato(window, cx);
        self.confirm_delete = None;
        let values = [
            (&self.f_target, a.target),
            (&self.f_user, a.username),
            (&self.f_email, a.email),
            (&self.f_display, a.display_name),
            (&self.f_role, a.role),
            (&self.f_tenant, a.tenant),
            (&self.f_status, a.status),
            (&self.f_tags, a.tags.join(", ")),
            (&self.f_password, String::new()),
        ];
        for (f, v) in values {
            fill(f, v, window, cx);
        }
        self.f_notes
            .update(cx, |s, cx| s.set_value(a.notes, window, cx));
        self.form = Some(Form::Edit(a.name));
        cx.notify();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.action_task.is_some() {
            return;
        }
        match &self.form {
            Some(Form::New { generate, mailbox }) => {
                let (generate, mailbox) = (*generate, *mailbox);
                self.create(generate, mailbox, window, cx);
            }
            Some(Form::Edit(name)) => {
                let name = name.clone();
                self.save(name, window, cx);
            }
            None => (),
        }
    }

    fn create(
        &mut self,
        generate: bool,
        mailbox: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let value = |f: &Entity<InputState>| f.read(cx).value().to_string();
        let name = value(&self.f_name).trim().to_owned();
        if !valid_account(&name) {
            return self.fail("Account names use letters, digits, - _ . @.", cx);
        }
        if self.accounts.iter().any(|a| a.name == name) {
            return self.fail(format!("An account named {name} exists."), cx);
        }
        let length = if generate {
            match value(&self.f_length).trim().parse::<u32>() {
                Ok(n) if (8..=128).contains(&n) => Some(n),
                _ => return self.fail("Password length is a number from 8 to 128.", cx),
            }
        } else {
            None
        };
        let (target, user, email, role, tenant, password) = (
            value(&self.f_target),
            value(&self.f_user),
            value(&self.f_email),
            value(&self.f_role),
            value(&self.f_tenant),
            value(&self.f_password),
        );
        let notes = self.f_notes.read(cx).value().to_string();
        let args = new_args(&NewAccount {
            name: &name,
            target: &target,
            user: &user,
            email: &email,
            role: &role,
            tenant: &tenant,
            password: &password,
            generate: length,
            mailbox,
            notes: &notes,
        });
        self.action(
            "account.new",
            args,
            move |view, _, _, cx| {
                view.form = None;
                view.selected = Some(name.clone());
                cx.emit(ToolEvent::Info(format!("Created account {name}")));
            },
            window,
            cx,
        );
    }

    /// Sends every field, so a cleared field is cleared; an empty password keeps the old one.
    fn save(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let value = |f: &Entity<InputState>| f.read(cx).value().trim().to_owned();
        let mut args = json!({
            "name": name,
            "target": value(&self.f_target),
            "user": value(&self.f_user),
            "email": value(&self.f_email),
            "display_name": value(&self.f_display),
            "role": value(&self.f_role),
            "tenant": value(&self.f_tenant),
            "status": value(&self.f_status),
            "tags": csv(&value(&self.f_tags)),
            "notes": self.f_notes.read(cx).value().trim(),
        });
        let password = self.f_password.read(cx).value().to_string();
        if !password.is_empty() {
            args["password"] = json!(password);
        }
        self.action(
            "account.set",
            args,
            move |view, _, _, cx| {
                view.form = None;
                cx.emit(ToolEvent::Info(format!("Saved account {name}")));
            },
            window,
            cx,
        );
    }

    // MARK: Rendering

    fn toolbar(&self, cx: &Context<Self>) -> Div {
        let summary = match self.accounts.len() {
            1 => "1 account".to_owned(),
            n => format!("{n} accounts"),
        };
        widgets::toolbar(cx)
            .child(
                widgets::button("account-new", "New account…", cx)
                    .primary()
                    .icon(IconName::Plus)
                    .disabled(self.form.is_some())
                    .on_click(cx.listener(|view, _, window, cx| view.new_account(window, cx))),
            )
            .child(
                widgets::button("account-refresh", "Refresh", cx)
                    .ghost()
                    .icon(IconName::RefreshCw)
                    .disabled(self.list_task.is_some())
                    .on_click(cx.listener(|view, _, window, cx| view.refresh(window, cx))),
            )
            .child(
                widgets::button("account-sato", "Import SATO…", cx)
                    .ghost()
                    .on_click(cx.listener(|view, _, window, cx| {
                        if view.sato {
                            view.close_sato(window, cx);
                        } else {
                            view.sato = true;
                            view.form = None;
                            view.otp_edit = false;
                            view.confirm_delete = None;
                        }
                        cx.notify();
                    })),
            )
            .child(div().flex_1())
            .child(widgets::label(summary, cx))
    }

    fn detail(&self, a: &Account, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let busy = self.action_task.is_some();
        let otp = a.otp.as_ref().map_or_else(
            || "—".to_owned(),
            |o| {
                let mut s = format!(
                    "{} · {} · {} digits",
                    o.kind.to_uppercase(),
                    o.algorithm,
                    o.digits
                );
                if o.kind == "hotp" {
                    s.push_str(&format!(" · counter {}", o.counter));
                } else {
                    s.push_str(&format!(" · {}s", o.period));
                }
                if !o.issuer.is_empty() {
                    s.push_str(&format!(" · {}", o.issuer));
                }
                s
            },
        );
        let props = v_flex()
            .gap_1()
            .child(widgets::prop("Name", a.name.clone(), cx))
            .child(widgets::prop("Target", a.target.clone(), cx))
            .child(widgets::prop("Username", a.username.clone(), cx))
            .child(widgets::prop("Email", a.email.clone(), cx))
            .child(widgets::prop("Display name", a.display_name.clone(), cx))
            .child(widgets::prop("Role", a.role.clone(), cx))
            .child(widgets::prop("Tenant", a.tenant.clone(), cx))
            .child(widgets::prop("Status", a.status.clone(), cx))
            .child(widgets::prop("Persona", a.persona.clone(), cx))
            .child(widgets::prop(
                "Browser profile",
                a.browser_profile.clone(),
                cx,
            ))
            .child(widgets::prop("Mailbox", a.mailbox.clone(), cx))
            .child(widgets::prop("Source", a.source.clone(), cx))
            .child(widgets::prop("Tags", a.tags.join(", "), cx))
            .child(widgets::prop("Notes", a.notes.clone(), cx))
            .child(widgets::prop("Created", when(&a.created), cx))
            .child(widgets::prop("Updated", when(&a.updated), cx))
            .child(widgets::prop("OTP", otp, cx))
            .child(widgets::prop(
                "Passkeys",
                format!("{} passkeys", a.passkeys.len()),
                cx,
            ));
        let secrets = v_flex()
            .gap_1()
            .child(widgets::prop_label("Secrets", cx))
            .when(a.secrets.is_empty(), |el| {
                el.child(div().text_color(t.muted_foreground).child("—"))
            })
            .children(a.secrets.iter().map(|s| {
                let mut line = format!("{} · {} · {}", s.kind, s.label, s.value);
                if s.used == Some(true) {
                    line.push_str(" · used");
                }
                div()
                    .min_w_0()
                    .truncate()
                    .font_family(t.mono_font_family.clone())
                    .child(line)
            }));
        let name = a.name.clone();
        let (pw, otp_name, rc, rm) = (name.clone(), name.clone(), name.clone(), name.clone());
        let actions = h_flex()
            .flex_wrap()
            .gap_2()
            .child(
                widgets::button("account-copy-password", "Copy password", cx)
                    .icon(IconName::Copy)
                    .disabled(busy || !a.has_password())
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.copy_password(pw.clone(), window, cx)
                    })),
            )
            .when_some(a.otp.as_ref(), |el, o| {
                let kind = o.kind.clone();
                el.child(
                    widgets::button("account-copy-otp", "Copy OTP code", cx)
                        .icon(IconName::Copy)
                        .disabled(busy)
                        .when(kind == "hotp", |b| b.tooltip("Advances the counter"))
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.copy_otp(otp_name.clone(), kind.clone(), window, cx)
                        })),
                )
            })
            .child(
                widgets::button("account-copy-recovery", "Copy next recovery code", cx)
                    .icon(IconName::Copy)
                    .disabled(busy || !a.has_recovery_code())
                    .tooltip("Marks the code used")
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.copy_recovery(rc.clone(), window, cx)
                    })),
            )
            .child(
                widgets::button("account-edit", "Edit…", cx)
                    .icon(IconName::Settings2)
                    .disabled(busy)
                    .on_click(cx.listener(|view, _, window, cx| view.edit(window, cx))),
            )
            .child(
                widgets::button("account-delete", "Delete…", cx)
                    .danger()
                    .icon(IconName::Delete)
                    .disabled(busy)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.confirm_delete = Some(rm.clone());
                        cx.notify();
                    })),
            );
        let confirm = (self.confirm_delete.as_ref() == Some(&a.name)).then(|| {
            let rm = name.clone();
            confirm_box(
                format!("Delete account \u{201c}{}\u{201d}?", a.name),
                "Its password, secrets, OTP seeds and passkeys are deleted too.",
                widgets::button("account-delete-cancel", "Cancel", cx).on_click(cx.listener(
                    |view, _, _, cx| {
                        view.confirm_delete = None;
                        cx.notify();
                    },
                )),
                widgets::button("account-delete-confirm", "Delete", cx)
                    .danger()
                    .disabled(busy)
                    .on_click(
                        cx.listener(move |view, _, window, cx| view.delete(rm.clone(), window, cx)),
                    ),
                cx,
            )
        });
        let row =
            |label: &'static str,
             input: Input,
             id: &'static str,
             on: fn(&mut Self, &mut Window, &mut Context<Self>)| {
                group(
                    label,
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().min_w_0().child(input))
                        .child(widgets::button(id, "Add", cx).disabled(busy).on_click(
                            cx.listener(move |view, _, window, cx| on(view, window, cx)),
                        )),
                    cx,
                )
            };
        v_flex()
            .gap_4()
            .child(
                div()
                    .min_w_0()
                    .truncate()
                    .typeset(TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(a.name.clone()),
            )
            .child(props)
            .child(secrets)
            .child(actions)
            .children(confirm)
            .child(row(
                "Add OTP",
                widgets::input(&self.otp, "Add OTP", cx).mask_toggle(),
                "account-otp-add",
                Self::add_otp,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("account-otp-qr", "From QR image…", cx)
                            .ghost()
                            .disabled(busy)
                            .on_click(
                                cx.listener(|view, _, window, cx| view.add_otp_qr(window, cx)),
                            ),
                    )
                    .when(a.otp.is_some(), |el| {
                        el.child(
                            widgets::button("account-otp-edit", "Edit OTP…", cx)
                                .ghost()
                                .disabled(busy)
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.open_otp_edit(window, cx)
                                })),
                        )
                    }),
            )
            .when(self.otp_edit, |el| el.child(self.otp_panel(cx)))
            .child(row(
                "Add recovery codes",
                widgets::input(&self.recovery, "Add recovery codes", cx).mask_toggle(),
                "account-recovery-add",
                Self::add_recovery,
            ))
    }

    fn form(&self, form: &Form, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        let input = |label: &'static str, state: &Entity<InputState>| {
            group(label, widgets::input(state, label, cx), cx)
        };
        let (title, submit) = match form {
            Form::New { .. } => (
                "New account".to_owned(),
                if busy { "Creating…" } else { "Create" },
            ),
            Form::Edit(name) => (
                format!("Edit {name}"),
                if busy { "Saving…" } else { "Save" },
            ),
        };
        let mut body = v_flex().gap_4().child(widgets::heading(title, cx));
        match form {
            Form::New { generate, mailbox } => {
                body = body
                    .child(input("Name", &self.f_name))
                    .child(input("Target", &self.f_target))
                    .child(input("Username", &self.f_user))
                    .child(input("Email", &self.f_email))
                    .child(input("Role", &self.f_role))
                    .child(input("Tenant", &self.f_tenant))
                    .child(
                        h_flex()
                            .gap_3()
                            .child(
                                Checkbox::new("account-generate")
                                    .label("Generate password")
                                    .checked(*generate)
                                    .on_click(cx.listener(|view, on: &bool, _, cx| {
                                        if let Some(Form::New { generate, .. }) = &mut view.form {
                                            *generate = *on;
                                        }
                                        cx.notify();
                                    })),
                            )
                            .when(*generate, |el| {
                                el.child(widgets::label("Length", cx)).child(
                                    div().w(px(64.)).child(widgets::input(
                                        &self.f_length,
                                        "Length",
                                        cx,
                                    )),
                                )
                            }),
                    )
                    .when(!*generate, |el| {
                        el.child(group(
                            "Password",
                            widgets::input(&self.f_password, "Password", cx).mask_toggle(),
                            cx,
                        ))
                    })
                    .child(
                        Checkbox::new("account-mailbox")
                            .label("Create mailbox")
                            .checked(*mailbox)
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                if let Some(Form::New { mailbox, .. }) = &mut view.form {
                                    *mailbox = *on;
                                }
                                cx.notify();
                            })),
                    );
            }
            Form::Edit(_) => {
                body = body
                    .child(input("Target", &self.f_target))
                    .child(input("Username", &self.f_user))
                    .child(input("Email", &self.f_email))
                    .child(input("Display name", &self.f_display))
                    .child(input("Role", &self.f_role))
                    .child(input("Tenant", &self.f_tenant))
                    .child(input("Status", &self.f_status))
                    .child(input("Tags", &self.f_tags))
                    .child(group(
                        "Password",
                        h_flex()
                            .gap_1()
                            .child(div().flex_1().min_w_0().child(
                                widgets::input(&self.f_password, "Password", cx).mask_toggle(),
                            ))
                            .child(widgets::help_text(
                                "password-help",
                                "Password",
                                "An empty password keeps the stored one.",
                            )),
                        cx,
                    ));
            }
        }
        body.child(group(
            "Notes",
            editor_box(&self.f_notes, "Notes", 80., false, cx),
            cx,
        ))
        .child(
            h_flex()
                .gap_2()
                .child(
                    widgets::button("account-submit", submit, cx)
                        .primary()
                        .loading(busy)
                        .disabled(busy)
                        .on_click(cx.listener(|view, _, window, cx| view.submit(window, cx))),
                )
                .child(
                    widgets::button("account-cancel", "Cancel", cx)
                        .disabled(busy)
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.form = None;
                            cx.notify();
                        })),
                ),
        )
    }
}

impl Render for AccountsPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let detail = self
            .detail
            .as_ref()
            .filter(|d| self.selected.as_ref() == Some(&d.name));
        let side_content = match (&self.form, detail) {
            _ if self.sato => self.sato_panel(cx),
            (Some(form), _) => self.form(form, cx),
            (None, Some(a)) => self.detail(a, cx),
            (None, None) => {
                div()
                    .text_color(t.muted_foreground)
                    .child(if self.selected.is_some() {
                        "Loading…"
                    } else {
                        "Select an account."
                    })
            }
        };
        v_flex()
            .size_full()
            .min_h_0()
            .child(self.toolbar(cx))
            .when_some(self.list_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(self.error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("accounts-split")
                        .child(resizable_panel().child(if self.accounts.is_empty() {
                            widgets::empty(
                                "No accounts",
                                "Create a test account; its password, OTP seed and recovery codes stay in the project's vault.",
                                cx,
                            )
                            .child(
                                widgets::button("account-empty-new", "New account…", cx)
                                    .primary()
                                    .disabled(self.form.is_some())
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.new_account(window, cx)
                                    })),
                            )
                            .into_any_element()
                        } else {
                            grid::table(&self.table, cx)
                                .accessibility_label("Accounts")
                                .into_any_element()
                        }))
                        .child(
                            resizable_panel()
                                .size(px(380.))
                                .size_range(px(300.)..px(600.))
                                .child(side("accounts-side", side_content, cx)),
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

    fn form<'form>(
        password: &'form str,
        generate: Option<u32>,
        mailbox: bool,
    ) -> NewAccount<'form> {
        NewAccount {
            name: "alice",
            target: "t.com",
            user: "",
            email: " ",
            role: "admin",
            tenant: "",
            password,
            generate,
            mailbox,
            notes: "",
        }
    }

    #[test]
    fn otp_set_takes_filled_fields() {
        let mut values = vec![String::new(); OTP_FIELDS.len()];
        assert!(otp_set_args("a", &values).is_err(), "nothing to change");
        values[0] = "7".into();
        values[3] = "SHA256".into();
        assert_eq!(
            otp_set_args("a", &values).unwrap(),
            json!({"name": "a", "counter": 7, "algorithm": "SHA256"})
        );
        values[1] = "x".into();
        assert_eq!(
            otp_set_args("a", &values).unwrap_err(),
            "Period s: enter a whole number."
        );
    }

    #[test]
    fn new_args_leave_out_empty_fields() {
        assert_eq!(
            new_args(&form("secret", Some(24), false)),
            json!({"name": "alice", "target": "t.com", "role": "admin", "gen_password": 24})
        );
        assert_eq!(
            new_args(&form("secret", None, true)),
            json!({"name": "alice", "target": "t.com", "role": "admin", "password": "secret", "mailbox": "new"})
        );
        assert_eq!(
            new_args(&form("", None, false)),
            json!({"name": "alice", "target": "t.com", "role": "admin"})
        );
    }

    #[test]
    fn account_names_follow_the_vault_rule() {
        assert!(valid_account("alice@t.com"));
        assert!(!valid_account(""));
        assert!(!valid_account("a b"));
    }

    #[test]
    fn recovery_codes_split_on_spaces_and_commas() {
        assert_eq!(codes("a1 b2,c3\n, d4"), ["a1", "b2", "c3", "d4"]);
    }

    #[test]
    fn accounts_deserialize_from_account_get() {
        let a: Account = serde_json::from_value(json!({
            "name": "alice", "target": "t.com", "username": "", "email": "a@t.com",
            "display_name": "", "role": "admin", "tenant": "", "status": "", "mailbox": "",
            "browser_profile": "", "persona": "", "source": "user", "notes": "", "tags": ["x"],
            "created": 1_700_000_000, "updated": 1_700_000_000, "handle": "kage://acct/alice",
            "secrets": [{"kind": "password", "label": "password", "value": "‹password len=24›"},
                        {"kind": "recovery_code", "label": "rc1", "value": "‹…›", "used": false}],
            "otp": {"kind": "totp", "algorithm": "SHA1", "digits": 6, "period": 30, "counter": 0, "issuer": ""},
            "passkeys": []
        }))
        .unwrap();
        assert!(a.has_password());
        assert!(a.has_recovery_code());
        assert_eq!(a.otp.map(|o| o.digits), Some(6));
    }
}
