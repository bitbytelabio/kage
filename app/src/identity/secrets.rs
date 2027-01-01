//! Secrets: the vault's secrets (global or of an account) and its audit log.

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName,
        button::ButtonVariants,
        h_flex, h_resizable,
        input::{InputEvent, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        tooltip::Tooltip,
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::super::{
    field, fill,
    grid::{self, Grid, GridRow},
    live,
    remote::Site,
    shared::{self, Debounce, Items, ToolEvent},
    widgets,
};
use super::{confirm_box, group, secret_field, side, when};

/// A `vault.status` reply.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Status {
    path: String,
    sealed: bool,
    accounts: i64,
    secrets: i64,
    otp: i64,
    passkeys: i64,
}

/// A `secret.ls` item (value masked).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct SecretRow {
    label: String,
    kind: String,
    value: String,
    updated: Value,
}

/// Uniquely identifies a vault secret (matching `UNIQUE(account_id, kind, label)`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct SecretKey {
    account: String,
    label: String,
    kind: String,
}

impl SecretKey {
    fn of(account: &str, row: &SecretRow) -> Self {
        Self {
            account: account.to_owned(),
            label: row.label.clone(),
            kind: row.kind.clone(),
        }
    }

    fn matches(&self, account: &str, row: &SecretRow) -> bool {
        self.account == account && self.label == row.label && self.kind == row.kind
    }
}

/// Builds `secret.get` / `secret.rm` arguments for `key`, including `kind` and optional `account`.
fn secret_args(key: &SecretKey, mut args: Value) -> Value {
    if !key.account.is_empty() {
        args["account"] = json!(key.account);
    }
    args["label"] = json!(key.label);
    if !key.kind.is_empty() {
        args["kind"] = json!(key.kind);
    }
    args
}

/// A `vault.audit` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct AuditRow {
    ts: Value,
    session: String,
    action: String,
    object: String,
    revealed: bool,
}

/// What one refresh loads.
struct Loaded {
    status: Status,
    secrets: Vec<SecretRow>,
    audit: Vec<AuditRow>,
}

fn status_line(s: &Status) -> String {
    format!(
        "{} accounts · {} secrets · {} OTP · {} passkeys · sealed: {}",
        s.accounts,
        s.secrets,
        s.otp,
        s.passkeys,
        if s.sealed { "yes" } else { "no" }
    )
}

pub(in crate::desktop) struct SecretsPanel {
    status: Option<Status>,
    secrets: Vec<SecretRow>,
    audit: Vec<AuditRow>,
    table: Entity<TableState<Grid>>,
    audit_table: Entity<TableState<Grid>>,
    /// The selected secret's identity (account, label, kind).
    selected: Option<SecretKey>,
    /// The account whose secrets are listed; empty for the global ones.
    account: String,
    filter: Entity<InputState>,
    /// The New secret form is open.
    form: bool,
    f_label: Entity<InputState>,
    f_value: Entity<InputState>,
    f_kind: Entity<InputState>,
    list_task: Option<Task<()>>,
    action_task: Option<Task<()>>,
    error: Option<String>,
    list_error: Option<String>,
    confirm_delete: Option<SecretKey>,
    /// The selected secret's revealed value (`secret.get reveal`), by key.
    revealed: Option<(SecretKey, String)>,
    /// The key file `vault.seal` reported.
    key_file: Option<String>,
    debounce: Debounce,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for SecretsPanel {}

impl SecretsPanel {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[
                ("Label", 200.),
                ("Kind", 120.),
                ("Value", 320.),
                ("Updated", 150.),
            ]),
            window,
            cx,
        );
        let audit_table = grid::state(
            Grid::new(&[
                ("Time", 150.),
                ("Session", 120.),
                ("Action", 140.),
                ("Object", 260.),
                ("Revealed", 80.),
            ]),
            window,
            cx,
        );
        let filter = field("Account (empty: global secrets)", window, cx);
        let f_value = secret_field("Value", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, _, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                    && let Some(s) = view.secrets.get(key)
                {
                    let next = SecretKey::of(&view.account, s);
                    view.select_row(next, cx);
                }
            }),
            cx.subscribe_in(&filter, window, |view, _, e: &InputEvent, window, cx| {
                match e {
                    InputEvent::PressEnter { .. } => {
                        view.debounce.cancel();
                        view.refresh(window, cx);
                    }
                    // Keeps the listed account, which secrets are saved on, the one typed.
                    InputEvent::Change => {
                        view.debounce
                            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                                view.refresh(window, cx)
                            })
                    }
                    _ => (),
                }
            }),
            cx.subscribe_in(&f_value, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.create(window, cx);
                }
            }),
        ];
        Self {
            status: None,
            secrets: Vec::new(),
            audit: Vec::new(),
            table,
            audit_table,
            selected: None,
            account: String::new(),
            filter,
            form: false,
            f_label: field("Label, e.g. api_key or fumi.token", window, cx),
            f_value,
            f_kind: field("token, cookie, api_key, tool, … (optional)", window, cx),
            list_task: None,
            action_task: None,
            error: None,
            list_error: None,
            confirm_delete: None,
            revealed: None,
            key_file: None,
            debounce: Debounce::default(),
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
    }

    /// The vault changed or revealed a value (audit).
    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce
            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                view.refresh(window, cx)
            });
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.status = None;
        self.secrets.clear();
        self.audit.clear();
        self.selected = None;
        self.revealed = None;
        self.key_file = None;
        self.account.clear();
        self.form = false;
        self.list_task = None;
        self.action_task = None;
        self.error = None;
        self.list_error = None;
        self.confirm_delete = None;
        self.debounce.cancel();
        for f in [&self.filter, &self.f_label, &self.f_value, &self.f_kind] {
            fill(f, "", window, cx);
        }
        self.rebuild_tables(cx);
    }

    fn select_row(&mut self, next: SecretKey, cx: &mut Context<Self>) {
        if self.selected.as_ref() != Some(&next) {
            self.selected = Some(next);
            self.form = false;
            self.confirm_delete = None;
            self.revealed = None;
            cx.notify();
        }
    }

    fn apply_loaded(&mut self, account: String, loaded: Loaded, cx: &mut Context<Self>) {
        self.list_error = None;
        if self.account != account {
            self.selected = None;
            self.confirm_delete = None;
            self.revealed = None;
        }
        self.account = account;
        self.status = Some(loaded.status);
        self.secrets = loaded.secrets;
        self.audit = loaded.audit;
        self.rebuild_tables(cx);
    }

    fn apply_created(
        &mut self,
        account: String,
        label: String,
        fallback_kind: String,
        reply: &Value,
        cx: &mut Context<Self>,
    ) {
        let saved_kind = reply["kind"]
            .as_str()
            .filter(|k| !k.is_empty())
            .map_or(fallback_kind, str::to_owned);
        self.form = false;
        self.revealed = None;
        self.selected = Some(SecretKey {
            account,
            label: label.clone(),
            kind: saved_kind,
        });
        cx.emit(ToolEvent::Info(format!("Saved secret {label}")));
    }

    fn apply_deleted(&mut self, label: &str, cx: &mut Context<Self>) {
        self.revealed = None;
        cx.emit(ToolEvent::Info(format!("Deleted secret {label}")));
    }

    fn apply_toggle_seal(&mut self, reply: &Value) {
        self.revealed = None;
        self.key_file = reply["key_file"].as_str().map(str::to_owned);
    }

    fn revealed_value(&self, key: &SecretKey) -> Option<&str> {
        self.revealed
            .as_ref()
            .filter(|(k, _)| k == key)
            .map(|(_, value)| value.as_str())
    }

    /// Reloads the status, the secrets of the account in the filter and the audit log.
    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let account = self.filter.read(cx).value().trim().to_owned();
        let mut args = json!({});
        if !account.is_empty() {
            args["account"] = json!(account);
        }
        self.list_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                Ok(Loaded {
                    status: live::call(&mut api, true, "vault.status", json!({})).await?,
                    secrets: live::call::<Items<SecretRow>>(&mut api, true, "secret.ls", args)
                        .await?
                        .items,
                    audit: live::call::<Items<AuditRow>>(
                        &mut api,
                        true,
                        "vault.audit",
                        json!({"limit": 200}),
                    )
                    .await?
                    .items,
                })
            },
            move |view: &mut Self, result: Result<Loaded, String>, _, cx| {
                view.list_task = None;
                match result {
                    Ok(loaded) => view.apply_loaded(account, loaded, cx),
                    Err(e) => view.list_error = Some(e),
                }
            },
        ));
    }

    fn rebuild_tables(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .secrets
            .iter()
            .enumerate()
            .map(|(i, s)| {
                GridRow::new(
                    i,
                    [
                        s.label.clone(),
                        s.kind.clone(),
                        s.value.clone(),
                        when(&s.updated),
                    ],
                )
            })
            .collect();
        let key = self
            .selected
            .as_ref()
            .and_then(|sel| {
                self.secrets
                    .iter()
                    .position(|s| sel.matches(&self.account, s))
            })
            .or_else(|| (!self.secrets.is_empty()).then_some(0));
        // Set before the table selects, so its SelectRow event is a no-op.
        self.selected = key.map(|k| SecretKey::of(&self.account, &self.secrets[k]));
        if self
            .revealed
            .as_ref()
            .is_some_and(|(k, _)| self.selected.as_ref() != Some(k))
        {
            self.revealed = None;
        }
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match key.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        let audit: Vec<GridRow> = self
            .audit
            .iter()
            .enumerate()
            .map(|(i, a)| {
                GridRow::new(
                    i,
                    [
                        when(&a.ts),
                        a.session.clone(),
                        a.action.clone(),
                        a.object.clone(),
                        if a.revealed { "yes" } else { "" }.to_owned(),
                    ],
                )
            })
            .collect();
        self.audit_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(audit);
            cx.notify();
        });
        cx.notify();
    }

    /// The account of the listed secrets, if any.
    fn account_arg(&self, mut args: Value) -> Value {
        if !self.account.is_empty() {
            args["account"] = json!(self.account);
        }
        args
    }

    /// Runs `f` in the read-write session; `ok` runs on success, then the lists reload.
    fn action(
        &mut self,
        f: &'static str,
        args: Value,
        ok: impl FnOnce(&mut Self, Value, &mut Context<Self>) + 'static,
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
                        ok(view, v, cx);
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

    fn new_secret(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.form = true;
        self.confirm_delete = None;
        for f in [&self.f_label, &self.f_value, &self.f_kind] {
            fill(f, "", window, cx);
        }
        self.f_label.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn create(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.form || self.action_task.is_some() {
            return;
        }
        let label = self.f_label.read(cx).value().trim().to_owned();
        let value = self.f_value.read(cx).value().to_string();
        let kind = self.f_kind.read(cx).value().trim().to_owned();
        if label.is_empty() || value.is_empty() {
            self.error = Some("Enter a label and a value.".to_owned());
            cx.notify();
            return;
        }
        if self.filter.read(cx).value().trim() != self.account {
            self.error = Some("Press Enter to load this account first".to_owned());
            cx.notify();
            return;
        }
        let account = self.account.clone();
        let fallback_kind = if kind.is_empty() {
            if label.contains('.') {
                "tool".to_owned()
            } else {
                "token".to_owned()
            }
        } else {
            kind.clone()
        };
        let mut args = self.account_arg(json!({"label": label, "value": value}));
        if !kind.is_empty() {
            args["kind"] = json!(kind);
        }
        self.action(
            "secret.set",
            args,
            move |view, reply, cx| view.apply_created(account, label, fallback_kind, &reply, cx),
            window,
            cx,
        );
    }

    /// Reveal (audited) or Copy: `secret.get reveal`; `copy` puts it on the clipboard instead.
    fn reveal(&mut self, key: SecretKey, copy: bool, window: &mut Window, cx: &mut Context<Self>) {
        let args = secret_args(&key, json!({"reveal": true}));
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "secret.get",
            args,
            move |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.action_task = None;
                match result {
                    Ok(v) => {
                        let value = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
                        if copy {
                            cx.write_to_clipboard(ClipboardItem::new_string(value));
                            cx.emit(ToolEvent::Info(format!("Copied secret {}", key.label)));
                        } else if view.selected.as_ref() == Some(&key) {
                            view.revealed = Some((key, value));
                        }
                    }
                    // `reveal_denied` and the rest: the daemon's message.
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// Seal or Unseal the vault.
    fn toggle_seal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let seal = !self.status.as_ref().is_some_and(|s| s.sealed);
        let f = if seal { "vault.seal" } else { "vault.unseal" };
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            json!({}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(v) => {
                        view.apply_toggle_seal(&v);
                        view.refresh(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn delete(&mut self, key: SecretKey, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        let args = secret_args(&key, json!({}));
        let label = key.label.clone();
        self.action(
            "secret.rm",
            args,
            move |view, _, cx| view.apply_deleted(&label, cx),
            window,
            cx,
        );
    }

    // MARK: Rendering

    fn toolbar(&self, cx: &Context<Self>) -> Div {
        widgets::toolbar(cx)
            .child(
                widgets::button("secret-new", "New secret…", cx)
                    .primary()
                    .icon(IconName::Plus)
                    .disabled(self.form)
                    .on_click(cx.listener(|view, _, window, cx| view.new_secret(window, cx))),
            )
            .child(
                div()
                    .w(px(260.))
                    .child(widgets::input(&self.filter, "Account filter", cx)),
            )
            .child(
                widgets::button("secret-refresh", "Refresh", cx)
                    .ghost()
                    .icon(IconName::RefreshCw)
                    .disabled(self.list_task.is_some())
                    .on_click(cx.listener(|view, _, window, cx| view.refresh(window, cx))),
            )
            .child(div().flex_1())
            .when_some(self.status.as_ref(), |el, s| {
                el.child(
                    widgets::button("vault-seal", if s.sealed { "Unseal" } else { "Seal" }, cx)
                        .ghost()
                        .tooltip(if s.sealed {
                            "Store values in plaintext again"
                        } else {
                            "Encrypt secrets, OTP seeds and passkey keys at rest (AES-256-GCM)"
                        })
                        .disabled(self.action_task.is_some())
                        .on_click(cx.listener(|view, _, window, cx| view.toggle_seal(window, cx))),
                )
            })
            .when_some(self.status.as_ref(), |el, s| {
                let path = s.path.clone();
                el.child(
                    div()
                        .id("vault-status")
                        .flex_none()
                        .text_color(cx.theme().muted_foreground)
                        .child(status_line(s))
                        .tooltip(move |window, cx| Tooltip::new(path.clone()).build(window, cx)),
                )
            })
    }

    fn form(&self, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        let owner = if self.account.is_empty() {
            "Saved vault-wide.".to_owned()
        } else {
            format!("Saved on account {}.", self.account)
        };
        v_flex()
            .gap_4()
            .child(widgets::heading("New secret", cx))
            .child(group(
                "Label",
                widgets::input(&self.f_label, "Label", cx),
                cx,
            ))
            .child(group(
                "Value",
                widgets::input(&self.f_value, "Value", cx).mask_toggle(),
                cx,
            ))
            .child(group("Kind", widgets::input(&self.f_kind, "Kind", cx), cx))
            .child(widgets::label(owner, cx))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("secret-create", if busy { "Saving…" } else { "Save" }, cx)
                            .primary()
                            .loading(busy)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.create(window, cx))),
                    )
                    .child(
                        widgets::button("secret-cancel", "Cancel", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.form = false;
                                cx.notify();
                            })),
                    ),
            )
    }

    fn detail(&self, s: &SecretRow, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        let key = SecretKey::of(&self.account, s);
        let confirm = (self.confirm_delete.as_ref() == Some(&key)).then(|| {
            let rm = key.clone();
            confirm_box(
                format!("Delete secret \u{201c}{}\u{201d} ({})?", s.label, s.kind),
                "Scripts and templates using it stop resolving.",
                widgets::button("secret-delete-cancel", "Cancel", cx).on_click(cx.listener(
                    |view, _, _, cx| {
                        view.confirm_delete = None;
                        cx.notify();
                    },
                )),
                widgets::button("secret-delete-confirm", "Delete", cx)
                    .danger()
                    .disabled(busy)
                    .on_click(
                        cx.listener(move |view, _, window, cx| view.delete(rm.clone(), window, cx)),
                    ),
                cx,
            )
        });
        let reveal_key = key.clone();
        let copy_key = key.clone();
        let delete_key = key.clone();
        v_flex()
            .gap_4()
            .child(
                v_flex()
                    .gap_1()
                    .child(widgets::prop("Label", s.label.clone(), cx))
                    .child(widgets::prop("Kind", s.kind.clone(), cx))
                    .child(widgets::prop("Value", s.value.clone(), cx))
                    .child(widgets::prop("Updated", when(&s.updated), cx))
                    .child(widgets::prop(
                        "Account",
                        if self.account.is_empty() {
                            "— (vault-wide)".to_owned()
                        } else {
                            self.account.clone()
                        },
                        cx,
                    )),
            )
            .when_some(self.revealed_value(&key), |el, value| {
                el.child(widgets::prop("Revealed", value.to_owned(), cx))
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("secret-reveal", "Reveal", cx)
                            .ghost()
                            .tooltip("Show the value (audited)")
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.reveal(reveal_key.clone(), false, window, cx)
                            })),
                    )
                    .child(
                        widgets::button("secret-copy", "Copy", cx)
                            .ghost()
                            .tooltip("Copy the value (audited)")
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.reveal(copy_key.clone(), true, window, cx)
                            })),
                    ),
            )
            .child(
                h_flex().child(
                    widgets::button("secret-delete", "Delete…", cx)
                        .danger()
                        .icon(IconName::Delete)
                        .disabled(busy)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.confirm_delete = Some(delete_key.clone());
                            cx.notify();
                        })),
                ),
            )
            .children(confirm)
    }
}

impl Render for SecretsPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let height = window.viewport_size().height;
        let selected = self
            .selected
            .as_ref()
            .and_then(|sel| self.secrets.iter().find(|s| sel.matches(&self.account, s)));
        let side_content = match (self.form, selected) {
            (true, _) => self.form(cx),
            (false, Some(s)) => self.detail(s, cx),
            (false, None) => div()
                .text_color(t.muted_foreground)
                .child("Select a secret."),
        };
        let list = if self.secrets.is_empty() {
            widgets::empty(
                "No secrets",
                "Store tokens, cookies or tool keys (fumi.token, 2captcha.api_key, …). Enter an account above to list its secrets.",
                cx,
            )
            .child(
                widgets::button("secret-empty-new", "New secret…", cx)
                    .primary()
                    .disabled(self.form)
                    .on_click(cx.listener(|view, _, window, cx| view.new_secret(window, cx))),
            )
            .into_any_element()
        } else {
            grid::table(&self.table, cx)
                .accessibility_label("Secrets")
                .into_any_element()
        };
        v_flex()
            .size_full()
            .min_h_0()
            .child(self.toolbar(cx))
            .when_some(self.list_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(self.key_file.clone(), |el, f| {
                let site = cx.global::<shared::Shared>().site.as_ref();
                let f = match site.and_then(Site::host) {
                    Some(host) => format!("{f} on {host}"),
                    None => f,
                };
                el.child(widgets::banner(
                    format!(
                        "Vault sealed. Key file: {f} (keep it: values cannot be read without it)"
                    ),
                    t.warning,
                ))
            })
            .child(
                div().flex_1().min_h_0().child(
                    v_resizable("secrets-vsplit")
                        .child(
                            resizable_panel().size(height * 0.45).child(
                                h_resizable("secrets-split")
                                    .child(resizable_panel().child(list))
                                    .child(
                                        resizable_panel()
                                            .size(px(380.))
                                            .size_range(px(300.)..px(600.))
                                            .child(side("secrets-side", side_content, cx)),
                                    ),
                            ),
                        )
                        .child(
                            resizable_panel().child(
                                v_flex()
                                    .size_full()
                                    .border_t_1()
                                    .border_color(t.border)
                                    .child(
                                        h_flex()
                                            .flex_none()
                                            .px_3()
                                            .py_1()
                                            .child(widgets::prop_label("Vault audit", cx)),
                                    )
                                    .child(
                                        div().flex_1().min_h_0().child(
                                            grid::table(&self.audit_table, cx)
                                                .accessibility_label("Vault audit"),
                                        ),
                                    ),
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
    fn vault_replies_deserialize() {
        let s: Status = serde_json::from_value(json!({
            "path": "/p/vault.db", "sealed": false, "key_loaded": true, "accounts": 2,
            "secrets": 5, "otp": 1, "passkeys": 0, "schema": "1"
        }))
        .unwrap();
        assert_eq!(
            status_line(&s),
            "2 accounts · 5 secrets · 1 OTP · 0 passkeys · sealed: no"
        );
        let a: AuditRow = serde_json::from_value(json!({
            "ts": 1_700_000_000, "session": "s1", "action": "reveal",
            "object": "kage://acct/alice/secret/password", "revealed": true
        }))
        .unwrap();
        assert!(a.revealed);
    }

    #[test]
    fn secret_keys_distinguish_kinds_and_accounts_and_include_kind_in_args() {
        let token = SecretRow {
            label: "api".into(),
            kind: "token".into(),
            value: "‹token›".into(),
            updated: Value::Null,
        };
        let cookie = SecretRow {
            label: "api".into(),
            kind: "cookie".into(),
            value: "‹cookie›".into(),
            updated: Value::Null,
        };
        let global_token = SecretKey::of("", &token);
        let global_cookie = SecretKey::of("", &cookie);
        let alice_token = SecretKey::of("alice", &token);
        assert_ne!(global_token, global_cookie);
        assert_ne!(global_token, alice_token);
        assert!(global_cookie.matches("", &cookie));
        assert!(!global_cookie.matches("", &token));
        assert!(!global_token.matches("alice", &token));

        assert_eq!(
            secret_args(&global_cookie, json!({"reveal": true})),
            json!({"label": "api", "kind": "cookie", "reveal": true})
        );
        assert_eq!(
            secret_args(&alice_token, json!({})),
            json!({"account": "alice", "label": "api", "kind": "token"})
        );
    }

    fn row(label: &str, kind: &str) -> SecretRow {
        SecretRow {
            label: label.into(),
            kind: kind.into(),
            value: "‹masked›".into(),
            updated: Value::Null,
        }
    }

    fn loaded(secrets: Vec<SecretRow>) -> Loaded {
        Loaded {
            status: Status::default(),
            secrets,
            audit: Vec::new(),
        }
    }

    #[gpui_kit::test]
    async fn reset_and_transitions_clear_revealed_and_key_file(cx: &mut gpui_kit::TestAppContext) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let handle = runtime.handle().clone();
        cx.update(|cx| {
            gpui_kit::init(cx);
            let prefs = crate::desktop::preferences::Preferences::default();
            let metrics = crate::desktop::theme::apply(&prefs, None, &[], cx);
            cx.set_global(shared::Shared {
                runtime: handle,
                api: None,
                generation: 0,
                site: None,
                metrics,
                ui_size: prefs.ui_size,
            });
        });
        let (window, panel) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    cx.new(|cx| SecretsPanel::new(window, cx))
                })
            })
            .await
            .unwrap();

        let api_token = row("api_key", "token");
        let api_cookie = row("api_key", "cookie");
        let other = row("other", "token");
        let global_token = SecretKey::of("", &api_token);
        let global_cookie = SecretKey::of("", &api_cookie);
        let alice_token = SecretKey::of("alice", &api_token);
        let global_other = SecretKey::of("", &other);

        // Initial load + reveal: revealed_value matches strictly by (account, kind, label).
        cx.update_window(window, |_, _, cx| {
            panel.update(cx, |p, cx| {
                p.apply_loaded(
                    String::new(),
                    loaded(vec![api_token.clone(), api_cookie.clone(), other.clone()]),
                    cx,
                );
                p.revealed = Some((global_token.clone(), "plain-global".into()));
                assert_eq!(p.revealed_value(&global_token), Some("plain-global"));
                assert_eq!(p.revealed_value(&global_cookie), None);
                assert_eq!(p.revealed_value(&alice_token), None);
                assert_eq!(p.revealed_value(&global_other), None);

                // Refreshing the same account with the revealed secret still present keeps it
                // (e.g., vault-reveal audit refresh).
                p.apply_loaded(
                    String::new(),
                    loaded(vec![api_token.clone(), api_cookie.clone(), other.clone()]),
                    cx,
                );
                assert_eq!(p.revealed_value(&global_token), Some("plain-global"));

                // Re-selecting the same row is a no-op; switching rows via TableEvent::SelectRow
                // clears `revealed`.
                p.select_row(global_token.clone(), cx);
                assert_eq!(p.revealed_value(&global_token), Some("plain-global"));
                p.table.update(cx, |t, cx| t.set_selected_row(2, cx));
            });
        })
        .unwrap();
        cx.run_until_parked();

        cx.update_window(window, |_, _, cx| {
            panel.update(cx, |p, cx| {
                assert_eq!(p.selected.as_ref(), Some(&global_other));
                assert!(p.revealed.is_none());

                // Account-filter change clears `revealed`, `selected`, and `confirm_delete`.
                p.revealed = Some((global_other.clone(), "plain-other".into()));
                p.confirm_delete = Some(global_other.clone());
                p.apply_loaded("alice".into(), loaded(vec![api_token.clone()]), cx);
                assert!(p.revealed.is_none());
                assert!(p.confirm_delete.is_none());
                assert_eq!(p.selected.as_ref(), Some(&alice_token));

                // Overwriting via `create` success clears stale revealed plaintext.
                p.revealed = Some((alice_token.clone(), "old-plain".into()));
                p.apply_created(
                    "alice".into(),
                    "api_key".into(),
                    "token".into(),
                    &json!({"kind": "token"}),
                    cx,
                );
                assert!(p.revealed.is_none());
                assert_eq!(p.selected.as_ref(), Some(&alice_token));

                // Deleting clears `revealed`.
                p.revealed = Some((alice_token.clone(), "old-plain".into()));
                p.apply_deleted("api_key", cx);
                assert!(p.revealed.is_none());

                // Sealing clears `revealed` and records `key_file`; unsealing clears both.
                p.revealed = Some((alice_token.clone(), "old-plain".into()));
                p.apply_toggle_seal(&json!({"key_file": "/proj-a/vault.key"}));
                assert!(p.revealed.is_none());
                assert_eq!(p.key_file.as_deref(), Some("/proj-a/vault.key"));

                // Same-account refresh where revealed secret disappeared clears `revealed`.
                p.revealed = Some((alice_token.clone(), "vanished".into()));
                p.apply_loaded("alice".into(), loaded(vec![other.clone()]), cx);
                assert!(p.revealed.is_none());

                // Re-populate `revealed` and `key_file` to verify project switch `reset()`.
                p.revealed = Some((SecretKey::of("alice", &other), "proj-a-secret".into()));
                p.key_file = Some("/proj-a/vault.key".into());
            });
        })
        .unwrap();

        cx.update_window(window, |_, window, cx| {
            panel.update(cx, |p, cx| {
                p.reset(window, cx);
                assert!(p.revealed.is_none());
                assert!(p.key_file.is_none());
                assert!(p.selected.is_none());
                assert!(p.account.is_empty());
            });
        })
        .unwrap();

        // Unsealing clears `key_file` when reply omits it.
        cx.update_window(window, |_, _, cx| {
            panel.update(cx, |p, _| {
                p.key_file = Some("/proj-b/vault.key".into());
                p.revealed = Some((global_token.clone(), "plain".into()));
                p.apply_toggle_seal(&json!({}));
                assert!(p.revealed.is_none());
                assert!(p.key_file.is_none());
            });
        })
        .unwrap();
    }
}
