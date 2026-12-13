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
    /// The selected secret's label.
    selected: Option<String>,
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
    confirm_delete: Option<String>,
    /// The selected secret's revealed value (`secret.get reveal`), by label.
    revealed: Option<(String, String)>,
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
                    && view.selected.as_ref() != Some(&s.label)
                {
                    view.selected = Some(s.label.clone());
                    view.form = false;
                    view.confirm_delete = None;
                    cx.notify();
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
                    Ok(loaded) => {
                        view.list_error = None;
                        if view.account != account {
                            view.selected = None;
                            view.confirm_delete = None;
                        }
                        view.account = account;
                        view.status = Some(loaded.status);
                        view.secrets = loaded.secrets;
                        view.audit = loaded.audit;
                        view.rebuild_tables(cx);
                    }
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
            .and_then(|l| self.secrets.iter().position(|s| &s.label == l))
            .or_else(|| (!self.secrets.is_empty()).then_some(0));
        // Set before the table selects, so its SelectRow event is a no-op.
        self.selected = key.map(|k| self.secrets[k].label.clone());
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
        ok: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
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
                    Ok(_) => {
                        ok(view, cx);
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
        let mut args = self.account_arg(json!({"label": label, "value": value}));
        if !kind.is_empty() {
            args["kind"] = json!(kind);
        }
        self.action(
            "secret.set",
            args,
            move |view, cx| {
                view.form = false;
                view.selected = Some(label.clone());
                cx.emit(ToolEvent::Info(format!("Saved secret {label}")));
            },
            window,
            cx,
        );
    }

    /// Reveal (audited) or Copy: `secret.get reveal`; `copy` puts it on the clipboard instead.
    fn reveal(&mut self, label: String, copy: bool, window: &mut Window, cx: &mut Context<Self>) {
        let args = self.account_arg(json!({"label": label, "reveal": true}));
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
                            cx.emit(ToolEvent::Info(format!("Copied secret {label}")));
                        } else {
                            view.revealed = Some((label.clone(), value));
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
                        view.key_file = v["key_file"].as_str().map(str::to_owned);
                        view.refresh(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn delete(&mut self, label: String, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        let args = self.account_arg(json!({"label": label}));
        self.action(
            "secret.rm",
            args,
            move |_, cx| cx.emit(ToolEvent::Info(format!("Deleted secret {label}"))),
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
        let label = s.label.clone();
        let confirm = (self.confirm_delete.as_ref() == Some(&s.label)).then(|| {
            let rm = label.clone();
            confirm_box(
                format!("Delete secret \u{201c}{}\u{201d}?", s.label),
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
            .when_some(
                self.revealed.as_ref().filter(|(l, _)| *l == s.label),
                |el, (_, value)| el.child(widgets::prop("Revealed", value.clone(), cx)),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child({
                        let label = s.label.clone();
                        widgets::button("secret-reveal", "Reveal", cx)
                            .ghost()
                            .tooltip("Show the value (audited)")
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.reveal(label.clone(), false, window, cx)
                            }))
                    })
                    .child({
                        let label = s.label.clone();
                        widgets::button("secret-copy", "Copy", cx)
                            .ghost()
                            .tooltip("Copy the value (audited)")
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.reveal(label.clone(), true, window, cx)
                            }))
                    }),
            )
            .child(
                h_flex().child(
                    widgets::button("secret-delete", "Delete…", cx)
                        .danger()
                        .icon(IconName::Delete)
                        .disabled(busy)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.confirm_delete = Some(label.clone());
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
            .and_then(|l| self.secrets.iter().find(|s| &s.label == l));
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
                "Store tokens, cookies or tool keys (fumi.token, 2captcha.api_key, …) with New secret…. Enter an account above to list its secrets.",
                cx,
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
}
