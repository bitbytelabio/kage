//! Mail: test mailboxes (fumi or OAST SMTP), their messages, codes and links.

use std::rc::Rc;

use gpui::{
    base::SelectableText,
    component::{
        ActiveTheme, Disableable, IconName, Selectable,
        button::ButtonVariants,
        h_flex, h_resizable,
        input::{EditorState, InputState},
        menu::PopupMenuItem,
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
    events, field, fill,
    grid::{self, Grid, GridRow},
    live,
    shared::{self, Debounce, Items, ToolEvent},
    widgets,
};
use super::{confirm_box, editor_box, names, side};

const PROVIDERS: [&str; 3] = ["Auto", "fumi", "oast"];
/// Messages fetched per page (`mail.ls`, newest first).
const MESSAGES: i64 = 200;

/// A `mail.ls` mailbox.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Mailbox {
    /// `kage://mail/<id>`.
    #[serde(rename = "box")]
    handle: String,
    provider: String,
    address: String,
    label: String,
    account: String,
    messages: i64,
}

/// A `mail.ls` message, or a `mail.read` one with its text.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Message {
    /// `kage://mail/<box>/<id>`.
    h: String,
    id: i64,
    from: String,
    to: String,
    subject: String,
    codes: Vec<String>,
    links: Vec<String>,
    t: i64,
    text: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct MessageMeta {
    has_more: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct MessagePage {
    items: Vec<Message>,
    meta: MessageMeta,
}

/// What one refresh loads.
struct Lists {
    boxes: Vec<Mailbox>,
    accounts: Vec<String>,
    domains: Vec<String>,
}

#[derive(Default, Deserialize)]
struct OastDomains {
    #[serde(default)]
    domains: Vec<String>,
}

pub(in crate::desktop) struct MailPanel {
    boxes: Vec<Mailbox>,
    messages: Vec<Message>,
    accounts: Vec<String>,
    domains: Vec<String>,
    domain_ix: usize,
    box_table: Entity<TableState<Grid>>,
    msg_table: Entity<TableState<Grid>>,
    /// The selected mailbox's handle.
    selected_box: Option<String>,
    /// The selected message's handle.
    selected_msg: Option<String>,
    /// The selected message as `mail.read` returned it.
    message: Option<Message>,
    /// The `before` cursor (oldest loaded message id) when `mail.ls` has older pages.
    next_before: Option<i64>,
    provider: usize,
    /// 0 = no account, else the index into `accounts` plus one.
    account_ix: usize,
    label: Entity<InputState>,
    /// New mailbox: a full address (fumi), e.g. a bug-bounty alias.
    address: Entity<InputState>,
    text: Entity<EditorState>,
    list_task: Option<Task<()>>,
    msgs_task: Option<Task<()>>,
    read_task: Option<Task<()>>,
    action_task: Option<Task<()>>,
    /// Check mail (a provider poll of the selected mailbox).
    check_task: Option<Task<()>>,
    /// Wait for mail: regexes on From and Subject, and the `mail.wait` in flight.
    wait_from: Entity<InputState>,
    wait_subject: Entity<InputState>,
    wait_task: Option<Task<()>>,
    /// The mailbox (handle) whose Delete awaits confirmation.
    confirm_delete: Option<String>,
    error: Option<String>,
    list_error: Option<String>,
    debounce: Debounce,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for MailPanel {}

impl MailPanel {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let view = cx.weak_entity();
        let box_table = grid::state(
            Grid::new(&[
                ("Address", 240.),
                ("Provider", 80.),
                ("Label", 120.),
                ("Account", 110.),
                ("Messages", 80.),
            ])
            .menu(Rc::new(move |key, menu, _, cx| {
                let Some(address) = view
                    .upgrade()
                    .and_then(|v| v.read(cx).boxes.get(key).map(|b| b.address.clone()))
                else {
                    return menu;
                };
                menu.item(
                    PopupMenuItem::new("Copy address").on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(address.clone()));
                    }),
                )
            })),
            window,
            cx,
        );
        let msg_table = grid::state(
            Grid::new(&[
                ("Time", 150.),
                ("From", 200.),
                ("Subject", 300.),
                ("Codes", 120.),
            ]),
            window,
            cx,
        );
        let subscriptions = vec![
            cx.subscribe_in(
                &box_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                        && let Some(b) = view.boxes.get(key)
                        && view.selected_box.as_ref() != Some(&b.handle)
                    {
                        view.selected_box = Some(b.handle.clone());
                        view.wait_task = None;
                        view.confirm_delete = None;
                        view.messages.clear();
                        view.selected_msg = None;
                        view.message = None;
                        view.read_task = None;
                        view.next_before = None;
                        view.rebuild_messages(window, cx);
                        view.load_messages(window, cx);
                    }
                },
            ),
            cx.subscribe_in(
                &msg_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                        && let Some(m) = view.messages.get(key)
                        && view.selected_msg.as_ref() != Some(&m.h)
                    {
                        view.selected_msg = Some(m.h.clone());
                        view.load_message(window, cx);
                    }
                },
            ),
        ];
        Self {
            boxes: Vec::new(),
            messages: Vec::new(),
            accounts: Vec::new(),
            domains: Vec::new(),
            domain_ix: 0,
            box_table,
            msg_table,
            selected_box: None,
            selected_msg: None,
            message: None,
            next_before: None,
            provider: 0,
            account_ix: 0,
            label: field("Label (optional)", window, cx),
            address: field("Address (optional)", window, cx),
            text: cx.new(|cx| EditorState::new(window, cx).soft_wrap(true)),
            list_task: None,
            msgs_task: None,
            read_task: None,
            action_task: None,
            check_task: None,
            wait_from: field("From regex", window, cx),
            wait_subject: field("Subject regex", window, cx),
            wait_task: None,
            confirm_delete: None,
            error: None,
            list_error: None,
            debounce: Debounce::default(),
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
    }

    /// Mail arrived, or a mailbox or account changed.
    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce
            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                view.refresh(window, cx)
            });
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.boxes.clear();
        self.messages.clear();
        self.accounts.clear();
        self.domains.clear();
        self.domain_ix = 0;
        self.selected_box = None;
        self.selected_msg = None;
        self.message = None;
        self.next_before = None;
        self.provider = 0;
        self.account_ix = 0;
        self.list_task = None;
        self.msgs_task = None;
        self.read_task = None;
        self.action_task = None;
        self.check_task = None;
        self.wait_task = None;
        self.confirm_delete = None;
        self.error = None;
        self.list_error = None;
        self.debounce.cancel();
        fill(&self.wait_from, "", window, cx);
        fill(&self.wait_subject, "", window, cx);
        fill(&self.label, "", window, cx);
        fill(&self.address, "", window, cx);
        self.text.update(cx, |s, cx| s.set_value("", window, cx));
        self.rebuild_boxes(cx);
        self.rebuild_messages(window, cx);
    }

    /// Reloads the mailboxes and accounts, then the selected mailbox's stored messages.
    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                let domains =
                    live::call::<OastDomains>(&mut api, true, "oast.ls", json!({"limit": 1}))
                        .await
                        .map(|d| d.domains)
                        .unwrap_or_default();
                Ok(Lists {
                    boxes: live::call::<Items<Mailbox>>(&mut api, true, "mail.ls", json!({}))
                        .await?
                        .items,
                    accounts: names(&mut api, "account.ls", "name").await?,
                    domains,
                })
            },
            |view: &mut Self, result: Result<Lists, String>, window, cx| {
                view.list_task = None;
                match result {
                    Ok(lists) => {
                        view.list_error = None;
                        let account = view
                            .account_ix
                            .checked_sub(1)
                            .and_then(|i| view.accounts.get(i))
                            .cloned();
                        view.account_ix = account
                            .and_then(|a| lists.accounts.iter().position(|x| *x == a))
                            .map_or(0, |i| i + 1);
                        view.accounts = lists.accounts;
                        view.domains = lists.domains;
                        if view.domain_ix >= view.domains.len() {
                            view.domain_ix = 0;
                        }
                        view.boxes = lists.boxes;
                        view.rebuild_boxes(cx);
                        view.load_messages(window, cx);
                    }
                    Err(e) => view.list_error = Some(e),
                }
            },
        ));
    }

    fn rebuild_boxes(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .boxes
            .iter()
            .enumerate()
            .map(|(i, b)| {
                GridRow::new(
                    i,
                    [
                        b.address.clone(),
                        b.provider.clone(),
                        b.label.clone(),
                        b.account.clone(),
                        b.messages.to_string(),
                    ],
                )
            })
            .collect();
        let key = self
            .selected_box
            .as_ref()
            .and_then(|h| self.boxes.iter().position(|b| &b.handle == h))
            .or_else(|| (!self.boxes.is_empty()).then_some(0));
        let selected = key.map(|k| self.boxes[k].handle.clone());
        if selected != self.selected_box {
            self.messages.clear();
            self.selected_msg = None;
            self.message = None;
            self.read_task = None;
            self.next_before = None;
        }
        // Set before the table selects, so its SelectRow event is a no-op.
        self.selected_box = selected;
        self.box_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match key.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn rebuild_messages(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .messages
            .iter()
            .enumerate()
            .map(|(i, m)| {
                GridRow::new(
                    i,
                    [
                        events::local_time(m.t, "%H:%M:%S %-d %b"),
                        m.from.clone(),
                        m.subject.clone(),
                        m.codes.join(", "),
                    ],
                )
                .sort_key(0, m.t)
            })
            .collect();
        // Newest first (`mail.ls newest=true`), so the newest message is at index 0.
        let key = self
            .selected_msg
            .as_ref()
            .and_then(|h| self.messages.iter().position(|m| &m.h == h))
            .or_else(|| (!self.messages.is_empty()).then_some(0));
        let selected = key.map(|k| self.messages[k].h.clone());
        let changed = selected != self.selected_msg;
        self.selected_msg = selected;
        self.msg_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match key.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        if changed
            || (self.selected_msg.is_some()
                && self.read_task.is_none()
                && self.message.as_ref().map(|m| &m.h) != self.selected_msg.as_ref())
        {
            self.load_message(window, cx);
        }
        cx.notify();
    }

    /// The selected mailbox's stored messages (no polling).
    fn load_messages(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(handle) = self.selected_box.clone() else {
            return;
        };
        let args = json!({"box": handle, "cached": true, "newest": true, "limit": MESSAGES});
        self.msgs_task = Some(shared::request(
            window,
            cx,
            false,
            "mail.ls",
            args,
            move |view: &mut Self, result: Result<MessagePage, String>, window, cx| {
                view.msgs_task = None;
                if view.selected_box.as_ref() != Some(&handle) {
                    return;
                }
                match result {
                    Ok(list) => {
                        view.messages = list.items;
                        view.next_before = list
                            .meta
                            .has_more
                            .then(|| view.messages.last().map(|m| m.id))
                            .flatten();
                        view.rebuild_messages(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    /// Loads the next older page of stored messages (before `next_before`).
    fn load_older(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.msgs_task.is_some() {
            return;
        }
        let Some(handle) = self.selected_box.clone() else {
            return;
        };
        let Some(before) = self.next_before else {
            return;
        };
        let args = json!({"box": handle, "cached": true, "newest": true, "before": before, "limit": MESSAGES});
        self.msgs_task = Some(shared::request(
            window,
            cx,
            false,
            "mail.ls",
            args,
            move |view: &mut Self, result: Result<MessagePage, String>, window, cx| {
                view.msgs_task = None;
                if view.selected_box.as_ref() != Some(&handle) {
                    return;
                }
                match result {
                    Ok(list) => {
                        view.messages.extend(list.items);
                        view.next_before = list
                            .meta
                            .has_more
                            .then(|| view.messages.last().map(|m| m.id))
                            .flatten();
                        view.rebuild_messages(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn load_message(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(h) = self.selected_msg.clone() else {
            self.message = None;
            self.text.update(cx, |s, cx| s.set_value("", window, cx));
            return;
        };
        self.read_task = Some(shared::request(
            window,
            cx,
            false,
            "mail.read",
            json!({"msg": h}),
            move |view: &mut Self, result: Result<Message, String>, window, cx| {
                view.read_task = None;
                if view.selected_msg.as_ref() != Some(&h) {
                    return;
                }
                match result {
                    Ok(m) => {
                        let text = live::unfence(&m.text).to_owned();
                        view.text.update(cx, |s, cx| s.set_value(text, window, cx));
                        view.message = Some(m);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    fn new_mailbox(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.action_task.is_some() {
            return;
        }
        let mut args = json!({});
        if self.provider > 0 {
            args["provider"] = json!(PROVIDERS[self.provider]);
        }
        let label = self.label.read(cx).value().trim().to_owned();
        if !label.is_empty() {
            args["label"] = json!(label);
        }
        let address = self.address.read(cx).value().trim().to_owned();
        if !address.is_empty() {
            args["address"] = json!(address);
        }
        if PROVIDERS[self.provider] == "oast"
            && let Some(domain) = self.domains.get(self.domain_ix)
        {
            args["domain"] = json!(domain);
        }
        if let Some(account) = self
            .account_ix
            .checked_sub(1)
            .and_then(|i| self.accounts.get(i))
        {
            args["account"] = json!(account);
        }
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "mail.new",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(reply) => {
                        cx.emit(ToolEvent::Info(format!(
                            "Created mailbox {}",
                            reply["address"].as_str().unwrap_or_default()
                        )));
                        if let Some(h) = reply["h"].as_str() {
                            view.wait_task = None;
                            view.messages.clear();
                            view.selected_msg = None;
                            view.message = None;
                            view.read_task = None;
                            view.next_before = None;
                            view.selected_box = Some(h.to_owned());
                            view.rebuild_messages(window, cx);
                        }
                        fill(&view.label, "", window, cx);
                        fill(&view.address, "", window, cx);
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

    /// Polls the provider for the selected mailbox (one request).
    fn check_mail(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(handle) = self.selected_box.clone() else {
            return;
        };
        if self.check_task.is_some() {
            return;
        }
        let args = json!({"box": handle, "newest": true, "limit": MESSAGES});
        self.error = None;
        self.check_task = Some(shared::request(
            window,
            cx,
            true,
            "mail.ls",
            args,
            move |view: &mut Self, result: Result<MessagePage, String>, window, cx| {
                view.check_task = None;
                match result {
                    Ok(list) => {
                        if view.selected_box.as_ref() == Some(&handle) {
                            view.messages = list.items;
                            view.next_before = list
                                .meta
                                .has_more
                                .then(|| view.messages.last().map(|m| m.id))
                                .flatten();
                            view.rebuild_messages(window, cx);
                        }
                        // The message counts changed.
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

    /// Deletes a mailbox (`mail.rm`: on fumi too) with its messages.
    fn delete_box(&mut self, handle: String, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        if self.action_task.is_some() {
            return;
        }
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "mail.rm",
            json!({"box": handle}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(reply) => {
                        cx.emit(ToolEvent::Info(format!(
                            "Deleted mailbox {}",
                            reply["address"].as_str().unwrap_or_default()
                        )));
                        if view.selected_box.as_ref() == Some(&handle) {
                            view.wait_task = None;
                            view.selected_box = None;
                            view.messages.clear();
                            view.selected_msg = None;
                            view.message = None;
                            view.read_task = None;
                            view.next_before = None;
                            view.rebuild_messages(window, cx);
                        }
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

    /// Wait: `mail.wait` on the selected mailbox until a message matches (again while it
    /// answers pending); pressing Wait again stops.
    fn wait(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.wait_task.take().is_some() {
            cx.notify();
            return;
        }
        let Some(handle) = self.selected_box.clone() else {
            return;
        };
        let mut args = json!({"box": handle, "timeout": 50});
        for (key, input) in [("from", &self.wait_from), ("subject", &self.wait_subject)] {
            let v = input.read(cx).value().trim().to_owned();
            if !v.is_empty() {
                args[key] = json!(v);
            }
        }
        self.error = None;
        self.wait_round(args, window, cx);
    }

    fn wait_round(&mut self, args: Value, window: &mut Window, cx: &mut Context<Self>) {
        let again = args.clone();
        self.wait_task = Some(shared::request_abortable(
            window,
            cx,
            true,
            "mail.wait",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| match result {
                Ok(v) if v["pending"].as_bool() == Some(true) => {
                    view.wait_round(again, window, cx);
                }
                Ok(v) => {
                    view.wait_task = None;
                    if let Some(code) = v["codes"]
                        .as_array()
                        .and_then(|c| c.first())
                        .and_then(Value::as_str)
                    {
                        cx.emit(ToolEvent::Info(format!("Code {code}")));
                    }
                    if let Some(h) = v["h"].as_str() {
                        view.selected_msg = Some(h.to_owned());
                        view.message = None;
                        view.read_task = None;
                        view.text.update(cx, |s, cx| s.set_value("", window, cx));
                    }
                    view.load_messages(window, cx);
                    view.refresh(window, cx);
                }
                Err(e) => {
                    view.wait_task = None;
                    view.error = Some(e);
                }
            },
        ));
        cx.notify();
    }

    // MARK: Rendering

    fn toolbar(&self, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        let checking = self.check_task.is_some();
        let mut accounts: Vec<SharedString> = vec!["None".into()];
        accounts.extend(self.accounts.iter().map(|a| SharedString::from(a.clone())));
        widgets::toolbar(cx)
            .child(widgets::label("Provider", cx))
            .child(widgets::choice(
                "mail-provider",
                &PROVIDERS,
                self.provider,
                cx,
                |view: &mut Self, i, _, cx| {
                    view.provider = i;
                    cx.notify();
                },
            ))
            .when(
                PROVIDERS[self.provider] != "fumi" && !self.domains.is_empty(),
                |el| {
                    el.child(widgets::label("Domain", cx))
                        .child(widgets::choice_list(
                            "mail-domain",
                            self.domains
                                .iter()
                                .cloned()
                                .map(SharedString::from)
                                .collect(),
                            self.domain_ix.min(self.domains.len().saturating_sub(1)),
                            cx,
                            |view: &mut Self, i, _, cx| {
                                view.domain_ix = i;
                                cx.notify();
                            },
                        ))
                },
            )
            .child(
                div()
                    .w(px(160.))
                    .child(widgets::input(&self.label, "Mailbox label", cx)),
            )
            .child(
                div()
                    .w(px(220.))
                    .child(widgets::input(&self.address, "Mailbox address", cx)),
            )
            .child(widgets::label("Account", cx))
            .child(widgets::choice_list(
                "mail-account",
                accounts,
                self.account_ix,
                cx,
                |view: &mut Self, i, _, cx| {
                    view.account_ix = i;
                    cx.notify();
                },
            ))
            .child(
                widgets::button("mail-new", "New mailbox", cx)
                    .primary()
                    .icon(IconName::Plus)
                    .loading(busy)
                    .disabled(busy)
                    .on_click(cx.listener(|view, _, window, cx| view.new_mailbox(window, cx))),
            )
            .child(div().flex_1())
            .child(
                widgets::button("mail-check", "Check mail", cx)
                    .icon(IconName::RefreshCw)
                    .loading(checking)
                    .disabled(checking || self.selected_box.is_none())
                    .tooltip("Poll the provider for this mailbox (1 request)")
                    .on_click(cx.listener(|view, _, window, cx| view.check_mail(window, cx))),
            )
            .child(
                widgets::button("mail-delete", "Delete…", cx)
                    .danger()
                    .icon(IconName::Delete)
                    .disabled(busy || self.selected_box.is_none())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.confirm_delete = view.selected_box.clone();
                        cx.notify();
                    })),
            )
    }

    /// Delete confirmation for the selected mailbox.
    fn confirm_bar(&self, cx: &Context<Self>) -> Option<Div> {
        let handle = self
            .confirm_delete
            .clone()
            .filter(|h| self.selected_box.as_ref() == Some(h))?;
        let address = self
            .boxes
            .iter()
            .find(|b| b.handle == handle)
            .map_or_else(|| handle.clone(), |b| b.address.clone());
        Some(div().px_3().py_1().child(confirm_box(
            format!("Delete mailbox \u{201c}{address}\u{201d}?"),
            "Its messages are deleted too. A fumi address is released on fumi: new mail to it is refused.",
            widgets::button("mail-delete-cancel", "Cancel", cx).on_click(cx.listener(
                |view, _, _, cx| {
                    view.confirm_delete = None;
                    cx.notify();
                },
            )),
            widgets::button("mail-delete-confirm", "Delete", cx)
                .danger()
                .disabled(self.action_task.is_some())
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.delete_box(handle.clone(), window, cx)
                })),
            cx,
        )))
    }

    /// Wait for mail: From/Subject regexes and the Wait toggle.
    fn wait_bar(&self, cx: &Context<Self>) -> Div {
        let waiting = self.wait_task.is_some();
        h_flex()
            .px_3()
            .py_1()
            .gap_2()
            .child(widgets::label("Wait for mail", cx))
            .child(
                div()
                    .w(px(200.))
                    .child(widgets::input(&self.wait_from, "Wait From regex", cx)),
            )
            .child(div().w(px(200.)).child(widgets::input(
                &self.wait_subject,
                "Wait Subject regex",
                cx,
            )))
            .child(
                widgets::button(
                    "mail-wait",
                    if waiting { "Stop waiting" } else { "Wait" },
                    cx,
                )
                .loading(waiting)
                .selected(waiting)
                .disabled(!waiting && self.selected_box.is_none())
                .tooltip("Poll until a matching message arrives (50 s per round)")
                .on_click(cx.listener(|view, _, window, cx| view.wait(window, cx))),
            )
            .child(div().flex_1())
            .when(self.next_before.is_some(), |el| {
                el.child(
                    widgets::button("mail-older", "Load older", cx)
                        .ghost()
                        .disabled(self.msgs_task.is_some())
                        .on_click(cx.listener(|view, _, window, cx| view.load_older(window, cx))),
                )
            })
    }

    fn detail(&self, m: &Message, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let codes = v_flex()
            .gap_1()
            .child(widgets::prop_label("Codes", cx))
            .when(m.codes.is_empty(), |el| {
                el.child(div().text_color(t.muted_foreground).child("—"))
            })
            .children(m.codes.iter().enumerate().map(|(i, code)| {
                let copy = code.clone();
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(code.clone()),
                    )
                    .child(
                        widgets::button(("mail-code", i), "Copy", cx)
                            .ghost()
                            .icon(IconName::Copy)
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()));
                                cx.emit(ToolEvent::Info(format!("Copied {copy}")));
                            })),
                    )
            }));
        let links = v_flex()
            .gap_1()
            .child(widgets::prop_label("Links", cx))
            .when(m.links.is_empty(), |el| {
                el.child(div().text_color(t.muted_foreground).child("—"))
            })
            .children(m.links.iter().enumerate().map(|(i, link)| {
                div()
                    .min_w_0()
                    .font_family(t.mono_font_family.clone())
                    .child(SelectableText::new(("mail-link", i), link.clone()))
            }));
        v_flex()
            .gap_4()
            .child(
                v_flex()
                    .gap_1()
                    .child(widgets::prop("Subject", m.subject.clone(), cx))
                    .child(widgets::prop("From", m.from.clone(), cx))
                    .child(widgets::prop("To", m.to.clone(), cx))
                    .child(widgets::prop(
                        "Time",
                        events::local_time(m.t, "%b %-d %Y %H:%M:%S"),
                        cx,
                    )),
            )
            .child(codes)
            .child(links)
            .child(
                v_flex()
                    .gap_1()
                    .child(widgets::prop_label("Text", cx))
                    .child(editor_box(&self.text, "Message text", 280., true, cx)),
            )
    }
}

impl Render for MailPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let message = self
            .message
            .as_ref()
            .filter(|m| self.selected_msg.as_ref() == Some(&m.h));
        let side_content = match message {
            Some(m) => self.detail(m, cx),
            None => div()
                .text_color(t.muted_foreground)
                .child(if self.selected_msg.is_some() {
                    "Loading…"
                } else {
                    "Select a message."
                }),
        };
        let body: AnyElement = if self.boxes.is_empty() {
            widgets::empty(
                "No mailboxes",
                "Create a mailbox; fumi needs a token (Settings › Mail & Captcha, or the fumi.token secret).",
                cx,
            )
            .child(
                widgets::button("mail-empty-new", "New mailbox", cx)
                    .primary()
                    .disabled(self.action_task.is_some())
                    .on_click(cx.listener(|view, _, window, cx| view.new_mailbox(window, cx))),
            )
            .into_any_element()
        } else {
            h_resizable("mail-split")
                .child(
                    resizable_panel()
                        .size(px(420.))
                        .size_range(px(240.)..px(800.))
                        .child(grid::table(&self.box_table, cx).accessibility_label("Mailboxes")),
                )
                .child(
                    resizable_panel().child(
                        div()
                            .size_full()
                            .border_l_1()
                            .border_color(t.border)
                            .child(if self.messages.is_empty() {
                                widgets::empty(
                                    "No messages",
                                    "Mail sent to the address shows here. Check mail polls the provider.",
                                    cx,
                                )
                                .child(
                                    widgets::button("mail-empty-check", "Check mail", cx)
                                        .primary()
                                        .disabled(
                                            self.check_task.is_some()
                                                || self.selected_box.is_none(),
                                        )
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.check_mail(window, cx)
                                        })),
                                )
                                .into_any_element()
                            } else {
                                grid::table(&self.msg_table, cx)
                                    .accessibility_label("Messages")
                                    .into_any_element()
                            }),
                    ),
                )
                .child(
                    resizable_panel()
                        .size(px(380.))
                        .size_range(px(300.)..px(600.))
                        .child(side("mail-side", side_content, cx)),
                )
                .into_any_element()
        };
        v_flex()
            .size_full()
            .min_h_0()
            .child(self.toolbar(cx))
            .children(self.confirm_bar(cx))
            .child(self.wait_bar(cx))
            .when_some(self.list_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(div().flex_1().min_h_0().child(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn mail_replies_deserialize() {
        let b: Mailbox = serde_json::from_value(json!({
            "box": "kage://mail/b1a2", "provider": "oast", "address": "k-1@x.oast.fun",
            "label": "", "account": "alice", "messages": 2
        }))
        .unwrap();
        assert_eq!(b.handle, "kage://mail/b1a2");
        let m: Message = serde_json::from_value(json!({
            "h": "kage://mail/b1a2/3", "box": "b1a2", "id": 3, "from": "a@t.com", "to": "k-1@x",
            "subject": "Code", "codes": ["123456"], "links": [], "t": 1_700_000_000
        }))
        .unwrap();
        assert_eq!(m.id, 3);
        assert_eq!(m.codes, ["123456"]);
        let page: MessagePage = serde_json::from_value(json!({
            "items": [{
                "h": "kage://mail/b1a2/10", "id": 10, "from": "a@t.com", "to": "k-1@x",
                "subject": "Newest", "codes": [], "links": [], "t": 1_700_000_010
            }],
            "meta": {"has_more": true}
        }))
        .unwrap();
        assert!(page.meta.has_more);
        assert_eq!(page.items[0].id, 10);
    }
}
