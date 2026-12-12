//! Mail: test mailboxes (fumi or OAST SMTP), their messages, codes and links.

use std::rc::Rc;

use gpui::{
    base::SelectableText,
    component::{
        ActiveTheme, Disableable, IconName,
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
use super::{editor_box, names, side};

const PROVIDERS: [&str; 3] = ["Auto", "fumi", "oast"];
/// Messages listed per mailbox (the most `mail.ls` returns; its default is 50).
const MESSAGES: i64 = 1000;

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
    from: String,
    to: String,
    subject: String,
    codes: Vec<String>,
    links: Vec<String>,
    t: i64,
    text: String,
}

/// What one refresh loads.
struct Lists {
    boxes: Vec<Mailbox>,
    accounts: Vec<String>,
}

pub(in crate::desktop) struct MailPanel {
    boxes: Vec<Mailbox>,
    messages: Vec<Message>,
    accounts: Vec<String>,
    box_table: Entity<TableState<Grid>>,
    msg_table: Entity<TableState<Grid>>,
    /// The selected mailbox's handle.
    selected_box: Option<String>,
    /// The selected message's handle.
    selected_msg: Option<String>,
    /// The selected message as `mail.read` returned it.
    message: Option<Message>,
    provider: usize,
    /// 0 = no account, else the index into `accounts` plus one.
    account_ix: usize,
    label: Entity<InputState>,
    text: Entity<EditorState>,
    list_task: Option<Task<()>>,
    msgs_task: Option<Task<()>>,
    read_task: Option<Task<()>>,
    action_task: Option<Task<()>>,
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
                        view.messages.clear();
                        view.selected_msg = None;
                        view.message = None;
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
            box_table,
            msg_table,
            selected_box: None,
            selected_msg: None,
            message: None,
            provider: 0,
            account_ix: 0,
            label: field("Label (optional)", window, cx),
            text: cx.new(|cx| EditorState::new(window, cx).soft_wrap(true)),
            list_task: None,
            msgs_task: None,
            read_task: None,
            action_task: None,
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
        self.selected_box = None;
        self.selected_msg = None;
        self.message = None;
        self.provider = 0;
        self.account_ix = 0;
        self.list_task = None;
        self.msgs_task = None;
        self.read_task = None;
        self.action_task = None;
        self.error = None;
        self.list_error = None;
        self.debounce.cancel();
        fill(&self.label, "", window, cx);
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
                Ok(Lists {
                    boxes: live::call::<Items<Mailbox>>(&mut api, true, "mail.ls", json!({}))
                        .await?
                        .items,
                    accounts: names(&mut api, "account.ls", "name").await?,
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
        // Newest first is the last one stored.
        let key = self
            .selected_msg
            .as_ref()
            .and_then(|h| self.messages.iter().position(|m| &m.h == h))
            .or_else(|| self.messages.len().checked_sub(1));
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
        if changed {
            self.load_message(window, cx);
        }
        cx.notify();
    }

    /// The selected mailbox's stored messages (no polling).
    fn load_messages(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(handle) = self.selected_box.clone() else {
            return;
        };
        self.msgs_task = Some(shared::request(
            window,
            cx,
            false,
            "mail.ls",
            json!({"box": handle, "cached": true, "limit": MESSAGES}),
            move |view: &mut Self, result: Result<Items<Message>, String>, window, cx| {
                view.msgs_task = None;
                if view.selected_box.as_ref() != Some(&handle) {
                    return;
                }
                match result {
                    Ok(list) => {
                        view.messages = list.items;
                        view.rebuild_messages(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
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
                        let mut line = format!(
                            "Created mailbox {}",
                            reply["address"].as_str().unwrap_or_default()
                        );
                        if let Some(warning) = reply["warning"].as_str() {
                            line.push_str(&format!(" · {warning}"));
                        }
                        cx.emit(ToolEvent::Info(line));
                        if let Some(h) = reply["h"].as_str() {
                            view.selected_box = Some(h.to_owned());
                        }
                        fill(&view.label, "", window, cx);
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

    /// Polls the provider for the selected mailbox (spends one request).
    fn check_mail(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(handle) = self.selected_box.clone() else {
            return;
        };
        if self.action_task.is_some() {
            return;
        }
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "mail.ls",
            json!({"box": handle, "limit": MESSAGES}),
            move |view: &mut Self, result: Result<Items<Message>, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(list) => {
                        if view.selected_box.as_ref() == Some(&handle) {
                            view.messages = list.items;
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

    // MARK: Rendering

    fn toolbar(&self, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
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
            .child(
                div()
                    .w(px(160.))
                    .child(widgets::input(&self.label, "Mailbox label", cx)),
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
                    .disabled(busy || self.selected_box.is_none())
                    .tooltip("Poll the provider for this mailbox (1 request)")
                    .on_click(cx.listener(|view, _, window, cx| view.check_mail(window, cx))),
            )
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
                "Create one with New mailbox; fumi needs the fumi.token secret (Secrets tab).",
                cx,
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
        assert_eq!(m.codes, ["123456"]);
    }
}
