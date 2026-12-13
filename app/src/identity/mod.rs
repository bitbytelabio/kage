//! Identity: personas (session handling), the browser login recorder, vault accounts and
//! secrets, test mailboxes and authorization matrix jobs.

pub(super) mod accounts;
pub(super) mod authz;
pub(super) mod captcha;
pub(super) mod mail;
pub(super) mod passkeys;
pub(super) mod personas;
pub(super) mod recorder;
pub(super) mod secrets;

use gpui::{
    component::{
        ActiveTheme, h_flex,
        input::{Editor, EditorState, InputState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::{
    live::{self, Job},
    shared::{Handoff, Items, ToolEvent},
    widgets,
};

const TABS: [&str; 8] = [
    "Personas",
    "Login recorder",
    "Accounts",
    "Secrets",
    "Passkeys",
    "Mail",
    "Captcha",
    "Authz",
];

/// Whether `s` is a valid persona or profile name (`[A-Za-z0-9._-]{1,64}`, as the daemon
/// checks).
pub(super) fn valid_key(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A text field whose value is shown as dots until its reveal toggle is pressed (render it with
/// `.mask_toggle()`).
pub(super) fn secret_field(
    placeholder: &'static str,
    window: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(placeholder)
            .masked(true)
    })
}

/// The trimmed, non-empty lines of `text`.
pub(super) fn non_empty_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The trimmed, non-empty items of a comma-separated list.
pub(super) fn csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A daemon timestamp: unix seconds as local time, a string as is.
pub(super) fn when(v: &Value) -> String {
    match v {
        Value::Number(n) => n.as_i64().map_or_else(String::new, |n| {
            super::events::local_time(n, "%b %-d %Y %H:%M")
        }),
        Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

/// The `field` of every item of the read-only list function `f`.
pub(in crate::desktop) async fn names(
    api: &mut live::Api,
    f: &'static str,
    field: &'static str,
) -> Result<Vec<String>, String> {
    Ok(live::call::<Items<Value>>(api, true, f, json!({}))
        .await?
        .items
        .iter()
        .filter_map(|v| v[field].as_str().map(str::to_owned))
        .collect())
}

/// A labelled form control, label above.
pub(super) fn group(label: &'static str, control: impl IntoElement, cx: &App) -> Div {
    v_flex()
        .gap_1()
        .child(widgets::label(label, cx))
        .child(control)
}

/// A multi-line editor in a bordered box `height` tall.
pub(super) fn editor_box(
    state: &Entity<EditorState>,
    name: &'static str,
    height: f32,
    readonly: bool,
    cx: &App,
) -> Div {
    div()
        .h(px(height))
        .rounded(px(6.))
        .border_1()
        .border_color(cx.theme().border)
        .overflow_hidden()
        .child(
            Editor::new(state)
                .bordered(false)
                .readonly(readonly)
                .aria_label(name)
                .h(relative(1.)),
        )
}

/// The inline "Delete …?" box under a detail's actions.
pub(super) fn confirm_box(
    title: String,
    body: &'static str,
    cancel: impl IntoElement,
    confirm: impl IntoElement,
    cx: &App,
) -> Div {
    let t = cx.theme();
    v_flex()
        .gap_2()
        .p_3()
        .rounded(t.radius)
        .border_1()
        .border_color(t.danger.alpha(0.5))
        .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
        .child(div().text_color(t.muted_foreground).child(body))
        .child(h_flex().gap_2().child(cancel).child(confirm))
}

/// The scrolling side panel of a list.
pub(super) fn side(id: &'static str, content: impl IntoElement, cx: &App) -> Stateful<Div> {
    v_flex()
        .id(id)
        .size_full()
        .border_l_1()
        .border_color(cx.theme().border)
        .p_3()
        .overflow_y_scroll()
        .child(content)
}

pub(super) struct IdentityView {
    tab: usize,
    pub(super) personas: Entity<personas::PersonasPanel>,
    pub(super) recorder: Entity<recorder::RecorderPanel>,
    pub(super) accounts: Entity<accounts::AccountsPanel>,
    pub(super) secrets: Entity<secrets::SecretsPanel>,
    pub(super) passkeys: Entity<passkeys::PasskeysPanel>,
    pub(super) mail: Entity<mail::MailPanel>,
    pub(super) captcha: Entity<captcha::CaptchaPanel>,
    pub(super) authz: Entity<authz::AuthzPanel>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for IdentityView {}

impl IdentityView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let personas = cx.new(|cx| personas::PersonasPanel::new(window, cx));
        let authz = cx.new(|cx| authz::AuthzPanel::new(window, cx));
        // Authz lists the personas: a persona created or deleted here reloads it.
        let watch = authz.clone();
        let captcha = cx.new(|cx| captcha::CaptchaPanel::new(window, cx));
        let subscriptions = vec![
            cx.subscribe_in(&personas, window, move |_, _, e: &ToolEvent, window, cx| {
                if matches!(e, ToolEvent::Info(_)) {
                    watch.update(cx, |v, cx| v.changed(window, cx));
                }
            }),
            cx.subscribe_in(
                &captcha,
                window,
                |view, _, _: &captcha::OpenSecrets, window, cx| view.select(3, window, cx),
            ),
        ];
        Self {
            tab: 0,
            personas,
            recorder: cx.new(|cx| recorder::RecorderPanel::new(window, cx)),
            accounts: cx.new(|cx| accounts::AccountsPanel::new(window, cx)),
            secrets: cx.new(|cx| secrets::SecretsPanel::new(window, cx)),
            passkeys: cx.new(|cx| passkeys::PasskeysPanel::new(window, cx)),
            mail: cx.new(|cx| mail::MailPanel::new(window, cx)),
            captcha,
            authz,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas.update(cx, |v, cx| v.ready(window, cx));
        self.recorder.update(cx, |v, cx| v.ready(window, cx));
        self.accounts.update(cx, |v, cx| v.ready(window, cx));
        self.secrets.update(cx, |v, cx| v.ready(window, cx));
        self.passkeys.update(cx, |v, cx| v.ready(window, cx));
        self.mail.update(cx, |v, cx| v.ready(window, cx));
        self.captcha.update(cx, |v, cx| v.ready(window, cx));
        self.authz.update(cx, |v, cx| v.ready(window, cx));
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas.update(cx, |v, cx| v.reset(window, cx));
        self.recorder.update(cx, |v, cx| v.reset(window, cx));
        self.accounts.update(cx, |v, cx| v.reset(window, cx));
        self.secrets.update(cx, |v, cx| v.reset(window, cx));
        self.passkeys.update(cx, |v, cx| v.reset(window, cx));
        self.mail.update(cx, |v, cx| v.reset(window, cx));
        self.captcha.update(cx, |v, cx| v.reset(window, cx));
        self.authz.update(cx, |v, cx| v.reset(window, cx));
    }

    pub(super) fn jobs(&mut self, jobs: &[Job], window: &mut Window, cx: &mut Context<Self>) {
        self.authz.update(cx, |v, cx| v.jobs(jobs, window, cx));
    }

    /// A daemon event of `kind`.
    pub(super) fn event(&mut self, kind: &str, window: &mut Window, cx: &mut Context<Self>) {
        match kind {
            "browser-record" => {
                self.personas.update(cx, |v, cx| v.changed(window, cx));
                self.recorder.update(cx, |v, cx| v.changed(window, cx));
                self.accounts.update(cx, |v, cx| v.changed(window, cx));
                self.authz.update(cx, |v, cx| v.changed(window, cx));
            }
            "vault-reveal" => self.secrets.update(cx, |v, cx| v.changed(window, cx)),
            // Accounts list their passkeys.
            "passkey" => {
                self.secrets.update(cx, |v, cx| v.changed(window, cx));
                self.passkeys.update(cx, |v, cx| v.changed(window, cx));
                self.accounts.update(cx, |v, cx| v.changed(window, cx));
            }
            "mail" => self.mail.update(cx, |v, cx| v.changed(window, cx)),
            "captcha" => self.captcha.update(cx, |v, cx| v.changed(window, cx)),
            "browser" => {
                self.recorder.update(cx, |v, cx| v.changed(window, cx));
                self.personas.update(cx, |v, cx| v.changed(window, cx));
                // Its profile list.
                self.captcha.update(cx, |v, cx| v.changed(window, cx));
            }
            _ => (),
        }
    }

    /// "Send to Authz": shows the Authz tab with the exchange added to its targets.
    pub(super) fn open_authz(
        &mut self,
        handoff: Handoff,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Handoff::Exchange { id, .. } = handoff {
            self.select(7, window, cx);
            self.authz
                .update(cx, |v, cx| v.add_exchange(id, window, cx));
        }
    }

    /// Shows sub-tab `tab`; its lists reload, since the others may have changed them.
    fn select(&mut self, tab: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.tab = tab;
        match tab {
            0 => self.personas.update(cx, |v, cx| v.changed(window, cx)),
            1 => self.recorder.update(cx, |v, cx| v.changed(window, cx)),
            2 => self.accounts.update(cx, |v, cx| v.changed(window, cx)),
            3 => self.secrets.update(cx, |v, cx| v.changed(window, cx)),
            4 => self.passkeys.update(cx, |v, cx| v.changed(window, cx)),
            5 => self.mail.update(cx, |v, cx| v.changed(window, cx)),
            6 => self.captcha.update(cx, |v, cx| v.changed(window, cx)),
            _ => self.authz.update(cx, |v, cx| v.changed(window, cx)),
        }
        cx.notify();
    }
}

impl Render for IdentityView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let labels: Vec<SharedString> = TABS.iter().map(|&l| l.into()).collect();
        let panel = match self.tab {
            0 => self.personas.clone().into_any_element(),
            1 => self.recorder.clone().into_any_element(),
            2 => self.accounts.clone().into_any_element(),
            3 => self.secrets.clone().into_any_element(),
            4 => self.passkeys.clone().into_any_element(),
            5 => self.mail.clone().into_any_element(),
            6 => self.captcha.clone().into_any_element(),
            _ => self.authz.clone().into_any_element(),
        };
        widgets::island(cx)
            .child(widgets::toolbar(cx).child(widgets::tabs(
                "identity-tab",
                &labels,
                self.tab,
                true,
                cx,
                |view: &mut Self, i, window, cx| view.select(i, window, cx),
            )))
            .child(div().flex_1().min_h_0().child(panel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn keys_follow_the_daemon_rule() {
        assert!(valid_key("desktop"));
        assert!(valid_key("a.b_c-1"));
        assert!(!valid_key(""));
        assert!(!valid_key("a b"));
        assert!(!valid_key(&"x".repeat(65)));
    }

    #[test]
    fn lists_drop_blank_items() {
        assert_eq!(csv(" a, ,b "), ["a", "b"]);
        assert_eq!(non_empty_lines(" x \n\n y"), ["x", "y"]);
    }
}
