//! Export pack…: a .kpack of exchanges (hosts or ids), issues, scope, accounts and optionally
//! their secrets (`pack.export`), staged in the project then copied where the user picks.

use std::collections::BTreeSet;

use gpui::{
    component::{
        ActiveTheme, Disableable, button::ButtonVariants, checkbox::Checkbox, h_flex,
        input::InputState, v_flex,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::{
    field, fill, identity,
    message::downloads_dir,
    shared::{self, Shared, ToolEvent},
    transfer, widgets,
};

/// What the pack holds.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct PackTarget {
    pub hosts: Vec<String>,
    pub ids: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum ExportError {
    Secrets(String),
    General(String),
}

struct PackOptions<'a> {
    include_exchanges: bool,
    issues: bool,
    scope: bool,
    accounts: &'a [String],
    secrets: Option<(&'a str, &'a str)>,
    label: &'a str,
}

/// The `pack.export` arguments (no `out`), or why they cannot be built.
fn export_args(target: &PackTarget, opts: PackOptions<'_>) -> Result<Value, ExportError> {
    if !opts.include_exchanges && !opts.issues && !opts.scope && opts.accounts.is_empty() {
        return Err(ExportError::General(
            "Select at least one item to export (exchanges, issues, scope, or accounts)."
                .to_owned(),
        ));
    }
    let mut args = json!({"issues": opts.issues, "scope": opts.scope});
    if opts.include_exchanges {
        if target.hosts.is_empty() && target.ids.is_empty() {
            args["all"] = json!(true);
        } else {
            if !target.hosts.is_empty() {
                args["hosts"] = json!(target.hosts);
            }
            if !target.ids.is_empty() {
                args["exchanges"] = json!(target.ids);
            }
        }
    }
    if !opts.accounts.is_empty() {
        args["accounts"] = json!(opts.accounts);
    }
    if let Some((p, confirm)) = opts.secrets {
        if opts.accounts.is_empty() {
            return Err(ExportError::Secrets(
                "Secrets travel with accounts: pick at least one account above.".to_owned(),
            ));
        }
        if p.is_empty() {
            return Err(ExportError::Secrets(
                "Enter a passphrase to encrypt the exported secrets.".to_owned(),
            ));
        }
        if p != confirm {
            return Err(ExportError::Secrets("Passphrases do not match.".to_owned()));
        }
        args["include_secrets"] = json!(true);
        args["passphrase"] = json!(p);
    }
    let label = opts.label.trim();
    if !label.is_empty() {
        args["label"] = json!(label);
    }
    Ok(args)
}

pub(super) struct PackExportForm {
    target: PackTarget,
    include_exchanges: bool,
    issues: bool,
    scope: bool,
    accounts: Vec<String>,
    chosen: BTreeSet<String>,
    accounts_error: Option<String>,
    accounts_task: Option<Task<()>>,
    secrets: bool,
    passphrase: Entity<InputState>,
    passphrase_confirm: Entity<InputState>,
    secrets_error: Option<String>,
    label: Entity<InputState>,
    error: Option<String>,
    notice: Option<String>,
    export_task: Option<Task<()>>,
}

impl EventEmitter<ToolEvent> for PackExportForm {}

impl PackExportForm {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            target: PackTarget::default(),
            include_exchanges: true,
            issues: true,
            scope: true,
            accounts: Vec::new(),
            chosen: BTreeSet::new(),
            accounts_error: None,
            accounts_task: None,
            secrets: false,
            passphrase: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Passphrase for the secrets")
                    .masked(true)
            }),
            passphrase_confirm: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Confirm passphrase")
                    .masked(true)
            }),
            secrets_error: None,
            label: field("Label (a note in the manifest)", window, cx),
            error: None,
            notice: None,
            export_task: None,
        }
    }

    /// Forgets the previous project's accounts and entries.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.target = PackTarget::default();
        self.include_exchanges = true;
        self.issues = true;
        self.scope = true;
        self.accounts.clear();
        self.chosen.clear();
        self.accounts_error = None;
        self.accounts_task = None;
        self.secrets = false;
        fill(&self.passphrase, "", window, cx);
        fill(&self.passphrase_confirm, "", window, cx);
        self.secrets_error = None;
        fill(&self.label, "", window, cx);
        self.error = None;
        self.notice = None;
        self.export_task = None;
        cx.notify();
    }

    pub(super) fn open(&mut self, target: PackTarget, window: &mut Window, cx: &mut Context<Self>) {
        self.target = target;
        self.include_exchanges = true;
        self.error = None;
        self.secrets_error = None;
        self.notice = None;
        self.load_accounts(window, cx);
    }

    fn load_accounts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.accounts_error = None;
        self.accounts_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move { identity::names(&mut api, "account.ls", "name").await },
            |view: &mut Self, result: Result<Vec<String>, String>, _, cx| {
                view.accounts_task = None;
                match result {
                    Ok(names) => {
                        view.chosen.retain(|a| names.contains(a));
                        view.accounts = names;
                        view.accounts_error = None;
                    }
                    Err(e) => {
                        view.accounts_error = Some(format!("Could not load vault accounts: {e}"));
                    }
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.export_task.is_some() {
            return;
        }
        let Some(site) = cx.global::<Shared>().site.clone() else {
            self.error = Some("Not connected to a project. Open a project and try again.".into());
            cx.notify();
            return;
        };
        let accounts: Vec<String> = self.chosen.iter().cloned().collect();
        let passphrase = self.passphrase.read(cx).value().to_string();
        let confirm = self.passphrase_confirm.read(cx).value().to_string();
        let label = self.label.read(cx).value().to_string();
        let args = export_args(
            &self.target,
            PackOptions {
                include_exchanges: self.include_exchanges,
                issues: self.issues,
                scope: self.scope,
                accounts: &accounts,
                secrets: self
                    .secrets
                    .then_some((passphrase.as_str(), confirm.as_str())),
                label: &label,
            },
        );
        let mut args = match args {
            Ok(a) => a,
            Err(ExportError::Secrets(e)) => {
                self.error = None;
                self.secrets_error = Some(e);
                cx.notify();
                return;
            }
            Err(ExportError::General(e)) => {
                self.secrets_error = None;
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        let name = format!("{}.kpack", site.name());
        let choice = cx.prompt_for_new_path(&downloads_dir(), Some(&name));
        self.error = None;
        self.secrets_error = None;
        self.notice = None;
        self.export_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let Ok(Some(dest)) = choice.await.map_err(|e| e.to_string())? else {
                    return Ok(None);
                };
                let shown = dest.display().to_string();
                let reply = transfer::export_staged(site, "kpack", dest, |out| async move {
                    args["out"] = json!(out);
                    super::live::call::<Value>(&mut api, false, "pack.export", args).await
                })
                .await?;
                let exchanges = reply["manifest"]["exchanges"].as_u64().unwrap_or(0);
                Ok(Some((shown, exchanges)))
            },
            |view: &mut Self, result: Result<Option<(String, u64)>, String>, window, cx| {
                view.export_task = None;
                match result {
                    Ok(Some((path, exchanges))) => {
                        fill(&view.passphrase, "", window, cx);
                        fill(&view.passphrase_confirm, "", window, cx);
                        cx.emit(ToolEvent::Info(format!(
                            "Pack saved to {path} ({exchanges} exchanges)"
                        )));
                    }
                    Ok(None) => {}
                    Err(e) => view.error = Some(format!("Export pack: {e}")),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }
}

impl Render for PackExportForm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let what = match (&self.target.hosts[..], &self.target.ids[..]) {
            ([], []) => "Include all recorded exchanges".to_owned(),
            (hosts, []) => format!("Include exchanges of {}", hosts.join(", ")),
            ([], ids) => format!("Include {} selected exchanges", ids.len()),
            (hosts, ids) => format!(
                "Include {} selected exchanges and those of {}",
                ids.len(),
                hosts.join(", ")
            ),
        };
        let issues_label = if self.include_exchanges && !self.target.hosts.is_empty() {
            "Include issues for selected hosts (excludes hostless issues)"
        } else {
            "Include all issues in project"
        };
        let exporting = self.export_task.is_some();
        let loading_accounts = self.accounts_task.is_some();
        let check = |id: &'static str, label: &'static str, on: bool, set: fn(&mut Self, bool)| {
            Checkbox::new(id)
                .label(label)
                .checked(on)
                .on_click(cx.listener(move |view, on: &bool, _, cx| {
                    set(view, *on);
                    if id == "pack-secrets" && !*on {
                        view.secrets_error = None;
                    }
                    cx.notify();
                }))
        };
        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .child(widgets::heading("Export pack", cx))
            .child(
                v_flex()
                    .id("pack-export-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .gap_3()
                    .child(
                        Checkbox::new("pack-exchanges")
                            .label(what)
                            .checked(self.include_exchanges)
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.include_exchanges = *on;
                                cx.notify();
                            })),
                    )
                    .child(check(
                        "pack-issues",
                        issues_label,
                        self.issues,
                        |v, on| v.issues = on,
                    ))
                    .child(check(
                        "pack-scope",
                        "Include scope rules",
                        self.scope,
                        |v, on| v.scope = on,
                    ))
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(widgets::prop_label("Accounts", cx))
                            .when(!self.accounts.is_empty(), |el| {
                                el.child(
                                    widgets::button("pack-accounts-all", "All", cx)
                                        .ghost()
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.chosen.extend(view.accounts.iter().cloned());
                                            view.secrets_error = None;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    widgets::button("pack-accounts-none", "None", cx)
                                        .ghost()
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.chosen.clear();
                                            cx.notify();
                                        })),
                                )
                            })
                            .when(loading_accounts, |el| {
                                el.child(widgets::label("Loading accounts…", cx))
                            }),
                    )
                    .when_some(self.accounts_error.clone(), |el, e| {
                        el.child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                                .child(
                                    widgets::button("pack-accounts-retry", "Retry", cx)
                                        .ghost()
                                        .disabled(loading_accounts)
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.load_accounts(window, cx)
                                        })),
                                ),
                        )
                    })
                    .when(
                        self.accounts.is_empty()
                            && !loading_accounts
                            && self.accounts_error.is_none(),
                        |el| el.child(widgets::label("No vault accounts.", cx)),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_3()
                            .children(self.accounts.iter().enumerate().map(|(i, a)| {
                                let name = a.clone();
                                Checkbox::new(("pack-account", i))
                                    .label(a.clone())
                                    .checked(self.chosen.contains(a))
                                    .on_click(cx.listener(move |view, on: &bool, _, cx| {
                                        if *on {
                                            view.chosen.insert(name.clone());
                                            view.secrets_error = None;
                                        } else {
                                            view.chosen.remove(&name);
                                        }
                                        cx.notify();
                                    }))
                            })),
                    )
                    .child(check(
                        "pack-secrets",
                        "Include secrets (passwords, OTP seeds, passkey keys), encrypted",
                        self.secrets,
                        |v, on| v.secrets = on,
                    ))
                    .when(self.secrets, |el| {
                        el.child(
                            v_flex()
                                .gap_2()
                                .child(
                                    widgets::input(&self.passphrase, "Passphrase", cx)
                                        .mask_toggle(),
                                )
                                .child(
                                    widgets::input(
                                        &self.passphrase_confirm,
                                        "Confirm passphrase",
                                        cx,
                                    )
                                    .mask_toggle(),
                                )
                                .when_some(self.secrets_error.clone(), |el, e| {
                                    el.child(widgets::banner(e, t.danger))
                                }),
                        )
                    })
                    .child(widgets::input(&self.label, "Label", cx).cleanable(true))
                    .when_some(self.notice.clone(), |el, n| {
                        el.child(widgets::banner(n, t.muted_foreground))
                    })
                    .when_some(self.error.clone(), |el, e| {
                        el.child(widgets::banner(e, t.danger))
                    }),
            )
            .child(
                h_flex()
                    .gap_2()
                    .justify_end()
                    .when(exporting, |el| {
                        el.child(widgets::label("Exporting pack…", cx)).child(
                            widgets::button("pack-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|v, _, _, cx| {
                                    v.export_task = None;
                                    v.notice = Some(
                                        "Export cancelled in the UI; kaged may still finish writing the file."
                                            .to_owned(),
                                    );
                                    cx.notify();
                                })),
                        )
                    })
                    .child(
                        widgets::button(
                            "pack-export",
                            if exporting { "Exporting…" } else { "Export…" },
                            cx,
                        )
                        .primary()
                        .disabled(exporting)
                        .when(exporting, |b| b.tooltip("Export in progress"))
                        .on_click(cx.listener(|v, _, window, cx| v.export(window, cx))),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn pack_arguments() {
        let target = PackTarget {
            hosts: vec!["a.test".into()],
            ids: vec![],
        };
        let alice = vec!["alice".into()];
        assert_eq!(
            export_args(
                &target,
                PackOptions {
                    include_exchanges: true,
                    issues: true,
                    scope: false,
                    accounts: &[],
                    secrets: None,
                    label: " ",
                },
            )
            .expect("valid host export"),
            json!({"issues": true, "scope": false, "hosts": ["a.test"]})
        );
        assert_eq!(
            export_args(
                &target,
                PackOptions {
                    include_exchanges: false,
                    issues: true,
                    scope: false,
                    accounts: &[],
                    secrets: None,
                    label: "",
                },
            )
            .expect("issues-only export"),
            json!({"issues": true, "scope": false})
        );
        assert!(matches!(
            export_args(
                &target,
                PackOptions {
                    include_exchanges: false,
                    issues: false,
                    scope: false,
                    accounts: &[],
                    secrets: None,
                    label: "",
                },
            ),
            Err(ExportError::General(_))
        ));
        assert!(matches!(
            export_args(
                &target,
                PackOptions {
                    include_exchanges: true,
                    issues: true,
                    scope: true,
                    accounts: &alice,
                    secrets: Some(("", "")),
                    label: "",
                },
            ),
            Err(ExportError::Secrets(_))
        ));
        assert!(matches!(
            export_args(
                &target,
                PackOptions {
                    include_exchanges: true,
                    issues: true,
                    scope: true,
                    accounts: &[],
                    secrets: Some(("pw", "pw")),
                    label: "",
                },
            ),
            Err(ExportError::Secrets(_))
        ));
        assert!(matches!(
            export_args(
                &target,
                PackOptions {
                    include_exchanges: true,
                    issues: true,
                    scope: true,
                    accounts: &alice,
                    secrets: Some(("pw", "other")),
                    label: "",
                },
            ),
            Err(ExportError::Secrets(_))
        ));
        let args = export_args(
            &target,
            PackOptions {
                include_exchanges: true,
                issues: false,
                scope: true,
                accounts: &alice,
                secrets: Some(("pw", "pw")),
                label: "x",
            },
        )
        .expect("secret export");
        assert_eq!(args["include_secrets"], true);
        assert_eq!(args["passphrase"], "pw");
        assert_eq!(args["label"], "x");
        assert_eq!(
            export_args(
                &PackTarget::default(),
                PackOptions {
                    include_exchanges: true,
                    issues: true,
                    scope: true,
                    accounts: &[],
                    secrets: None,
                    label: "",
                },
            )
            .expect("full export"),
            json!({"issues": true, "scope": true, "all": true})
        );
    }
}
