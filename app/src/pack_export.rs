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
    project,
    shared::{self, Shared, ToolEvent},
    transfer, widgets,
};

/// What the pack holds.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct PackTarget {
    pub hosts: Vec<String>,
    pub ids: Vec<String>,
}

/// The `pack.export` arguments (no `out`), or why they cannot be.
fn export_args(
    target: &PackTarget,
    issues: bool,
    scope: bool,
    accounts: &[String],
    secrets: Option<&str>,
    label: &str,
) -> Result<Value, String> {
    let mut args = json!({"issues": issues, "scope": scope});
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
    if !accounts.is_empty() {
        args["accounts"] = json!(accounts);
    }
    if let Some(p) = secrets {
        if p.is_empty() {
            return Err("Include secrets needs a passphrase.".to_owned());
        }
        if accounts.is_empty() {
            return Err("Secrets travel with accounts: pick at least one.".to_owned());
        }
        args["include_secrets"] = json!(true);
        args["passphrase"] = json!(p);
    }
    if !label.trim().is_empty() {
        args["label"] = json!(label.trim());
    }
    Ok(args)
}

pub(super) struct PackExportForm {
    target: PackTarget,
    issues: bool,
    scope: bool,
    accounts: Vec<String>,
    chosen: BTreeSet<String>,
    secrets: bool,
    passphrase: Entity<InputState>,
    label: Entity<InputState>,
    error: Option<String>,
    task: Option<Task<()>>,
}

impl EventEmitter<ToolEvent> for PackExportForm {}

impl PackExportForm {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            target: PackTarget::default(),
            issues: true,
            scope: true,
            accounts: Vec::new(),
            chosen: BTreeSet::new(),
            secrets: false,
            passphrase: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Passphrase for the secrets")
                    .masked(true)
            }),
            label: field("Label (a note in the manifest)", window, cx),
            error: None,
            task: None,
        }
    }

    /// Forgets the previous project's accounts and entries.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.target = PackTarget::default();
        self.issues = true;
        self.scope = true;
        self.accounts.clear();
        self.chosen.clear();
        self.secrets = false;
        fill(&self.passphrase, "", window, cx);
        fill(&self.label, "", window, cx);
        self.error = None;
        self.task = None;
        cx.notify();
    }

    pub(super) fn open(&mut self, target: PackTarget, window: &mut Window, cx: &mut Context<Self>) {
        self.target = target;
        self.error = None;
        self.task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move { identity::names(&mut api, "account.ls", "name").await },
            |view: &mut Self, result: Result<Vec<String>, String>, _, cx| {
                view.task = None;
                if let Ok(names) = result {
                    view.chosen.retain(|a| names.contains(a));
                    view.accounts = names;
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(data) = cx.global::<Shared>().data.clone() else {
            self.error = Some("Not connected to a project".into());
            cx.notify();
            return;
        };
        let accounts: Vec<String> = self.chosen.iter().cloned().collect();
        let passphrase = self.passphrase.read(cx).value().to_string();
        let args = export_args(
            &self.target,
            self.issues,
            self.scope,
            &accounts,
            self.secrets.then_some(passphrase.as_str()),
            &self.label.read(cx).value(),
        );
        let mut args = match args {
            Ok(a) => a,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        let name = format!("{}.kpack", project::display_name(&data));
        let choice = cx.prompt_for_new_path(&downloads_dir(), Some(&name));
        self.error = None;
        self.task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let Ok(Some(dest)) = choice.await.map_err(|e| e.to_string())? else {
                    return Ok(None);
                };
                let shown = dest.display().to_string();
                let reply = transfer::export_staged(data, "kpack", dest, |out| async move {
                    args["out"] = json!(out);
                    super::live::call::<Value>(&mut api, false, "pack.export", args).await
                })
                .await?;
                let exchanges = reply["manifest"]["exchanges"].as_u64().unwrap_or(0);
                Ok(Some((shown, exchanges)))
            },
            |view: &mut Self, result: Result<Option<(String, u64)>, String>, _, cx| {
                view.task = None;
                match result {
                    Ok(Some((path, exchanges))) => cx.emit(ToolEvent::Info(format!(
                        "Pack saved to {path} ({exchanges} exchanges)"
                    ))),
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
            ([], []) => "Every recorded exchange".to_owned(),
            (hosts, []) => format!("Exchanges of {}", hosts.join(", ")),
            ([], ids) => format!("{} selected exchanges", ids.len()),
            (hosts, ids) => format!("{} exchanges and those of {}", ids.len(), hosts.join(", ")),
        };
        let check = |id: &'static str, label: &'static str, on: bool, set: fn(&mut Self, bool)| {
            Checkbox::new(id)
                .label(label)
                .checked(on)
                .on_click(cx.listener(move |view, on: &bool, _, cx| {
                    set(view, *on);
                    cx.notify();
                }))
        };
        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .child(widgets::heading("Export pack", cx))
            .child(widgets::label(what, cx))
            .child(check(
                "pack-issues",
                "Include issues",
                self.issues,
                |v, on| v.issues = on,
            ))
            .child(check(
                "pack-scope",
                "Include scope rules",
                self.scope,
                |v, on| v.scope = on,
            ))
            .child(widgets::prop_label("Accounts", cx))
            .when(self.accounts.is_empty(), |el| {
                el.child(widgets::label("No vault accounts.", cx))
            })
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
                el.child(widgets::input(&self.passphrase, "Passphrase", cx).mask_toggle())
            })
            .child(widgets::input(&self.label, "Label", cx))
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(div().flex_1())
            .child(
                h_flex().justify_end().child(
                    widgets::button("pack-export", "Export…", cx)
                        .primary()
                        .disabled(self.task.is_some())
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
        assert_eq!(
            export_args(&target, true, false, &[], None, " ").unwrap(),
            json!({"issues": true, "scope": false, "hosts": ["a.test"]})
        );
        assert!(export_args(&target, true, true, &["alice".into()], Some(""), "").is_err());
        assert!(export_args(&target, true, true, &[], Some("pw"), "").is_err());
        let args = export_args(&target, false, true, &["alice".into()], Some("pw"), "x").unwrap();
        assert_eq!(args["include_secrets"], true);
        assert_eq!(args["passphrase"], "pw");
        assert_eq!(args["label"], "x");
        assert_eq!(
            export_args(&PackTarget::default(), true, true, &[], None, "").unwrap(),
            json!({"issues": true, "scope": true, "all": true})
        );
    }
}
