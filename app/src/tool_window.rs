//! A tool opened in a window of its own (Window › Open Current Tool in New Window).

use gpui::{
    component::{ActiveTheme, Icon, IconName, Sizable, TitleBar, h_flex, v_flex},
    prelude::*,
    *,
};

use std::{cell::Cell, rc::Rc};

use super::{
    Desktop, Detached, actions,
    preferences::Tool,
    shared::{Handoff, Shared},
    tools::{self, ToolEntity},
    widgets,
};

pub(super) struct ToolWindow {
    view: ToolEntity,
    title: SharedString,
    /// The main window, where shell shortcuts and menu items pressed here run.
    main: AnyWindowHandle,
    /// Holds focus when nothing in the tool does, so actions dispatch inside the KageShell
    /// key context.
    focus: FocusHandle,
    /// Redraws this window when the shared daemon connection drops or returns.
    _shared: Subscription,
    /// Work in this window counts as use of the app (`--data @gui`).
    _activation: Subscription,
}

fn is_disconnected(shared: &Shared) -> bool {
    shared.site.is_some() && shared.api.is_none()
}

/// Runs `action` in the `main` window, bringing it forward unless the action works unseen.
fn forward(main: AnyWindowHandle, action: &dyn Action, cx: &mut App) {
    let activate = !actions::background(action);
    let action = action.boxed_clone();
    // The dispatching window stays borrowed until its listener returns.
    cx.defer(move |cx| {
        let _ = main.update(cx, |_, window, cx| {
            if activate {
                window.activate_window();
            }
            window.dispatch_action(action, cx);
        });
    });
}

impl Render for ToolWindow {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let shared = cx.global::<Shared>();
        let m = shared.metrics;
        let disconnected = is_disconnected(shared);
        let main = self.main;
        // Open Current Tool in New Window is not forwarded: this tool already has one.
        let root = actions::forwarded().fold(
            div().key_context("KageShell").track_focus(&self.focus),
            |el, action| {
                el.on_boxed_action(&*action, move |action, _, cx| forward(main, action, cx))
            },
        );
        root.relative()
            .size_full()
            .bg(m.frame)
            .text_color(t.foreground)
            .font_family(t.font_family.clone())
            .text_size(t.font_size)
            .line_height(px(18.).max(t.font_size + px(3.)))
            .child(
                v_flex()
                    .size_full()
                    .child(
                        TitleBar::new().h(m.title).pr_2().child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .mr(px(by_os!(72., 0.)))
                                .items_center()
                                .justify_center()
                                .gap_2()
                                .child(
                                    div()
                                        .truncate()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(self.title.clone()),
                                )
                                .when(disconnected, |el| {
                                    el.child(
                                        h_flex()
                                            .flex_none()
                                            .items_center()
                                            .gap_1()
                                            .px_2()
                                            .rounded_full()
                                            .bg(t.warning.alpha(0.15))
                                            .text_color(t.warning)
                                            .text_size(px(widgets::ui_size(cx)))
                                            .child(Icon::new(IconName::TriangleAlert).xsmall())
                                            .child("Disconnected"),
                                    )
                                }),
                        ),
                    )
                    .when(disconnected, |el| {
                        let warning = t.warning;
                        el.child(
                            h_flex()
                                .flex_none()
                                .mx(m.gutter)
                                .mb(m.gutter)
                                .px_3()
                                .py_1()
                                .gap_2()
                                .items_center()
                                .rounded(px(6.))
                                .bg(warning.alpha(0.13))
                                .text_color(warning)
                                .child(Icon::new(IconName::TriangleAlert).xsmall().flex_none())
                                .child(div().flex_1().min_w_0().truncate().child(
                                    "Disconnected from kaged — reconnecting automatically. Work in this window is kept.",
                                ))
                                .child(
                                    widgets::button("detached-reconnect", "Reconnect", cx)
                                        .on_click(move |_, _, cx| {
                                            forward(main, &actions::Reconnect, cx)
                                        }),
                                )
                                .child(
                                    widgets::button("detached-health", "Daemon details…", cx)
                                        .on_click(move |_, _, cx| {
                                            forward(main, &actions::Health, cx)
                                        }),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .mx(m.gutter)
                            .mb(m.gutter)
                            .child(self.view.any_view()),
                    ),
            )
    }
}

impl Desktop {
    /// Opens a new `tool` view in a window of its own, then hands it `handoff`. A handoff
    /// that cannot get a window goes to the main window's view, so a moved Repeater tab is
    /// never lost.
    pub(super) fn detach(
        &mut self,
        tool: Tool,
        handoff: Option<Handoff>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let project = self
            .connection
            .project
            .clone()
            .filter(|_| tools::DETACHABLE.contains(&tool));
        let Some(project) = project else {
            if let Some(h) = handoff {
                self.views.deliver(tool, h, window, cx);
            }
            return;
        };
        if tool == Tool::Collaborator {
            // Its window shows the interactions: the tab's badge counts none of them.
            self.oast_unseen = 0;
        }
        let traffic = self.traffic.clone();
        let prefs = self.store.prefs.clone();
        let connected = self.api.is_some();
        let scope = self.scope.clone();
        let jobs = self.jobs.clone();
        let main = window.window_handle();
        let desktop = cx.weak_entity();
        // Taken by the new window once it is built; still here if it never was.
        let pending = Rc::new(Cell::new(handoff));
        let unopened = pending.clone();
        let title = format!("{} — {}", tool.label(), project.title());
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::centered(None, size(px(1200.), px(800.)), cx)),
            window_min_size: Some(size(px(640.), px(420.))),
            ..TitleBar::window_options()
        };
        let open = gpui_kit::open_window(options, cx, move |window, cx| {
            window.set_window_title(&title);
            // Linux WM_CLASS / Wayland app_id: matches StartupWMClass in kage.desktop.
            window.set_app_id("kage-desktop");
            let view = ToolEntity::new(tool, &traffic, &prefs, window, cx)
                .expect("DETACHABLE holds tools with a view");
            if connected {
                view.ready(window, cx);
            }
            // The main window pushes these only when they change.
            if let Some(scope) = &scope {
                view.scope(scope, window, cx);
            }
            view.jobs(&jobs, window, cx);
            if let Some(h) = pending.take() {
                view.deliver(h, window, cx);
            }
            cx.new(|cx| {
                let focus = cx.focus_handle();
                if window.focused(cx).is_none() {
                    focus.focus(window, cx);
                }
                // A focused element that leaves the tree would leave the shortcuts dead.
                cx.on_focus_lost(window, |this: &mut ToolWindow, window, cx| {
                    this.focus.focus(window, cx)
                })
                .detach();
                let _shared = cx.observe_global::<Shared>(|_, cx| cx.notify());
                let _activation = cx.observe_window_activation(window, move |_, window, cx| {
                    if window.is_window_active() {
                        let _ = desktop.update(cx, |app, _| app.window_activated());
                    }
                });
                ToolWindow {
                    view,
                    title: title.into(),
                    main,
                    focus,
                    _shared,
                    _activation,
                }
            })
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = open.await;
            let _ = this.update_in(cx, |app, window, cx| match result {
                Ok((handle, root)) => {
                    let view = root.read(cx).view.clone();
                    let mut subscriptions = view.subscribe(window, cx);
                    subscriptions.push(cx.observe_release(&root, move |app, _, cx| {
                        // A closed Repeater or Intruder window hands its tabs or attacks back
                        // to the main window, as Burp re-attaches them.
                        let items = app
                            .detached
                            .iter()
                            .find(|d| d.handle == handle)
                            .and_then(|d| d.view.reattach_items(cx))
                            .filter(|items| !items.is_empty());
                        app.detached.retain(|d| d.handle != handle);
                        let Some(items) = items else {
                            return;
                        };
                        let this = cx.weak_entity();
                        cx.defer(move |cx| {
                            let _ = main.update(cx, |_, window, cx| {
                                let _ =
                                    this.update(cx, |app, cx| app.views.adopt(items, window, cx));
                            });
                        });
                    }));
                    app.detached.push(Detached {
                        view,
                        handle,
                        _subscriptions: subscriptions,
                    });
                }
                Err(e) => {
                    if let Some(h) = unopened.take() {
                        app.views.deliver(tool, h, window, cx);
                    }
                    app.connection.events.push(
                        super::events::Level::Error,
                        "desktop",
                        format!("Cannot open a window: {e:#}"),
                    );
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Runs `f` on every detached tool view, in its own window.
    pub(super) fn each_detached(
        &self,
        cx: &mut App,
        f: impl Fn(&ToolEntity, &mut Window, &mut App),
    ) {
        for d in &self.detached {
            let view = d.view.clone();
            let _ = d.handle.update(cx, |_, window, cx| f(&view, window, cx));
        }
    }

    /// Closes every detached window (project switch, quit).
    pub(super) fn close_detached(&mut self, cx: &mut App) {
        for d in std::mem::take(&mut self.detached) {
            if let Some(items) = d.view.reattach_items(cx).filter(|i| !i.is_empty()) {
                self.views.adopt_unshown(items, cx);
            }
            let _ = d.handle.update(cx, |_, window, _| window.remove_window());
        }
    }
}
