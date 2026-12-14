//! A tool opened in a window of its own (Window › Open Current Tool in New Window).

use gpui::{
    component::{ActiveTheme, TitleBar, v_flex},
    prelude::*,
    *,
};

use std::{cell::Cell, rc::Rc};

use super::{
    Desktop, Detached, actions,
    preferences::Tool,
    project,
    shared::{Handoff, Shared},
    tools::{self, ToolEntity},
};

pub(super) struct ToolWindow {
    view: ToolEntity,
    title: SharedString,
    /// The main window, where shell shortcuts and menu items pressed here run.
    main: AnyWindowHandle,
    /// Holds focus when nothing in the tool does, so actions dispatch inside the KageShell
    /// key context.
    focus: FocusHandle,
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
        let m = cx.global::<Shared>().metrics;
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
                            div()
                                .flex_1()
                                .mr(px(by_os!(72., 0.)))
                                .text_center()
                                .truncate()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(self.title.clone()),
                        ),
                    )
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
        // Taken by the new window once it is built; still here if it never was.
        let pending = Rc::new(Cell::new(handoff));
        let unopened = pending.clone();
        let title = format!("{} — {}", tool.label(), project::display_name(&project));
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
                ToolWindow {
                    view,
                    title: title.into(),
                    main,
                    focus,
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
                        // A closed Repeater window's tabs go back to the main Repeater, as
                        // Burp re-attaches them.
                        let tabs = app
                            .detached
                            .iter()
                            .find(|d| d.handle == handle)
                            .map(|d| d.view.repeater_tabs(cx))
                            .unwrap_or_default();
                        app.detached.retain(|d| d.handle != handle);
                        if tabs.is_empty() {
                            return;
                        }
                        let this = cx.weak_entity();
                        cx.defer(move |cx| {
                            let _ = main.update(cx, |_, window, cx| {
                                let _ = this.update(cx, |app, cx| {
                                    app.views.repeater_adopt(tabs, window, cx)
                                });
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
            let tabs = d.view.repeater_tabs(cx);
            if !tabs.is_empty() {
                self.views.repeater_adopt_unshown(tabs, cx);
            }
            let _ = d.handle.update(cx, |_, window, _| window.remove_window());
        }
    }
}
