//! A tool opened in a window of its own (Window › Open Current Tool in New Window).

use gpui::{
    component::{ActiveTheme, TitleBar, v_flex},
    prelude::*,
    *,
};

use super::{
    Desktop, Detached,
    preferences::Tool,
    project,
    shared::{Handoff, Shared},
    tools::{self, ToolEntity},
};

pub(super) struct ToolWindow {
    view: ToolEntity,
    title: SharedString,
}

impl Render for ToolWindow {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let m = cx.global::<Shared>().metrics;
        div()
            .relative()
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
                                .mr(px(72.))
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
    /// Opens a new `tool` view in a window of its own, then hands it `handoff`.
    pub(super) fn detach(
        &mut self,
        tool: Tool,
        handoff: Option<Handoff>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(project) = self.connection.project.clone() else {
            return;
        };
        if !tools::DETACHABLE.contains(&tool) {
            return;
        }
        let traffic = self.traffic.clone();
        let prefs = self.store.prefs.clone();
        let connected = self.api.is_some();
        let title = format!("{} — {}", tool.label(), project::display_name(&project));
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::centered(None, size(px(1200.), px(800.)), cx)),
            window_min_size: Some(size(px(640.), px(420.))),
            ..TitleBar::window_options()
        };
        let open = gpui_kit::open_window(options, cx, move |window, cx| {
            window.set_window_title(&title);
            let view = ToolEntity::new(tool, &traffic, &prefs, window, cx)
                .expect("DETACHABLE holds tools with a view");
            if connected {
                view.ready(window, cx);
            }
            if let Some(h) = handoff {
                view.deliver(h, window, cx);
            }
            cx.new(|_| ToolWindow {
                view,
                title: title.into(),
            })
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = open.await;
            let _ = this.update_in(cx, |app, window, cx| match result {
                Ok((handle, root)) => {
                    let view = root.read(cx).view.clone();
                    let mut subscriptions = view.subscribe(window, cx);
                    subscriptions.push(cx.observe_release(&root, move |app, _, _| {
                        app.detached.retain(|d| d.handle != handle);
                    }));
                    app.detached.push(Detached {
                        view,
                        handle,
                        _subscriptions: subscriptions,
                    });
                }
                Err(e) => {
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
            let _ = d.handle.update(cx, |_, window, _| window.remove_window());
        }
    }
}
