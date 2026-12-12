use super::*;

gpui::actions!(
    kage,
    [
        SwitchProject,
        Reconnect,
        Dashboard,
        ToggleLog,
        OpenSettings,
        About,
        Palette,
        Health,
        Dismiss,
        Quit
    ]
);

pub(super) fn bind(cx: &mut App) {
    let shell = Some("KageShell");
    cx.bind_keys([
        KeyBinding::new("cmd-k", Palette, shell),
        KeyBinding::new("cmd-shift-d", Dashboard, shell),
        KeyBinding::new("cmd-shift-e", ToggleLog, shell),
        KeyBinding::new("cmd-,", OpenSettings, shell),
        KeyBinding::new("escape", Dismiss, Some("KageDialog")),
        KeyBinding::new("cmd-q", Quit, None),
    ]);
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.set_menus(vec![Menu {
        name: "Kage".into(),
        disabled: false,
        items: vec![MenuItem::action("Quit Kage", Quit)],
    }]);
}

pub(super) fn dispatch(action: impl Action) -> impl Fn(&ClickEvent, &mut Window, &mut App) {
    move |_, window, cx| window.dispatch_action(action.boxed_clone(), cx)
}

impl Desktop {
    pub(super) fn show(&mut self, overlay: Overlay, window: &mut Window, cx: &mut Context<Self>) {
        self.previous = window.focused(cx);
        self.overlay = Some(overlay);
        match overlay {
            Overlay::Launcher => self.start_launcher(window, cx),
            Overlay::Settings => self.start_settings(window, cx),
            Overlay::Palette => {
                self.command.update(cx, |cmd, cx| {
                    cmd.set_query("", window, cx);
                    cmd.focus(window, cx);
                });
            }
            _ => self.modal.focus(window, cx),
        }
        cx.notify();
    }

    pub(super) fn dismiss(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.overlay.take() == Some(Overlay::Launcher) {
            self.launcher.close();
            if self.connection.project.is_none() {
                cx.quit();
                return;
            }
        }
        self.picker = None;
        self.previous
            .take()
            .unwrap_or_else(|| self.root.clone())
            .focus(window, cx);
        cx.notify();
    }

    pub(super) fn shell_actions(&self, el: Div, cx: &Context<Self>) -> Div {
        el.key_context("KageShell")
            .track_focus(&self.root)
            .on_action(cx.listener(|app, _: &Palette, w, cx| app.show(Overlay::Palette, w, cx)))
            .on_action(
                cx.listener(|app, _: &SwitchProject, w, cx| app.show(Overlay::Launcher, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &OpenSettings, w, cx| app.show(Overlay::Settings, w, cx)),
            )
            .on_action(cx.listener(|app, _: &About, w, cx| app.show(Overlay::About, w, cx)))
            .on_action(cx.listener(|app, _: &Health, w, cx| app.show(Overlay::Health, w, cx)))
            .on_action(cx.listener(|app, _: &Reconnect, w, cx| {
                if let Some(path) = app.connection.project.clone() {
                    app.connect(path, w, cx);
                }
            }))
            .on_action(cx.listener(|app, _: &Dashboard, w, cx| app.root.focus(w, cx)))
            .on_action(cx.listener(|app, _: &ToggleLog, w, cx| {
                let open = !app.connection.events.open;
                app.connection.events.set_open(open);
                if open {
                    app.filter.focus_handle(cx).focus(w, cx);
                } else {
                    app.root.focus(w, cx);
                }
                cx.notify();
            }))
    }

    fn palette(&self, cx: &Context<Self>) -> Div {
        let commands: [(&str, Box<dyn Action>); 6] = [
            ("Switch project…", Box::new(SwitchProject)),
            ("Reconnect", Box::new(Reconnect)),
            ("Dashboard", Box::new(Dashboard)),
            ("Toggle Event log", Box::new(ToggleLog)),
            ("Settings", Box::new(OpenSettings)),
            ("About Kage", Box::new(About)),
        ];
        let owner = cx.weak_entity();
        div().w_full().child(
            Command::new(&self.command)
                .max_h(px(372.))
                .bordered(false)
                .placeholder("Search commands…")
                .aria_label("Command Palette")
                .items(
                    commands
                        .iter()
                        .map(|(label, _)| CommandItem::new().label(*label)),
                )
                .on_confirm(move |index, window, cx| {
                    let _ = owner.update(cx, |app, cx| {
                        app.dismiss(window, cx);
                        window.dispatch_action(commands[index.row].1.boxed_clone(), cx);
                    });
                }),
        )
    }

    pub(super) fn overlay(&self, overlay: Overlay, window: &Window, cx: &Context<Self>) -> Div {
        let size = window.viewport_size();
        let t = cx.theme();
        let (width, height, body) = match overlay {
            Overlay::Launcher => (900., 600., self.launcher(cx)),
            Overlay::Settings => (1120., 740., self.settings(cx)),
            Overlay::Palette => (620., 440., self.palette(cx)),
            Overlay::About => (
                396.,
                226.,
                v_flex()
                    .size_full()
                    .items_center()
                    .justify_center()
                    .gap_4()
                    .child(self.lockup())
                    .child(
                        div()
                            .text_size(px(18.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("About Kage"),
                    )
                    .child(format!("Desktop client  {}", env!("CARGO_PKG_VERSION")))
                    .child(self.close_button(cx)),
            ),
            Overlay::Health => (
                580.,
                456.,
                v_flex()
                    .size_full()
                    .p_5()
                    .gap_3()
                    .child(
                        h_flex()
                            .justify_between()
                            .child("Daemon details")
                            .child(self.close_button(cx)),
                    )
                    .child(self.daemon_data(cx)),
            ),
        };
        let palette = overlay == Overlay::Palette;
        let startup = overlay == Overlay::Launcher && self.connection.project.is_none();
        let inset = if overlay == Overlay::Launcher {
            px(0.)
        } else {
            px(32.)
        };
        let panel = v_flex()
            .w(px(width).min(size.width - inset))
            .when(!palette, |el| {
                el.h(px(height).min(size.height - self.metrics.title - inset))
            })
            .bg(t.popover)
            .text_color(t.popover_foreground)
            .when(startup, |el| el.size_full())
            .when(!startup, |el| {
                el.max_h(px(height))
                    .border_1()
                    .border_color(t.input)
                    .rounded(px(5.))
                    .shadow_lg()
            })
            .overflow_hidden()
            .child(body);
        let content = animate(panel, "modal-enter", cx);
        div()
            .absolute()
            .top(self.metrics.title)
            .left_0()
            .right_0()
            .bottom_0()
            .occlude()
            .bg(self.metrics.shade)
            .child(
                v_flex()
                    .size_full()
                    .items_center()
                    .when(palette, |el| el.pt(size.height * 0.14 - self.metrics.title))
                    .when(!palette, |el| el.justify_center())
                    .key_context("KageDialog")
                    .on_action(cx.listener(|app, _: &Dismiss, w, cx| app.dismiss(w, cx)))
                    .capture_key_down(cx.listener(|app, e: &KeyDownEvent, w, cx| {
                        if e.keystroke.key == "escape" {
                            cx.stop_propagation();
                            app.dismiss(w, cx);
                        }
                    }))
                    .child(content)
                    .focus_trap("kage-dialog", &self.modal),
            )
    }

    pub(super) fn close_button(&self, cx: &Context<Self>) -> Button {
        self.button("done", "Done")
            .on_click(cx.listener(|app, _, w, cx| app.dismiss(w, cx)))
    }
}

pub(super) fn animate(el: Div, id: &'static str, cx: &App) -> AnyElement {
    if cx.reduce_motion() {
        return el.into_any_element();
    }
    el.with_animation(
        id,
        Animation::new(Duration::from_millis(110)).with_easing(|p| 1. - (1. - p).powi(3)),
        |el, p| el.opacity(0.8 + 0.2 * p),
    )
    .into_any_element()
}
