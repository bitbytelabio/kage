use super::*;

gpui::actions!(
    kage,
    [
        SwitchProject,
        Reconnect,
        GoDashboard,
        GoTarget,
        GoProxy,
        GoIntruder,
        GoRepeater,
        GoCollaborator,
        GoSequencer,
        GoDecoder,
        GoComparer,
        GoLogger,
        GoOrganizer,
        GoDiscover,
        SendToRepeater,
        SendToIntruder,
        SendRequest,
        ToggleLog,
        ToggleIssues,
        RefreshLive,
        RestartDaemon,
        StopDaemon,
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
        KeyBinding::new("cmd-shift-d", GoDashboard, shell),
        KeyBinding::new("cmd-1", GoDashboard, shell),
        KeyBinding::new("cmd-2", GoTarget, shell),
        KeyBinding::new("cmd-3", GoProxy, shell),
        KeyBinding::new("cmd-4", GoIntruder, shell),
        KeyBinding::new("cmd-5", GoRepeater, shell),
        KeyBinding::new("cmd-6", GoCollaborator, shell),
        KeyBinding::new("cmd-7", GoSequencer, shell),
        KeyBinding::new("cmd-8", GoDecoder, shell),
        KeyBinding::new("cmd-9", GoComparer, shell),
        KeyBinding::new("cmd-r", SendToRepeater, Some("KageHistory")),
        KeyBinding::new("cmd-i", SendToIntruder, Some("KageHistory")),
        KeyBinding::new("cmd-enter", SendRequest, Some("KageRepeater")),
        KeyBinding::new("cmd-shift-e", ToggleLog, shell),
        KeyBinding::new("cmd-shift-i", ToggleIssues, shell),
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
            Overlay::Health if self.daemon_task.is_none() => {
                self.health_notice = None;
                self.health_force = None;
                self.modal.focus(window, cx);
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
                    let temporary = app.temporary.as_ref() == Some(&path);
                    app.connect(path, temporary, w, cx);
                }
            }))
            .on_action(
                cx.listener(|app, _: &GoDashboard, w, cx| app.select_tool(Tool::Dashboard, w, cx)),
            )
            .on_action(cx.listener(|app, _: &GoTarget, w, cx| app.select_tool(Tool::Target, w, cx)))
            .on_action(cx.listener(|app, _: &GoProxy, w, cx| app.select_tool(Tool::Proxy, w, cx)))
            .on_action(
                cx.listener(|app, _: &GoIntruder, w, cx| app.select_tool(Tool::Intruder, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &GoRepeater, w, cx| app.select_tool(Tool::Repeater, w, cx)),
            )
            .on_action(cx.listener(|app, _: &GoCollaborator, w, cx| {
                app.select_tool(Tool::Collaborator, w, cx)
            }))
            .on_action(
                cx.listener(|app, _: &GoSequencer, w, cx| app.select_tool(Tool::Sequencer, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &GoDecoder, w, cx| app.select_tool(Tool::Decoder, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &GoComparer, w, cx| app.select_tool(Tool::Comparer, w, cx)),
            )
            .on_action(cx.listener(|app, _: &GoLogger, w, cx| app.select_tool(Tool::Logger, w, cx)))
            .on_action(
                cx.listener(|app, _: &GoOrganizer, w, cx| app.select_tool(Tool::Organizer, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &GoDiscover, w, cx| app.select_tool(Tool::Discover, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &ToggleLog, w, cx| app.toggle_drawer(Drawer::Events, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &ToggleIssues, w, cx| {
                    app.toggle_drawer(Drawer::Issues, w, cx)
                }),
            )
            .on_action(cx.listener(|app, _: &RefreshLive, _, cx| app.restart_live(cx)))
            .on_action(cx.listener(|app, _: &RestartDaemon, w, cx| {
                app.daemon_op(HealthOp::Restart, false, w, cx)
            }))
            .on_action(
                cx.listener(|app, _: &StopDaemon, w, cx| {
                    app.daemon_op(HealthOp::Stop, false, w, cx)
                }),
            )
    }

    fn toggle_drawer(&mut self, drawer: Drawer, window: &mut Window, cx: &mut Context<Self>) {
        let open = self.drawer != Some(drawer);
        self.drawer = open.then_some(drawer);
        self.connection
            .events
            .set_open(self.drawer == Some(Drawer::Events));
        match self.drawer {
            Some(Drawer::Events) => self.filter.focus_handle(cx).focus(window, cx),
            Some(Drawer::Issues) => self.issue_filter.focus_handle(cx).focus(window, cx),
            None => self.root.focus(window, cx),
        }
        cx.notify();
    }

    fn commands(&self) -> Vec<(&'static str, Box<dyn Action>)> {
        let mut commands: Vec<(&'static str, Box<dyn Action>)> = vec![
            ("Switch project…", Box::new(SwitchProject)),
            ("Reconnect", Box::new(Reconnect)),
            ("Go to Dashboard", Box::new(GoDashboard)),
            ("Go to Target", Box::new(GoTarget)),
            ("Go to Proxy", Box::new(GoProxy)),
            ("Go to Intruder", Box::new(GoIntruder)),
            ("Go to Repeater", Box::new(GoRepeater)),
            ("Go to Collaborator", Box::new(GoCollaborator)),
            ("Go to Sequencer", Box::new(GoSequencer)),
            ("Go to Decoder", Box::new(GoDecoder)),
            ("Go to Comparer", Box::new(GoComparer)),
            ("Go to Logger", Box::new(GoLogger)),
            ("Go to Organizer", Box::new(GoOrganizer)),
            ("Go to Discover", Box::new(GoDiscover)),
            ("Toggle Event log", Box::new(ToggleLog)),
            ("Toggle All issues", Box::new(ToggleIssues)),
            ("Restart daemon", Box::new(RestartDaemon)),
        ];
        if self.temporary.is_none() {
            commands.push(("Stop daemon", Box::new(StopDaemon)));
        }
        commands.push(("Settings", Box::new(OpenSettings)));
        commands.push(("About Kage", Box::new(About)));
        commands
    }

    fn palette(&self, cx: &Context<Self>) -> Div {
        let commands = self.commands();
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
                520.,
                v_flex()
                    .size_full()
                    .p_5()
                    .gap_3()
                    .child(
                        div()
                            .flex_none()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Daemon details"),
                    )
                    .child(
                        div()
                            .id("health-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .child(self.daemon_data(cx)),
                    )
                    .when_some(self.health_notice.clone(), |el, notice| {
                        el.child(
                            div()
                                .flex_none()
                                .rounded(px(6.))
                                .p_2()
                                .bg(t.warning.alpha(0.13))
                                .child(notice),
                        )
                    })
                    .child(self.health_footer(cx)),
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

    fn health_footer(&self, cx: &Context<Self>) -> Div {
        let busy = self.daemon_task.is_some();
        let force = self.health_force;
        let op_button = |op: HealthOp, label: &'static str, forced: &'static str| {
            let forcing = force == Some(op);
            self.button(label, if forcing { forced } else { label })
                .when(forcing, |b| b.danger())
                .disabled(busy || self.connection.project.is_none())
                .on_click(cx.listener(move |app, _, w, cx| app.daemon_op(op, forcing, w, cx)))
        };
        h_flex()
            .flex_none()
            .justify_end()
            .gap(px(10.))
            .child(op_button(
                HealthOp::Restart,
                "Restart daemon",
                "Force restart",
            ))
            .when(self.temporary.is_none(), |el| {
                el.child(op_button(HealthOp::Stop, "Stop daemon", "Force stop"))
            })
            .child(self.close_button(cx).primary())
    }

    /// Restart or Stop from the Health overlay or the palette. Without `force` a busy daemon
    /// refuses; the overlay then offers to force it.
    pub(super) fn daemon_op(
        &mut self,
        op: HealthOp,
        force: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(data) = self.connection.project.clone() else {
            return;
        };
        let temporary = self.temporary.as_ref() == Some(&data);
        if self.daemon_task.is_some() || (op == HealthOp::Stop && temporary) {
            return;
        }
        self.health_force = None;
        self.health_notice = Some(
            match op {
                HealthOp::Restart => "Restarting kaged…",
                HealthOp::Stop => "Stopping kaged…",
            }
            .into(),
        );
        let reason = match op {
            HealthOp::Restart => "restart from Kage Desktop",
            HealthOp::Stop => "stop from Kage Desktop",
        };
        let dir = data.clone();
        let ops = self.ops.clone();
        let job = self.runtime.spawn(async move {
            // Closing a temporary project waits for this Restart instead of racing it.
            let _op = ops.lock_owned().await;
            let busy = daemon::stop(&dir, force, reason).await?;
            if !busy.is_empty() {
                return Ok(busy);
            }
            if op == HealthOp::Restart {
                daemon::ensure(dir, temporary).await?;
            }
            Ok::<_, String>(Vec::new())
        });
        self.daemon_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| {
                app.daemon_task = None;
                if app.connection.project.as_ref() != Some(&data) {
                    return;
                }
                match result {
                    Ok(busy) if !busy.is_empty() => {
                        // `show` clears stale notices: open first, then set this one.
                        if app.overlay != Some(Overlay::Health) {
                            app.show(Overlay::Health, window, cx);
                        }
                        app.health_notice = Some(format!("kaged is busy: {}", busy.join("; ")));
                        app.health_force = Some(op);
                    }
                    Ok(_) => {
                        app.health_notice = None;
                        match op {
                            HealthOp::Restart => app.connect(data, temporary, window, cx),
                            HealthOp::Stop => {
                                app.connection.events.push(
                                    Level::Info,
                                    "connection",
                                    "kaged stopped",
                                );
                                // The monitor now reports "Waiting for kaged…".
                                app.connection.info = None;
                                app.sync_clock(cx);
                            }
                        }
                    }
                    Err(e) => app.health_notice = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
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
