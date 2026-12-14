//! Settings › Project (backups, linked projects, Save temporary project as…) and
//! Settings › Shortcuts (the keymap).

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use gpui::{
    component::{
        ActiveTheme, Disableable, button::ButtonVariants, h_flex, input::InputState, v_flex,
    },
    prelude::*,
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    Desktop, Level, Overlay, actions, daemon, field, fill, project,
    settings::{Page, heading},
    shared::{self, Shared},
    widgets,
};

/// `<data>/links.toml`, as `kage link` writes it.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
struct LinksFile {
    #[serde(default)]
    links: BTreeMap<String, PathBuf>,
}

fn links_path(data: &Path) -> PathBuf {
    data.join("links.toml")
}

fn read_links(data: &Path) -> BTreeMap<String, PathBuf> {
    fs::read_to_string(links_path(data))
        .ok()
        .and_then(|s| toml::from_str::<LinksFile>(&s).ok())
        .unwrap_or_default()
        .links
}

fn write_links(data: &Path, links: &BTreeMap<String, PathBuf>) -> io::Result<()> {
    let raw = toml::to_string_pretty(&LinksFile {
        links: links.clone(),
    })
    .map_err(io::Error::other)?;
    kage_rpc::paths::write_atomic_0600(&links_path(data), raw.as_bytes())
}

/// Whether `name` can name a link (as `kage link add --as`).
fn valid_link_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Copies directory `from` into `to` (created), recursively; symlinks are copied as what they
/// point to (a dangling one fails the copy); sockets and other special files (a daemon's
/// runtime files) are left out.
fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    kage_rpc::paths::create_dir_0700(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let path = entry.path();
        let mut kind = entry.file_type()?;
        if kind.is_symlink() {
            kind = fs::metadata(&path)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?
                .file_type();
        }
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&path, &target)?;
        } else if kind.is_file() {
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

/// Whether `keystroke` may be bound as a global shell shortcut: requires Cmd/Ctrl/Alt or a
/// function key (`f1`..=`f12`) so bare typing keys (even shifted) cannot hijack inputs.
fn acceptable_shortcut(keystroke: &Keystroke) -> bool {
    let m = &keystroke.modifiers;
    let has_mod = m.platform || m.control || m.alt;
    let is_fn_key = keystroke
        .key
        .strip_prefix('f')
        .and_then(|n| n.parse::<u8>().ok())
        .is_some_and(|n| (1..=12).contains(&n));
    has_mod || is_fn_key
}

/// Settings state of the Project and Shortcuts pages.
pub(super) struct ProjectForms {
    links: BTreeMap<String, PathBuf>,
    link_name: Entity<InputState>,
    link_path: Option<PathBuf>,
    link_error: Option<String>,
    /// Reading links.toml (Settings opened).
    links_load: Option<Task<()>>,
    /// Writing links.toml (add or remove); another edit waits for it.
    links_write: Option<Task<()>>,
    backup_task: Option<Task<()>>,
    backup_line: Option<String>,
    save_name: Entity<InputState>,
    save_folder: Option<PathBuf>,
    save_task: Option<Task<()>>,
    save_error: Option<String>,
    picker: Option<Task<()>>,
    /// The shortcut (action name) the next keystroke sets.
    pub(super) recording: Option<&'static str>,
    /// Takes the keystroke while recording, before any binding runs.
    _intercept: Subscription,
}

impl ProjectForms {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let owner = cx.weak_entity();
        let intercept = cx.intercept_keystrokes(move |e, window, cx| {
            let Some(app) = owner.upgrade() else {
                return;
            };
            let (recording, visible, search_focused) = {
                let app = app.read(cx);
                (
                    app.settings.project.recording.is_some(),
                    app.overlay == Some(Overlay::Settings)
                        && app.shown_page(cx) == Some(Page::Shortcuts),
                    app.settings.search.focus_handle(cx).is_focused(window),
                )
            };
            if !recording {
                return;
            }
            // Recording only while Settings › Shortcuts shows and search is unfocused: anywhere
            // else the key is the user's.
            if !visible || search_focused {
                app.update(cx, |app, cx| {
                    app.settings.project.recording = None;
                    cx.notify();
                });
                return;
            }
            if app.update(cx, |app, cx| app.recorded(&e.keystroke, cx)) {
                cx.stop_propagation();
            }
        });
        Self {
            links: BTreeMap::new(),
            link_name: field("Link name", window, cx),
            link_path: None,
            link_error: None,
            links_load: None,
            links_write: None,
            backup_task: None,
            backup_line: None,
            save_name: field("project name", window, cx),
            save_folder: None,
            save_task: None,
            save_error: None,
            picker: None,
            recording: None,
            _intercept: intercept,
        }
    }
}

impl Desktop {
    /// Reads the project's links (Settings › Project opened), off the UI thread.
    pub(super) fn load_links(&mut self, cx: &mut Context<Self>) {
        let Some(data) = self.connection.project.clone() else {
            return;
        };
        let read = cx
            .background_executor()
            .spawn(async move { read_links(&data) });
        self.settings.project.links_load = Some(cx.spawn(async move |this, cx| {
            let links = read.await;
            let _ = this.update(cx, |app, cx| {
                let f = &mut app.settings.project;
                f.links_load = None;
                // A write in flight shows its own result, newer than this read.
                if f.links_write.is_none() {
                    f.links = links;
                }
                cx.notify();
            });
        }));
    }

    /// Writes `links` to links.toml off the UI thread, then shows them (or the error).
    fn write_links_then(
        &mut self,
        data: PathBuf,
        links: BTreeMap<String, PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let write = cx
            .background_executor()
            .spawn(async move { write_links(&data, &links).map(|()| links) });
        self.settings.project.links_write = Some(cx.spawn_in(window, async move |this, cx| {
            let result = write.await;
            let _ = this.update_in(cx, |app, window, cx| {
                let f = &mut app.settings.project;
                f.links_write = None;
                match result {
                    Ok(links) => {
                        f.links = links;
                        f.link_error = None;
                        done(app, window, cx);
                    }
                    Err(e) => app.settings.project.link_error = Some(e.to_string()),
                }
                cx.notify();
            });
        }));
    }

    fn pick_link_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let choice = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Choose".into()),
        });
        self.settings.project.picker = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = choice.await else {
                return;
            };
            let _ = this.update(cx, |app, cx| {
                let f = &mut app.settings.project;
                f.picker = None;
                match paths
                    .into_iter()
                    .next()
                    .map(|p| project::open_existing_or_data(&p))
                {
                    Some(Ok(p)) => {
                        f.link_path = Some(p);
                        f.link_error = None;
                    }
                    Some(Err(e)) => f.link_error = Some(e.to_string()),
                    None => {}
                }
                cx.notify();
            });
        }));
    }

    fn add_link(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(data) = self.connection.project.clone() else {
            return;
        };
        let f = &mut self.settings.project;
        if f.links_write.is_some() {
            return;
        }
        let name = f.link_name.read(cx).value().trim().to_owned();
        let current = data.canonicalize().unwrap_or_else(|_| data.clone());
        let links = if !valid_link_name(&name) {
            Err("Link names use letters, digits, - _ . (≤ 64).".to_owned())
        } else {
            match &f.link_path {
                None => Err("Choose the linked project's folder.".to_owned()),
                Some(p) => match project::open_existing_or_data(p) {
                    Err(e) => Err(e.to_string()),
                    Ok(resolved) if resolved == current => {
                        Err("A project cannot link to itself.".to_owned())
                    }
                    Ok(resolved) => {
                        let mut links = f.links.clone();
                        links.insert(name, resolved);
                        Ok(links)
                    }
                },
            }
        };
        match links {
            Ok(links) => self.write_links_then(data, links, window, cx, |app, window, cx| {
                app.settings.project.link_path = None;
                fill(&app.settings.project.link_name.clone(), "", window, cx);
            }),
            Err(e) => f.link_error = Some(e),
        }
        cx.notify();
    }

    fn remove_link(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(data) = self.connection.project.clone() else {
            return;
        };
        if self.settings.project.links_write.is_some() {
            return;
        }
        let mut links = self.settings.project.links.clone();
        links.remove(name);
        self.write_links_then(data, links, window, cx, |_, _, _| {});
    }

    /// Open: switches the window to the linked project, as the launcher opens one.
    fn open_link(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        match project::open_existing(&path) {
            Ok(data) => {
                self.dismiss(window, cx);
                self.open_disk(data, window, cx);
            }
            Err(e) => {
                self.settings.project.link_error = Some(e.to_string());
                cx.notify();
            }
        }
    }

    fn back_up_now(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.settings.project.backup_line = None;
        self.settings.project.backup_task = Some(shared::request(
            window,
            cx,
            true,
            "pack.backup",
            json!({}),
            |app: &mut Self, result: Result<Value, String>, _, cx| {
                let f = &mut app.settings.project;
                f.backup_task = None;
                f.backup_line = Some(match result {
                    Ok(v) => format!("Backed up to {}", v["out"].as_str().unwrap_or("backups/")),
                    Err(e) => format!("Backup failed: {e}"),
                });
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn pick_save_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let choice = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Choose".into()),
        });
        self.settings.project.picker = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = choice.await else {
                return;
            };
            let _ = this.update(cx, |app, cx| {
                app.settings.project.picker = None;
                app.settings.project.save_folder = paths.into_iter().next();
                app.settings.project.save_error = None;
                cx.notify();
            });
        }));
    }

    /// Save temporary project as…: stops its daemon, copies its data into a new project,
    /// then opens that one (the temporary project closes). A failed copy reopens the
    /// temporary project.
    fn save_temporary_as(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(temp) = self.temporary.clone() else {
            return;
        };
        let f = &mut self.settings.project;
        let name = f.save_name.read(cx).value().trim().to_owned();
        let Some(folder) = f.save_folder.clone() else {
            f.save_error = Some("Choose the folder of the new project.".into());
            cx.notify();
            return;
        };
        let target = match project::check_new(&folder, &name) {
            // Under the temporary projects folder it would be swept as temporary.
            Ok(t) if t.parent().is_some_and(project::is_temporary) => {
                f.save_error =
                    Some("Choose a folder outside the temporary projects folder.".into());
                cx.notify();
                return;
            }
            Ok(t) => t,
            Err(e) => {
                f.save_error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        f.save_error = None;
        let ops = self.ops.clone();
        let job = self.runtime.spawn(async move {
            // Held through stop, copy, start and rollback: no restart or close runs between.
            let _op = ops.lock_owned().await;
            daemon::stop(&temp, true, "saving the temporary project").await?;
            let (from, to) = (temp.clone(), target.clone());
            let copied = tokio::task::spawn_blocking(move || {
                copy_tree(&from, &to)?;
                to.canonicalize()
            })
            .await
            .map_err(|e| e.to_string())?;
            match copied {
                Ok(data) => match daemon::ensure(data.clone(), false).await {
                    Ok(()) => Ok(data),
                    Err(e) => {
                        // Leave nothing behind, so the same name works on a retry.
                        let _ = fs::remove_dir_all(&data);
                        daemon::ensure(temp.clone(), true).await?;
                        Err(format!("Starting the new project failed: {e}"))
                    }
                },
                Err(e) => {
                    let _ = fs::remove_dir_all(&target);
                    daemon::ensure(temp.clone(), true).await?;
                    Err(format!("Copying the project failed: {e}"))
                }
            }
        });
        self.settings.project.save_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| {
                app.settings.project.save_task = None;
                match result {
                    Ok(data) => {
                        app.store.prefs.remember(&data);
                        app.store.queue();
                        app.connection.events.push(
                            Level::Info,
                            "desktop",
                            format!("Saved the temporary project as {}", data.display()),
                        );
                        app.dismiss(window, cx);
                        app.connect(data, false, window, cx);
                    }
                    Err(e) => {
                        app.connection.events.push(
                            Level::Error,
                            "desktop",
                            format!("Save temporary project: {e}"),
                        );
                        app.settings.project.save_error = Some(e);
                        if let Some(temp) = app.temporary.clone() {
                            app.connect_inner(temp, true, false, window, cx);
                        }
                    }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// The Project page's own rows under the backup settings.
    pub(super) fn project_extras(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let f = &self.settings.project;
        let data = cx.global::<Shared>().data.clone();
        let temporary = data.as_deref().is_some_and(project::is_temporary);
        let links = f.links.iter().map(|(name, path)| {
            let (open, rm) = (path.clone(), name.clone());
            h_flex()
                .gap_2()
                .child(div().w(px(120.)).flex_none().child(name.clone()))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(path.display().to_string()),
                )
                .child(
                    widgets::button(SharedString::from(format!("link-open-{name}")), "Open", cx)
                        .ghost()
                        .on_click(
                            cx.listener(move |app, _, w, cx| app.open_link(open.clone(), w, cx)),
                        ),
                )
                .child(
                    widgets::button(SharedString::from(format!("link-rm-{name}")), "Remove", cx)
                        .ghost()
                        .on_click(cx.listener(move |app, _, w, cx| app.remove_link(&rm, w, cx))),
                )
        });
        v_flex()
            .gap_3()
            .pt_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        self.button("backup-now", "Back up now")
                            .disabled(f.backup_task.is_some())
                            .on_click(cx.listener(|app, _, w, cx| app.back_up_now(w, cx))),
                    )
                    .children(f.backup_line.clone().map(|l| widgets::label(l, cx))),
            )
            .child(h_flex().gap_1().child(heading("Linked projects", cx)).child(
                widgets::help_text(
                    "linked-help",
                    "Linked projects",
                    "Other projects whose data `kage --project NAME` and kage://@NAME/… handles read (read-only).",
                ),
            ))
            .when(f.links.is_empty(), |el| el.child(widgets::label("No links.", cx)))
            .children(links)
            .child(
                h_flex()
                    .gap_2()
                    .child(div().w(px(140.)).child(self.input(&f.link_name, "Link name")))
                    .child(
                        self.button("link-folder", "Folder…")
                            .ghost()
                            .on_click(cx.listener(|app, _, w, cx| app.pick_link_folder(w, cx))),
                    )
                    .children(f.link_path.as_ref().map(|p| widgets::label(p.display().to_string(), cx)))
                    .child(
                        self.button("link-add", "Add link")
                            .on_click(cx.listener(|app, _, w, cx| app.add_link(w, cx))),
                    ),
            )
            .when_some(f.link_error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .when(temporary, |el| {
                el.child(
                    h_flex()
                        .gap_1()
                        .child(heading("Save temporary project as…", cx))
                        .child(widgets::help_text(
                            "save-temp-help",
                            "Save temporary project",
                            "Copies this temporary project into a new project folder and opens it there.",
                        )),
                )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().w(px(180.)).child(self.input(&f.save_name, "New project name")))
                            .child(
                                self.button("save-temp-folder", "Folder…")
                                    .ghost()
                                    .on_click(cx.listener(|app, _, w, cx| app.pick_save_folder(w, cx))),
                            )
                            .children(f.save_folder.as_ref().map(|p| widgets::label(p.display().to_string(), cx)))
                            .child(
                                self.button("save-temp", "Save as…")
                                    .primary()
                                    .disabled(f.save_task.is_some())
                                    .on_click(cx.listener(|app, _, w, cx| app.save_temporary_as(w, cx))),
                            ),
                    )
                    .when_some(f.save_error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            })
    }

    /// Rebinds every shortcut after the keymap or the tab order changed.
    pub(super) fn rebind(&mut self, cx: &mut Context<Self>) {
        self.store.queue();
        actions::rebind_keys(cx, &self.store.prefs);
        cx.notify();
    }

    /// Records the next keystroke for shortcut `name`.
    fn record(&mut self, name: &'static str, cx: &mut Context<Self>) {
        self.settings.project.recording = Some(name);
        cx.notify();
    }

    /// A key pressed while recording: the shortcut's new keystroke (Escape cancels).
    pub(super) fn recorded(&mut self, keystroke: &Keystroke, cx: &mut Context<Self>) -> bool {
        let Some(name) = self.settings.project.recording else {
            return false;
        };
        let m = &keystroke.modifiers;
        if keystroke.key == "escape" && !m.modified() {
            self.settings.project.recording = None;
            cx.notify();
            return true;
        }
        // A bare modifier press is not a shortcut yet.
        if matches!(
            keystroke.key.as_str(),
            "shift" | "control" | "alt" | "platform" | "function" | ""
        ) {
            return true;
        }
        if !acceptable_shortcut(keystroke) {
            return true;
        }
        let keys = keystroke.unparse(actions::HOST_OS);
        if !actions::valid_keys(&keys) {
            return true;
        }
        self.settings.project.recording = None;
        self.store.prefs.keymap.insert(name.to_owned(), keys);
        self.rebind(cx);
        true
    }

    fn reset_shortcut(&mut self, name: &'static str, cx: &mut Context<Self>) {
        self.settings.project.recording = None;
        self.store.prefs.keymap.remove(name);
        self.rebind(cx);
    }

    fn unbind_shortcut(&mut self, name: &'static str, cx: &mut Context<Self>) {
        self.settings.project.recording = None;
        self.store
            .prefs
            .keymap
            .insert(name.to_owned(), String::new());
        self.rebind(cx);
    }

    /// Settings › Shortcuts: one row per rebindable action.
    pub(super) fn shortcuts_page(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let keymap = &self.store.prefs.keymap;
        let recording = self.settings.project.recording;
        let rows = actions::shortcuts(&self.store.prefs).into_iter().map(|s| {
            let name = s.name();
            let keys = s.keys(keymap);
            let custom = keymap.contains_key(name);
            let shown = if recording == Some(name) {
                "Press keys… (Esc cancels)".to_owned()
            } else {
                keys.as_deref()
                    .map_or_else(|| "—".to_owned(), actions::hint)
            };
            h_flex()
                .min_h(px(32.))
                .gap_2()
                .child(div().w(px(260.)).flex_none().child(s.label.clone()))
                .child(
                    div()
                        .w(px(160.))
                        .flex_none()
                        .px_2()
                        .rounded(px(4.))
                        .bg(if recording == Some(name) {
                            t.accent
                        } else {
                            t.secondary
                        })
                        .font_family(t.mono_font_family.clone())
                        .child(shown),
                )
                .child(
                    widgets::button(SharedString::from(format!("sc-rec-{name}")), "Record", cx)
                        .ghost()
                        .on_click(cx.listener(move |app, _, _, cx| app.record(name, cx))),
                )
                .child(
                    widgets::button(SharedString::from(format!("sc-none-{name}")), "Clear", cx)
                        .ghost()
                        .disabled(keys.is_none())
                        .on_click(cx.listener(move |app, _, _, cx| app.unbind_shortcut(name, cx))),
                )
                .child(
                    widgets::button(SharedString::from(format!("sc-reset-{name}")), "Reset", cx)
                        .ghost()
                        .disabled(!custom)
                        .on_click(cx.listener(move |app, _, _, cx| app.reset_shortcut(name, cx))),
                )
        });
        v_flex()
            .gap_1()
            .child(h_flex().gap_1().child(heading("Keyboard shortcuts", cx)).child(
                widgets::help_text(
                    "shortcuts-help",
                    "Keyboard shortcuts",
                    by_os!(
                        "Go to shortcuts follow the tab order: ⌘1…⌘9, then ⌥⌘1…⌥⌘6. Record sets a key; Reset returns to the default.",
                        "Go to shortcuts follow the tab order: Ctrl+1…Ctrl+9, then Ctrl+Alt+1…Ctrl+Alt+6. Record sets a key; Reset returns to the default."
                    ),
                ),
            ))
            .children(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn links_round_trip_and_trees_copy() {
        let dir = std::env::temp_dir().join(format!("kage-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        kage_rpc::paths::create_dir_0700(&dir).unwrap();
        let mut links = BTreeMap::new();
        links.insert("prod".to_owned(), PathBuf::from("/abs/prod"));
        write_links(&dir, &links).unwrap();
        assert_eq!(read_links(&dir), links);
        let raw = fs::read_to_string(links_path(&dir)).unwrap();
        assert!(
            raw.contains("[links]") && raw.contains("prod = \"/abs/prod\""),
            "{raw}"
        );
        assert!(valid_link_name("prod-2") && !valid_link_name("a b") && !valid_link_name(""));
        let src = dir.join("src");
        fs::create_dir_all(src.join("_kaged")).unwrap();
        fs::write(src.join("_kaged").join("state.db"), b"x").unwrap();
        fs::write(src.join("kage.toml"), b"y").unwrap();
        copy_tree(&src, &dir.join("dst")).unwrap();
        assert_eq!(fs::read(dir.join("dst/_kaged/state.db")).unwrap(), b"x");
        assert_eq!(fs::read(dir.join("dst/kage.toml")).unwrap(), b"y");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shortcut_recording_rejects_bare_typing_keys() {
        let parse = |s| Keystroke::parse_with_os(s, actions::HOST_OS).unwrap();
        assert!(!acceptable_shortcut(&parse("a")));
        assert!(!acceptable_shortcut(&parse("shift-a")));
        assert!(!acceptable_shortcut(&parse("space")));
        assert!(acceptable_shortcut(&parse(by_os!("cmd-k", "ctrl-k"))));
        assert!(acceptable_shortcut(&parse("ctrl-shift-p")));
        assert!(acceptable_shortcut(&parse("alt-1")));
        assert!(acceptable_shortcut(&parse("f5")));
        assert!(acceptable_shortcut(&parse("f12")));
    }
}
