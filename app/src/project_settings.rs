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
    remote::Site,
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

fn read_links(data: &Path) -> io::Result<BTreeMap<String, PathBuf>> {
    let text = match fs::read_to_string(links_path(data)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        result => result?,
    };
    Ok(toml::from_str::<LinksFile>(&text)
        .map_err(io::Error::other)?
        .links)
}

fn edit_link(
    data: &Path,
    name: String,
    target: Option<PathBuf>,
) -> io::Result<BTreeMap<String, PathBuf>> {
    // The list in the window may not have loaded yet, or another client may have changed it.
    let mut file = LinksFile {
        links: read_links(data)?,
    };
    if let Some(path) = target {
        let resolved = project::open_existing_or_data(&path)?;
        if resolved == data {
            return Err(io::Error::other("A project cannot link to itself."));
        }
        file.links.insert(name, resolved);
    } else {
        file.links.remove(&name);
    }
    let raw = toml::to_string_pretty(&file).map_err(io::Error::other)?;
    kage_rpc::paths::write_atomic_0600(&links_path(data), raw.as_bytes())?;
    Ok(file.links)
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
    pub(super) fn clear_project(&mut self, window: &mut Window, cx: &mut App) {
        self.links.clear();
        self.links_load = None;
        self.links_write = None;
        self.link_path = None;
        self.link_error = None;
        self.picker = None;
        self.backup_task = None;
        self.backup_line = None;
        // A Save As may still be finishing; it owns its source project and reports separately.
        self.save_folder = None;
        self.save_error = None;
        fill(&self.link_name, "", window, cx);
        fill(&self.save_name, "", window, cx);
    }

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
    /// The open project's data directory when it is on this machine.
    fn local_data(&self) -> Option<PathBuf> {
        let site = self.connection.project.as_ref()?;
        site.local().map(Path::to_path_buf)
    }

    /// Reads the project's links (Settings › Project opened), off the UI thread.
    pub(super) fn load_links(&mut self, cx: &mut Context<Self>) {
        let Some(data) = self.local_data() else {
            return;
        };
        if self.settings.project.links_write.is_some() {
            return;
        }
        let read = cx
            .background_executor()
            .spawn(async move { read_links(&data) });
        self.settings.project.links_load = Some(cx.spawn(async move |this, cx| {
            let links = read.await;
            let _ = this.update(cx, |app, cx| {
                let f = &mut app.settings.project;
                f.links_load = None;
                match links {
                    Ok(links) => f.links = links,
                    Err(e) => f.link_error = Some(format!("Cannot read links.toml: {e}")),
                }
                cx.notify();
            });
        }));
    }

    /// Applies a single edit to links.toml off the UI thread, then shows the result.
    fn write_links_then(
        &mut self,
        data: PathBuf,
        name: String,
        target: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) {
        self.settings.project.links_load = None;
        let write = cx
            .background_executor()
            .spawn(async move { edit_link(&data, name, target) });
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
            let result = cx
                .background_executor()
                .spawn(async move {
                    paths
                        .into_iter()
                        .next()
                        .map(|p| project::open_existing_or_data(&p))
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                let f = &mut app.settings.project;
                f.picker = None;
                match result {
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
        let Some(data) = self.local_data() else {
            return;
        };
        let f = &mut self.settings.project;
        if f.links_write.is_some() {
            return;
        }
        let name = f.link_name.read(cx).value().trim().to_owned();
        if !valid_link_name(&name) {
            f.link_error = Some("Link names use letters, digits, - _ . (≤ 64).".to_owned());
        } else if let Some(path) = f.link_path.clone() {
            self.write_links_then(data, name, Some(path), window, cx, |app, window, cx| {
                app.settings.project.link_path = None;
                fill(&app.settings.project.link_name.clone(), "", window, cx);
            });
        } else {
            f.link_error = Some("Choose the linked project's folder.".to_owned());
        }
        cx.notify();
    }

    fn remove_link(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(data) = self.local_data() else {
            return;
        };
        if self.settings.project.links_write.is_some() {
            return;
        }
        self.write_links_then(data, name.to_owned(), None, window, cx, |_, _, _| {});
    }

    /// Open: switches the window to the linked project, as the launcher opens one.
    fn open_link(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        match project::open_existing(&path) {
            Ok(data) => {
                self.dismiss(window, cx);
                self.open_site(data.into(), window, cx);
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
                let host = app.connection.host();
                let place = host.map(|h| format!(" on {h}")).unwrap_or_default();
                f.backup_line = Some(match result {
                    Ok(v) => format!(
                        "Backed up to {}{place}",
                        v["out"].as_str().unwrap_or("backups/")
                    ),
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
        f.save_error = None;
        let (tabs, attacks) = self.views.tabs_for_copy(&self.detached, cx);
        let saved_from = temp.clone();
        let ops = self.ops.clone();
        let job = self.runtime.spawn(async move {
            // Held through stop, copy, start and rollback: no restart or close runs between.
            let _op = ops.lock_owned().await;
            let target = tokio::task::spawn_blocking(move || project::new_project(&folder, &name))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            if let Err(e) = daemon::stop(&temp, true, "saving the temporary project").await {
                let _ = tokio::task::spawn_blocking(move || fs::remove_dir(target)).await;
                return Err(e);
            }
            let (from, to) = (temp.clone(), target.clone());
            let copied = tokio::task::spawn_blocking(move || {
                copy_tree(&from, &to)?;
                if let Some(tabs) = tabs {
                    super::tab_strip::write_snapshot(&to.join(super::repeater::TABS_FILE), &tabs)?;
                }
                if let Some(attacks) = attacks {
                    super::tab_strip::write_snapshot(
                        &to.join(super::intruder::ATTACKS_FILE),
                        &attacks,
                    )?;
                }
                Ok::<_, io::Error>(to)
            })
            .await
            .map_err(|e| e.to_string())?;
            match copied {
                Ok(data) => match daemon::ensure(data.clone(), false).await {
                    Ok(()) => Ok(data),
                    Err(e) => {
                        // Leave nothing behind, so the same name works on a retry.
                        let _ = tokio::task::spawn_blocking(move || fs::remove_dir_all(data)).await;
                        daemon::ensure(temp.clone(), true).await?;
                        Err(format!("Starting the new project failed: {e}"))
                    }
                },
                Err(e) => {
                    let _ = tokio::task::spawn_blocking(move || fs::remove_dir_all(target)).await;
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
                        // The user may have opened another project while the copy ran.
                        if app.connection.project.as_ref().and_then(Site::local)
                            == Some(saved_from.as_path())
                        {
                            app.dismiss(window, cx);
                            app.connect(data.into(), false, window, cx);
                        }
                    }
                    Err(e) => {
                        app.connection.events.push(
                            Level::Error,
                            "desktop",
                            format!("Save temporary project: {e}"),
                        );
                        if app.temporary.as_ref() == Some(&saved_from) {
                            app.settings.project.save_error = Some(e);
                            app.connect_inner(saved_from.into(), None, true, false, window, cx);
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
        let site = cx.global::<Shared>().site.as_ref();
        let temporary = site
            .and_then(Site::local)
            .is_some_and(project::is_temporary);
        let host = site.and_then(Site::host);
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
            .when_some(host, |el, host| {
                el.child(widgets::label(
                    format!("The links of this project are kept on {host}. Edit them in a terminal there: kage link ls, kage link add PATH --as NAME."),
                    cx,
                ))
            })
            .when(host.is_none(), |el| {
                el.when(f.links.is_empty(), |el| el.child(widgets::label("No links.", cx)))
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
            })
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
        let prod = dir.join("prod");
        fs::create_dir_all(prod.join("_index")).unwrap();
        let prod = prod.canonicalize().unwrap();
        let links = edit_link(&dir, "prod".into(), Some(prod.clone())).unwrap();
        assert_eq!(links["prod"], prod);
        assert_eq!(read_links(&dir).unwrap(), links);
        let raw = fs::read_to_string(links_path(&dir)).unwrap();
        assert!(
            raw.contains("[links]") && raw.contains(&format!("prod = \"{}\"", prod.display())),
            "{raw}"
        );
        fs::write(links_path(&dir), "[links]\nnew = \"/x\"").unwrap();
        let links = edit_link(&dir, "prod".into(), None).unwrap();
        assert_eq!(links["new"], Path::new("/x"));
        fs::write(links_path(&dir), "[broken").unwrap();
        assert!(edit_link(&dir, "prod".into(), Some(prod)).is_err());
        assert_eq!(fs::read_to_string(links_path(&dir)).unwrap(), "[broken");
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
