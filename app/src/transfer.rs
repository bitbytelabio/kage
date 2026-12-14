//! File › Import HAR…, Import API Definition… and Export HAR…. kaged only reads and writes
//! inside the project, so files outside it are staged in `<data>/imports` (and exports
//! written to `<data>/exports`) and the staging copies removed afterwards.

use std::{
    fs, io,
    os::unix::fs::DirBuilderExt as _,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use gpui::{
    component::{
        ActiveTheme, Disableable, button::ButtonVariants, h_flex, input::InputState, v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::json;

use super::{
    Desktop, Overlay, events::Level, fill, live, message::downloads_dir, preferences::Tool,
    project, widgets,
};

/// Entries Export HAR writes at most.
const EXPORT_MAX: u64 = 100_000;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `dir`, created private (0700) when missing.
fn private_dir(dir: &Path) -> io::Result<()> {
    match fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)
    {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

/// The path kaged can read for `src`: `src` itself inside `data`, else a copy in
/// `data/imports` (`true`: remove it afterwards).
pub(super) fn stage(data: &Path, src: &Path) -> io::Result<(PathBuf, bool)> {
    let data = fs::canonicalize(data)?;
    let real = fs::canonicalize(src)?;
    if real.starts_with(&data) {
        return Ok((real, false));
    }
    let dir = data.join("imports");
    private_dir(&dir)?;
    let name = real
        .file_name()
        .map_or_else(|| "import".into(), |n| n.to_string_lossy().into_owned());
    let copy = dir.join(format!("{}-{name}", unique_stamp()));
    if let Err(e) = fs::copy(&real, &copy) {
        let _ = fs::remove_file(&copy);
        return Err(e);
    }
    Ok((copy, true))
}

/// Runs `call` with a staged path under `data/exports/<stamp>.<ext>` that kaged writes, then
/// copies that file to `dest`; the staged file is removed either way.
pub(super) async fn export_staged<T, Fut>(
    data: PathBuf,
    ext: &str,
    dest: PathBuf,
    call: impl FnOnce(String) -> Fut,
) -> Result<T, String>
where
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let dir = data.join("exports");
    let staged = dir.join(format!("{}.{ext}", unique_stamp()));
    tokio::task::spawn_blocking(move || private_dir(&dir))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let result = call(staged.display().to_string()).await;
    let from = staged.clone();
    let copied = match &result {
        Ok(_) => tokio::task::spawn_blocking(move || fs::copy(&from, &dest).map(|_| ()))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.to_string())),
        Err(_) => Ok(()),
    };
    let _ = tokio::task::spawn_blocking(move || fs::remove_file(staged)).await;
    let r = result?;
    copied?;
    Ok(r)
}

/// `<unix seconds>-<pid>-<n>`: distinct for transfers started in the same second.
fn unique_stamp() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}-{}",
        unix_now(),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// `import.har`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HarImport {
    imported: i64,
    skipped: i64,
    failed: i64,
    errors: Vec<HarError>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HarError {
    index: i64,
    url: String,
    reason: String,
}

/// `import.spec`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SpecImport {
    format: String,
    imported: i64,
    skipped: i64,
    failed: i64,
    errors: Vec<SpecError>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SpecError {
    operation: String,
    reason: String,
}

/// `export.har`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HarExport {
    exported: i64,
    truncated: bool,
}

/// The Import API definition dialog.
pub(super) struct SpecDialog {
    pub file: Option<PathBuf>,
    pub base_url: Entity<InputState>,
    /// The file chooser, while it is open.
    pub choosing: Option<Task<()>>,
    /// The import, while it runs.
    pub task: Option<Task<()>>,
    /// The result lines of the last import.
    pub result: Vec<String>,
    pub error: Option<String>,
}

impl SpecDialog {
    pub(super) fn new(window: &mut Window, cx: &mut App) -> Self {
        Self {
            file: None,
            base_url: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("https://api.example.com (overrides the document's servers)")
            }),
            choosing: None,
            task: None,
            result: Vec::new(),
            error: None,
        }
    }

    /// Forgets the previous project's dialog state and cancels any pending picker/import.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut App) {
        self.file = None;
        fill(&self.base_url, "", window, cx);
        self.choosing = None;
        self.task = None;
        self.result.clear();
        self.error = None;
    }
}

impl Desktop {
    /// The open project's data directory while kaged answers; else an Event log error.
    fn transfer_target(&mut self, cx: &mut Context<Self>) -> Option<(PathBuf, live::Api)> {
        match (self.connection.project.clone(), self.api.clone()) {
            (Some(data), Some(api)) => Some((data, api)),
            _ => {
                self.connection
                    .events
                    .push(Level::Error, "desktop", "Not connected to kaged");
                cx.notify();
                None
            }
        }
    }

    pub(super) fn import_har(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.import_traffic("import.har", "HAR", window, cx);
    }

    /// Import Burp items… / Import mitmproxy flows…: like HAR, through `f`.
    pub(super) fn import_traffic(
        &mut self,
        f: &'static str,
        what: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((data, api)) = self.transfer_target(cx) else {
            return;
        };
        let choice = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Import".into()),
        });
        let runtime = self.runtime.clone();
        let generation = self.connection.generation;
        self.har_import_task = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = choice.await else {
                let _ = this.update(cx, |app, _| {
                    if app.connection.generation == generation {
                        app.har_import_task = None;
                    }
                });
                return;
            };
            let Some(src) = paths.into_iter().next() else {
                let _ = this.update(cx, |app, _| {
                    if app.connection.generation == generation {
                        app.har_import_task = None;
                    }
                });
                return;
            };
            let name = src
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let job = runtime.spawn(async move {
                let (file, copied) = tokio::task::spawn_blocking(move || stage(&data, &src))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
                let mut api = api;
                let args = json!({"file": file.display().to_string()});
                let result = live::call::<HarImport>(&mut api, false, f, args).await;
                if copied {
                    let _ = tokio::task::spawn_blocking(move || fs::remove_file(file)).await;
                }
                result
            });
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update(cx, |app, cx| {
                if app.connection.generation != generation {
                    return;
                }
                app.har_import_task = None;
                let events = &mut app.connection.events;
                match result {
                    Ok(r) => {
                        events.push(
                            Level::Info,
                            "desktop",
                            format!(
                                "Imported {name}: {} imported, {} skipped, {} failed",
                                r.imported, r.skipped, r.failed
                            ),
                        );
                        for e in r.errors.iter().take(5) {
                            events.push(
                                Level::Warning,
                                "desktop",
                                format!("{what} entry {} {}: {}", e.index, e.url, e.reason),
                            );
                        }
                    }
                    Err(e) => events.push(Level::Error, "desktop", format!("Import {name}: {e}")),
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn open_import_spec(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.transfer_target(cx).is_none() {
            return;
        }
        // A chooser left behind (its panel gone without an answer) must not keep Choose
        // disabled; a running import keeps its progress line.
        self.import_spec.choosing = None;
        if self.import_spec.task.is_none() {
            self.import_spec.result.clear();
            self.import_spec.error = None;
        }
        self.show(Overlay::ImportSpec, window, cx);
    }

    fn choose_spec(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let choice = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Choose".into()),
        });
        let generation = self.connection.generation;
        self.import_spec.choosing = Some(cx.spawn_in(window, async move |this, cx| {
            let file = match choice.await {
                Ok(Ok(Some(paths))) => paths.into_iter().next(),
                _ => None,
            };
            let _ = this.update(cx, |app, cx| {
                if app.connection.generation != generation {
                    return;
                }
                app.import_spec.choosing = None;
                if file.is_some() {
                    app.import_spec.file = file;
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn run_import_spec(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(src) = self.import_spec.file.clone() else {
            return;
        };
        let Some((data, api)) = self.transfer_target(cx) else {
            return;
        };
        let base = self.import_spec.base_url.read(cx).value().trim().to_owned();
        let runtime = self.runtime.clone();
        let generation = self.connection.generation;
        self.import_spec.error = None;
        self.import_spec.result = vec!["Importing…".into()];
        self.import_spec.task = Some(cx.spawn_in(window, async move |this, cx| {
            let job = runtime.spawn(async move {
                let (file, copied) = tokio::task::spawn_blocking(move || stage(&data, &src))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
                let mut api = api;
                let mut args = json!({"file": file.display().to_string()});
                if !base.is_empty() {
                    args["base_url"] = json!(base);
                }
                let result = live::call::<SpecImport>(&mut api, false, "import.spec", args).await;
                if copied {
                    let _ = tokio::task::spawn_blocking(move || fs::remove_file(file)).await;
                }
                result
            });
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update(cx, |app, cx| {
                if app.connection.generation != generation {
                    return;
                }
                app.import_spec.task = None;
                match result {
                    Ok(r) => {
                        let mut lines = vec![format!(
                            "{}: {} imported, {} skipped, {} failed",
                            r.format, r.imported, r.skipped, r.failed
                        )];
                        lines.extend(
                            r.errors
                                .iter()
                                .take(10)
                                .map(|e| format!("{}: {}", e.operation, e.reason)),
                        );
                        app.connection
                            .events
                            .push(Level::Info, "desktop", lines[0].clone());
                        app.import_spec.result = lines;
                    }
                    Err(e) => {
                        app.import_spec.result.clear();
                        app.import_spec.error = Some(e);
                    }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// Export HAR…: every exchange, or those of `host`.
    pub(super) fn export_har(
        &mut self,
        host: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((data, api)) = self.transfer_target(cx) else {
            return;
        };
        let mut name = project::display_name(&data);
        if let Some(h) = &host {
            name.push('-');
            // A bare IPv6 host has colons, which Finder shows as slashes.
            name.push_str(&h.replace(':', "_"));
        }
        name.push_str(".har");
        let choice = cx.prompt_for_new_path(&downloads_dir(), Some(&name));
        let runtime = self.runtime.clone();
        let generation = self.connection.generation;
        self.har_export_task = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(target))) = choice.await else {
                let _ = this.update(cx, |app, _| {
                    if app.connection.generation == generation {
                        app.har_export_task = None;
                    }
                });
                return;
            };
            let dest = target.clone();
            let job = runtime.spawn(async move {
                let dir = data.join("exports");
                let staged = dir.join(format!("{}.har", unique_stamp()));
                let mkdir = dir.clone();
                tokio::task::spawn_blocking(move || private_dir(&mkdir))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
                let mut api = api;
                let mut args = json!({
                    "out": staged.display().to_string(),
                    "scope": "all",
                    "max": EXPORT_MAX,
                });
                if let Some(h) = host {
                    // `hosts` matches exactly; `host` would match any host containing it.
                    args["hosts"] = json!([h]);
                }
                let result = live::call::<HarExport>(&mut api, false, "export.har", args).await;
                let copied = match &result {
                    Ok(_) => {
                        let from = staged.clone();
                        tokio::task::spawn_blocking(move || fs::copy(&from, &dest).map(|_| ()))
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|r| r.map_err(|e| e.to_string()))
                    }
                    Err(_) => Ok(()),
                };
                let _ = tokio::task::spawn_blocking(move || fs::remove_file(staged)).await;
                let r = result?;
                copied?;
                Ok::<_, String>(r)
            });
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update(cx, |app, cx| {
                if app.connection.generation != generation {
                    return;
                }
                app.har_export_task = None;
                let line = match result {
                    Ok(r) => {
                        let mut line =
                            format!("Exported {} exchanges to {}", r.exported, target.display());
                        if r.truncated {
                            line.push_str(" (truncated at 100,000)");
                        }
                        (Level::Info, line)
                    }
                    Err(e) => (Level::Error, format!("Export HAR: {e}")),
                };
                app.connection.events.push(line.0, "desktop", line.1);
                cx.notify();
            });
        }));
    }

    /// The Import API definition dialog's body.
    pub(super) fn import_spec_view(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let spec = &self.import_spec;
        let busy = spec.task.is_some() || spec.choosing.is_some();
        let file = spec
            .file
            .as_ref()
            .map_or_else(|| "No file chosen".to_owned(), |p| p.display().to_string());
        v_flex()
            .size_full()
            .p_5()
            .gap_3()
            .child(
                div()
                    .flex_none()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Import API definition"),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::prop_label_help(
                        "File",
                        widgets::help_text(
                            "spec-formats-help",
                            "Supported specs",
                            "OpenAPI 3, Swagger 2, Postman v2, GraphQL (SDL or introspection JSON) and WSDL 1.1",
                        ),
                        cx,
                    ))
                    .child(div().flex_1().min_w_0().truncate().child(file))
                    .child(
                        self.button("spec-choose", "Choose…")
                            .disabled(busy)
                            .on_click(cx.listener(|app, _, w, cx| app.choose_spec(w, cx))),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::prop_label("Base URL", cx))
                    .child(div().flex_1().child(self.input(&spec.base_url, "Base URL"))),
            )
            .when_some(spec.error.clone(), |el, e| {
                el.child(div().text_color(t.danger).child(e))
            })
            .child(
                div()
                    .id("spec-result")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(spec.result.iter().map(|l| div().child(l.clone()))),
            )
            .child(
                h_flex()
                    .flex_none()
                    .gap_2()
                    .child(
                        self.button("spec-logger", "Show in Logger")
                            .ghost()
                            .disabled(spec.result.is_empty() || busy)
                            .on_click(cx.listener(|app, _, w, cx| {
                                app.dismiss(w, cx);
                                app.select_tool(Tool::Logger, w, cx);
                            })),
                    )
                    .child(div().flex_1())
                    .child(self.close_button(cx).ghost())
                    .child(
                        self.button("spec-import", "Import")
                            .primary()
                            .disabled(busy || spec.file.is_none())
                            .on_click(cx.listener(|app, _, w, cx| app.run_import_spec(w, cx))),
                    ),
            )
    }
}

/// One CSV record of `fields` with its line end: a field holding `,` `"` CR or LF is quoted,
/// its `"` doubled.
pub(super) fn csv_line(fields: &[&str]) -> String {
    let mut out = String::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if f.contains([',', '"', '\r', '\n']) {
            out.push('"');
            out.push_str(&f.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(f);
        }
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn staging_copies_outside_files_only() {
        let root = std::env::temp_dir().join(format!("kage-stage-{}", std::process::id()));
        let data = root.join("data");
        fs::create_dir_all(&data).expect("data dir");
        let inside = data.join("a.har");
        fs::write(&inside, "{}").expect("inside file");
        let (path, copied) = stage(&data, &inside).expect("inside");
        assert!(!copied);
        assert_eq!(path, fs::canonicalize(&inside).expect("canonical"));
        let outside = root.join("b.har");
        fs::write(&outside, "{\"log\":1}").expect("outside file");
        let (path, copied) = stage(&data, &outside).expect("outside");
        assert!(copied);
        assert!(path.starts_with(fs::canonicalize(&data).expect("data")));
        assert!(
            path.file_name()
                .is_some_and(|n| n.to_string_lossy().ends_with("-b.har"))
        );
        assert_eq!(fs::read(&path).expect("copy"), b"{\"log\":1}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn staging_a_file_already_in_imports_keeps_it() {
        let root = std::env::temp_dir().join(format!("kage-stage-in-{}", std::process::id()));
        let data = root.join("data");
        fs::create_dir_all(data.join("imports")).expect("imports dir");
        let pack = data.join("imports").join("p.kpack");
        fs::write(&pack, b"PACK-BYTES").expect("pack");
        let (path, copied) = stage(&data, &pack).expect("stage");
        assert!(!copied, "read in place");
        assert_eq!(path, fs::canonicalize(&pack).expect("canonical"));
        assert_eq!(fs::read(&pack).expect("pack"), b"PACK-BYTES");
        assert_eq!(fs::read_dir(data.join("imports")).expect("dir").count(), 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn csv_quotes_only_what_needs_it() {
        assert_eq!(
            csv_line(&["a", "b,c", "d\"e", "x\ny"]),
            "a,\"b,c\",\"d\"\"e\",\"x\ny\"\n"
        );
        assert_eq!(csv_line(&[]), "\n");
    }
}
