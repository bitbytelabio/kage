//! The backend handle every tool view reads (`Shared`), and the contracts between views.

use std::{cell::Cell, future::Future, path::PathBuf, rc::Rc, time::Duration};

use gpui::{Context, Global, PathPromptOptions, Task, Window};
use kage_query::filter::FilterSettings;
use kage_rpc::v1::{BlobReq, ExecReq, RefReq, exec_event};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::runtime::Handle;

use super::{
    live::{self, Api},
    net_settings,
    preferences::{InterceptPrefs, Tool},
    remote::{self, Site, Via},
    repeater::SavedTab,
    theme::Metrics,
    transfer,
    websocket::WsHandoff,
};

pub(super) struct Shared {
    pub runtime: Handle,
    pub api: Option<Api>,
    /// The connection generation of `api`; results of an older one are dropped.
    pub generation: u64,
    /// The open project.
    pub site: Option<Site>,
    pub metrics: Metrics,
    pub ui_size: f32,
}

impl Global for Shared {}

impl Shared {
    /// Where the app's own files of the project are ([`Site::files`]).
    pub(super) fn files(&self) -> Option<PathBuf> {
        self.site.as_ref().and_then(Site::files)
    }
}

/// What one tool hands another ("Send to …").
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Handoff {
    Exchange {
        id: String,
        url: String,
    },
    Text(String),
    /// Exact bytes (binary-safe handoff for Comparer and Decoder).
    Bytes(Vec<u8>),
    /// An unrecorded request: its editor text and absolute URL.
    Request {
        text: String,
        url: String,
    },
    /// A WebSocket (and one of its messages) for the Repeater.
    WebSocket(WsHandoff),
    /// A whole Repeater tab of any kind (Move to new window, a closed Repeater window).
    RepeaterTab(Box<SavedTab>),
}

/// A Repeater HTTP tab's state, as moved between windows and saved with the project.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct RepeaterTab {
    pub name: String,
    /// A `widgets::HIGHLIGHTS` name, `""` for none.
    #[serde(default)]
    pub color: String,
    /// The target URL input.
    pub target: String,
    /// The request editor's text.
    pub request: String,
    #[serde(default = "yes")]
    pub update_length: bool,
    /// Every send, oldest first.
    #[serde(default)]
    pub sends: Vec<SentSummary>,
    /// The index into `sends` shown.
    #[serde(default)]
    pub at: usize,
    #[serde(default)]
    pub opts: SendOptions,
    /// The recorded exchange the request came from (`""`: none); "Browser fingerprint"
    /// replays that exchange's browser fingerprint.
    #[serde(default)]
    pub source: String,
    /// The tab group (`""`: none); a group's HTTP tabs can be sent together.
    #[serde(default)]
    pub group: String,
    /// Pinned tabs sit first in the strip.
    #[serde(default)]
    pub pinned: bool,
}

fn yes() -> bool {
    true
}

/// One Repeater send: its exchange id, status, response length, time taken and when.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct SentSummary {
    pub id: String,
    pub s: u16,
    pub len: u64,
    pub ms: u64,
    pub t: i64,
}

/// The `http.send` options of a Repeater tab.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct SendOptions {
    /// `""` (auto), `"1.1"`, `"2"` or `"3"`.
    pub http: String,
    /// `""` (off), `"source"` (the browser of the source exchange) or `"profile:<id>"`.
    #[serde(deserialize_with = "fingerprint_compat")]
    pub fingerprint: String,
    /// `""` (never), `"on_site"`, `"in_scope"` or `"always"`.
    pub follow_redirects: String,
    /// Hops followed at most, 1..=10.
    pub max_redirects: u8,
    /// The persona key, `""` for none.
    pub persona: String,
    /// Seconds, 1..=300.
    pub timeout: u32,
    pub hooks: bool,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            http: String::new(),
            fingerprint: String::new(),
            follow_redirects: String::new(),
            max_redirects: 10,
            persona: String::new(),
            timeout: 30,
            hooks: false,
        }
    }
}

/// A `fingerprint` setting saved as a bool by older versions: `true` is `"source"`.
pub(super) fn fingerprint_compat<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Saved {
        Old(bool),
        New(String),
    }
    Ok(match Saved::deserialize(d)? {
        Saved::Old(true) => "source".to_owned(),
        Saved::Old(false) => String::new(),
        Saved::New(s) => s,
    })
}

/// A browser profile fingerprint mode can present (`http.profiles`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Profile {
    pub id: String,
    pub browser: String,
    pub version: String,
    pub os: String,
}

/// The Fingerprint dropdown: its labels and the `fingerprint` value of each; "Source
/// browser" only when there is a source exchange.
pub(super) fn fingerprint_choices(
    profiles: &[Profile],
    has_source: bool,
) -> (Vec<String>, Vec<String>) {
    let mut labels = vec!["Fingerprint: off".to_owned()];
    let mut values = vec![String::new()];
    if has_source {
        labels.push("Source browser".to_owned());
        values.push("source".to_owned());
    }
    for p in profiles {
        labels.push(format!("{} — {} {} {}", p.id, p.browser, p.version, p.os));
        values.push(format!("profile:{}", p.id));
    }
    (labels, values)
}

/// Fetches `http.profiles` once a view connects; `done` gets them (none when the call failed).
pub(super) fn load_profiles<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    done: fn(&mut V, Vec<Profile>),
) -> Task<()> {
    request(
        window,
        cx,
        false,
        "http.profiles",
        serde_json::json!({}),
        move |view, result: Result<Items<Profile>, String>, _, _| {
            done(view, result.map(|r| r.items).unwrap_or_default());
        },
    )
}

pub(super) enum ToolEvent {
    SendTo(Tool, Handoff),
    /// An Info line for the Event log.
    Info(String),
    /// An Error line for the Event log.
    Error(String),
    /// The browser profile "Open browser" starts changed.
    DefaultBrowser(String),
    /// Intercept's rules changed (persisted).
    InterceptSettings(Box<InterceptPrefs>),
    /// Proxy's HTTP history filter settings changed (persisted).
    HistoryFilter(FilterSettings),
    /// Intercept is on or off, with this many held items.
    Intercept {
        on: bool,
        held: usize,
    },
    /// Opens the tool in a window of its own, then hands it `Handoff`.
    Detach(Tool, Option<Handoff>),
    /// Shows the tool in the main window.
    Show(Tool),
    /// "Export HAR…", of one host or every exchange.
    ExportHar {
        host: Option<String>,
    },
    /// The global `ViewPrefs` changed (persisted).
    ViewPrefs,
    /// Shows Proxy's HTTP history with this exchange selected.
    RevealExchange(String),
    /// Shows the events of stream exchange `id` in Proxy's WebSockets history.
    OpenEventStream(String),
    /// Selects issue `id` in All issues.
    OpenIssue(i64),
    /// Opens Export pack… of these hosts and exchanges.
    ExportPack(Box<super::pack_export::PackTarget>),
    /// Opens New issue…, on this exchange.
    NewIssue(Option<String>),
    /// Opens New scan… on these targets.
    Scan(Box<super::scan_launch::ScanTarget>),
}

const OFFLINE: &str = "Not connected to kaged";

/// Runs `work` with the live `Api` on the tokio runtime, then `done` on the view. A result
/// from before a reconnect is replaced by an error, so views never wait on it. Dropping the
/// returned task drops the result.
pub(super) fn spawn<V, T, F, Fut>(
    window: &Window,
    cx: &mut Context<V>,
    work: F,
    done: impl FnOnce(&mut V, Result<T, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()>
where
    V: 'static,
    T: Send + 'static,
    F: FnOnce(Api) -> Fut,
    Fut: Future<Output = Result<T, String>> + Send + 'static,
{
    spawn_with(window, cx, false, work, done)
}

/// Aborts the tokio task when dropped.
pub(super) struct AbortOnDrop(pub tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// [`spawn`]; with `abort`, dropping the returned task also aborts `work` (and so the call
/// in flight).
fn spawn_with<V, T, F, Fut>(
    window: &Window,
    cx: &mut Context<V>,
    abort: bool,
    work: F,
    done: impl FnOnce(&mut V, Result<T, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()>
where
    V: 'static,
    T: Send + 'static,
    F: FnOnce(Api) -> Fut,
    Fut: Future<Output = Result<T, String>> + Send + 'static,
{
    let shared = cx.global::<Shared>();
    let generation = shared.generation;
    let job = shared
        .api
        .clone()
        .map(|api| shared.runtime.spawn(work(api)));
    let abort_on_drop = job
        .as_ref()
        .filter(|_| abort)
        .map(|j| AbortOnDrop(j.abort_handle()));
    cx.spawn_in(window, async move |this, cx| {
        let _abort = abort_on_drop;
        let result = match job {
            None => Err(OFFLINE.to_owned()),
            Some(job) => job.await.map_err(|e| e.to_string()).and_then(|r| r),
        };
        let _ = this.update_in(cx, |view, window, cx| {
            let result = if cx.global::<Shared>().generation == generation {
                result
            } else {
                Err("The connection to kaged changed; try again.".to_owned())
            };
            done(view, result, window, cx);
            cx.notify();
        });
    })
}

/// Asks where to save `name` (in Downloads by default), then writes what `produce` returns
/// there off the UI thread; `done` always runs with `Ok(Some(path))` when saved, `Ok(None)`
/// when cancelled, or `Err(e)` when the dialog or write failed.
pub(super) fn save_as<V, F, Fut>(
    window: &Window,
    cx: &mut Context<V>,
    name: &str,
    produce: F,
    done: impl FnOnce(&mut V, Result<Option<PathBuf>, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()>
where
    V: 'static,
    F: FnOnce(Api) -> Fut + 'static,
    Fut: Future<Output = Result<String, String>> + Send + 'static,
{
    let choice = cx.prompt_for_new_path(&super::message::downloads_dir(), Some(name));
    cx.spawn_in(window, async move |this, cx| {
        let path = match choice.await {
            Ok(Ok(Some(path))) => path,
            Ok(Ok(None)) | Err(_) => {
                let _ = this.update_in(cx, |view, window, cx| {
                    done(view, Ok(None), window, cx);
                    cx.notify();
                });
                return;
            }
            Ok(Err(e)) => {
                let _ = this.update_in(cx, |view, window, cx| {
                    done(view, Err(e.to_string()), window, cx);
                    cx.notify();
                });
                return;
            }
        };
        let write = this.update_in(cx, |_, window, cx| {
            spawn(
                window,
                cx,
                move |api| {
                    let text = produce(api);
                    async move {
                        let text = text.await?;
                        let dest = path.clone();
                        tokio::task::spawn_blocking(move || std::fs::write(&dest, text))
                            .await
                            .map_err(|e| e.to_string())?
                            .map_err(|e| e.to_string())?;
                        Ok(Some(path))
                    }
                },
                done,
            )
        });
        if let Ok(write) = write {
            write.await;
        }
    })
}

/// Calls the daemon function `f` in the read-write session (`rw`) or the read-only one.
pub(super) fn request<V, T>(
    window: &Window,
    cx: &mut Context<V>,
    rw: bool,
    f: &'static str,
    args: Value,
    done: impl FnOnce(&mut V, Result<T, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()>
where
    V: 'static,
    T: DeserializeOwned + Send + 'static,
{
    spawn(
        window,
        cx,
        move |mut api| async move { live::call::<T>(&mut api, !rw, f, args).await },
        done,
    )
}

/// [`request`] whose call is aborted when the returned task is dropped (Cancel), for calls
/// safe to stop halfway.
pub(super) fn request_abortable<V, T>(
    window: &Window,
    cx: &mut Context<V>,
    rw: bool,
    f: &'static str,
    args: Value,
    done: impl FnOnce(&mut V, Result<T, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()>
where
    V: 'static,
    T: DeserializeOwned + Send + 'static,
{
    spawn_with(
        window,
        cx,
        true,
        move |mut api| async move { live::call::<T>(&mut api, !rw, f, args).await },
        done,
    )
}

/// The exact (content-decoded) body bytes of one side of an exchange, at most `max`.
pub(super) async fn read_blob(
    mut api: Api,
    exchange: String,
    part: &'static str,
    max: u64,
) -> Result<Vec<u8>, String> {
    let mut stream = api
        .client
        .read_blob(BlobReq {
            exchange,
            part: part.into(),
            decoded: true,
            offset: 0,
            len: max,
            want_ref: false,
            session: api.ro.clone(),
        })
        .await
        .map_err(|s| s.message().to_owned())?
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = stream.message().await.map_err(|s| s.message().to_owned())? {
        out.extend_from_slice(&chunk.data);
        if out.len() as u64 >= max {
            out.truncate(max as usize);
            break;
        }
    }
    Ok(out)
}

/// The raw bytes of one side of an exchange: normalised header block (`\n\n`-separated)
/// followed by the exact decoded body bytes (fetched via [`read_blob`] when binary or
/// truncated, capped at `max`).
pub(super) async fn read_raw_message(
    mut api: Api,
    id: String,
    part: &'static str,
    max: u64,
) -> Result<Vec<u8>, String> {
    let msg: super::message::Message = live::call(
        &mut api,
        true,
        "history.message",
        serde_json::json!({"id": id, "part": part}),
    )
    .await?;
    let body = if msg.binary || msg.truncated || msg.non_utf8 {
        read_blob(api, id, part, max).await?
    } else {
        let mut bytes = msg.body.into_bytes();
        if bytes.len() as u64 > max {
            bytes.truncate(max as usize);
        }
        bytes
    };
    let head = msg.head.replace("\r\n", "\n");
    let head = head.trim_end_matches('\n');
    let mut out = Vec::with_capacity(head.len() + 2 + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(b"\n\n");
    out.extend_from_slice(&body);
    Ok(out)
}

/// Streams the whole (content-decoded) body of one side of an exchange into a new file at
/// `path`, chunk by chunk; returns the bytes written. A failed save removes the file.
pub(super) async fn save_blob(
    mut api: Api,
    exchange: String,
    part: &'static str,
    path: PathBuf,
) -> Result<u64, String> {
    use std::io::Write;
    let mut stream = api
        .client
        .read_blob(BlobReq {
            exchange,
            part: part.into(),
            decoded: true,
            offset: 0,
            len: 0,
            want_ref: false,
            session: api.ro.clone(),
        })
        .await
        .map_err(|s| s.message().to_owned())?
        .into_inner();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let target = path.clone();
    let writer = tokio::task::spawn_blocking(move || -> std::io::Result<u64> {
        let mut file = std::io::BufWriter::new(std::fs::File::create(&target)?);
        let mut written = 0;
        while let Some(chunk) = rx.blocking_recv() {
            file.write_all(&chunk)?;
            written += chunk.len() as u64;
        }
        file.flush()?;
        Ok(written)
    });
    let streamed = async {
        while let Some(chunk) = stream.message().await.map_err(|s| s.message().to_owned())? {
            if tx.send(chunk.data).await.is_err() {
                break;
            }
        }
        Ok::<_, String>(())
    }
    .await;
    drop(tx);
    let written = writer
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
    let result = streamed.and(written);
    if result.is_err() {
        let _ = std::fs::remove_file(&path);
    }
    result
}

/// One event of a running `exec`.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum ExecOut {
    Print(String),
    /// The script's value, as JSON.
    Result(String),
    /// `error[code]: message (hint)`, or a transport failure.
    Error(String),
}

/// Runs Rhai `source` in the read-write session (`reset` clears its variables first),
/// calling `on` with each print, the result or an error as it arrives, then with `None`
/// when the run ends. Dropping the returned task cancels the run. `0` limits mean the
/// daemon's defaults.
pub(super) fn exec_stream<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    source: String,
    reset: bool,
    max_ops: u64,
    timeout_secs: u32,
    mut on: impl FnMut(&mut V, Option<ExecOut>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()> {
    let shared = cx.global::<Shared>();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    if shared.api.is_none() {
        let _ = tx.send(ExecOut::Error(OFFLINE.to_owned()));
    }
    let job = shared.api.clone().map(|mut api| {
        shared.runtime.spawn(async move {
            let req = ExecReq {
                session: api.rw.clone(),
                source,
                max_ops,
                timeout_secs,
                reset,
            };
            let mut stream = match api.client.exec(req).await {
                Ok(r) => r.into_inner(),
                Err(s) => {
                    let _ = tx.send(ExecOut::Error(s.message().to_owned()));
                    return;
                }
            };
            loop {
                let out = match stream.message().await {
                    Ok(Some(ev)) => match ev.ev {
                        Some(exec_event::Ev::Print(p)) => ExecOut::Print(p),
                        Some(exec_event::Ev::ResultJson(j)) => ExecOut::Result(j),
                        Some(exec_event::Ev::Error(e)) => ExecOut::Error(if e.hint.is_empty() {
                            format!("error[{}]: {}", e.code, e.message)
                        } else {
                            format!("error[{}]: {} ({})", e.code, e.message, e.hint)
                        }),
                        None => continue,
                    },
                    Ok(None) => return,
                    Err(s) => ExecOut::Error(s.message().to_owned()),
                };
                // The result or an error ends the run; kaged keeps the stream open until the
                // reader goes, so its end is not waited for.
                let last = matches!(out, ExecOut::Error(_) | ExecOut::Result(_));
                if tx.send(out).is_err() || last {
                    return;
                }
            }
        })
    });
    let abort = job.map(|j| AbortOnDrop(j.abort_handle()));
    cx.spawn_in(window, async move |this, cx| {
        let _abort = abort;
        while let Some(out) = rx.recv().await {
            let delivered = this.update_in(cx, |view, window, cx| {
                on(view, Some(out), window, cx);
                cx.notify();
            });
            if delivered.is_err() {
                return;
            }
        }
        let _ = this.update_in(cx, |view, window, cx| {
            on(view, None, window, cx);
            cx.notify();
        });
    })
}

/// The API reference (`kage ref`) for `query`: at most `limit` entries, as text.
pub(super) async fn ref_text(mut api: Api, query: String, limit: u32) -> Result<String, String> {
    api.client
        .r#ref(RefReq {
            query,
            limit,
            dump: false,
        })
        .await
        .map(|r| r.into_inner().text)
        .map_err(|s| s.message().to_owned())
}

/// Asks for a file, reads it on the runtime, then runs `done` (`Ok(None)` when cancelled).
pub(super) fn pick_file<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    done: impl FnOnce(&mut V, Result<Option<Vec<u8>>, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()> {
    let choice = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some("Load".into()),
    });
    let runtime = cx.global::<Shared>().runtime.clone();
    cx.spawn_in(window, async move |this, cx| {
        let result = match choice.await {
            Ok(Ok(Some(paths))) => match paths.into_iter().next() {
                Some(path) => runtime
                    .spawn_blocking(move || std::fs::read(path))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
                    .map(Some),
                None => Ok(None),
            },
            Ok(Ok(None)) | Err(_) => Ok(None),
            Ok(Err(e)) => Err(e.to_string()),
        };
        let _ = this.update_in(cx, |view, window, cx| {
            done(view, result, window, cx);
            cx.notify();
        });
    })
}

/// Asks for a file and runs `done` with `Some(path)` or `None` when cancelled/failed; `prompt`
/// labels the dialog's button.
pub(super) fn pick_path<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    prompt: &str,
    done: impl FnOnce(&mut V, Option<PathBuf>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()> {
    let choice = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some(prompt.to_owned().into()),
    });
    cx.spawn_in(window, async move |this, cx| {
        let path = match choice.await {
            Ok(Ok(Some(paths))) => paths.into_iter().next(),
            _ => None,
        };
        let _ = this.update_in(cx, |view, window, cx| {
            done(view, path, window, cx);
            cx.notify();
        });
    })
}

/// A file or folder of the project, as the functions of kaged take one. A copy made for it on
/// another machine is removed when this is dropped.
pub(super) struct Picked {
    path: String,
    staged: Option<transfer::Staged>,
}

impl Picked {
    /// The path, for a setting that keeps naming the file: a copy stays.
    pub(super) fn keep(self) -> String {
        if let Some(staged) = self.staged {
            staged.keep();
        }
        self.path
    }

    pub(super) fn path(&self) -> &str {
        &self.path
    }
}

/// Asks for a file of the project (or a folder, with `directories`), relative to the project
/// folder. For a project on another machine the file is one of this computer, copied there.
/// `done` gets `Ok(None)` when cancelled.
pub(super) fn pick_project_path<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    prompt: &str,
    directories: bool,
    done: impl FnOnce(&mut V, Result<Option<Picked>, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()> {
    pick_project_entry(window, cx, prompt, Pick::Setting { directories }, done)
}

pub(super) fn pick_import_file<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    done: impl FnOnce(&mut V, Result<Option<Picked>, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()> {
    pick_project_entry(window, cx, "Choose", Pick::Import, done)
}

enum Pick {
    Setting { directories: bool },
    Import,
}

fn pick_project_entry<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    prompt: &str,
    pick: Pick,
    done: impl FnOnce(&mut V, Result<Option<Picked>, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()> {
    let shared = cx.global::<Shared>();
    let (site, runtime) = (shared.site.clone(), shared.runtime.clone());
    let choice = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: matches!(pick, Pick::Setting { directories: true }),
        multiple: false,
        prompt: Some(prompt.to_owned().into()),
    });
    cx.spawn_in(window, async move |this, cx| {
        let result = match choice.await {
            Ok(Ok(Some(paths))) => match (paths.into_iter().next(), site) {
                (Some(path), Some(site)) => {
                    let job = runtime.spawn(project_path(site, path, pick));
                    let _abort = AbortOnDrop(job.abort_handle());
                    job.await
                        .map_err(|e| e.to_string())
                        .and_then(|r| r)
                        .map(Some)
                }
                (Some(_), None) => Err("Open a project first.".to_owned()),
                (None, _) => Ok(None),
            },
            Ok(Ok(None)) | Err(_) => Ok(None),
            Ok(Err(e)) => Err(e.to_string()),
        };
        let _ = this.update_in(cx, |view, window, cx| {
            done(view, result, window, cx);
            cx.notify();
        });
    })
}

/// What [`pick_project_path`] makes of the picked `path`.
async fn project_path(site: Site, path: PathBuf, pick: Pick) -> Result<Picked, String> {
    let root = net_settings::project_root(site.data());
    match site.via() {
        None => tokio::task::spawn_blocking(move || net_settings::project_relative(&root, &path))
            .await
            .map_err(|e| e.to_string())?
            .map(|path| Picked { path, staged: None }),
        Some(Via::Port(port)) => Err(remote::no_copies(port)),
        Some(Via::Ssh(ssh)) => {
            if path.is_dir() {
                return Err(format!(
                    "Choose one file: a folder is not copied to {}.",
                    ssh.host
                ));
            }
            let staged = match pick {
                Pick::Setting { .. } => transfer::stage(site.clone(), path).await?,
                Pick::Import => transfer::stage_import(site.clone(), path).await?,
            };
            let path = staged
                .path
                .strip_prefix(&root)
                .unwrap_or(&staged.path)
                .to_string_lossy()
                .into_owned();
            Ok(Picked {
                path,
                staged: Some(staged),
            })
        }
    }
}

/// `name` with every character outside `[A-Za-z0-9._-]` replaced by `_` and no leading dot:
/// a name `file.put` takes.
pub(super) fn hosted_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.starts_with('.') {
        out.replace_range(..1, "_");
    }
    out.truncate(128);
    out
}

/// Uploads the local file `path` as a hosted file (`file.put`, its sanitized name); `done`
/// gets `file.put`'s reply. Hosted files are UTF-8 text.
pub(super) fn upload_hosted<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    path: PathBuf,
    done: impl FnOnce(&mut V, Result<Value, String>, &mut Window, &mut Context<V>) + 'static,
) -> Task<()> {
    let name = hosted_name(
        &path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    spawn(
        window,
        cx,
        move |mut api| async move {
            let bytes = tokio::task::spawn_blocking(move || std::fs::read(path))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            let content =
                String::from_utf8(bytes).map_err(|_| "Hosted files are UTF-8 text".to_owned())?;
            live::call::<Value>(
                &mut api,
                false,
                "file.put",
                serde_json::json!({"name": name, "content": content}),
            )
            .await
        },
        done,
    )
}

/// A list reply: `{"items": [...]}`.
#[derive(Deserialize)]
pub(super) struct Items<T> {
    pub items: Vec<T>,
}

/// A `job.rows` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct JobRow {
    pub n: i64,
    pub words: Value,
    pub status: i64,
    pub len: i64,
    pub wc: i64,
    /// Lines of the response.
    pub lc: i64,
    pub ms: i64,
    pub anomaly: f64,
    pub label: String,
    pub error: String,
    pub x: String,
    /// Kind-specific data (authz: identity, owner, similarity, verdict).
    pub extra: Value,
}

impl JobRow {
    /// The payload(s) of the row as one line.
    pub(super) fn words_text(&self) -> String {
        match &self.words {
            Value::String(s) => s.clone(),
            Value::Array(items) => items
                .iter()
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
                .collect::<Vec<_>>()
                .join(", "),
            Value::Null => String::new(),
            other => other.to_string(),
        }
    }
}

#[derive(Deserialize)]
pub(super) struct JobRows {
    pub items: Vec<JobRow>,
    /// `next`: the cursor of the following page, when there is one.
    #[serde(default)]
    pub meta: Value,
}

/// Rows per `job.rows` page.
const ROWS_PAGE: i64 = 5000;
/// Most rows a view reads of one job.
pub(super) const MAX_ROWS: usize = 200_000;

/// Every row of `job` after row `after` (all with `None`), page by page.
pub(super) async fn fetch_job_rows(
    api: &mut Api,
    job: i64,
    mut after: Option<i64>,
) -> Result<Vec<JobRow>, String> {
    let mut out = Vec::new();
    loop {
        let mut args = json!({"job": job.to_string(), "sort": "n", "limit": ROWS_PAGE});
        if let Some(c) = after {
            args["after"] = json!(c);
        }
        let page: JobRows = live::call(api, true, "job.rows", args).await?;
        let n = page.items.len();
        out.extend(page.items);
        let next = match &page.meta["next"] {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.parse().ok(),
            _ => None,
        };
        match next {
            Some(next) if n > 0 && out.len() < MAX_ROWS => after = Some(next),
            _ => return Ok(out),
        }
    }
}

/// The job number of a `kage://job/N` handle (or a bare number).
pub(super) fn job_number(handle: &str) -> Option<i64> {
    handle.rsplit('/').next()?.parse().ok()
}

/// Coalesces refresh requests: the first `schedule` arms a timer, later ones until it fires
/// are dropped.
#[derive(Default)]
pub(super) struct Debounce {
    pending: Rc<Cell<bool>>,
    task: Option<Task<()>>,
}

impl Debounce {
    pub(super) fn schedule<V: 'static>(
        &mut self,
        window: &Window,
        cx: &mut Context<V>,
        ms: u64,
        f: fn(&mut V, &mut Window, &mut Context<V>),
    ) {
        if self.pending.get() {
            return;
        }
        self.pending.set(true);
        let pending = self.pending.clone();
        self.task = Some(cx.spawn_in(window, async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(ms))
                .await;
            pending.set(false);
            let _ = this.update_in(cx, f);
        }));
    }

    pub(super) fn cancel(&mut self) {
        self.task = None;
        self.pending.set(false);
    }
}

/// The globals a view's test window needs: no daemon, and the local project `data`.
#[cfg(test)]
pub(super) fn init_test(runtime: Handle, data: Option<PathBuf>, cx: &mut gpui::App) {
    gpui_kit::init(cx);
    let prefs = super::preferences::Preferences::default();
    let metrics = super::theme::apply(&prefs, None, &[], cx);
    cx.set_global(Shared {
        runtime,
        api: None,
        generation: 0,
        site: data.map(Site::Local),
        metrics,
        ui_size: prefs.ui_size,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    };

    #[test]
    fn abort_on_drop_stops_the_task() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let ran = Arc::new(AtomicBool::new(false));
        rt.block_on(async {
            let flag = ran.clone();
            let job = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                flag.store(true, SeqCst);
            });
            drop(AbortOnDrop(job.abort_handle()));
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        assert!(!ran.load(SeqCst), "the dropped guard aborts the task");
    }
}
