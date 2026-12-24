//! Collaborator: out-of-band probe domains and the interactions they receive.

use std::collections::HashSet;

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use kage_query::url::contains_ci;

use super::{
    events, field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    preferences::Tool,
    shared::{self, Debounce, Handoff, ToolEvent},
    widgets,
};

/// An `oast.poll` hit.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct Hit {
    id: i64,
    probe: String,
    protocol: String,
    from: String,
    smtp_from: String,
    exchange: Option<String>,
    raw: String,
    /// When the daemon stored it (unix seconds).
    t: i64,
    /// DNS: the query type (A, AAAA, TXT, …).
    q_type: Option<String>,
    /// The whole interaction id (with any nonce).
    full_id: String,
    /// What the server answered (HTTP/SMTP/…); clipped in `oast.poll`, whole in `oast.get`.
    raw_response: String,
    /// `session`, `shared` or `wildcard`.
    #[serde(default)]
    source: String,
}

/// An `oast.ls` probe.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Probe {
    probe: String,
    domain: String,
    label: String,
    purpose: String,
    t: i64,
    hits: i64,
}

/// Collaborator only displays OAST probes (empty purpose for older daemons before `purpose`).
fn is_collaborator_probe(p: &Probe) -> bool {
    p.purpose.is_empty() || p.purpose == "probe"
}

#[derive(Deserialize)]
struct Probes {
    items: Vec<Probe>,
    #[serde(default)]
    domains: Vec<String>,
}

const TIME: &str = "%H:%M:%S %-d %b %Y";

#[derive(Deserialize)]
struct Hits {
    items: Vec<Hit>,
}

/// Hits per `oast.poll` page (the daemon's cap).
const PAGE: usize = 200;
const KINDS: [&str; 6] = ["HTTP", "DNS", "SMTP", "LDAP", "SMB", "FTP"];
const SIDES: [&str; 2] = ["Request", "Response"];
const FORMS: [&str; 8] = [
    "Host", "HTTP", "HTTPS", "Mail", "LDAP", "FTP", "SMB", "Short",
];
const UNATTRIBUTED_NOTE: &str = "Unattributed interactions prove nothing alone: strangers scan these ports all day; only the source address, the time or the user name in a captured hash can link them.";

/// The probe labels the Client choice offers, first-seen order, after "All".
fn client_labels(probes: &[Probe]) -> Vec<String> {
    let mut out = vec!["All".to_owned()];
    for p in probes {
        if !p.label.is_empty() && !out.contains(&p.label) {
            out.push(p.label.clone());
        }
    }
    out
}

/// Keeps the selected Client label across a probe refresh, or falls back to 0 ("All").
fn remap_client(old: &[Probe], new: &[Probe], client: usize) -> usize {
    client_labels(old)
        .get(client)
        .filter(|_| client > 0)
        .and_then(|name| client_labels(new).iter().position(|l| l == name))
        .unwrap_or(0)
}

/// The filters a hit row passes.
struct HitFilter<'a> {
    kinds: &'a [bool; 6],
    cleared: &'a HashSet<i64>,
    probe: Option<&'a str>,
    client: Option<&'a str>,
    label: &'a str,
    needle: &'a str,
    show_unattributed: bool,
}

/// Whether `h` passes the protocol, cleared-set, probe, client, and search filters.
fn hit_visible(h: &Hit, f: &HitFilter<'_>) -> bool {
    if h.source == "shared" && !f.show_unattributed {
        return false;
    }
    let kind = KINDS
        .iter()
        .position(|k| h.protocol.to_ascii_uppercase().starts_with(k));
    kind.is_none_or(|k| f.kinds[k])
        && !f.cleared.contains(&h.id)
        && f.probe.is_none_or(|p| h.probe == p)
        && f.client.is_none_or(|c| f.label == c)
        && (contains_ci(&h.raw, f.needle)
            || contains_ci(&h.from, f.needle)
            || contains_ci(&h.probe, f.needle))
}

/// The domain to copy: whole, or only the subdomain label without the server location.
fn payload_text(domain: &str, with_location: bool) -> &str {
    if with_location {
        domain
    } else {
        domain.split('.').next().unwrap_or(domain)
    }
}

pub(super) struct CollaboratorView {
    hits: Vec<Hit>,
    shown: Vec<usize>,
    table: Entity<TableState<Grid>>,
    /// `oast.ls`, newest first, and the payload list (row 0 = All payloads).
    probes: Vec<Probe>,
    /// Payload domains of the session, and the chosen one.
    domains: Vec<String>,
    domain_ix: usize,
    /// The form copied: index into [`FORMS`].
    form_ix: usize,
    /// Show shared hits that belong to no probe.
    show_unattributed: bool,
    /// Unattributed hits are loaded once the filter asks for them.
    shared_loaded: bool,
    shared_last_id: i64,
    upload_task: Option<Task<()>>,
    probe_table: Entity<TableState<Grid>>,
    /// The probe the hits are filtered to.
    probe_filter: Option<String>,
    /// New payloads' label ("desktop" when empty).
    label: Entity<InputState>,
    /// Clear: hit ids hidden by the Clear button (view only).
    cleared: HashSet<i64>,
    probes_task: Option<Task<()>>,
    save_task: Option<Task<()>>,
    detail: Entity<EditorState>,
    count: Entity<InputState>,
    search: Entity<InputState>,
    kinds: [bool; 6],
    /// The Client choice (index into `client_labels`; 0 = All).
    client: usize,
    /// The detail shows the request (0) or the response (1).
    side: usize,
    get_task: Option<Task<()>>,
    with_location: bool,
    selected: Option<usize>,
    last_id: i64,
    task: Option<Task<()>>,
    poll_task: Option<Task<()>>,
    debounce: Debounce,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for CollaboratorView {}

impl CollaboratorView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("Time", 170.),
                ("Type", 70.),
                ("Payload", 220.),
                ("Label", 120.),
                ("Source IP address", 160.),
                ("Comment", 220.),
            ]),
            window,
            cx,
        );
        let probe_table = grid::state(
            Grid::new(&[
                ("Payload", 200.),
                ("Label", 110.),
                ("Created", 150.),
                ("Hits", 60.),
            ]),
            window,
            cx,
        );
        let count = field("1", window, cx);
        fill(&count, "1", window, cx);
        let search = field("Search interactions…", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(row) = e
                    && let Some(key) = table.read(cx).delegate().key(*row)
                    && view.selected != Some(key)
                {
                    view.selected = Some(key);
                    view.show_detail(window, cx);
                    view.load_whole(key, window, cx);
                    cx.notify();
                }
            }),
            cx.subscribe_in(
                &probe_table,
                window,
                |view, table, e: &TableEvent, _, cx| {
                    if let TableEvent::SelectRow(row) = e
                        && let Some(key) = table.read(cx).delegate().key(*row)
                    {
                        view.probe_filter = key
                            .checked_sub(1)
                            .and_then(|i| view.probes.get(i))
                            .map(|p| p.probe.clone());
                        view.update_table(cx);
                    }
                },
            ),
            cx.subscribe(&search, |view, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    view.update_table(cx);
                }
            }),
        ];
        Self {
            hits: Vec::new(),
            shown: Vec::new(),
            table,
            detail: cx.new(|cx| {
                let mut e = EditorState::new(window, cx)
                    .line_number(true)
                    .soft_wrap(true);
                highlight::install(&mut e, "text", cx);
                e
            }),
            probes: Vec::new(),
            domains: Vec::new(),
            domain_ix: 0,
            form_ix: 0,
            show_unattributed: false,
            shared_loaded: false,
            shared_last_id: 0,
            upload_task: None,
            probe_table,
            probe_filter: None,
            label: field("desktop", window, cx),
            cleared: HashSet::new(),
            probes_task: None,
            save_task: None,
            count,
            search,
            kinds: [true; 6],
            client: 0,
            side: 0,
            get_task: None,
            with_location: true,
            selected: None,
            last_id: 0,
            task: None,
            poll_task: None,
            debounce: Debounce::default(),
            error: None,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load(window, cx);
        self.load_probes(window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hits.clear();
        self.probes.clear();
        self.domains.clear();
        self.domain_ix = 0;
        self.form_ix = 0;
        self.show_unattributed = false;
        self.shared_loaded = false;
        self.shared_last_id = 0;
        self.upload_task = None;
        self.probe_filter = None;
        self.cleared.clear();
        self.client = 0;
        self.probes_task = None;
        self.save_task = None;
        self.selected = None;
        self.last_id = 0;
        self.task = None;
        self.poll_task = None;
        self.get_task = None;
        self.debounce.cancel();
        self.error = None;
        self.detail.update(cx, |d, cx| d.set_value("", window, cx));
        self.update_table(cx);
        self.update_probes(cx);
    }

    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce
            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                view.load(window, cx);
                view.load_probes(window, cx);
            });
    }

    /// The selected hit's request or response in the detail editor.
    fn show_detail(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let side = self.side;
        let (text, lang) =
            self.selected
                .and_then(|k| self.hits.get(k))
                .map_or((String::new(), "text"), |h| {
                    let http = h.protocol.to_ascii_lowercase().starts_with("http");
                    let text = if side == 1 {
                        h.raw_response.clone()
                    } else {
                        h.raw.clone()
                    };
                    (text, if http { "http" } else { "text" })
                });
        self.detail.update(cx, |d, cx| {
            d.set_highlighter(lang, cx);
            d.set_value(text, window, cx);
        });
    }

    /// Reads hit `key` whole (`oast.get`): `oast.poll` clips the request and response.
    fn load_whole(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.hits.get(key).map(|h| h.id) else {
            return;
        };
        self.get_task = Some(shared::request(
            window,
            cx,
            false,
            "oast.get",
            json!({"id": id}),
            move |view: &mut Self, result: Result<Hit, String>, window, cx| {
                view.get_task = None;
                if let Ok(mut whole) = result
                    && let Some(h) = view.hits.get_mut(key).filter(|h| h.id == id)
                {
                    whole.t = h.t;
                    *h = whole;
                    if view.selected == Some(key) {
                        view.show_detail(window, cx);
                    }
                }
                cx.notify();
            },
        ));
    }

    /// Client: shows the hits of one label's payloads and labels new payloads with it.
    fn set_client(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.client = i;
        if let Some(label) = client_labels(&self.probes).get(i).filter(|_| i > 0) {
            fill(&self.label, label.clone(), window, cx);
        }
        self.update_table(cx);
    }

    /// The payloads pane: `oast.ls`, newest first.
    fn load_probes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.probes_task = Some(shared::request(
            window,
            cx,
            false,
            "oast.ls",
            json!({"limit": 200, "purpose": "probe"}),
            |view: &mut Self, result: Result<Probes, String>, _, cx| {
                view.probes_task = None;
                match result {
                    Ok(p) => {
                        view.domains = p.domains;
                        if view.domain_ix >= view.domains.len() {
                            view.domain_ix = 0;
                        }
                        let next: Vec<Probe> =
                            p.items.into_iter().filter(is_collaborator_probe).collect();
                        view.client = remap_client(&view.probes, &next, view.client);
                        view.probes = next;
                        view.update_probes(cx);
                        // Labels join from the probes.
                        view.update_table(cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    fn update_probes(&mut self, cx: &mut Context<Self>) {
        let total: i64 = self.probes.iter().map(|p| p.hits).sum();
        let mut rows = vec![GridRow::new(
            0,
            [
                "All payloads".to_owned(),
                String::new(),
                String::new(),
                total.to_string(),
            ],
        )];
        rows.extend(self.probes.iter().enumerate().map(|(i, p)| {
            GridRow::new(
                i + 1,
                [
                    p.domain.clone(),
                    p.label.clone(),
                    events::local_time(p.t, TIME),
                    p.hits.to_string(),
                ],
            )
            .sort_key(2, p.t)
            .sort_key(3, p.hits)
        }));
        let selected = match &self.probe_filter {
            Some(f) => self
                .probes
                .iter()
                .position(|p| &p.probe == f)
                .map(|i| i + 1),
            None => Some(0),
        };
        self.probe_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(row) => t.set_selected_row(row, cx),
                None => cx.notify(),
            }
        });
    }

    fn label_of(&self, probe: &str) -> String {
        self.probes
            .iter()
            .find(|p| p.probe == probe)
            .map(|p| p.label.clone())
            .unwrap_or_default()
    }

    /// Export JSON…: the interactions shown.
    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let hits: Vec<&Hit> = self
            .shown
            .iter()
            .filter_map(|&i| self.hits.get(i))
            .collect();
        let text = serde_json::to_string_pretty(&hits).unwrap_or_default();
        self.save_task = Some(shared::save_as(
            window,
            cx,
            "collaborator-interactions.json",
            move |_| async move { Ok(text) },
            |view: &mut Self, result, _, _| {
                view.save_task = None;
                if let Err(e) = result {
                    view.error = Some(format!("Export: {e}"));
                }
            },
        ));
    }

    /// Appends stored hits newer than the last one shown.
    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.poll_task = Some(shared::request(
            window,
            cx,
            false,
            "oast.poll",
            json!({"cached": true, "after": self.last_id}),
            |view: &mut Self, result: Result<Hits, String>, window, cx| {
                view.poll_task = None;
                match result {
                    Ok(hits) => {
                        let full = hits.items.len() >= PAGE;
                        let now = events::now();
                        for mut hit in hits.items {
                            view.last_id = view.last_id.max(hit.id);
                            // A daemon from before hit times: when this app saw it.
                            if hit.t == 0 {
                                hit.t = now;
                            }
                            view.hits.push(hit);
                        }
                        view.update_table(cx);
                        if full {
                            view.load(window, cx);
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    /// Loads the unattributed shared hits (the filter asks for them).
    fn load_shared(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.shared_loaded {
            return;
        }
        if self.poll_task.is_some() {
            return;
        }
        self.shared_loaded = true;
        let after = self.shared_last_id;
        self.poll_task = Some(shared::request(
            window,
            cx,
            false,
            "oast.poll",
            json!({"cached": true, "shared": true, "after": after}),
            |view: &mut Self, result: Result<Hits, String>, _, cx| {
                view.poll_task = None;
                match result {
                    Ok(hits) => {
                        let now = events::now();
                        for mut hit in hits.items {
                            view.shared_last_id = view.shared_last_id.max(hit.id);
                            if hit.t == 0 {
                                hit.t = now;
                            }
                            if hit.source.is_empty() {
                                hit.source = "shared".to_owned();
                            }
                            view.hits.push(hit);
                        }
                        view.update_table(cx);
                    }
                    Err(e) => {
                        view.shared_loaded = false;
                        view.error = Some(e);
                    }
                }
            },
        ));
    }

    fn poll_now(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "oast.poll",
            json!({}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => {
                        view.load(window, cx);
                        if view.show_unattributed {
                            view.shared_loaded = false;
                            view.load_shared(window, cx);
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Picks a file for `oast.upload` and copies its URL on success.
    fn pick_host_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.upload_task.is_some() {
            return;
        }
        self.error = None;
        self.upload_task = Some(shared::pick_path(
            window,
            cx,
            "Host",
            |view: &mut Self, path: Option<std::path::PathBuf>, window, cx| {
                view.upload_task = None;
                if let Some(path) = path {
                    view.upload_path(path, window, cx);
                }
            },
        ));
        cx.notify();
    }

    fn upload_path(
        &mut self,
        path: std::path::PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let label = match self.label.read(cx).value().trim() {
            "" => "desktop".to_owned(),
            l => l.to_owned(),
        };
        let mut args = json!({"file": path.display().to_string(), "label": label});
        if let Some(domain) = self.domains.get(self.domain_ix) {
            args["domain"] = json!(domain);
        }
        self.upload_task = Some(shared::request(
            window,
            cx,
            true,
            "oast.upload",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.upload_task = None;
                match result {
                    Ok(v) => {
                        let url = v["url"].as_str().unwrap_or_default().to_owned();
                        cx.write_to_clipboard(ClipboardItem::new_string(url.clone()));
                        cx.emit(ToolEvent::Info(format!("Copied hosted file URL {url}")));
                        view.load_probes(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn copy(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let n = match self.count.read(cx).value().trim().parse::<usize>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => {
                self.error = Some("Payloads to generate: enter 1 to 100.".into());
                cx.notify();
                return;
            }
        };
        let with_location = self.with_location;
        let form = FORMS[self.form_ix];
        let short = form == "Short";
        let domain = self.domains.get(self.domain_ix).cloned();
        let label = match self.label.read(cx).value().trim() {
            "" => "desktop".to_owned(),
            l => l.to_owned(),
        };
        self.error = None;
        self.task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let mut payloads = Vec::with_capacity(n);
                for _ in 0..n {
                    let mut args = json!({"label": label});
                    if let Some(d) = &domain {
                        args["domain"] = json!(d);
                    }
                    if short {
                        args["short"] = json!(true);
                    }
                    let probe: Value = super::live::call(&mut api, false, "oast.new", args).await?;
                    let host = probe["domain"].as_str().unwrap_or_default();
                    let text = if short {
                        if with_location {
                            host.to_owned()
                        } else {
                            probe["nonce"].as_str().unwrap_or_default().to_owned()
                        }
                    } else if form == "Host" {
                        payload_text(host, with_location).to_owned()
                    } else {
                        let key = match form {
                            "HTTP" => "http",
                            "HTTPS" => "https",
                            "Mail" => "mail",
                            "LDAP" => "ldap",
                            "FTP" => "ftp",
                            "SMB" => "smb",
                            _ => "http",
                        };
                        probe["payloads"][key]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned()
                    };
                    payloads.push(text);
                }
                Ok(payloads)
            },
            move |view: &mut Self, result: Result<Vec<String>, String>, window, cx| {
                view.task = None;
                view.load_probes(window, cx);
                match result {
                    Ok(payloads) => {
                        let text = payloads.join("\n");
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        cx.emit(ToolEvent::Info(format!(
                            "Copied {} Collaborator payload{} to the clipboard",
                            payloads.len(),
                            if payloads.len() == 1 { "" } else { "s" }
                        )));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn update_table(&mut self, cx: &mut Context<Self>) {
        let needle = self.search.read(cx).value().trim().to_owned();
        let client = client_labels(&self.probes)
            .get(self.client)
            .filter(|_| self.client > 0)
            .cloned();
        self.shown = self
            .hits
            .iter()
            .enumerate()
            .filter(|(_, h)| {
                let label = self.label_of(&h.probe);
                hit_visible(
                    h,
                    &HitFilter {
                        kinds: &self.kinds,
                        cleared: &self.cleared,
                        probe: self.probe_filter.as_deref(),
                        client: client.as_deref(),
                        label: &label,
                        needle: &needle,
                        show_unattributed: self.show_unattributed,
                    },
                )
            })
            .map(|(i, _)| i)
            .collect();
        let rows: Vec<GridRow> = self
            .shown
            .iter()
            .map(|&i| {
                let h = &self.hits[i];
                GridRow::new(
                    i,
                    [
                        h.id.to_string(),
                        events::local_time(h.t, TIME),
                        h.protocol.to_ascii_uppercase(),
                        h.probe.trim_start_matches("kage://oast/").to_owned(),
                        self.label_of(&h.probe),
                        h.from.clone(),
                        h.smtp_from.clone(),
                    ],
                )
                .sort_key(0, h.id)
                .sort_key(1, h.t)
            })
            .collect();
        let selected = self.selected;
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(row) => t.set_selected_row(row, cx),
                None => {
                    t.clear_selection(cx);
                    cx.notify();
                }
            }
        });
        cx.notify();
    }

    fn open_exchange(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self
            .selected
            .and_then(|k| self.hits.get(k))
            .and_then(|h| h.exchange.clone())
        else {
            return;
        };
        self.task = Some(shared::request(
            window,
            cx,
            false,
            "history.get",
            json!({"id": id}),
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.task = None;
                match result {
                    Ok(ex) => {
                        let id = ex["id"].as_str().unwrap_or_default().to_owned();
                        let url = ex["url"].as_str().unwrap_or_default().to_owned();
                        cx.emit(ToolEvent::SendTo(
                            Tool::Repeater,
                            Handoff::Exchange { id, url },
                        ));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }
}

impl Render for CollaboratorView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let busy = self.task.is_some();
        let height = window.viewport_size().height;
        let pills = KINDS.iter().enumerate().map(|(i, kind)| {
            Checkbox::new(("oast-kind", i))
                .label(*kind)
                .checked(self.kinds[i])
                .on_click(cx.listener(move |view, on: &bool, _, cx| {
                    view.kinds[i] = *on;
                    view.update_table(cx);
                }))
        });
        let hit = self.selected.and_then(|k| self.hits.get(k));
        let has_exchange = hit.is_some_and(|h| h.exchange.is_some());
        let facts: Vec<(&str, String)> = hit
            .map(|h| {
                vec![
                    ("Type", h.protocol.to_ascii_uppercase()),
                    ("Source", h.source.clone()),
                    ("Query type", h.q_type.clone().unwrap_or_default()),
                    ("Full id", h.full_id.clone()),
                    ("From", h.from.clone()),
                    ("SMTP From", h.smtp_from.clone()),
                    (
                        "Probe",
                        h.probe.trim_start_matches("kage://oast/").to_owned(),
                    ),
                    ("Label", self.label_of(&h.probe)),
                    ("Time", events::local_time(h.t, TIME)),
                    (
                        "Exchange",
                        h.exchange.as_deref().map_or_else(String::new, |x| {
                            x.trim_start_matches("kage://ex/").to_owned()
                        }),
                    ),
                ]
                .into_iter()
                .filter(|(_, v)| !v.is_empty())
                .collect()
            })
            .unwrap_or_default();
        let payloads = v_flex()
            .size_full()
            .border_r_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .px_3()
                    .py_1()
                    .child(widgets::heading("Payloads", cx)),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .child(grid::table(&self.probe_table, cx).accessibility_label("Payloads")),
            );
        let hits = if self.hits.is_empty() {
            widgets::empty(
                "Your interactions will appear here",
                "Click \"Copy to clipboard\" to generate payloads that you can use when testing.",
                cx,
            )
            .into_any_element()
        } else {
            v_resizable("oast-split")
                .child(
                    resizable_panel()
                        .size(height * 0.35)
                        .child(grid::table(&self.table, cx).accessibility_label("Interactions")),
                )
                .child(
                    resizable_panel().child(
                        v_flex()
                            .size_full()
                            .border_t_1()
                            .border_color(t.border)
                            .child(
                                h_flex()
                                    .px_3()
                                    .py_1()
                                    .gap_2()
                                    .child(widgets::heading("Description", cx))
                                    .child(widgets::tabs(
                                        "oast-side",
                                        &SIDES.map(SharedString::from),
                                        self.side,
                                        true,
                                        cx,
                                        |view: &mut Self, i, window, cx| {
                                            view.side = i;
                                            view.show_detail(window, cx);
                                            cx.notify();
                                        },
                                    ))
                                    .child(div().flex_1())
                                    .when(has_exchange, |el| {
                                        el.child(
                                            widgets::button("oast-open", "Open exchange", cx)
                                                .ghost()
                                                .disabled(busy)
                                                .on_click(cx.listener(|view, _, window, cx| {
                                                    view.open_exchange(window, cx)
                                                })),
                                        )
                                    }),
                            )
                            .when(!facts.is_empty(), |el| {
                                el.child(
                                    h_flex()
                                        .flex_wrap()
                                        .px_3()
                                        .pb_1()
                                        .gap_x_4()
                                        .gap_y_1()
                                        .children(facts.into_iter().map(|(k, v)| {
                                            h_flex()
                                                .gap_1()
                                                .child(
                                                    div().text_color(t.muted_foreground).child(k),
                                                )
                                                .child(
                                                    div()
                                                        .font_family(t.mono_font_family.clone())
                                                        .child(v),
                                                )
                                        })),
                                )
                            })
                            .child(
                                div().flex_1().min_h_0().child(
                                    Editor::new(&self.detail)
                                        .bordered(false)
                                        .readonly(true)
                                        .aria_label("Interaction")
                                        .h(relative(1.)),
                                ),
                            ),
                    ),
                )
                .into_any_element()
        };
        let width = window.viewport_size().width;
        let body = h_resizable("oast-panes")
            .child(resizable_panel().size(width * 0.28).child(payloads))
            .child(resizable_panel().child(hits));
        widgets::island(cx)
            .child(
                widgets::toolbar(cx)
                    .child(widgets::label("Payloads to generate", cx))
                    .child(div().w(px(56.)).child(widgets::input(
                        &self.count,
                        "Payloads to generate",
                        cx,
                    )))
                    .child(div().w(px(120.)).child(widgets::input(&self.label, "Payload label", cx)))
                    .when(!self.domains.is_empty(), |el| {
                        el.child(widgets::label("Domain", cx)).child(
                            widgets::choice_list(
                                "oast-domain",
                                self.domains.iter().cloned().map(SharedString::from).collect(),
                                self.domain_ix.min(self.domains.len().saturating_sub(1)),
                                cx,
                                |view: &mut Self, i, _, cx| {
                                    view.domain_ix = i;
                                    cx.notify();
                                },
                            ),
                        )
                    })
                    .child(widgets::label("Form", cx))
                    .child(widgets::choice(
                        "oast-form",
                        &FORMS,
                        self.form_ix,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.form_ix = i;
                            cx.notify();
                        },
                    ))
                    .child(
                        widgets::button("oast-copy", "Copy to clipboard", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.copy(window, cx))),
                    )
                    .child(
                        widgets::button("oast-upload", "Host file…", cx)
                            .disabled(self.upload_task.is_some())
                            .loading(self.upload_task.is_some())
                            .tooltip("Host a file for the target to fetch and copy its URL")
                            .on_click(cx.listener(|view, _, window, cx| view.pick_host_file(window, cx))),
                    )
                    .child(
                        Checkbox::new("oast-location")
                            .label("Include Collaborator server location")
                            .checked(self.with_location)
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.with_location = *on;
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        widgets::button("oast-clear", "Clear", cx)
                            .ghost()
                            .disabled(self.shown.is_empty())
                            .tooltip("Hide the interactions shown now (view only: they come back when the project reopens)")
                            .on_click(cx.listener(|view, _, window, cx| {
                                for &i in &view.shown {
                                    if let Some(h) = view.hits.get(i) {
                                        view.cleared.insert(h.id);
                                    }
                                }
                                if view
                                    .selected
                                    .and_then(|k| view.hits.get(k))
                                    .is_some_and(|h| view.cleared.contains(&h.id))
                                {
                                    view.selected = None;
                                    view.get_task = None;
                                    view.show_detail(window, cx);
                                }
                                view.update_table(cx);
                            })),
                    )
                    .child(
                        widgets::button("oast-export", "Export JSON…", cx)
                            .ghost()
                            .disabled(self.shown.is_empty() || self.save_task.is_some())
                            .on_click(cx.listener(|view, _, window, cx| view.export(window, cx))),
                    )
                    .child(
                        widgets::button("oast-poll", "Poll now", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.poll_now(window, cx))),
                    ),
            )
            .child(
                h_flex()
                    .flex_none()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .child(widgets::label("Client", cx))
                    .child(widgets::choice_list(
                        "oast-client",
                        client_labels(&self.probes).into_iter().map(SharedString::from).collect(),
                        self.client,
                        cx,
                        |view: &mut Self, i, window, cx| view.set_client(i, window, cx),
                    ))
                    .children(pills)
                    .child(
                        Checkbox::new("oast-unattributed")
                            .label("Unattributed")
                            .checked(self.show_unattributed)
                            .on_click(cx.listener(|view, on: &bool, window, cx| {
                                view.show_unattributed = *on;
                                if *on {
                                    view.load_shared(window, cx);
                                }
                                view.update_table(cx);
                            })),
                    )
                    .child(div().flex_1().min_w_0().child(
                        widgets::input(&self.search, "Search interactions", cx).cleanable(true),
                    ))
                    .child(widgets::label(
                        format!("{} interactions", self.shown.len()),
                        cx,
                    )),
            )
            .when(self.show_unattributed, |el| {
                el.child(
                    div()
                        .px_3()
                        .py_1()
                        .text_color(t.muted_foreground)
                        .child(UNATTRIBUTED_NOTE),
                )
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(div().flex_1().min_h_0().overflow_hidden().child(body))
    }
}

#[cfg(test)]
mod tests {
    use super::{Hit, Probe, client_labels, payload_text};

    #[test]
    fn payload_without_location_keeps_the_label() {
        assert_eq!(
            payload_text("abc123.oast.example", true),
            "abc123.oast.example"
        );
        assert_eq!(payload_text("abc123.oast.example", false), "abc123");
        let hit: Hit = serde_json::from_str(
            r#"{"id":3,"probe":"kage://oast/n1","protocol":"dns","from":"1.2.3.4","smtp_from":"","exchange":null,"raw":"q"}"#,
        )
        .unwrap();
        assert_eq!(hit.exchange, None);
        assert_eq!(hit.protocol, "dns");
        assert_eq!(hit.t, 0, "a daemon from before hit times");
        let back = serde_json::to_value(&hit).unwrap();
        assert_eq!(back["probe"], "kage://oast/n1");
        let probe = |label: &str| Probe {
            label: label.into(),
            ..Probe::default()
        };
        assert_eq!(
            client_labels(&[probe("a"), probe(""), probe("b"), probe("a")]),
            ["All", "a", "b"]
        );
    }

    #[test]
    fn filters_mail_probes_remaps_client_and_clears_only_shown_ids() {
        use super::{HashSet, hit_visible, is_collaborator_probe, remap_client};

        let make_probe = |label: &str, purpose: &str| Probe {
            label: label.into(),
            purpose: purpose.into(),
            ..Probe::default()
        };
        assert!(is_collaborator_probe(&make_probe("a", "probe")));
        assert!(is_collaborator_probe(&make_probe("a", "")));
        assert!(!is_collaborator_probe(&make_probe("mail", "mail")));

        let old = [make_probe("alpha", "probe"), make_probe("beta", "probe")];
        let reordered = [make_probe("beta", "probe"), make_probe("gamma", "probe")];
        assert_eq!(remap_client(&old, &reordered, 0), 0);
        assert_eq!(remap_client(&old, &reordered, 2), 1);
        assert_eq!(remap_client(&old, &reordered, 1), 0);
        assert_eq!(remap_client(&old, &[], 2), 0);
        assert_eq!(remap_client(&old, &reordered, 99), 0);

        let hit = |id: i64, protocol: &str| Hit {
            id,
            probe: "kage://oast/p1".into(),
            protocol: protocol.into(),
            ..Hit::default()
        };
        let hits = [hit(1, "http"), hit(2, "dns"), hit(3, "http"), hit(5, "dns")];
        // Suppose user filtered to DNS only (kinds[1] = true) and clicked Clear: only ids 2 and 5 are cleared.
        let cleared: HashSet<i64> = [2, 5].into_iter().collect();
        let all_kinds = [true; 6];
        let filter = super::HitFilter {
            kinds: &all_kinds,
            cleared: &cleared,
            probe: None,
            client: None,
            label: "alpha",
            needle: "",
            show_unattributed: false,
        };
        let remaining: Vec<i64> = hits
            .iter()
            .filter(|h| hit_visible(h, &filter))
            .map(|h| h.id)
            .collect();
        assert_eq!(remaining, [1, 3]);
    }
}
