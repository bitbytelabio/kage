//! The live Dashboard feed: jobs, issues and scope from `Call`, events from `Watch`.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    path::Path,
    sync::Arc,
    time::Duration,
};

use base64::Engine as _;
use kage_query::Sides;
use kage_rpc::{
    tcp::AuthChannel,
    v1::{CallReq, Empty, OpenSessionReq, SessionRef, WatchReq, kage_client::KageClient},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{
    sync::mpsc,
    task::spawn_blocking,
    time::{Instant, sleep_until},
};

use super::{
    connection::Endpoint,
    events::Level,
    launcher::StartupPlan,
    remote::{Site, Via},
    traffic::Removal,
    transfer,
};

/// How often the job list is refetched without an event asking for it.
const JOB_POLL: Duration = Duration::from_secs(5);
/// How often the feed re-reads the newest history pages: kaged pushes new rows (`Watch` with
/// `rows`), and this catches any a lagging stream dropped.
const HISTORY_RECONCILE: Duration = Duration::from_secs(30);
/// Backoff before retrying a transient list or history refresh while `Watch` stays open.
const RETRY_DELAY: Duration = Duration::from_secs(5);
/// Ids remembered by the feed before it forgets them (`Traffic` dedups too).
const KNOWN_CAP: usize = 200_000;

#[derive(Clone)]
pub(super) struct Api {
    pub client: KageClient<AuthChannel>,
    /// Handle of the read-only session the feed reads through.
    pub ro: String,
    /// Key of the session actions run in (opened by the daemon on first use).
    pub rw: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(super) struct Job {
    pub id: i64,
    pub kind: String,
    pub label: String,
    pub state: String,
    pub planned: i64,
    pub done: i64,
    pub created: i64,
    pub finished: i64,
    pub error: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(super) struct Issue {
    pub id: i64,
    pub sev: String,
    pub title: String,
    pub host: String,
    pub state: String,
    pub source: String,
    pub rule: String,
    pub cwe: Option<String>,
    /// Filed at (unix seconds).
    pub ts: i64,
    /// The exchange the issue was filed on (empty when none).
    pub x: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(super) struct IssueDetail {
    #[serde(flatten)]
    pub issue: Issue,
    pub confidence: String,
    pub url: String,
    pub evidence: String,
    pub detail: String,
    pub remediation: String,
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(super) struct ScopeInfo {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub enforce: bool,
}

/// One recorded exchange as `history.ls` lists it.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(super) struct Row {
    pub id: String,
    pub t: i64,
    pub m: String,
    pub url: String,
    pub s: i32,
    pub ct: String,
    pub len: i64,
    pub o: String,
    pub tag: String,
    pub parent: String,
    /// The highlight colour (a `widgets::HIGHLIGHTS` name), `""` for none.
    pub hl: String,
    /// The user's note, `""` for none.
    pub note: String,
    /// The sides Intercept, a rewrite rule or a hook changed.
    pub edited: Sides,
    /// The sides not passed on: the server never got the request, or the client the response.
    pub dropped: Sides,
    /// The edited sides of which only the original is recorded: such a request is the
    /// client's, not the one sent.
    pub original_only: Sides,
    /// Sides where `<sensitive>` stands for what a sensitive rule wrote.
    pub masked: Sides,
    /// HTTP version of the request (`HTTP/1.1`), `""` when not recorded.
    pub proto: String,
    /// Upstream server address, `""` when not recorded.
    pub ip: String,
    /// Arrival number in this app (`#`), set by `Traffic`.
    #[serde(skip)]
    pub n: u64,
}

impl kage_query::Exchange for Row {
    fn id(&self) -> &str {
        &self.id
    }
    fn url(&self) -> &str {
        &self.url
    }
    fn method(&self) -> &str {
        &self.m
    }
    fn status(&self) -> i32 {
        self.s
    }
    fn content_type(&self) -> &str {
        &self.ct
    }
    fn resp_len(&self) -> i64 {
        self.len
    }
    fn origin(&self) -> &str {
        &self.o
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn parent(&self) -> &str {
        &self.parent
    }
    fn hl(&self) -> &str {
        &self.hl
    }
    fn note(&self) -> &str {
        &self.note
    }
    fn edited(&self) -> Sides {
        self.edited
    }
    fn dropped(&self) -> Sides {
        self.dropped
    }
    fn proto(&self) -> &str {
        &self.proto
    }
    fn ip(&self) -> &str {
        &self.ip
    }
}

/// A `Watch` `exchanges` event: new rows, oldest first.
#[derive(Deserialize)]
struct PushedRows {
    #[serde(default)]
    items: Vec<Row>,
    /// Some rows were dropped: re-read history.
    #[serde(default)]
    overflow: bool,
}

#[derive(Deserialize)]
pub(super) struct Page {
    pub items: Vec<Row>,
    #[serde(default)]
    pub meta: PageMeta,
}

#[derive(Default, Deserialize)]
pub(super) struct PageMeta {
    #[serde(default)]
    pub next: Option<String>,
    /// Exchanges in the listed scope, whatever the cursor.
    #[serde(default)]
    pub total: u64,
}

pub(super) enum LiveUpdate {
    Ready(Api),
    /// Exchanges not sent before, newest first, and the project's exchange count when it was
    /// read (`None`: count the new rows).
    History {
        rows: Vec<Row>,
        total: Option<u64>,
    },
    /// The first read, newest first. `older` is the `history.ls` cursor of the rows not
    /// read (`None`: there are none).
    Backlog {
        rows: Vec<Row>,
        older: Option<String>,
        total: u64,
    },
    Jobs(Vec<Job>),
    Issues(Vec<Issue>),
    Scope(ScopeInfo),
    /// `history.rm` deleted exchanges.
    HistoryRemoved(Removal),
    /// `history.annotate` wrote `hl`/`note` (`None`: left as it was, `""`: cleared) on `ids`.
    HistoryAnnotated {
        ids: Vec<String>,
        hl: Option<String>,
        note: Option<String>,
    },
    Event {
        seq: i64,
        kind: String,
        line: String,
        ts: i64,
        /// `true` for historical events replayed from before the initial backlog.
        replayed: bool,
    },
    Lost(String),
}

#[derive(Deserialize)]
struct Items<T> {
    items: Vec<T>,
}

/// Calls `f` in the read-only session (`session_ro`) or the read-write one.
pub(super) async fn call<T: DeserializeOwned>(
    api: &mut Api,
    session_ro: bool,
    f: &str,
    args: Value,
) -> Result<T, String> {
    let session = if session_ro { &api.ro } else { &api.rw }.clone();
    let response = api
        .client
        .call(CallReq {
            session,
            r#fn: f.to_owned(),
            args_json: args.to_string(),
            idempotency_key: String::new(),
        })
        .await
        .map_err(|s| {
            let msg = s.message();
            if msg.is_empty() {
                format!("{f}: {} (check that kaged is running)", s.code())
            } else {
                msg.to_owned()
            }
        })?;
    serde_json::from_str(&response.into_inner().result_json).map_err(|e| format!("{f}: {e}"))
}

async fn items<T: DeserializeOwned>(api: &mut Api, f: &str, args: Value) -> Result<Vec<T>, String> {
    call::<Items<T>>(api, true, f, args).await.map(|i| i.items)
}

/// The body of a daemon `<<<kage:untrusted …>>>` fence (target data shown to agents), for
/// display; text without a fence is returned as is.
pub(super) fn unfence(text: &str) -> &str {
    let Some((head, rest)) = text.split_once('\n') else {
        return text;
    };
    if !head.starts_with("<<<kage:untrusted ") {
        return text;
    }
    rest.trim_end_matches('\n')
        .strip_suffix("<<<end>>>")
        .unwrap_or(rest)
        .trim_end_matches('\n')
}

/// Indexes of the issues of `severity`, `source` and `state` (any when `None`) whose title or
/// host contains `search` (case-insensitive).
pub(super) fn filter_issues(
    issues: &[Issue],
    severity: Option<&str>,
    search: &str,
    source: Option<&str>,
    state: Option<&str>,
) -> Vec<usize> {
    let needle = search.trim().to_lowercase();
    issues
        .iter()
        .enumerate()
        .filter(|(_, i)| {
            severity.is_none_or(|s| i.sev.eq_ignore_ascii_case(s))
                && source.is_none_or(|s| i.source == s)
                && state.is_none_or(|s| i.state == s)
                && (needle.is_empty()
                    || i.title.to_lowercase().contains(&needle)
                    || i.host.to_lowercase().contains(&needle))
        })
        .map(|(n, _)| n)
        .collect()
}

pub(super) fn level(kind: &str) -> Level {
    match kind {
        "daemon-exit" | "net-warning" | "pool-backoff" | "captcha" | "scope-out" => Level::Warning,
        _ => Level::Info,
    }
}

#[derive(Default)]
struct Dirty {
    jobs: bool,
    issues: bool,
    scope: bool,
}

impl Dirty {
    fn mark(&mut self, kind: &str) -> bool {
        match kind {
            "job-started" | "job-progress" | "job-done" | "job-paused" | "job-resumed" => {
                self.jobs = true;
            }
            "issue" | "issue-set" => self.issues = true,
            "scope-edit" => self.scope = true,
            _ => return false,
        }
        true
    }

    fn merge(&mut self, other: Self) {
        self.jobs |= other.jobs;
        self.issues |= other.issues;
        self.scope |= other.scope;
    }
}

/// The `since_seq` passed to `Watch`: `-1` on initial connect or when `backlog_seq` moved
/// backwards (a replaced or recreated daemon database), otherwise `since`.
fn effective_since(since: i64, backlog_seq: i64) -> i64 {
    if since > 0 && since <= backlog_seq {
        since
    } else {
        -1
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Reread {
    #[default]
    Normal,
    Overflow,
    Backlog,
}

impl Reread {
    fn on_overflow(&mut self) {
        if *self == Self::Normal {
            *self = Self::Overflow;
        }
    }

    fn on_import_failed(&mut self) {
        *self = Self::Backlog;
    }
}

/// `(limit, pages, until_known)` for a history re-read: normal reconcile stops at the first
/// known row, while overflow recovery scans the full 5,000-row window so dropped rows behind
/// newer known ones are recovered.
fn reread_plan(overflow: bool) -> (u32, usize, bool) {
    if overflow {
        (500, 10, false)
    } else {
        (200, 25, true)
    }
}

async fn reload_backlog(api: &mut Api) -> Result<(Known, LiveUpdate, u64), String> {
    let mut fresh_known = Known::new(KNOWN_CAP);
    let (rows, older, total) = history(api, &mut fresh_known, 500, 10, false).await?;
    Ok((
        fresh_known,
        LiveUpdate::Backlog { rows, older, total },
        total,
    ))
}

fn warning_event(line: impl Into<String>) -> LiveUpdate {
    LiveUpdate::Event {
        seq: 0,
        kind: "net-warning".into(),
        line: line.into(),
        ts: super::events::now(),
        replayed: false,
    }
}

async fn fetch(api: &mut Api, dirty: &Dirty) -> Result<Vec<LiveUpdate>, String> {
    let mut out = Vec::with_capacity(3);
    if dirty.jobs {
        out.push(LiveUpdate::Jobs(
            items(api, "job.ls", json!({"limit": 200})).await?,
        ));
    }
    if dirty.issues {
        out.push(LiveUpdate::Issues(
            items(api, "issue.ls", json!({"scope": "all", "limit": 1000})).await?,
        ));
    }
    if dirty.scope {
        out.push(LiveUpdate::Scope(
            call(api, true, "scope.show", json!({})).await?,
        ));
    }
    Ok(out)
}

/// The exchange ids the feed sent, at most `cap`: past it the earliest remembered is
/// forgotten first, so the newest rows (where `until_known` stops) stay known.
struct Known {
    ids: HashSet<Arc<str>>,
    /// Lower-case hostname for each remembered id, so `Removal::Hosts` can evict them.
    hosts: HashMap<Arc<str>, Arc<str>>,
    order: VecDeque<Arc<str>>,
    cap: usize,
}

impl Known {
    fn new(cap: usize) -> Self {
        Self {
            ids: HashSet::new(),
            hosts: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    /// Remembers `id`; false when it was known.
    #[cfg(test)]
    fn insert(&mut self, id: &str) -> bool {
        self.insert_host(id, "")
    }

    /// Remembers `id` with its lower-case `host`; false when it was already known.
    fn insert_host(&mut self, id: &str, host: &str) -> bool {
        if self.ids.contains(id) {
            return false;
        }
        let id: Arc<str> = id.into();
        self.ids.insert(id.clone());
        if !host.is_empty() {
            self.hosts
                .insert(id.clone(), host.to_ascii_lowercase().into());
        }
        self.order.push_back(id);
        if self.order.len() > self.cap
            && let Some(oldest) = self.order.pop_front()
        {
            self.ids.remove(&oldest);
            self.hosts.remove(&oldest);
        }
        true
    }

    fn clear(&mut self) {
        self.ids.clear();
        self.hosts.clear();
        self.order.clear();
    }

    fn remove_ids(&mut self, ids: &[String]) {
        self.remove(ids.iter().map(String::as_str));
    }

    /// Makes `rows` new again.
    fn forget(&mut self, rows: &[Row]) {
        self.remove(rows.iter().map(|r| r.id.as_str()));
    }

    fn remove<'a>(&mut self, ids: impl Iterator<Item = &'a str>) {
        let mut changed = false;
        for id in ids {
            if self.ids.remove(id) {
                self.hosts.remove(id);
                changed = true;
            }
        }
        if changed {
            self.order.retain(|id| self.ids.contains(id));
        }
    }

    fn remove_hosts(&mut self, hosts: &[String]) {
        if hosts.is_empty() {
            return;
        }
        let targets: HashSet<String> = hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
        let mut changed = false;
        self.hosts.retain(|id, host| {
            let drop = targets.contains(host.as_ref());
            if drop {
                self.ids.remove(id);
                changed = true;
            }
            !drop
        });
        if changed {
            self.order.retain(|id| self.ids.contains(id));
        }
    }
}

/// The rows of `items` whose id is not in `known` (now remembered), and whether any was.
fn fresh(items: Vec<Row>, known: &mut Known) -> (Vec<Row>, bool) {
    let mut overlap = false;
    let mut new = Vec::with_capacity(items.len());
    for row in items {
        let host = kage_query::url::hostname(&row.url);
        if known.insert_host(&row.id, &host) {
            new.push(row);
        } else {
            overlap = true;
        }
    }
    (new, overlap)
}

/// Exchanges not in `known`, newest first: up to `pages` pages of `limit` rows back from the
/// newest, stopping at the first page holding a known row when `until_known`. Also returns
/// the cursor after the last page read and the exchange count of the first page.
async fn history(
    api: &mut Api,
    known: &mut Known,
    limit: u32,
    pages: usize,
    until_known: bool,
) -> Result<(Vec<Row>, Option<String>, u64), String> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    let mut total = None;
    for _ in 0..pages {
        let mut args = json!({"limit": limit, "scope": "all"});
        if let Some(c) = &cursor {
            args["cursor"] = json!(c);
        }
        let page: Page = match call(api, true, "history.ls", args).await {
            Ok(page) => page,
            Err(e) => {
                // The rows read so far are not sent: the retry must find them new again.
                known.forget(&out);
                return Err(e);
            }
        };
        total.get_or_insert(page.meta.total);
        let (new, overlap) = fresh(page.items, known);
        out.extend(new);
        cursor = page.meta.next;
        if (until_known && overlap) || cursor.is_none() {
            break;
        }
    }
    Ok((out, cursor, total.unwrap_or_default()))
}

type Tx = mpsc::Sender<(u64, LiveUpdate)>;

async fn feed(
    endpoint: Endpoint,
    [rw, ro_key]: [String; 2],
    since: i64,
    generation: u64,
    tx: &Tx,
) -> Result<(), String> {
    let send = async |update| tx.send((generation, update)).await.is_ok();
    let (channel, auth) = endpoint.channel().await?;
    let mut client = KageClient::with_interceptor(channel, auth)
        .max_decoding_message_size(kage_rpc::MAX_MESSAGE)
        .max_encoding_message_size(kage_rpc::MAX_MESSAGE);
    let ro = client
        .open_session(OpenSessionReq {
            key: ro_key,
            ro: true,
            reuse: true,
            ..Default::default()
        })
        .await
        .map_err(|s| s.message().to_owned())?
        .into_inner()
        .handle;
    let mut api = Api { client, ro, rw };
    // Deletes and notes up to this event are in the backlog read next; the watch below replays
    // them too, and only later ones may change it.
    let backlog_seq = events_seq(&mut api).await?;
    let since_seq = effective_since(since, backlog_seq);
    // Watch before sending Ready or reading the backlog: rows recorded meanwhile arrive pushed
    // (`known` drops the ones the backlog has), and Ready never flaps if Watch fails.
    let mut stream = api
        .client
        .watch(WatchReq {
            session: api.ro.clone(),
            since_seq,
            types: Vec::new(),
            scope: "all".into(),
            exchanges: false,
            rows: true,
        })
        .await
        .map_err(|s| s.message().to_owned())?
        .into_inner();
    if !send(LiveUpdate::Ready(api.clone())).await {
        return Ok(());
    }
    if since > 0
        && since > backlog_seq
        && !send(warning_event(format!(
            "Daemon event log restarted at #{backlog_seq} (was #{since}); resynced live state."
        )))
        .await
    {
        return Ok(());
    }
    let all = Dirty {
        jobs: true,
        issues: true,
        scope: true,
    };
    for update in fetch(&mut api, &all).await? {
        if !send(update).await {
            return Ok(());
        }
    }
    let mut known = Known::new(KNOWN_CAP);
    let (rows, older, total) = history(&mut api, &mut known, 500, 10, false).await?;
    let mut last_total = total;
    if !send(LiveUpdate::Backlog { rows, older, total }).await {
        return Ok(());
    }
    let mut dirty = Dirty::default();
    let mut deadline: Option<Instant> = None;
    let mut reread_at: Option<Instant> = None;
    let mut reread_state = Reread::Normal;
    let mut fetch_failed = false;
    let mut reread_failed = false;
    // A job without progress emits no event.
    let mut poll = tokio::time::interval_at(Instant::now() + JOB_POLL, JOB_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut reconcile =
        tokio::time::interval_at(Instant::now() + HISTORY_RECONCILE, HISTORY_RECONCILE);
    reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let mut reread = false;
        tokio::select! {
            _ = reconcile.tick() => reread = true,
            _ = poll.tick() => {
                dirty.jobs = true;
                deadline.get_or_insert_with(Instant::now);
            }
            message = stream.message() => {
                let Some(event) = message.map_err(|s| s.message().to_owned())? else {
                    return Err("the daemon closed the event stream".into());
                };
                if event.kind == "exchanges" {
                    let pushed: PushedRows = serde_json::from_str(&event.json)
                        .map_err(|e| format!("exchanges event: {e}"))?;
                    let mut items = pushed.items;
                    items.reverse();
                    let (rows, _) = fresh(items, &mut known);
                    if !rows.is_empty() && !send(LiveUpdate::History { rows, total: None }).await {
                        return Ok(());
                    }
                    if pushed.overflow {
                        reread_state.on_overflow();
                        reread = true;
                    }
                } else {
                    // A replayed event is already in the backlog (seq 0: live, not persisted).
                    let after_backlog = event.seq == 0 || event.seq > backlog_seq;
                    if after_backlog && dirty.mark(&event.kind) && deadline.is_none() {
                        deadline = Some(Instant::now() + Duration::from_millis(300));
                    }
                    let line = event
                        .line
                        .strip_prefix("KAGE-EVENT ")
                        .unwrap_or(&event.line)
                        .to_owned();
                    if after_backlog && event.kind == "history-import" {
                        match reload_backlog(&mut api).await {
                            Ok((fresh_known, update, total)) => {
                                known = fresh_known;
                                last_total = total;
                                reread_state = Reread::Normal;
                                reread_failed = false;
                                reread_at = None;
                                if !send(update).await {
                                    return Ok(());
                                }
                            }
                            Err(e) => {
                                reread_state.on_import_failed();
                                reread_at = Some(Instant::now() + RETRY_DELAY);
                                if !send(warning_event(format!(
                                    "Could not reload imported history: {e}; retrying automatically."
                                )))
                                .await
                                {
                                    return Ok(());
                                }
                            }
                        }
                    } else if after_backlog
                        && let Some(u) = history_update(&event.kind, &event.json)
                    {
                        if let LiveUpdate::HistoryRemoved(removal) = &u {
                            match removal {
                                Removal::All => known.clear(),
                                Removal::Ids(ids) => known.remove_ids(ids),
                                Removal::Hosts(hosts) => known.remove_hosts(hosts),
                            }
                            last_total = u64::MAX;
                        }
                        if !send(u).await {
                            return Ok(());
                        }
                    }
                    let update = LiveUpdate::Event {
                        seq: event.seq,
                        kind: event.kind,
                        line,
                        ts: event.ts,
                        replayed: !after_backlog,
                    };
                    if !send(update).await {
                        return Ok(());
                    }
                }
            }
            () = async { sleep_until(deadline.unwrap_or_else(Instant::now)).await },
                if deadline.is_some() =>
            {
                deadline = None;
                let now = std::mem::take(&mut dirty);
                match fetch(&mut api, &now).await {
                    Ok(updates) => {
                        fetch_failed = false;
                        for update in updates {
                            if !send(update).await {
                                return Ok(());
                            }
                        }
                    }
                    Err(e) => {
                        dirty.merge(now);
                        deadline = Some(Instant::now() + RETRY_DELAY);
                        if !fetch_failed {
                            fetch_failed = true;
                            if !send(warning_event(format!(
                                "Live refresh failed: {e}; retrying automatically."
                            )))
                            .await
                            {
                                return Ok(());
                            }
                        }
                    }
                }
            }
            () = async { sleep_until(reread_at.unwrap_or_else(Instant::now)).await },
                if reread_at.is_some() =>
            {
                reread_at = None;
                reread = true;
            }
        }
        if reread {
            let synced = if reread_state == Reread::Backlog {
                reload_backlog(&mut api)
                    .await
                    .map(|(fresh_known, update, total)| {
                        known = fresh_known;
                        Some((update, total))
                    })
            } else {
                let (limit, pages, until_known) = reread_plan(reread_state == Reread::Overflow);
                history(&mut api, &mut known, limit, pages, until_known)
                    .await
                    .map(|(rows, _, total)| {
                        let send_it = !rows.is_empty() || total != last_total;
                        send_it.then_some((
                            LiveUpdate::History {
                                rows,
                                total: Some(total),
                            },
                            total,
                        ))
                    })
            };
            match synced {
                Ok(pending) => {
                    reread_state = Reread::Normal;
                    reread_failed = false;
                    reread_at = None;
                    if let Some((update, total)) = pending {
                        if !send(update).await {
                            return Ok(());
                        }
                        last_total = total;
                    }
                }
                Err(e) => {
                    reread_at = Some(Instant::now() + RETRY_DELAY);
                    if !reread_failed {
                        reread_failed = true;
                        if !send(warning_event(format!(
                            "History sync failed: {e}; retrying automatically."
                        )))
                        .await
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

/// The `pack.import` options: the scope rules, and the passphrase for a pack with secrets
/// (`pack.show` manifest.secrets); without one such a pack's secrets are refused.
fn import_options(manifest: &Value, passphrase: Option<&str>) -> Result<Value, String> {
    let mut args = json!({"scope": true});
    if manifest["manifest"]["secrets"].as_bool() == Some(true) {
        match passphrase.filter(|p| !p.is_empty()) {
            Some(p) => args["passphrase"] = json!(p),
            None => return Err("This pack has encrypted secrets: enter its passphrase.".into()),
        }
    }
    Ok(args)
}

/// The bytes of the local `pack`, as `pack.import` takes them in `data`.
async fn inline(pack: &Path) -> Result<Value, String> {
    let pack = pack.to_owned();
    let bytes = spawn_blocking(move || fs::read(pack))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(json!(
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

async fn import(
    api: &mut Api,
    site: &Site,
    pack: &Path,
    passphrase: Option<&str>,
) -> Result<Value, String> {
    if pack.file_name().is_none() {
        return Err("Choose an existing .kpack file.".into());
    }
    // kaged only reads files inside the project: a pack already there is read in place, any
    // other is copied there for the import. A control port carries no files, but the bytes.
    let staged = match site.via() {
        Some(Via::Port(_)) => None,
        _ => Some(transfer::stage_import(site.clone(), pack.to_owned()).await?),
    };
    let (key, source) = match &staged {
        Some(staged) => ("file", json!(staged.arg())),
        None => ("data", inline(pack).await?),
    };
    let mut args = json!({});
    args[key] = source.clone();
    let shown = call::<Value>(api, false, "pack.show", args).await;
    let options = match &shown {
        Ok(m) => import_options(m, passphrase),
        // Read whole below (a pack outside the project): its secrets need the passphrase too.
        Err(_) => Ok(passphrase.map_or_else(
            || json!({"scope": true}),
            |p| json!({"scope": true, "passphrase": p}),
        )),
    };
    let options = options?;
    let mut args = options.clone();
    args[key] = source;
    match call(api, false, "pack.import", args).await {
        Err(e) if staged.is_some() && (e.contains("outside") || e.contains("confin")) => {
            let mut args = options;
            args["data"] = inline(pack).await?;
            call(api, false, "pack.import", args).await
        }
        result => result,
    }
}

fn count(report: &Value, key: &str) -> i64 {
    report[key].as_i64().unwrap_or(0)
}

/// Applies the launcher's Session Configuration; returns the Event log lines.
pub(super) async fn startup(plan: StartupPlan, mut api: Api) -> Vec<(Level, String)> {
    let mut out = Vec::new();
    if plan.enforce {
        out.push(
            match call::<Value>(&mut api, false, "scope.enforce", json!({"on": true})).await {
                Ok(_) => (Level::Info, "Scope enforcement on".into()),
                Err(e) => (Level::Error, format!("Scope enforcement failed: {e}")),
            },
        );
    }
    if let Some(pack) = plan.import {
        let name = pack
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push(
            match import(&mut api, &plan.site, &pack, plan.passphrase.as_deref()).await {
                Ok(report) => (
                    Level::Info,
                    format!(
                        "Imported {name}: {} exchanges, {} issues, {} scope rules",
                        count(&report, "exchanges"),
                        count(&report, "issues"),
                        count(&report, "scope_rules"),
                    ),
                ),
                Err(e) => (Level::Error, format!("Import failed: {e}")),
            },
        );
    }
    out
}

/// Closes this app's sessions so their leases do not keep the daemon busy after it leaves.
pub(super) async fn close_sessions(mut api: Api) {
    // Traffic held for this app's Intercept would otherwise wait for its timeout.
    let _ = call::<Value>(&mut api, false, "icpt.off", json!({})).await;
    for session in [api.ro.clone(), api.rw.clone()] {
        let _ = api.client.close_session(SessionRef { session }).await;
    }
}

/// Streams the project's live state until the daemon goes away (`Lost`) or the receiver
/// does. `keys` are this app's [`session_keys`](super::daemon::session_keys).
pub(super) async fn run(
    endpoint: Endpoint,
    keys: [String; 2],
    since: i64,
    generation: u64,
    tx: Tx,
) {
    if let Err(e) = feed(endpoint, keys, since, generation, &tx).await {
        let _ = tx.send((generation, LiveUpdate::Lost(e))).await;
    }
}

/// The sequence number of the daemon's latest persisted event (`Status` `events_seq`).
async fn events_seq(api: &mut Api) -> Result<i64, String> {
    let status = api
        .client
        .status(Empty {})
        .await
        .map_err(|s| s.message().to_owned())?
        .into_inner();
    let v: Value = serde_json::from_str(&status.json).map_err(|e| e.to_string())?;
    Ok(v["events_seq"].as_i64().unwrap_or(0))
}

/// The history change a daemon event reports (`history-rm`, `history-annotate`), from its
/// JSON; `None` for any other kind or an unreadable payload.
fn history_update(kind: &str, json: &str) -> Option<LiveUpdate> {
    #[derive(Deserialize)]
    struct Removed {
        hosts: Option<Vec<String>>,
        #[serde(default)]
        ids: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    struct Annotated {
        ids: Vec<String>,
        hl: Option<String>,
        note: Option<String>,
    }
    match kind {
        "history-rm" => {
            let r: Removed = serde_json::from_str(json).ok()?;
            Some(LiveUpdate::HistoryRemoved(match (r.hosts, r.ids) {
                (Some(hosts), _) => Removal::Hosts(hosts),
                (None, Some(ids)) => Removal::Ids(ids),
                (None, None) => Removal::All,
            }))
        }
        "history-annotate" => {
            let a: Annotated = serde_json::from_str(json).ok()?;
            Some(LiveUpdate::HistoryAnnotated {
                ids: a.ids,
                hl: a.hl,
                note: a.note,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_with_secrets_need_their_passphrase() {
        let plain = json!({"manifest": {"secrets": false}});
        assert_eq!(
            import_options(&plain, None).unwrap(),
            json!({"scope": true})
        );
        let sealed = json!({"manifest": {"secrets": true}});
        assert!(import_options(&sealed, None).is_err());
        assert!(import_options(&sealed, Some("")).is_err());
        assert_eq!(
            import_options(&sealed, Some("pw")).unwrap(),
            json!({"scope": true, "passphrase": "pw"})
        );
    }

    #[test]
    fn resync_handles_restarted_event_log_and_overflow_scans_full_window() {
        assert_eq!(effective_since(0, 100), -1);
        assert_eq!(effective_since(-1, 100), -1);
        assert_eq!(effective_since(42, 100), 42);
        assert_eq!(effective_since(100, 100), 100);
        // Daemon DB replaced/recreated: events_seq dropped below the previous `seen`.
        assert_eq!(effective_since(500, 12), -1);

        assert_eq!(reread_plan(false), (200, 25, true));
        assert_eq!(reread_plan(true), (500, 10, false));
        let mut state = Reread::Normal;
        state.on_overflow();
        assert_eq!(state, Reread::Overflow);
        state.on_import_failed();
        assert_eq!(state, Reread::Backlog);
        state.on_overflow();
        assert_eq!(
            state,
            Reread::Backlog,
            "an overflow event must not downgrade a pending backlog retry"
        );

        let mut dirty = Dirty {
            jobs: true,
            ..Dirty::default()
        };
        dirty.merge(Dirty {
            issues: true,
            scope: true,
            ..Dirty::default()
        });
        assert!(dirty.jobs && dirty.issues && dirty.scope);
    }

    #[test]
    fn triage_events_refresh_the_issue_list() {
        let mut d = Dirty::default();
        assert!(d.mark("issue-set"));
        assert!(d.issues && !d.jobs && !d.scope);
    }

    #[test]
    fn history_events_parse() {
        let removed = |json| match history_update("history-rm", json) {
            Some(LiveUpdate::HistoryRemoved(r)) => r,
            _ => panic!("not a removal: {json}"),
        };
        assert_eq!(
            removed(r#"{"hosts":null,"ids":null,"all":true,"deleted":3}"#),
            Removal::All
        );
        assert_eq!(
            removed(r#"{"hosts":["a.test"]}"#),
            Removal::Hosts(vec!["a.test".to_owned()])
        );
        assert_eq!(
            removed(r#"{"hosts":null,"ids":["1-a","1-b"],"all":false,"deleted":2}"#),
            Removal::Ids(vec!["1-a".to_owned(), "1-b".to_owned()])
        );
        let Some(LiveUpdate::HistoryAnnotated { ids, hl, note }) = history_update(
            "history-annotate",
            r#"{"ids":["1-1"],"hl":"red","note":null}"#,
        ) else {
            panic!("not an annotation");
        };
        assert_eq!(ids, ["1-1"]);
        assert_eq!(hl.as_deref(), Some("red"));
        assert_eq!(note, None);
        assert!(history_update("oast", "{}").is_none());
    }

    #[test]
    fn parses_job_and_issue_lists() {
        let jobs: Items<Job> = serde_json::from_str(
            r#"{"items":[{"job":"kage://job/7","id":7,"kind":"script","session":"s","label":"L","state":"running","planned":10,"done":3,"created":1,"finished":0,"error":"","result":null}]}"#,
        )
        .unwrap();
        assert_eq!(
            jobs.items,
            [Job {
                id: 7,
                kind: "script".into(),
                label: "L".into(),
                state: "running".into(),
                planned: 10,
                done: 3,
                created: 1,
                ..Job::default()
            }]
        );
        let issues: Items<Issue> = serde_json::from_str(
            r#"{"items":[{"h":"kage://iss/1","id":1,"sev":"high","title":"T","host":"a.test","state":"new","source":"agent","rule":"","x":"","cwe":"79"},{"id":2,"sev":"low","title":"U","host":"","state":"new","source":"passive","rule":"r","x":""}],"meta":{"shown":2}}"#,
        )
        .unwrap();
        assert_eq!(issues.items[0].cwe.as_deref(), Some("79"));
        assert_eq!(issues.items[0].sev, "high");
        assert_eq!(issues.items[1].cwe, None);
        assert_eq!(issues.items[1].rule, "r");
        let detail: IssueDetail = serde_json::from_str(
            r#"{"id":1,"sev":"high","title":"T","detail":"D","evidence":"E","url":"https://a.test/","confidence":"firm","note":"","remediation":"R","ts":1}"#,
        )
        .unwrap();
        assert_eq!(detail.issue.title, "T");
        assert_eq!(detail.detail, "D");
        assert_eq!(detail.remediation, "R");
        assert_eq!(
            filter_issues(&issues.items, Some("HIGH"), "", None, None),
            [0]
        );
        assert_eq!(
            filter_issues(&issues.items, None, "A.TEST", None, None),
            [0]
        );
        assert_eq!(filter_issues(&issues.items, None, "u", None, None), [1]);
        assert!(filter_issues(&issues.items, Some("critical"), "", None, None).is_empty());
        assert_eq!(
            filter_issues(&issues.items, None, "", Some("passive"), None),
            [1]
        );
        assert_eq!(
            filter_issues(&issues.items, None, "", None, Some("new")),
            [0, 1]
        );
        assert!(filter_issues(&issues.items, None, "", None, Some("fixed")).is_empty());
        assert_eq!(
            unfence("<<<kage:untrusted detail 1>>>\nline 1\nline 2\n<<<end>>>\n"),
            "line 1\nline 2"
        );
        assert_eq!(unfence("<<<kage:untrusted evidence 1>>>\n<<<end>>>\n"), "");
        assert_eq!(unfence("plain\ntext"), "plain\ntext");
    }

    #[test]
    fn history_pages_keep_only_new_rows() {
        let page: Page = serde_json::from_str(
            r#"{"items":[{"id":"b","t":2,"m":"GET","url":"http://a.test/","s":200,"len":5,"o":"proxy"},{"id":"a","t":1,"m":"POST","url":"http://a.test/x","s":404,"ct":"text/html","len":0,"o":"repeater","tag":"t","parent":"z"}],"meta":{"next":"1:a","total":2}}"#,
        )
        .unwrap();
        assert_eq!(page.meta.next.as_deref(), Some("1:a"));
        assert_eq!(page.items[1].ct, "text/html");
        assert_eq!(page.items[1].parent, "z");
        let mut known = Known::new(10);
        known.insert("a");
        let (new, overlap) = fresh(page.items, &mut known);
        assert!(overlap, "a was known");
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].id, "b");
        assert!(!known.insert("b"), "b is remembered");
        // The next page failed, so "b" was not sent.
        known.forget(&new);
        assert!(known.insert("b"), "the retry must send b");
        assert!(!known.insert("a"), "a was sent before the read that failed");
        let (new, overlap) = fresh(vec![Row::default()], &mut Known::new(10));
        assert!(!overlap && new.len() == 1);
    }

    #[test]
    fn known_ids_forget_the_earliest_past_the_cap() {
        let mut known = Known::new(3);
        for id in ["a", "b", "c"] {
            assert!(known.insert(id));
        }
        assert!(!known.insert("a"), "a repeat changes nothing");
        assert!(known.insert("d"), "d is new; a, the earliest, is forgotten");
        assert_eq!(known.ids.len(), 3);
        assert!(!known.insert("b") && !known.insert("c") && !known.insert("d"));
        assert!(known.insert("a"), "a was forgotten");
        assert!(known.insert("e"));
        // b and c went next, in the order they came; the newest stay.
        assert!(!known.insert("d") && !known.insert("a") && !known.insert("e"));
        assert_eq!(known.order, ["d", "a", "e"].map(Arc::<str>::from));
    }

    #[test]
    fn known_evicts_deleted_ids_hosts_and_clear() {
        let mut known = Known::new(10);
        assert!(known.insert_host("har-1", "a.test"));
        assert!(known.insert_host("har-2", "A.TEST"));
        assert!(known.insert_host("har-3", "b.test"));
        assert!(!known.insert_host("har-1", "a.test"));

        known.remove_ids(&["har-1".into()]);
        assert!(
            known.insert_host("har-1", "a.test"),
            "removed id can be re-imported"
        );
        assert!(!known.insert_host("har-2", "a.test"));

        known.remove_hosts(&["a.test".into()]);
        assert!(
            known.insert_host("har-1", "a.test"),
            "host removal evicted har-1"
        );
        assert!(
            known.insert_host("har-2", "a.test"),
            "host removal evicted har-2"
        );
        assert!(!known.insert_host("har-3", "b.test"), "other host stayed");

        known.clear();
        assert!(
            known.insert_host("har-3", "b.test"),
            "clear evicted everything"
        );
        assert_eq!(known.ids.len(), known.order.len());
    }

    #[test]
    fn event_levels_and_refresh_marks() {
        assert_eq!(level("net-warning"), Level::Warning);
        assert_eq!(level("job-done"), Level::Info);
        let mut dirty = Dirty::default();
        assert!(!dirty.mark("session"));
        assert!(dirty.mark("job-done") && dirty.jobs && !dirty.issues);
        assert!(dirty.mark("scope-edit") && dirty.scope);
    }
}
