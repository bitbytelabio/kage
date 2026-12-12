//! The live Dashboard feed: jobs, issues and scope from `Call`, events from `Watch`.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::Engine as _;
use kage_rpc::{
    paths::create_dir_0700,
    v1::{CallReq, OpenSessionReq, SessionRef, WatchReq, kage_client::KageClient},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{
    sync::mpsc,
    task::spawn_blocking,
    time::{Instant, sleep_until},
};
use tonic::transport::Channel;

use super::{events::Level, launcher::StartupPlan};

/// How often the job list is refetched without an event asking for it.
const JOB_POLL: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(super) struct Api {
    pub client: KageClient<Channel>,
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

pub(super) enum LiveUpdate {
    Ready(Api),
    Jobs(Vec<Job>),
    Issues(Vec<Issue>),
    Scope(ScopeInfo),
    Event {
        seq: i64,
        kind: String,
        line: String,
        ts: i64,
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
        .map_err(|s| s.message().to_owned())?;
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

/// Indexes of the issues of `severity` (any when `None`) whose title or host contains
/// `search` (case-insensitive).
pub(super) fn filter_issues(issues: &[Issue], severity: Option<&str>, search: &str) -> Vec<usize> {
    let needle = search.trim().to_lowercase();
    issues
        .iter()
        .enumerate()
        .filter(|(_, i)| {
            severity.is_none_or(|s| i.sev.eq_ignore_ascii_case(s))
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
            "job-progress" | "job-done" | "job-paused" | "job-resumed" => self.jobs = true,
            "issue" => self.issues = true,
            "scope-edit" => self.scope = true,
            _ => return false,
        }
        true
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

type Tx = mpsc::Sender<(u64, LiveUpdate)>;

async fn feed(socket: PathBuf, since: i64, generation: u64, tx: &Tx) -> Result<(), String> {
    let send = async |update| tx.send((generation, update)).await.is_ok();
    let channel = kage_rpc::uds::connect(&socket)
        .await
        .map_err(|e| e.to_string())?;
    let mut client = KageClient::new(channel).max_decoding_message_size(64 << 20);
    let [rw, ro_key] = super::daemon::session_keys();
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
    if !send(LiveUpdate::Ready(api.clone())).await {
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
    let mut stream = api
        .client
        .watch(WatchReq {
            session: api.ro.clone(),
            since_seq: if since > 0 { since } else { -1 },
            types: Vec::new(),
            scope: "all".into(),
            exchanges: false,
        })
        .await
        .map_err(|s| s.message().to_owned())?
        .into_inner();
    let mut dirty = Dirty::default();
    let mut deadline: Option<Instant> = None;
    // Starting a job emits no event, and a job without progress emits none either.
    let mut poll = tokio::time::interval_at(Instant::now() + JOB_POLL, JOB_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = poll.tick() => {
                dirty.jobs = true;
                deadline.get_or_insert_with(Instant::now);
            }
            message = stream.message() => {
                let Some(event) = message.map_err(|s| s.message().to_owned())? else {
                    return Err("the daemon closed the event stream".into());
                };
                if dirty.mark(&event.kind) && deadline.is_none() {
                    deadline = Some(Instant::now() + Duration::from_millis(300));
                }
                let line = event
                    .line
                    .strip_prefix("KAGE-EVENT ")
                    .unwrap_or(&event.line)
                    .to_owned();
                let update = LiveUpdate::Event {
                    seq: event.seq,
                    kind: event.kind,
                    line,
                    ts: event.ts,
                };
                if !send(update).await {
                    return Ok(());
                }
            }
            () = async { sleep_until(deadline.unwrap_or_else(Instant::now)).await },
                if deadline.is_some() =>
            {
                deadline = None;
                let now = std::mem::take(&mut dirty);
                for update in fetch(&mut api, &now).await? {
                    if !send(update).await {
                        return Ok(());
                    }
                }
            }
        }
    }
}

async fn import(api: &mut Api, data: &Path, pack: &Path) -> Result<Value, String> {
    let Some(file) = pack.file_name() else {
        return Err("Choose an existing .kpack file.".into());
    };
    // kaged only reads files inside the project.
    let copy = data.join("imports").join(file);
    let (from, to) = (pack.to_owned(), copy.clone());
    spawn_blocking(move || {
        create_dir_0700(to.parent().unwrap_or(&to))?;
        fs::copy(from, to)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    let first = call(
        api,
        false,
        "pack.import",
        json!({"file": copy, "scope": true}),
    )
    .await;
    match first {
        Err(e) if e.contains("outside") || e.contains("confin") => {
            let pack = pack.to_owned();
            let bytes = spawn_blocking(move || fs::read(pack))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            let data = base64::engine::general_purpose::STANDARD.encode(bytes);
            call(
                api,
                false,
                "pack.import",
                json!({"data": data, "scope": true}),
            )
            .await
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
        out.push(match import(&mut api, &plan.data, &pack).await {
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
        });
    }
    out
}

/// Closes this app's sessions so their leases do not keep the daemon busy after it leaves.
pub(super) async fn close_sessions(mut api: Api) {
    for session in [api.ro.clone(), api.rw.clone()] {
        let _ = api.client.close_session(SessionRef { session }).await;
    }
}

/// Streams the project's live state until the daemon goes away (`Lost`) or the receiver
/// does.
pub(super) async fn run(socket: PathBuf, since: i64, generation: u64, tx: Tx) {
    if let Err(e) = feed(socket, since, generation, &tx).await {
        let _ = tx.send((generation, LiveUpdate::Lost(e))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(filter_issues(&issues.items, Some("HIGH"), ""), [0]);
        assert_eq!(filter_issues(&issues.items, None, "A.TEST"), [0]);
        assert_eq!(filter_issues(&issues.items, None, "u"), [1]);
        assert!(filter_issues(&issues.items, Some("critical"), "").is_empty());
        assert_eq!(
            unfence("<<<kage:untrusted detail 1>>>\nline 1\nline 2\n<<<end>>>\n"),
            "line 1\nline 2"
        );
        assert_eq!(unfence("<<<kage:untrusted evidence 1>>>\n<<<end>>>\n"), "");
        assert_eq!(unfence("plain\ntext"), "plain\ntext");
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
