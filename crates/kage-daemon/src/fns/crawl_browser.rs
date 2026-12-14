//! The browser side of a crawl: one page in a fresh context of the profile whose requests are
//! intercepted (scope, budget, pool, pace and the persona's headers applied before they leave),
//! and the state model of the SPA crawl (`spa`): a page state is its path plus its visible
//! interactive elements; actions are clicks and form submissions.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use kage_browser::{CdpEvent, Running};
use kage_script::CallError;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use url::Url;

use super::browser::{browser_err, start};
use super::browser_login::BrowserCtx;
use crate::daemon::Cx;

/// Page load wait.
const LOAD_WAIT: Duration = Duration::from_secs(30);
/// Network quiet that ends a settle.
const QUIET: Duration = Duration::from_millis(500);
/// Longest settle.
const SETTLE_CAP: Duration = Duration::from_secs(5);
/// Endpoints kept per action row.
const MAX_ENDPOINTS: usize = 20;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether the crawl follows a URL (its scope).
pub(super) type Allowed = Arc<dyn Fn(&Url) -> bool + Send + Sync>;

/// One action of a page state: a click on `sel`, or filling and submitting form `sel`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct ActionRef {
    pub sel: String,
    pub text: String,
    /// `click` or `form`.
    pub kind: String,
    /// A form's method (lowercase); empty for clicks.
    #[serde(default)]
    pub method: String,
}

/// What a page shows: the state key, its links and its actions.
#[derive(Debug, Default)]
pub(super) struct PageState {
    pub url: String,
    pub key: String,
    pub links: Vec<Url>,
    pub actions: Vec<ActionRef>,
}

/// SPA crawl work.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Work {
    Page {
        url: String,
        depth: usize,
    },
    /// Loads `state_url`, replays `replay`, then takes `action`.
    Action {
        state_url: String,
        replay: Vec<ActionRef>,
        action: ActionRef,
        depth: usize,
    },
}

/// The SPA frontier, saved in the crawl cursor.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) struct SpaFrontier {
    pub work: Vec<Work>,
    /// State keys already expanded.
    pub states: Vec<String>,
    /// `state key + selector` of queued actions.
    #[serde(default)]
    pub queued: Vec<String>,
}

/// Reads the page state: links (like the static collector), visible enabled interactive
/// elements with unique selectors, and forms.
const STATE_JS: &str = r#"(() => {
  const q = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  const unique = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const volatile = /\d{3,}|[0-9a-f]{8,}/i;
  const sel = (el) => {
    const tag = el.tagName.toLowerCase();
    if (el.id && !volatile.test(el.id) && unique('#' + CSS.escape(el.id))) return '#' + CSS.escape(el.id);
    const name = el.getAttribute('name');
    if (name && unique(tag + '[name=' + q(name) + ']')) return tag + '[name=' + q(name) + ']';
    for (const a of ['data-testid', 'data-test', 'data-qa', 'aria-label']) {
      const v = el.getAttribute(a);
      if (v && unique('[' + a + '=' + q(v) + ']')) return '[' + a + '=' + q(v) + ']';
    }
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && parts.length < 8) {
      if (cur === document.body) { parts.unshift('body'); break; }
      if (cur !== el && cur.id && !volatile.test(cur.id) && unique('#' + CSS.escape(cur.id))) { parts.unshift('#' + CSS.escape(cur.id)); break; }
      let n = 1, sib = cur;
      while ((sib = sib.previousElementSibling)) if (sib.tagName === cur.tagName) n++;
      parts.unshift(cur.tagName.toLowerCase() + ':nth-of-type(' + n + ')');
      cur = cur.parentElement;
    }
    return parts.join(' > ');
  };
  const visible = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && !el.disabled; };
  const text = (el) => (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().replace(/\s+/g, ' ').slice(0, 40);
  const links = new Set();
  for (const a of document.querySelectorAll('a[href], area[href], iframe[src], frame[src]')) {
    try { const u = new URL(a.href || a.src, location.href); if (u.protocol === 'http:' || u.protocol === 'https:') { u.hash = ''; links.add(u.href); } } catch (e) {}
  }
  const sig = [];
  const actions = [];
  const seen = new Set();
  for (const el of document.querySelectorAll('button, [role=button], a, input[type=submit], input[type=button], [onclick], summary')) {
    if (!visible(el) || el.closest('form') && (el.type === 'submit' || el.tagName === 'BUTTON' && (el.type || 'submit') === 'submit')) continue;
    const href = el.tagName === 'A' ? (el.getAttribute('href') || '') : '';
    sig.push([el.tagName.toLowerCase(), el.getAttribute('role') || '', text(el), href].join('|'));
    // Links that navigate are links; anchors without one (or to a fragment) act.
    if (el.tagName === 'A' && href && !href.startsWith('#') && !href.startsWith('javascript:')) continue;
    const s = sel(el);
    if (seen.has(s)) continue;
    seen.add(s);
    actions.push({sel: s, text: text(el), kind: 'click', method: ''});
  }
  for (const f of document.querySelectorAll('form')) {
    if (!visible(f)) continue;
    const submit = f.querySelector('[type=submit], button:not([type]), button[type=submit]');
    const method = (f.getAttribute('method') || 'get').toLowerCase();
    sig.push(['form', method, f.getAttribute('action') || '', Array.from(f.elements).map((e) => e.name).join(',')].join('|'));
    actions.push({sel: sel(f), text: submit ? text(submit) : (f.getAttribute('action') || 'form'), kind: 'form', method});
  }
  sig.sort();
  return {url: location.href, sig: location.pathname + '\n' + sig.join('\n'), links: Array.from(links), actions};
})()"#;

/// Fills a form's fields by type and submits it.
const SUBMIT_JS: &str = r#"(f) => {
  for (const el of f.elements) {
    const t = (el.type || '').toLowerCase();
    if (!el.name || ['submit', 'button', 'image', 'reset', 'file', 'hidden'].includes(t) || el.disabled) continue;
    const set = (v) => { const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value'); if (d && d.set) d.set.call(el, v); else el.value = v; el.dispatchEvent(new Event('input', {bubbles: true})); el.dispatchEvent(new Event('change', {bubbles: true})); };
    if (t === 'checkbox' || t === 'radio') { if (!el.checked) el.click(); continue; }
    if (el.tagName === 'SELECT') { const o = Array.from(el.options).find((o) => o.value); if (o) set(o.value); continue; }
    if (el.value) continue;
    set({email: 'kage@example.com', password: 'Kage-Test-1!', number: '1', tel: '5555555555', url: 'https://example.com', date: '2024-01-01'}[t] || 'test');
  }
  const s = f.querySelector('[type=submit], button:not([type]), button[type=submit]');
  if (s) s.click(); else if (f.requestSubmit) f.requestSubmit(); else f.submit();
}"#;

#[derive(Default)]
struct Shared {
    /// The main document's last status.
    main_status: Option<u16>,
    /// Why the main document was refused (scope, budget).
    main_error: Option<String>,
    /// `METHOD url` of XHR/fetch requests since the last take.
    requests: Vec<String>,
    /// Main-frame document URLs requested since the last load (server redirects left out):
    /// the page's own navigations.
    navigations: Vec<String>,
    /// XHR/fetch requests in flight, as `session \u{1f} requestId`.
    inflight: HashSet<String>,
    last_change: Option<Instant>,
    /// Pool slots of paced requests until they finish, by `session \u{1f} networkId`.
    permits: HashMap<String, crate::pools::Permit>,
    /// Detached CDP session IDs; prevents a racing `paused()` task from leaking a permit after
    /// `Target.detachedFromTarget` already ran `forget_session`.
    detached_sessions: HashSet<String>,
    /// The first request-budget refusal message.
    budget_error: Option<String>,
}

impl Shared {
    /// Drops what a detached session left in flight.
    fn forget_session(&mut self, sid: &str) {
        self.detached_sessions.insert(sid.to_owned());
        let prefix = format!("{sid}\u{1f}");
        self.inflight.retain(|k| !k.starts_with(&prefix));
        self.permits.retain(|k, _| !k.starts_with(&prefix));
    }

    /// Forgets every request in flight (missed events, a new page).
    fn reset_inflight(&mut self) {
        self.inflight.clear();
        self.permits.clear();
        self.last_change = None;
    }
}

/// The key of request `id` of session `sid` in [`Shared`].
fn req_key(sid: &str, id: &str) -> String {
    format!("{sid}\u{1f}{id}")
}

/// A crawl's browser page.
pub(super) struct CrawlPage {
    run: Arc<Running>,
    ctx: BrowserCtx,
    shared: Arc<Mutex<Shared>>,
    targets: Arc<Mutex<Targets>>,
    guard: JoinHandle<()>,
    /// The crawl job: its paused time does not count against page waits.
    job: Option<Arc<crate::jobs::JobCtl>>,
}

impl CrawlPage {
    pub(super) async fn open(
        cx: &Cx,
        profile: &str,
        allowed: Allowed,
        rps: Option<f64>,
        persona: Option<String>,
    ) -> Result<Self, CallError> {
        let run = start(cx, profile, None, None, false).await?;
        let ctx = BrowserCtx::open(&run).await?;
        let shared = Arc::new(Mutex::new(Shared::default()));
        let targets = Arc::new(Mutex::new(Targets::new(&ctx.target, &ctx.context)));
        let guard = spawn_guard(cx, &run, &ctx, allowed, rps, persona, &shared, &targets);
        let res = match intercept(&run, &ctx.sid).await {
            Ok(()) => intercept_browser(&run, &targets).await,
            Err(e) => Err(e),
        };
        if let Err(e) = res {
            guard.abort();
            release_browser(&run, &targets).await;
            ctx.close(&run).await;
            return Err(browser_err(e));
        }
        Ok(Self {
            run,
            ctx,
            shared,
            targets,
            guard,
            job: cx.job.clone(),
        })
    }

    pub(super) async fn close(self) {
        let _ = self
            .run
            .call(Some(&self.ctx.sid), "Fetch.disable", json!({}))
            .await;
        self.guard.abort();
        // Its in-flight requests end with the page: their slots go back now, and a paused
        // request decided after this sees a detached session.
        {
            let mut s = lock(&self.shared);
            s.reset_inflight();
            s.detached_sessions.insert(self.ctx.sid.clone());
        }
        release_browser(&self.run, &self.targets).await;
        self.ctx.close(&self.run).await;
    }

    /// Waits until no XHR/fetch has been in flight for 500 ms (≤ 5 s).
    pub(super) async fn settle(&self) {
        let (cap, p0) = (Instant::now() + SETTLE_CAP, self.paused_for());
        loop {
            let quiet = {
                let s = lock(&self.shared);
                s.inflight.is_empty() && s.last_change.is_none_or(|t| t.elapsed() >= QUIET)
            };
            if quiet || Instant::now() >= cap + self.paused_for().saturating_sub(p0) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Time the crawl job spent paused.
    fn paused_for(&self) -> Duration {
        self.job.as_ref().map_or(Duration::ZERO, |j| j.paused_for())
    }

    /// The request-budget error if a send was refused for the session budget.
    pub(super) fn budget_error(&self) -> Option<String> {
        lock(&self.shared).budget_error.clone()
    }

    /// Navigates to `url` and settles; the final URL, main-document status and title.
    pub(super) async fn load(&self, url: &str) -> Result<(String, u16, String), String> {
        // Same document but for the fragment: a navigation would only scroll (no load event,
        // no fresh state), so leave the page first.
        let current = self.ctx.href(&self.run).await;
        let doc = |u: &str| u.split('#').next().unwrap_or(u).to_owned();
        if !current.is_empty() && doc(&current) == doc(url) {
            let _ = self
                .run
                .goto_session(&self.ctx.sid, "about:blank", Duration::from_secs(5))
                .await;
        }
        {
            let mut s = lock(&self.shared);
            s.main_status = None;
            s.main_error = None;
            s.requests.clear();
            s.navigations.clear();
            s.reset_inflight();
        }
        let job = self.job.clone();
        let paused = move || job.as_ref().map_or(Duration::ZERO, |j| j.paused_for());
        let nav = self
            .run
            .goto_session_ext(&self.ctx.sid, url, LOAD_WAIT, &paused)
            .await;
        if let Some(e) = lock(&self.shared).main_error.take() {
            return Err(e);
        }
        let nav = nav.map_err(|e| e.to_string())?;
        self.settle().await;
        let status = lock(&self.shared).main_status.unwrap_or(0);
        Ok((
            nav["url"].as_str().unwrap_or(url).to_owned(),
            status,
            nav["title"].as_str().unwrap_or_default().to_owned(),
        ))
    }

    /// The page's state.
    pub(super) async fn snapshot(&self) -> Result<PageState, String> {
        let v = self
            .ctx
            .eval(&self.run, STATE_JS)
            .await
            .map_err(|e| e.message)?;
        let sig = v["sig"].as_str().unwrap_or_default();
        let key = hex::encode(Sha256::digest(sig.as_bytes()))[..16].to_owned();
        Ok(PageState {
            url: v["url"].as_str().unwrap_or_default().to_owned(),
            key,
            links: parse_http_links(&v["links"]),
            actions: serde_json::from_value(v["actions"].clone()).unwrap_or_default(),
        })
    }

    /// Takes `a` (a click, or a filled form's submission), then settles.
    pub(super) async fn act(&self, a: &ActionRef) -> Result<(), String> {
        lock(&self.shared).main_status = None;
        let sel = serde_json::to_string(&a.sel).unwrap_or_default();
        let body = if a.kind == "form" {
            format!("({SUBMIT_JS})(el)")
        } else {
            "el.scrollIntoView({block: 'center'}); el.click()".to_owned()
        };
        let expr = format!(
            "(() => {{ const el = document.querySelector({sel}); if (!el) return false; {body}; return true; }})()"
        );
        match self.ctx.eval(&self.run, &expr).await {
            Ok(Value::Bool(true)) => {}
            Ok(_) => return Err(format!("{} is gone", a.sel)),
            Err(e) => return Err(e.message),
        }
        // A navigation or a fetch may start a moment after the event.
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.settle().await;
        Ok(())
    }

    /// The XHR/fetch requests since the last take (`METHOD url`, deduplicated, ≤ 20).
    pub(super) fn take_requests(&self) -> Vec<String> {
        let mut s = lock(&self.shared);
        let mut out: Vec<String> = Vec::new();
        for r in s.requests.drain(..) {
            if out.len() < MAX_ENDPOINTS && !out.contains(&r) {
                out.push(r);
            }
        }
        out
    }

    /// Runs `js` in every document the page loads from now on, before the document's scripts.
    pub(super) async fn add_init_script(&self, js: &str) -> Result<(), String> {
        for (method, params) in [
            ("Page.enable", json!({})),
            (
                "Page.addScriptToEvaluateOnNewDocument",
                json!({"source": js}),
            ),
        ] {
            self.run
                .call(Some(&self.ctx.sid), method, params)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// The main-frame navigations since the last load or take (the first is the load itself).
    pub(super) fn take_navigations(&self) -> Vec<String> {
        std::mem::take(&mut lock(&self.shared).navigations)
    }

    /// Evaluates `js` in the page.
    pub(super) async fn eval(&self, js: &str) -> Result<Value, String> {
        self.ctx.eval(&self.run, js).await.map_err(|e| e.message)
    }

    /// The main document's status of the last load or action (0: none seen).
    pub(super) fn main_status(&self) -> u16 {
        lock(&self.shared).main_status.unwrap_or(0)
    }
}

// EventSource (SSE) stays open indefinitely; exclude it from PACED so it cannot starve pools.
const PACED: &[&str] = &["Document", "XHR", "Fetch"];

/// Every request pauses at the request stage.
fn fetch_patterns() -> Value {
    json!({"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
}

/// Intercepts a session's requests and attaches its workers and out-of-process frames (paused
/// until they are intercepted too).
pub(super) async fn intercept(run: &Running, sid: &str) -> Result<(), kage_browser::Error> {
    // Fetch first: from here on every request waits for the guard.
    run.call(Some(sid), "Fetch.enable", fetch_patterns())
        .await?;
    run.call(Some(sid), "Network.enable", json!({})).await?;
    run.call(
        Some(sid),
        "Target.setAutoAttach",
        json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}),
    )
    .await
    .map(drop)
}

/// Active guarded browserContextIds per running browser: the last guard turns off auto-attach,
/// and other listeners (`spawn_bridge`, sibling guards) never release a target belonging to a
/// guarded context before its own guard installs `Fetch.enable`.
static BROWSER_GUARDS: LazyLock<std::sync::Mutex<HashMap<usize, HashSet<String>>>> =
    LazyLock::new(Default::default);

fn browser_key(run: &Running) -> usize {
    std::ptr::from_ref(run) as usize
}

/// Whether `browser_context_id` currently has an active egress/crawl guard on `run`.
pub(super) fn is_guarded_context(run: &Running, browser_context_id: &str) -> bool {
    if browser_context_id.is_empty() {
        return false;
    }
    BROWSER_GUARDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&browser_key(run))
        .is_some_and(|set| set.contains(browser_context_id))
}

/// Purges any guard state for an exited browser so a reused allocation address cannot look
/// guarded.
pub(super) fn forget_browser(run: &Running) {
    BROWSER_GUARDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&browser_key(run));
}

/// Also attaches the browser's new top-level targets (popups, service and shared workers),
/// paused until a guard ([`track_target`]) intercepts or releases them.
pub(super) async fn intercept_browser(
    run: &Running,
    targets: &Mutex<Targets>,
) -> Result<(), kage_browser::Error> {
    {
        let mut t = lock(targets);
        if !std::mem::replace(&mut t.guarding, true) {
            BROWSER_GUARDS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(browser_key(run))
                .or_default()
                .insert(t.context.clone());
        }
    }
    run.call(None, "Target.setDiscoverTargets", json!({"discover": true}))
        .await?;
    run.call(
        None,
        "Target.setAutoAttach",
        json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}),
    )
    .await
    .map(drop)
}

/// Undoes [`intercept_browser`]: detaches what the guard attached there, and stops attaching
/// once no other guard of the browser needs it.
pub(super) async fn release_browser(run: &Running, targets: &Mutex<Targets>) {
    let ctx_id = {
        let mut t = lock(targets);
        if !std::mem::take(&mut t.guarding) {
            return;
        }
        t.context.clone()
    };
    let last = {
        let mut g = BROWSER_GUARDS.lock().unwrap_or_else(|e| e.into_inner());
        let key = browser_key(run);
        if let Some(set) = g.get_mut(&key) {
            set.remove(&ctx_id);
            if set.is_empty() {
                g.remove(&key);
                true
            } else {
                false
            }
        } else {
            true
        }
    };
    if last {
        let _ = run
            .call(
                None,
                "Target.setAutoAttach",
                json!({"autoAttach": false, "waitForDebuggerOnStart": false, "flatten": true}),
            )
            .await;
    }
    let sessions = std::mem::take(&mut lock(targets).browser);
    for s in sessions {
        let _ = run
            .call(None, "Target.detachFromTarget", json!({"sessionId": s}))
            .await;
    }
}

/// The targets a guard follows beyond its page's sessions.
pub(super) struct Targets {
    /// Target ids already intercepted (the page first): duplicates and openers.
    seen: HashSet<String>,
    /// The isolated `browserContextId` owned by this guard (catches `rel=noopener` popups).
    context: String,
    /// Sessions attached at the browser level, detached on release.
    browser: Vec<String>,
    /// This guard counts in [`BROWSER_GUARDS`].
    guarding: bool,
}

impl Targets {
    pub(super) fn new(page: &str, context: &str) -> Self {
        Self {
            seen: HashSet::from([page.to_owned()]),
            context: context.to_owned(),
            browser: Vec::new(),
            guarding: false,
        }
    }
}

/// Whether a target on `url` may live under enforcement: web schemes only (empty: not
/// navigated yet).
fn web_target_url(url: &str) -> bool {
    let scheme = url.split_once(':').map_or("", |(s, _)| s);
    url.is_empty()
        || matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "about" | "data" | "blob"
        )
}

/// The target events both browser guards share: a new target of the page (frame, worker,
/// popup it opened) or a service/shared worker is intercepted before it runs; other tabs are
/// released; under enforcement a target on a non-web scheme is closed. `true` when `e` was one.
pub(super) fn track_target(
    run: &Arc<Running>,
    e: &CdpEvent,
    sessions: &mut HashSet<String>,
    targets: &Mutex<Targets>,
    enforced: bool,
) -> bool {
    let from_browser = e.session_id.is_none();
    if !from_browser && !e.session_id.as_ref().is_some_and(|s| sessions.contains(s)) {
        return false;
    }
    let info = &e.params["targetInfo"];
    let target = info["targetId"].as_str().unwrap_or_default().to_owned();
    let url = info["url"].as_str().unwrap_or_default().to_owned();
    match e.method.as_str() {
        "Target.attachedToTarget" => {
            let Some(child) = e.params["sessionId"].as_str().map(str::to_owned) else {
                return true;
            };
            let target_ctx = info["browserContextId"].as_str().unwrap_or_default();
            let ours = {
                let mut t = lock(targets);
                let in_ctx = !t.context.is_empty() && target_ctx == t.context;
                let related = !from_browser
                    || in_ctx
                    || match info["type"].as_str() {
                        Some("service_worker" | "shared_worker" | "worker") => {
                            target_ctx.is_empty() || in_ctx
                        }
                        _ => info["openerId"]
                            .as_str()
                            .is_some_and(|o| t.seen.contains(o)),
                    };
                let fresh = related && (target.is_empty() || t.seen.insert(target.clone()));
                if fresh && from_browser {
                    t.browser.push(child.clone());
                }
                fresh
            };
            let run = Arc::clone(run);
            if ours {
                sessions.insert(child.clone());
                let close = enforced && !web_target_url(&url);
                tokio::spawn(async move {
                    if close {
                        let _ = run
                            .call(None, "Target.closeTarget", json!({"targetId": target}))
                            .await;
                        return;
                    }
                    // A target the guard cannot hold never runs: closed, not released.
                    if let Err(e) = intercept(&run, &child).await {
                        tracing::debug!("[crawl] guard on {target} failed, closing it: {e}");
                        let _ = run
                            .call(None, "Target.closeTarget", json!({"targetId": target}))
                            .await;
                        return;
                    }
                    let _ = run
                        .call(Some(&child), "Runtime.runIfWaitingForDebugger", json!({}))
                        .await;
                });
            } else if e.params["waitingForDebugger"].as_bool() == Some(true)
                && !is_guarded_context(&run, target_ctx)
            {
                // Not ours and not owned by another active guard: release it so unguarded tabs
                // do not hang while browser-level auto-attach is active.
                tokio::spawn(async move {
                    let _ = run
                        .call(Some(&child), "Runtime.runIfWaitingForDebugger", json!({}))
                        .await;
                });
            }
            true
        }
        "Target.targetInfoChanged" => {
            if enforced && !web_target_url(&url) && lock(targets).seen.contains(&target) {
                let run = Arc::clone(run);
                tokio::spawn(async move {
                    let _ = run
                        .call(None, "Target.closeTarget", json!({"targetId": target}))
                        .await;
                });
            }
            true
        }
        "Target.detachedFromTarget" => {
            if let Some(child) = e.params["sessionId"].as_str() {
                sessions.remove(child);
                lock(targets).browser.retain(|s| s != child);
            }
            true
        }
        _ => false,
    }
}

/// Handles the page's network events: paused requests (scope, budget, pool, pace, persona),
/// XHR/fetch bookkeeping and main-document statuses.
#[allow(clippy::too_many_arguments)]
fn spawn_guard(
    cx: &Cx,
    run: &Arc<Running>,
    ctx: &BrowserCtx,
    allowed: Allowed,
    rps: Option<f64>,
    persona: Option<String>,
    shared: &Arc<Mutex<Shared>>,
    targets: &Arc<Mutex<Targets>>,
) -> JoinHandle<()> {
    let enforced = crate::egress::EgressGate::for_session(cx).is_some();
    let targets = Arc::clone(targets);
    let mut events = run.cdp.subscribe();
    let (cx, run, sid, main_frame, shared) = (
        cx.clone(),
        Arc::clone(run),
        ctx.sid.clone(),
        ctx.target.clone(),
        Arc::clone(shared),
    );
    // The page's session and those of its workers and out-of-process frames.
    let mut sessions: HashSet<String> = HashSet::from([sid.clone()]);
    tokio::spawn(async move {
        loop {
            let e = match events.recv().await {
                Ok(e) => e,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // The finish events of requests in flight may be among the missed ones.
                    lock(&shared).reset_inflight();
                    // Missed events may include paused requests, which would wait forever.
                    tokio::spawn(release_stuck(
                        cx.clone(),
                        Arc::clone(&run),
                        sid.clone(),
                        sessions.iter().cloned().collect(),
                    ));
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            };
            if e.method == "Target.detachedFromTarget"
                && let Some(child) = e.params["sessionId"].as_str()
            {
                lock(&shared).forget_session(child);
            }
            if track_target(&run, &e, &mut sessions, &targets, enforced) {
                continue;
            }
            let Some(from) = e.session_id.clone().filter(|s| sessions.contains(s)) else {
                continue;
            };
            let p = &e.params;
            match e.method.as_str() {
                "Fetch.requestPaused" => {
                    tokio::spawn(paused(
                        cx.clone(),
                        Arc::clone(&run),
                        from.clone(),
                        from == sid,
                        main_frame.clone(),
                        Arc::clone(&allowed),
                        rps,
                        persona.clone(),
                        Arc::clone(&shared),
                        p.clone(),
                    ));
                }
                "Network.requestWillBeSent"
                    if matches!(p["type"].as_str(), Some("XHR" | "Fetch")) =>
                {
                    let mut s = lock(&shared);
                    s.requests.push(format!(
                        "{} {}",
                        p["request"]["method"].as_str().unwrap_or("GET"),
                        p["request"]["url"].as_str().unwrap_or_default()
                    ));
                    s.inflight
                        .insert(req_key(&from, p["requestId"].as_str().unwrap_or_default()));
                    s.last_change = Some(Instant::now());
                }
                "Network.loadingFinished" | "Network.loadingFailed" => {
                    let key = req_key(&from, p["requestId"].as_str().unwrap_or_default());
                    let mut s = lock(&shared);
                    s.permits.remove(&key);
                    if s.inflight.remove(&key) {
                        s.last_change = Some(Instant::now());
                    }
                }
                "Network.responseReceived" => {
                    let kind = p["type"].as_str().unwrap_or_default();
                    let status = p["response"]["status"]
                        .as_u64()
                        .and_then(|s| u16::try_from(s).ok())
                        .unwrap_or(0);
                    if kind == "Document"
                        && from == sid
                        && p["frameId"].as_str() == Some(main_frame.as_str())
                    {
                        lock(&shared).main_status = Some(status);
                    }
                    let Ok(url) = Url::parse(p["response"]["url"].as_str().unwrap_or_default())
                    else {
                        continue;
                    };
                    if !matches!(kind, "Document" | "XHR" | "Fetch") || !allowed(&url) {
                        continue;
                    }
                    let host = url.host_str().unwrap_or_default().to_owned();
                    let retry_after = p["response"]["headers"].as_object().and_then(|h| {
                        h.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                            .and_then(|(_, v)| v.as_str().map(str::to_owned))
                    });
                    let pool_name = cx.job.as_ref().map_or("default", |j| j.pool.as_str());
                    if let Ok(pool) = cx.d.pools.get(pool_name)
                        && let Some((wait, strikes)) =
                            pool.observe(&host, status, retry_after.as_deref())
                    {
                        crate::pools::backoff_event(
                            &cx.d, &cx.s.id, &pool.name, &host, status, wait, strikes,
                        );
                    }
                }
                _ => {}
            }
        }
    })
}

/// Decides one paused request.
#[allow(clippy::too_many_arguments)]
async fn paused(
    cx: Cx,
    run: Arc<Running>,
    sid: String,
    top: bool,
    main_frame: String,
    allowed: Allowed,
    rps: Option<f64>,
    persona: Option<String>,
    shared: Arc<Mutex<Shared>>,
    p: Value,
) {
    let id = p["requestId"].as_str().unwrap_or_default().to_owned();
    let raw_url = p["request"]["url"].as_str().unwrap_or_default().to_owned();
    let kind = p["resourceType"].as_str().unwrap_or_default();
    let main = top && kind == "Document" && p["frameId"].as_str() == Some(main_frame.as_str());
    // Noted before it is decided: a navigation refused for leaving the target is still one
    // the page tried (a DOM redirect).
    if main
        && p["redirectedRequestId"].is_null()
        && matches!(
            raw_url.split_once(':').map_or("", |(s, _)| s),
            "http" | "https"
        )
    {
        let mut s = lock(&shared);
        // A page navigating in a loop keeps only the first ones, each clipped.
        if s.navigations.len() < MAX_NAVIGATIONS {
            s.navigations.push(clip(&raw_url, MAX_NAVIGATION_URL));
        }
    }
    // A redirect pauses again under its request's network id: the slot of the hop before goes
    // back first, whatever is decided for this one (refusal, pause, out of scope).
    let net_key = p["networkId"]
        .as_str()
        .filter(|n| !n.is_empty())
        .map(|n| req_key(&sid, n));
    if let Some(k) = &net_key {
        lock(&shared).permits.remove(k);
    }
    let fail = |why: String| {
        let run = Arc::clone(&run);
        let (sid, id, shared) = (sid.clone(), id.clone(), Arc::clone(&shared));
        async move {
            if main {
                lock(&shared).main_error = Some(why);
            }
            let _ = run
                .call(
                    Some(&sid),
                    "Fetch.failRequest",
                    json!({"requestId": id, "errorReason": "BlockedByClient"}),
                )
                .await;
        }
    };
    let pass = |headers: Option<Vec<(String, String)>>, net_key: Option<String>| {
        let run = Arc::clone(&run);
        let (sid, id, shared) = (sid.clone(), id.clone(), Arc::clone(&shared));
        async move {
            let mut params = json!({"requestId": id});
            if let Some(h) = headers {
                params["headers"] = h
                    .into_iter()
                    .map(|(name, value)| json!({"name": name, "value": value}))
                    .collect();
            }
            if run
                .call(Some(&sid), "Fetch.continueRequest", params)
                .await
                .is_err()
                && let Some(k) = net_key
            {
                lock(&shared).permits.remove(&k);
            }
        }
    };
    let enforced = crate::egress::EgressGate::for_session(&cx).is_some();
    let Ok(url) = Url::parse(&raw_url) else {
        if enforced {
            return fail(format!("{raw_url}: not a URL")).await;
        }
        return pass(None, None).await;
    };
    if !matches!(url.scheme(), "http" | "https") {
        if enforced {
            return fail(format!("{url}: scheme {} is not allowed", url.scheme())).await;
        }
        return pass(None, None).await;
    }
    if enforced && let Err(e) = crate::egress::check(&cx, url.as_str()).await {
        return fail(e.message).await;
    }
    // The crawl never takes the page itself out of its scope (redirects, links, scripts).
    if main && !allowed(&url) {
        return fail(format!("{url} is outside the crawl's scope")).await;
    }
    if !(allowed(&url) && PACED.contains(&kind)) {
        // An event stream is long-lived (no pool slot), but it is still a send of the session:
        // budgeted, and sent as its persona.
        if allowed(&url) && kind == "EventSource" {
            if let Err(e) = super::http::spend_async(&cx, 1).await {
                if e.exit == kage_rpc::exit::BUDGET {
                    lock(&shared)
                        .budget_error
                        .get_or_insert_with(|| e.message.clone());
                }
                return fail(e.message).await;
            }
            if let Some(key) = &persona {
                let mut headers: Vec<(String, String)> = p["request"]["headers"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                    .collect();
                if cx
                    .d
                    .traffic
                    .sessions()
                    .apply_headers(key, &url, &mut headers)
                {
                    return pass(Some(headers), None).await;
                }
                return fail(format!("persona {key} not found")).await;
            }
        }
        return pass(None, None).await;
    }
    if let Some(j) = &cx.job
        && let Err(e) = j.gate().await
    {
        return fail(e.message).await;
    }
    let host = url.host_str().unwrap_or_default().to_owned();
    let pool_name = cx.job.as_ref().map_or("default", |j| j.pool.as_str());
    let pool = match cx.d.pools.get(pool_name) {
        Ok(pool) => pool,
        Err(e) => return fail(e.message).await,
    };
    // The slot is held until the request finishes (`loadingFinished|Failed`).
    // Pace before taking the pool slot so pacer waits do not hold a concurrency permit.
    let rps = rps.unwrap_or_else(|| cx.d.config.get().pacer.rps.unwrap_or(10.0));
    if let Err(e) = cx.d.pacer.acquire_ctl(&host, rps, cx.job.as_deref()).await {
        return fail(e.message).await;
    }
    let permit = match pool.acquire(&host, cx.job.as_deref()).await {
        Ok(permit) => permit,
        Err(e) => return fail(e.message).await,
    };
    // If the session detached while we were acquiring the permit, drop it without spending budget.
    if lock(&shared).detached_sessions.contains(&sid) {
        return;
    }
    if let Err(e) = super::http::spend_async(&cx, 1).await {
        if e.exit == kage_rpc::exit::BUDGET {
            lock(&shared)
                .budget_error
                .get_or_insert_with(|| e.message.clone());
        }
        return fail(e.message).await;
    }
    // Without a network id, held until the request is let go below. Re-check detached_sessions
    // in case the session detached while spend_async was running.
    let _held = match &net_key {
        Some(k) => {
            let mut s = lock(&shared);
            if s.detached_sessions.contains(&sid) {
                return;
            }
            s.permits.insert(k.clone(), permit);
            None
        }
        None => Some(permit),
    };
    let Some(key) = persona else {
        return pass(None, net_key).await;
    };
    let mut headers: Vec<(String, String)> = p["request"]["headers"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
        .collect();
    if cx
        .d
        .traffic
        .sessions()
        .apply_headers(&key, &url, &mut headers)
    {
        pass(Some(headers), net_key).await;
    } else {
        if let Some(k) = &net_key {
            lock(&shared).permits.remove(k);
        }
        fail(format!("persona {key} not found")).await;
    }
}

/// After missed events: requests may sit paused with nobody to decide them. With egress
/// enforced the page is abandoned (navigating away cancels them); otherwise interception is
/// restarted, which lets them go.
async fn release_stuck(cx: Cx, run: Arc<Running>, top: String, sessions: Vec<String>) {
    if crate::egress::EgressGate::for_session(&cx).is_some() {
        let _ = run
            .call(Some(&top), "Page.navigate", json!({"url": "about:blank"}))
            .await;
        return;
    }
    for s in sessions {
        let _ = run.call(Some(&s), "Fetch.disable", json!({})).await;
        let _ = run.call(Some(&s), "Fetch.enable", fetch_patterns()).await;
    }
}

/// Longest `browser.trace` (load, linger, messages and collection).
const TRACE_DEADLINE: Duration = Duration::from_secs(45);
/// Time timers get after the load before the hooks are read.
const TRACE_LINGER: Duration = Duration::from_millis(1500);
/// Sink hits a trace keeps.
const MAX_HITS: usize = 200;
/// Characters of a sink argument a hit keeps.
const MAX_HIT_ARG: usize = 300;
/// Main-frame navigations a page records between loads.
const MAX_NAVIGATIONS: usize = 200;
/// Characters of a recorded navigation URL.
const MAX_NAVIGATION_URL: usize = 2048;

/// Hooks DOM sinks before any page script runs; `__KG_TOK__` is the canary (a JSON string).
/// Hits go to `window["__kg_trace_" + TOK]`: `{sink, arg (≤ 300 chars), tainted}`.
const TRACE_INIT_JS: &str = r#"(() => { const TOK = __KG_TOK__, KEY = '__kg_trace_' + TOK; if (window[KEY]) return;
 const th = [], uh = []; Object.defineProperty(window, KEY, {get() { return th.concat(uh); }});
 const rec = (sink, v) => { try { const a = String(v), idx = a.indexOf(TOK), t = idx >= 0, dst = t ? th : uh; if (dst.length < 200) { const start = t ? Math.max(0, idx - 120) : 0; dst.push({sink, arg: a.slice(start, start + 300), tainted: t}); } } catch (e) {} };
 const setter = (P, prop, sink) => { const d = Object.getOwnPropertyDescriptor(P, prop); if (d && d.set) Object.defineProperty(P, prop, {...d, set(v) { rec(sink, v); return d.set.call(this, v); }}); };
 setter(Element.prototype, 'innerHTML', 'innerHTML'); setter(ShadowRoot.prototype, 'innerHTML', 'innerHTML');
 setter(Element.prototype, 'outerHTML', 'outerHTML'); setter(HTMLIFrameElement.prototype, 'srcdoc', 'srcdoc');
 setter(HTMLScriptElement.prototype, 'src', 'script.src');
 const wrap = (o, n, sink, pick = (a) => a[0]) => { const f = o[n]; if (typeof f === 'function') o[n] = function (...a) { rec(sink, pick(a)); return f.apply(this, a); }; };
 wrap(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML', (a) => a[1]);
 wrap(Document.prototype, 'write', 'document.write', (a) => a.join('')); wrap(Document.prototype, 'writeln', 'document.write', (a) => a.join(''));
 wrap(window, 'eval', 'eval'); wrap(window, 'open', 'window.open');
 for (const n of ['setTimeout', 'setInterval']) { const f = window[n]; window[n] = function (h, ...r) { if (typeof h === 'string') rec(n, h); return f.call(this, h, ...r); }; }
 window.Function = new Proxy(Function, {apply(t, s, a) { rec('Function', a.join(',')); return Reflect.apply(t, s, a); }, construct(t, a, nt) { rec('Function', a.join(',')); return Reflect.construct(t, a, nt); }});
 const jq = (j) => { if (j && j.fn && !j.fn.__kg) { j.fn.__kg = 1; const h = j.fn.html; j.fn.html = function (v) { if (arguments.length && typeof v === 'string') rec('jQuery.html', v); return h.apply(this, arguments); }; wrap(j, 'globalEval', 'jQuery.globalEval'); } return j; };
 for (const n of ['jQuery', '$']) { let cur; Object.defineProperty(window, n, {configurable: true, get() { return cur; }, set(v) { cur = jq(v); }}); }
})()"#;

/// Delivers canary messages (HTML and a redirect URL, as text, JSON and an object) from a
/// foreign origin; `__KG_TOK__` is the canary (a JSON string).
const TRACE_PM_JS: &str = r#"(() => { const T = __KG_TOK__, html = '<img src=x data-c=' + T + '>', url = 'https://kage-redirect.example/' + T;
 const o = {html, url, message: html, data: html, content: html, href: url, redirect: url, location: url};
 for (const data of [html, url, JSON.stringify(o), o]) { try { window.dispatchEvent(new MessageEvent('message', {data, origin: 'https://kage-attacker.example', source: null})); } catch (e) {} }
 return true; })()"#;

/// The browser profile `browser.trace` loads pages in: the call's own, else the scan job's
/// (`--browser`).
pub(super) fn trace_profile(opt: Option<String>, job: Option<&str>) -> Result<String, CallError> {
    opt.or_else(|| job.map(str::to_owned)).ok_or_else(|| {
        CallError::new(
            "browser_unconfigured",
            "browser.trace needs a browser profile: start the scan with --browser PROFILE (or pass profile)",
            2,
        )
        .with_hint("kage browser new scan; kage job start scan --browser scan …")
    })
}

/// Refuses a canary that is not 4-64 ASCII letters or digits (it is written into scripts).
pub(super) fn valid_trace_token(tok: &str) -> Result<(), CallError> {
    if (4..=64).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(CallError::usage("tok must be 4-64 letters or digits"))
    }
}

/// `s`, at most `n` characters.
fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Parses an array of URL strings, keeping only `http`/`https` URLs with fragments stripped.
pub(super) fn parse_http_links(v: &Value) -> Vec<Url> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().and_then(|s| Url::parse(s).ok()))
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .map(|mut u| {
            u.set_fragment(None);
            u
        })
        .collect()
}

/// Combines JS sink hits (`raw`) and CDP navigations (`navs`, skipping the initial load),
/// prioritizing tainted hits, then untainted navigations, then untainted JS hits, capped at
/// [`MAX_HITS`].
fn merge_trace_hits(raw: &[Value], navs: &[String], tok: &str) -> Vec<Value> {
    let mut tainted_hits = Vec::new();
    let mut untainted_navs = Vec::new();
    let mut untainted_js = Vec::new();
    for h in raw.iter().take(2 * MAX_HITS) {
        let Some(sink) = h["sink"].as_str() else {
            continue;
        };
        let Some(arg) = h["arg"].as_str() else {
            continue;
        };
        let sink = clip(sink, 32);
        let arg = clip(arg, MAX_HIT_ARG);
        let tainted = arg.contains(tok);
        let hit = json!({"sink": sink, "arg": arg, "tainted": tainted});
        if tainted {
            tainted_hits.push(hit);
        } else {
            untainted_js.push(hit);
        }
    }
    for u in navs.iter().skip(1) {
        let tainted = u.contains(tok);
        let hit = json!({"sink": "navigate", "arg": clip(u, MAX_HIT_ARG), "tainted": tainted});
        if tainted {
            tainted_hits.push(hit);
        } else {
            untainted_navs.push(hit);
        }
    }
    tainted_hits.extend(untainted_navs);
    tainted_hits.extend(untainted_js);
    tainted_hits.truncate(MAX_HITS);
    tainted_hits
}

/// Loads `url` in a fresh context of `profile` with DOM sink hooks; the page never leaves
/// the URL's host. Returns `{url, hits, navigations, error?}` (see `browser.trace`). The page
/// closes however the trace ends (the deadline included).
pub(super) async fn dom_trace(
    cx: &Cx,
    profile: &str,
    url: &str,
    tok: &str,
    post_message: bool,
) -> Result<Value, CallError> {
    let host = Url::parse(url)
        .map_err(|e| CallError::usage(format!("url: {e}")))?
        .host_str()
        .unwrap_or_default()
        .to_owned();
    let allowed: Allowed = Arc::new(move |u: &Url| u.host_str() == Some(host.as_str()));
    let persona = cx.persona.as_deref().map(str::to_owned);
    let page = CrawlPage::open(cx, profile, allowed, cx.rps, persona).await?;
    let traced =
        tokio::time::timeout(TRACE_DEADLINE, trace_page(&page, url, tok, post_message)).await;
    page.close().await;
    traced.map_err(|_| CallError::runtime("browser.trace timed out after 45s"))?
}

/// The trace of `url` in an open page (see [`dom_trace`]).
async fn trace_page(
    page: &CrawlPage,
    url: &str,
    tok: &str,
    post_message: bool,
) -> Result<Value, CallError> {
    let tok_js = serde_json::to_string(tok).map_err(|e| CallError::runtime(e.to_string()))?;
    page.add_init_script(&TRACE_INIT_JS.replace("__KG_TOK__", &tok_js))
        .await
        .map_err(CallError::runtime)?;
    let load = page.load(url).await;
    let navs = page.take_navigations();
    if let Err(e) = load
        && navs.len() <= 1
    {
        return Ok(json!({"url": url, "hits": [], "navigations": navs, "error": e}));
    }
    // A refused navigation away from the target (the load "failed") is the finding itself.
    tokio::time::sleep(TRACE_LINGER).await;
    if post_message {
        let _ = page.eval(&TRACE_PM_JS.replace("__KG_TOK__", &tok_js)).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        page.settle().await;
    }
    let key = serde_json::to_string(&format!("__kg_trace_{tok}"))
        .map_err(|e| CallError::runtime(e.to_string()))?;
    // The page can reach its hits too: only `{sink, arg}` is kept, cut and judged here.
    let raw: Vec<Value> = page
        .eval(&format!("JSON.stringify(window[{key}] || [])"))
        .await
        .ok()
        .and_then(|v| v.as_str().and_then(|s| serde_json::from_str(s).ok()))
        .unwrap_or_default();
    let mut navs = navs;
    navs.extend(page.take_navigations());
    let hits = merge_trace_hits(&raw, &navs, tok);
    let final_url = page
        .eval("location.href")
        .await
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| url.to_owned());
    Ok(json!({"url": final_url, "hits": hits, "navigations": navs}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_profile_prefers_the_argument_then_the_job() {
        assert_eq!(
            trace_profile(Some("p".into()), Some("job")).expect("arg"),
            "p"
        );
        assert_eq!(trace_profile(None, Some("job")).expect("job"), "job");
        let e = trace_profile(None, None).expect_err("none");
        assert_eq!((e.code.as_str(), e.exit), ("browser_unconfigured", 2));
    }

    #[test]
    fn trace_token_must_be_alnum_4_to_64() {
        assert!(valid_trace_token("kg12ab34").is_ok());
        assert!(valid_trace_token(&"a".repeat(64)).is_ok());
        for bad in ["abc", "kg-12", "kg'1", &"a".repeat(65)] {
            assert!(valid_trace_token(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_detached_session_leaves_nothing_in_flight() {
        let mut s = Shared::default();
        s.inflight.insert(req_key("s1", "1"));
        s.inflight.insert(req_key("s2", "1"));
        s.forget_session("s1");
        assert_eq!(s.inflight, HashSet::from([req_key("s2", "1")]));
    }

    #[test]
    fn merge_trace_hits_prioritizes_tainted_and_navs_across_double_cap() {
        let tok = "kgTok999";
        let mut raw: Vec<Value> = (0..MAX_HITS)
            .map(|i| json!({"sink": "innerHTML", "arg": format!("boot-{i}")}))
            .collect();
        // Tainted JS hits past MAX_HITS (within 2 * MAX_HITS) must still be read and kept first.
        raw.push(json!({"sink": "innerHTML", "arg": format!("prefix <img src=x data={tok}>")}));
        raw.push(json!({"sink": "eval", "arg": format!("alert('{tok}')")}));

        // Initial load + untainted nav + tainted nav whose token sits past char 300.
        let long_tainted_nav = format!("https://kage-redirect.example/{}/{tok}", "a".repeat(350));
        let navs = vec![
            "https://target.test/start".to_owned(),
            "https://target.test/other".to_owned(),
            long_tainted_nav,
        ];
        let hits = merge_trace_hits(&raw, &navs, tok);
        assert_eq!(hits.len(), MAX_HITS);
        // First 3 hits must be the 3 tainted hits (2 JS + 1 navigate).
        assert_eq!(hits[0]["tainted"], json!(true));
        assert_eq!(hits[0]["sink"], json!("innerHTML"));
        assert_eq!(hits[1]["tainted"], json!(true));
        assert_eq!(hits[1]["sink"], json!("eval"));
        assert_eq!(hits[2]["tainted"], json!(true));
        assert_eq!(hits[2]["sink"], json!("navigate"));
        assert!(
            hits[2]["arg"]
                .as_str()
                .unwrap()
                .starts_with("https://kage-redirect.example/")
        );
        // Untainted navigate precedes untainted JS hits.
        assert_eq!(hits[3]["tainted"], json!(false));
        assert_eq!(hits[3]["sink"], json!("navigate"));
        assert_eq!(hits[3]["arg"], json!("https://target.test/other"));
        // Remaining 196 are untainted JS hits.
        assert_eq!(hits[4]["tainted"], json!(false));
        assert_eq!(hits[4]["sink"], json!("innerHTML"));
    }

    #[test]
    fn trace_init_js_splits_tainted_buckets_and_centers_window() {
        assert!(TRACE_INIT_JS.contains("const th = [], uh = []"));
        assert!(TRACE_INIT_JS.contains("th.concat(uh)"));
        assert!(TRACE_INIT_JS.contains("Math.max(0, idx - 120)"));
    }

    #[test]
    fn parse_http_links_filters_non_http_schemes_and_strips_fragments() {
        let v = json!([
            "https://a.test/page#frag",
            "http://a.test/other",
            "ftp://a.test/file",
            "javascript:alert(1)",
            "mailto:x@y",
            "data:text/html,hi",
            "not a url"
        ]);
        let urls: Vec<String> = parse_http_links(&v)
            .into_iter()
            .map(|u| u.to_string())
            .collect();
        assert_eq!(urls, vec!["https://a.test/page", "http://a.test/other"]);
    }
}
