//! Browser logins: a persona's refresh macro driven in a browser profile (`persona.set …
//! browser_login`), and `browser.record_*`, which records one from a person (or agent) using
//! the browser.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kage_browser::Running;
use kage_proxy::MacroBrowser;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_session::{BrowserHarvest, BrowserLogin, BrowserStep, SessionCookie};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::browser::{browser_err, check_headed_conflict, profile_of, start_with_widevine};
use crate::daemon::{Cx, Daemon};

/// Default wait of a selector or URL step.
const STEP_WAIT: Duration = Duration::from_secs(15);
/// Default deadline of a whole login.
const LOGIN_DEADLINE: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(100);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A JS string literal.
fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

/// A fresh browser context with one attached page: the cookies and storage of a login or a
/// crawl stay out of the profile's own page.
pub(crate) struct BrowserCtx {
    pub context: String,
    pub target: String,
    pub sid: String,
}

impl BrowserCtx {
    pub(crate) async fn open(run: &Running) -> Result<Self, CallError> {
        let context = run
            .call(None, "Target.createBrowserContext", json!({}))
            .await
            .map_err(browser_err)?["browserContextId"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let created = run
            .call(
                None,
                "Target.createTarget",
                json!({"url": "about:blank", "browserContextId": context}),
            )
            .await;
        let created = match created {
            Ok(c) => c,
            Err(e) => {
                let _ = run
                    .call(
                        None,
                        "Target.disposeBrowserContext",
                        json!({"browserContextId": context}),
                    )
                    .await;
                return Err(browser_err(e));
            }
        };
        let target = created["targetId"].as_str().unwrap_or_default().to_owned();
        let ctx = Self {
            context,
            target,
            sid: String::new(),
        };
        let sid = match run.attach(&ctx.target).await {
            Ok(s) => s,
            Err(e) => {
                ctx.close(run).await;
                return Err(browser_err(e));
            }
        };
        let ctx = Self { sid, ..ctx };
        for m in ["Page.enable", "Runtime.enable"] {
            if let Err(e) = run.call(Some(&ctx.sid), m, json!({})).await {
                ctx.close(run).await;
                return Err(browser_err(e));
            }
        }
        Ok(ctx)
    }

    /// Disposes the context (its page, cookies and storage).
    pub(crate) async fn close(&self, run: &Running) {
        run.forget(&self.target).await;
        let _ = run
            .call(
                None,
                "Target.disposeBrowserContext",
                json!({"browserContextId": self.context}),
            )
            .await;
    }

    pub(crate) async fn eval(&self, run: &Running, expr: &str) -> Result<Value, CallError> {
        run.eval_session(&self.sid, expr).await.map_err(browser_err)
    }

    pub(crate) async fn href(&self, run: &Running) -> String {
        self.eval(run, "location.href")
            .await
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    }
}

/// Waits until `selector` matches (≤ `wait`).
async fn wait_selector(
    run: &Running,
    ctx: &BrowserCtx,
    selector: &str,
    wait: Duration,
) -> Result<(), String> {
    let until = Instant::now() + wait;
    let probe = format!("!!document.querySelector({})", js(selector));
    loop {
        if ctx.eval(run, &probe).await.ok() == Some(Value::Bool(true)) {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(format!(
                "{selector} not found within {} ms",
                wait.as_millis()
            ));
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Whether live `href` matches a recorded/configured `part` (`WaitUrl` / `success_url`).
/// Bare `"/"` requires the exact root path with no non-empty query or fragment so it never
/// matches `https://host/login` or `https://host/#/login`.
fn url_matches(href: &str, part: &str) -> bool {
    if part == "/" {
        return url::Url::parse(href).is_ok_and(|u| {
            u.path() == "/"
                && u.query().is_none_or(str::is_empty)
                && u.fragment().is_none_or(str::is_empty)
        });
    }
    href.contains(part)
}

/// The distinguishing URL portion recorded for `WaitUrl` and default `success_url`: keeps
/// `#fragment` (hash-routed SPAs) and root `?query` while omitting dynamic query params on
/// non-root paths without fragments.
fn recorded_url_part(url: &str) -> String {
    let Ok(u) = url::Url::parse(url) else {
        return url.to_owned();
    };
    let path = u.path();
    let query = u.query().filter(|q| !q.is_empty());
    let frag = u.fragment().filter(|f| !f.is_empty());
    match (path, query, frag) {
        ("/", Some(q), Some(f)) => format!("/?{q}#{f}"),
        ("/", Some(q), None) => format!("/?{q}"),
        ("/", None, Some(f)) => format!("/#{f}"),
        (p, None, Some(f)) => format!("{p}#{f}"),
        (_, Some(_), Some(f)) => format!("#{f}"),
        (p, _, None) => p.to_owned(),
    }
}

/// Waits until the page URL matches `part` (≤ `wait`).
async fn wait_url(
    run: &Running,
    ctx: &BrowserCtx,
    part: &str,
    wait: Duration,
) -> Result<(), String> {
    let until = Instant::now() + wait;
    loop {
        let href = ctx.href(run).await;
        if url_matches(&href, part) {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(format!("URL never matched {part:?} (at {href})"));
        }
        tokio::time::sleep(POLL).await;
    }
}

fn wait_of(ms: u64) -> Duration {
    if ms == 0 {
        STEP_WAIT
    } else {
        Duration::from_millis(ms)
    }
}

/// Runs `expr` on the element `selector` (bound to `el`).
async fn on_element(
    run: &Running,
    ctx: &BrowserCtx,
    selector: &str,
    body: &str,
) -> Result<(), String> {
    let expr = format!(
        "(() => {{ const el = document.querySelector({}); if (!el) return false; {body}; return true; }})()",
        js(selector)
    );
    match ctx.eval(run, &expr).await {
        Ok(Value::Bool(true)) => Ok(()),
        Ok(_) => Err(format!("{selector} disappeared")),
        Err(e) => Err(e.message),
    }
}

/// Sets a form control's value the way a framework sees typing: the native setter, then
/// `input` and `change`.
fn set_value_js(value: &str) -> String {
    format!(
        "el.focus(); const p = Object.getPrototypeOf(el); const d = Object.getOwnPropertyDescriptor(p, 'value'); if (d && d.set) d.set.call(el, {v}); else el.value = {v}; el.dispatchEvent(new Event('input', {{bubbles: true}})); el.dispatchEvent(new Event('change', {{bubbles: true}}))",
        v = js(value)
    )
}

/// `Input.dispatchKeyEvent` of Enter, Tab or Escape.
async fn press(run: &Running, ctx: &BrowserCtx, key: &str) -> Result<(), String> {
    let (code, vk, text) = match key {
        "Enter" => ("Enter", 13, "\r"),
        "Tab" => ("Tab", 9, ""),
        "Escape" => ("Escape", 27, ""),
        other => return Err(format!("press takes Enter, Tab or Escape, not {other}")),
    };
    for kind in ["keyDown", "keyUp"] {
        let mut p = json!({"type": kind, "key": key, "code": code, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk});
        if kind == "keyDown" && !text.is_empty() {
            p["text"] = json!(text);
        }
        run.call(Some(&ctx.sid), "Input.dispatchKeyEvent", p)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Expands `{{acct:…}}`/`{{secret:…}}` as `cx`'s session (values stay masked in its views).
async fn expand(cx: &Cx, text: &str) -> Result<String, String> {
    if !text.contains("{{") {
        return Ok(text.to_owned());
    }
    let ex = super::persona::macro_expand(cx);
    let t = text.to_owned();
    tokio::task::spawn_blocking(move || ex(&t))
        .await
        .map_err(|e| e.to_string())?
}

/// Runs one step.
async fn step(cx: &Cx, run: &Running, ctx: &BrowserCtx, s: &BrowserStep) -> Result<(), String> {
    match s {
        BrowserStep::Goto { url } => {
            let url = expand(cx, url).await?;
            run.goto_session(&ctx.sid, &url, STEP_WAIT)
                .await
                .map(drop)
                .map_err(|e| e.to_string())
        }
        BrowserStep::Click { selector } => {
            wait_selector(run, ctx, selector, STEP_WAIT).await?;
            on_element(
                run,
                ctx,
                selector,
                "el.scrollIntoView({block: 'center'}); el.click()",
            )
            .await
        }
        BrowserStep::Fill { selector, value } => {
            wait_selector(run, ctx, selector, STEP_WAIT).await?;
            let v = expand(cx, value).await?;
            on_element(run, ctx, selector, &set_value_js(&v)).await
        }
        BrowserStep::Select { selector, value } => {
            wait_selector(run, ctx, selector, STEP_WAIT).await?;
            let v = expand(cx, value).await?;
            on_element(run, ctx, selector, &set_value_js(&v)).await
        }
        BrowserStep::Check { selector, checked } => {
            wait_selector(run, ctx, selector, STEP_WAIT).await?;
            on_element(
                run,
                ctx,
                selector,
                &format!("if (el.checked !== {checked}) el.click()"),
            )
            .await
        }
        BrowserStep::Press { key } => press(run, ctx, key).await,
        BrowserStep::WaitFor {
            selector,
            timeout_ms,
        } => wait_selector(run, ctx, selector, wait_of(*timeout_ms)).await,
        BrowserStep::WaitUrl {
            contains,
            timeout_ms,
        } => wait_url(run, ctx, contains, wait_of(*timeout_ms)).await,
        BrowserStep::Sleep { ms } => {
            tokio::time::sleep(Duration::from_millis(*ms)).await;
            Ok(())
        }
    }
}

/// Whether cookie domain `cookie` belongs to `host`: the host itself or a parent of it.
fn domain_covers(cookie: &str, host: &str) -> bool {
    host == cookie || host.ends_with(&format!(".{cookie}"))
}

/// The browser's cookies kept for the persona: those of `domains` (and their subdomains), else
/// those the `goto` hosts receive.
fn harvest_cookies(raw: &Value, domains: &[String], hosts: &[String]) -> Vec<SessionCookie> {
    let domains: Vec<String> = domains
        .iter()
        .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
        .collect();
    raw.as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let raw_domain = c["domain"].as_str()?;
            let domain = raw_domain.trim_start_matches('.').to_ascii_lowercase();
            let keep = if domains.is_empty() {
                hosts.iter().any(|h| domain_covers(&domain, h))
            } else {
                domains.iter().any(|d| domain_covers(d, &domain))
            };
            if !keep {
                return None;
            }
            let expires = c["expires"].as_f64().filter(|e| *e > 0.0);
            Some(SessionCookie {
                name: c["name"].as_str()?.to_owned(),
                value: c["value"].as_str().unwrap_or_default().to_owned(),
                host_only: !raw_domain.starts_with('.'),
                domain,
                path: c["path"].as_str().unwrap_or("/").to_owned(),
                secure: c["secure"].as_bool().unwrap_or(false),
                expires: expires.map(|e| e as i64),
            })
        })
        .collect()
}

/// Runs `login` in a fresh context of its profile and returns what the persona keeps.
pub(crate) async fn run_login(
    cx: &Cx,
    login: &BrowserLogin,
    deadline: Option<Instant>,
) -> Result<BrowserHarvest, CallError> {
    login.validate().map_err(CallError::usage)?;
    let deadline = deadline.unwrap_or_else(|| Instant::now() + LOGIN_DEADLINE);
    let mut hosts = Vec::new();
    for s in &login.steps {
        if let BrowserStep::Goto { url } = s {
            let url = expand(cx, url).await.map_err(CallError::usage)?;
            crate::egress::check(cx, &url).await?;
            if let Some(h) = url::Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            {
                hosts.push(h);
            }
        }
    }
    super::http::spend_async(cx, 1).await?;
    let run = start_with_widevine(cx, &login.profile, None, None, None).await?;
    let ctx = BrowserCtx::open(&run).await?;
    // With egress enforced every request the login makes (form posts, redirects, scripts,
    // workers) is checked, not only the goto URLs.
    let targets = Arc::new(std::sync::Mutex::new(super::crawl_browser::Targets::new(
        &ctx.target,
        &ctx.context,
    )));
    let guard = if crate::egress::EgressGate::for_session(cx).is_some() {
        let g = spawn_egress_guard(cx, &run, &ctx.sid, &targets);
        let res = match super::crawl_browser::intercept(&run, &ctx.sid).await {
            Ok(()) => super::crawl_browser::intercept_browser(&run, &targets).await,
            Err(e) => Err(e),
        };
        if let Err(e) = res {
            g.abort();
            super::crawl_browser::release_browser(&run, &targets).await;
            ctx.close(&run).await;
            return Err(browser_err(e));
        }
        Some(g)
    } else {
        None
    };
    let out = tokio::time::timeout_at(deadline, drive(cx, &run, &ctx, login, &hosts))
        .await
        .unwrap_or_else(|_| Err(CallError::runtime("browser login: deadline passed")));
    if let Some(g) = guard {
        g.abort();
        super::crawl_browser::release_browser(&run, &targets).await;
    }
    ctx.close(&run).await;
    out
}

/// Decides the login page's paused requests by the session's egress scope, for the page and
/// the workers and frames attached to it.
fn spawn_egress_guard(
    cx: &Cx,
    run: &Arc<Running>,
    sid: &str,
    targets: &Arc<std::sync::Mutex<super::crawl_browser::Targets>>,
) -> JoinHandle<()> {
    let mut events = run.cdp.subscribe();
    let (cx, run, top) = (cx.clone(), Arc::clone(run), sid.to_owned());
    let targets = Arc::clone(targets);
    let mut sessions: std::collections::HashSet<String> =
        std::collections::HashSet::from([top.clone()]);
    tokio::spawn(async move {
        loop {
            let e = match events.recv().await {
                Ok(e) => e,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // Paused requests may have been missed: leaving the page cancels them.
                    let _ = run
                        .call(Some(&top), "Page.navigate", json!({"url": "about:blank"}))
                        .await;
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            };
            if super::crawl_browser::track_target(&run, &e, &mut sessions, &targets, true) {
                continue;
            }
            let Some(from) = e.session_id.clone().filter(|s| sessions.contains(s)) else {
                continue;
            };
            if e.method == "Fetch.requestPaused" {
                let (cx, run) = (cx.clone(), Arc::clone(&run));
                let id = e.params["requestId"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let url = e.params["request"]["url"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                tokio::spawn(async move {
                    let web = url.starts_with("http://") || url.starts_with("https://");
                    // Under enforcement (this guard's only use) a non-web scheme is refused.
                    let (method, params) = if !web || crate::egress::check(&cx, &url).await.is_err()
                    {
                        (
                            "Fetch.failRequest",
                            json!({"requestId": id, "errorReason": "BlockedByClient"}),
                        )
                    } else {
                        ("Fetch.continueRequest", json!({"requestId": id}))
                    };
                    let _ = run.call(Some(&from), method, params).await;
                });
            }
        }
    })
}

async fn drive(
    cx: &Cx,
    run: &Running,
    ctx: &BrowserCtx,
    login: &BrowserLogin,
    hosts: &[String],
) -> Result<BrowserHarvest, CallError> {
    for (i, s) in login.steps.iter().enumerate() {
        step(cx, run, ctx, s)
            .await
            .map_err(|e| CallError::runtime(format!("browser login step {}: {e}", i + 1)))?;
    }
    if !login.success_url.is_empty() {
        wait_url(run, ctx, &login.success_url, STEP_WAIT)
            .await
            .map_err(|_| {
                CallError::runtime(format!(
                    "browser login: success_url {:?} not reached",
                    login.success_url
                ))
            })?;
    }
    if !login.success_selector.is_empty() {
        wait_selector(run, ctx, &login.success_selector, STEP_WAIT)
            .await
            .map_err(|_| {
                CallError::runtime(format!(
                    "browser login: success_selector {:?} not reached",
                    login.success_selector
                ))
            })?;
    }
    let raw = run
        .call(
            None,
            "Storage.getCookies",
            json!({"browserContextId": ctx.context}),
        )
        .await
        .map_err(browser_err)?;
    let mut harvest_hosts = hosts.to_vec();
    if login.cookie_domains.is_empty() {
        let final_href = ctx.href(run).await;
        if let Some(h) = url::Url::parse(&final_href)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            && !harvest_hosts.iter().any(|x| x == &h)
        {
            harvest_hosts.push(h);
        }
    }
    let cookies = harvest_cookies(&raw["cookies"], &login.cookie_domains, &harvest_hosts);
    let mut headers = Vec::new();
    if !login.storage.is_empty() {
        let origin = ctx
            .eval(run, "location.origin")
            .await?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        for s in &login.storage {
            if s.origin.trim_end_matches('/') != origin {
                return Err(CallError::runtime(format!(
                    "browser login: storage of {} cannot be read on {origin}",
                    s.origin
                )));
            }
            let area = if s.area == "session" {
                "sessionStorage"
            } else {
                "localStorage"
            };
            let v = ctx
                .eval(run, &format!("{area}.getItem({})", js(&s.key)))
                .await?;
            let raw = v.as_str().ok_or_else(|| {
                CallError::runtime(format!("browser login: {area} has no {:?}", s.key))
            })?;
            let value = if s.pointer.is_empty() {
                raw.to_owned()
            } else {
                let doc: Value = serde_json::from_str(raw).map_err(|e| {
                    CallError::runtime(format!(
                        "browser login: {area} {:?} is not JSON: {e}",
                        s.key
                    ))
                })?;
                match doc.pointer(&s.pointer) {
                    Some(Value::String(t)) => t.clone(),
                    Some(other) => other.to_string(),
                    None => {
                        return Err(CallError::runtime(format!(
                            "browser login: {} not in {area} {:?}",
                            s.pointer, s.key
                        )));
                    }
                }
            };
            headers.push((s.header.clone(), s.template.replace("{}", &value)));
        }
    }
    Ok(BrowserHarvest { cookies, headers })
}

/// The runner the proxy calls when a persona's macro is a browser login.
pub(crate) fn macro_browser(cx: &Cx) -> MacroBrowser {
    macro_browser_with_err(cx, None)
}

/// Like [`macro_browser`], capturing the first typed [`CallError`] (such as `exit::BUDGET`)
/// in `err` so callers like `persona.refresh` preserve its exit code.
pub(crate) fn macro_browser_with_err(
    cx: &Cx,
    err: Option<super::persona::GateErr>,
) -> MacroBrowser {
    let cx = cx.clone();
    Arc::new(move |login, deadline| {
        let cx = cx.clone();
        let err = err.clone();
        Box::pin(async move {
            run_login(&cx, &login, deadline).await.map_err(|e| {
                let msg = e.message.clone();
                if let Some(slot) = &err {
                    let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.is_none() {
                        *guard = Some(e);
                    }
                }
                msg
            })
        })
    })
}

// ---- recording ----

/// Captures clicks, form changes and Enter presses with stable selectors and reports them
/// through the `__kageRec` binding. Runs in the isolated world [`RECORDER_WORLD`]: page scripts
/// share the DOM but can neither see the binding nor forge steps.
/// The isolated world the recorder and its binding live in.
const RECORDER_WORLD: &str = "kage-recorder";

const RECORDER_JS: &str = r#"(() => {
  if (window.__kageRecOn) return; window.__kageRecOn = true;
  const send = (o) => { try { window.__kageRec(JSON.stringify(o)); } catch (e) {} };
  const unique = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const q = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  const volatile = /\d{3,}|[0-9a-f]{8,}/i;
  const path = (el) => {
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && parts.length < 6) {
      if (cur !== el && cur.id && !volatile.test(cur.id) && unique('#' + CSS.escape(cur.id))) {
        parts.unshift('#' + CSS.escape(cur.id));
        break;
      }
      if (cur === document.body) { parts.unshift('body'); break; }
      const tag = cur.tagName.toLowerCase();
      let n = 1, sib = cur;
      while ((sib = sib.previousElementSibling)) if (sib.tagName === cur.tagName) n++;
      parts.unshift(tag + ':nth-of-type(' + n + ')');
      cur = cur.parentElement;
    }
    return parts.join(' > ');
  };
  const sel = (el) => {
    const tag = el.tagName.toLowerCase();
    if (el.id && !volatile.test(el.id) && unique('#' + CSS.escape(el.id))) return '#' + CSS.escape(el.id);
    const name = el.getAttribute('name');
    if (name && unique(tag + '[name=' + q(name) + ']')) return tag + '[name=' + q(name) + ']';
    for (const a of ['data-testid', 'data-test', 'data-qa', 'aria-label']) {
      const v = el.getAttribute(a);
      if (v && unique('[' + a + '=' + q(v) + ']')) return '[' + a + '=' + q(v) + ']';
    }
    const type = el.getAttribute('type'), ph = el.getAttribute('placeholder');
    if (tag === 'input' && type && ph) {
      const s = 'input[type=' + q(type) + '][placeholder=' + q(ph) + ']';
      if (unique(s)) return s;
    }
    return path(el);
  };
  const field = (el) => el && (el.tagName === 'INPUT' || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA');
  const fill = (el) => {
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (type === 'checkbox' || type === 'radio') {
      send({action: 'check', selector: sel(el), checked: el.checked});
      return;
    }
    if (el.__kageLast === el.value) return;
    el.__kageLast = el.value;
    const auto = (el.getAttribute('autocomplete') || '').toLowerCase();
    const secret = el.__kagePw || type === 'password' || ['current-password', 'new-password', 'one-time-code'].includes(auto);
    send({action: el.tagName === 'SELECT' ? 'select' : 'fill', selector: sel(el), value: el.value, input_type: secret ? 'password' : type});
  };
  // Only the operator's own input is recorded: the page's synthetic events (isTrusted false)
  // could plant steps.
  document.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    const t = e.target && e.target.closest && e.target.closest('button,a,[role=button],input[type=submit],input[type=button],[onclick],label,summary');
    if (!t) return;
    if (t.tagName === 'LABEL' && t.control && ['checkbox', 'radio'].includes((t.control.type || '').toLowerCase())) return;
    send({action: 'click', selector: sel(t)});
  }, true);
  // A field that ever was a password stays secret ("show password" toggles its type).
  document.addEventListener('focusin', (e) => { if (e.isTrusted && field(e.target) && (e.target.getAttribute('type') || '').toLowerCase() === 'password') e.target.__kagePw = true; }, true);
  document.addEventListener('change', (e) => { if (e.isTrusted && field(e.target)) fill(e.target); }, true);
  document.addEventListener('keydown', (e) => {
    if (!e.isTrusted || e.key !== 'Enter') return;
    if (field(e.target) && e.target.tagName !== 'SELECT') fill(e.target);
    send({action: 'press', key: 'Enter'});
  }, true);
})()"#;

/// Matches `BrowserLogin::validate`'s maximum recorded step count.
const MAX_RECORDED_STEPS: usize = 200;

/// A recording in progress.
pub(crate) struct Recording {
    ctx: BrowserCtx,
    steps: Arc<Mutex<Vec<BrowserStep>>>,
    last_url: Arc<Mutex<String>>,
    account: String,
    task: JoinHandle<()>,
    guard: Option<JoinHandle<()>>,
    targets: Option<Arc<Mutex<super::crawl_browser::Targets>>>,
}

/// The CDP session of `profile`'s recording.
pub(crate) fn recording_session(d: &Daemon, profile: &str) -> Option<String> {
    lock(&d.recordings).get(profile).map(|r| r.ctx.sid.clone())
}

/// A recorded fill value as a placeholder: the account's password, username, email or current
/// TOTP; another password field's value goes into the vault.
fn recorded_value(
    cx: &Cx,
    profile: &str,
    account: &str,
    n_secret: &mut u32,
    value: &str,
    input_type: &str,
) -> Result<String, CallError> {
    if !account.is_empty() {
        let resolve = |field: &str| {
            cx.d.vault
                .resolve("acct", &format!("{account}.{field}"))
                .and_then(Result::ok)
                .map(|r| r.value)
        };
        for field in ["password", "username", "email"] {
            if resolve(field).is_some_and(|v| !v.is_empty() && v == value) {
                return Ok(format!("{{{{acct:{account}.{field}}}}}"));
            }
        }
        if (6..=8).contains(&value.len())
            && value.bytes().all(|b| b.is_ascii_digit())
            && resolve("totp").is_some_and(|v| v == value)
        {
            return Ok(format!("{{{{acct:{account}.totp}}}}"));
        }
    }
    // A value with placeholder syntax may be the page's (it can set a field's value): kept in
    // the vault, so replay types it as written instead of filling its placeholders in.
    if input_type != "password" && !value.contains("{{") {
        return Ok(value.to_owned());
    }
    *n_secret += 1;
    let label = format!("rec-{profile}-{n_secret}");
    cx.d.vault
        .secret_set(
            (!account.is_empty()).then_some(account),
            "password",
            &label,
            value.as_bytes(),
            &json!({"source": "browser.record"}),
        )
        .map_err(super::vault::vault_err)?;
    Ok(if account.is_empty() {
        format!("{{{{secret:{label}}}}}")
    } else {
        format!("{{{{secret:{account}/{label}}}}}")
    })
}

/// Turns a `__kageRec` payload into a step (fill values as placeholders).
fn recorded_step(
    cx: &Cx,
    profile: &str,
    account: &str,
    n_secret: &mut u32,
    p: &Value,
) -> Result<Option<BrowserStep>, CallError> {
    let s = |k: &str| p[k].as_str().unwrap_or_default().to_owned();
    Ok(match p["action"].as_str() {
        Some("click") => Some(BrowserStep::Click {
            selector: s("selector"),
        }),
        Some("fill") => Some(BrowserStep::Fill {
            selector: s("selector"),
            value: recorded_value(
                cx,
                profile,
                account,
                n_secret,
                &s("value"),
                &s("input_type"),
            )?,
        }),
        Some("select") => Some(BrowserStep::Select {
            selector: s("selector"),
            value: recorded_value(cx, profile, account, n_secret, &s("value"), "select")?,
        }),
        Some("check") => Some(BrowserStep::Check {
            selector: s("selector"),
            checked: p["checked"].as_bool().unwrap_or(true),
        }),
        Some("press") => Some(BrowserStep::Press { key: s("key") }),
        _ => None,
    })
}

/// Follows the recording's page: actions from the binding, and a `wait_url` for each
/// navigation an action caused.
#[allow(clippy::too_many_arguments)]
fn spawn_recorder(
    cx: &Cx,
    run: &Arc<Running>,
    profile: &str,
    sid: &str,
    initial_main_frame: String,
    account: &str,
    steps: &Arc<Mutex<Vec<BrowserStep>>>,
    last_url: &Arc<Mutex<String>>,
) -> JoinHandle<()> {
    let mut events = run.cdp.subscribe();
    let (cx, profile, sid, account) = (
        cx.clone(),
        profile.to_owned(),
        sid.to_owned(),
        account.to_owned(),
    );
    let (steps, last_url) = (Arc::clone(steps), Arc::clone(last_url));
    tokio::spawn(async move {
        let mut acted = false;
        // Initialized via Page.getFrameTree so even if CDP broadcast lags during the initial
        // navigation, Page.navigatedWithinDocument events on the top frame still match.
        let mut main_frame = initial_main_frame;
        let mut n_secret = 0u32;
        let mut warned_cap = false;
        loop {
            let e = match events.recv().await {
                Ok(e) => e,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            };
            if e.session_id.as_deref() != Some(sid.as_str()) {
                continue;
            }
            match e.method.as_str() {
                "Runtime.bindingCalled" if e.params["name"] == "__kageRec" => {
                    if lock(&steps).len() >= MAX_RECORDED_STEPS {
                        if !warned_cap {
                            warned_cap = true;
                            tracing::warn!(
                                "[kaged] browser recording reached {MAX_RECORDED_STEPS}-step cap; ignoring further actions"
                            );
                        }
                        continue;
                    }
                    let Ok(p) =
                        serde_json::from_str::<Value>(e.params["payload"].as_str().unwrap_or(""))
                    else {
                        continue;
                    };
                    let cx2 = cx.clone();
                    let (prof, acct) = (profile.clone(), account.clone());
                    let mut n = n_secret;
                    let made = tokio::task::spawn_blocking(move || {
                        recorded_step(&cx2, &prof, &acct, &mut n, &p).map(|s| (s, n))
                    })
                    .await;
                    match made {
                        Ok(Ok((Some(step), n))) => {
                            n_secret = n;
                            acted = true;
                            let mut st = lock(&steps);
                            if st.len() < MAX_RECORDED_STEPS {
                                st.push(step);
                            }
                        }
                        Ok(Ok((None, _))) => {}
                        Ok(Err(err)) => {
                            tracing::warn!(err = %err.message, "[kaged] browser recording step");
                        }
                        Err(_) => return,
                    }
                }
                "Page.frameNavigated" if e.params["frame"]["parentId"].is_null() => {
                    e.params["frame"]["id"]
                        .as_str()
                        .unwrap_or_default()
                        .clone_into(&mut main_frame);
                    let url = e.params["frame"]["url"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    record_navigation(url, &mut acted, &steps, &last_url);
                }
                // A single-page app's route change (history API, fragment) on the top frame.
                "Page.navigatedWithinDocument"
                    if !main_frame.is_empty()
                        && e.params["frameId"].as_str() == Some(main_frame.as_str()) =>
                {
                    let url = e.params["url"].as_str().unwrap_or_default().to_owned();
                    record_navigation(url, &mut acted, &steps, &last_url);
                }
                _ => {}
            }
        }
    })
}

/// A top-level navigation while recording: a `WaitUrl` step for it when an action led there.
fn record_navigation(
    url: String,
    acted: &mut bool,
    steps: &Mutex<Vec<BrowserStep>>,
    last_url: &Mutex<String>,
) {
    if std::mem::take(acted) {
        let part = recorded_url_part(&url);
        let mut st = lock(steps);
        if st.len() < MAX_RECORDED_STEPS {
            st.push(BrowserStep::WaitUrl {
                contains: part,
                timeout_ms: STEP_WAIT.as_millis().try_into().unwrap_or(15_000),
            });
        }
    }
    *lock(last_url) = url;
}

/// Drops a profile's recording when its browser exits unexpectedly so `record_start` never
/// deadlocks on a stale map entry.
pub(super) fn clear_recording(d: &Daemon, profile: &str) {
    if let Some(rec) = lock(&d.recordings).remove(profile) {
        rec.task.abort();
        if let Some(g) = rec.guard {
            g.abort();
        }
    }
}

/// Ends `profile`'s recording using `d` when its CDP session matches `expected_sid` (or
/// unconditionally when `expected_sid` is `None`): aborts tasks, releases any egress guard,
/// closes ctx.
pub(super) async fn end_recording_matching(
    d: &Daemon,
    profile: &str,
    expected_sid: Option<&str>,
) -> Option<Recording> {
    let rec = {
        let mut m = lock(&d.recordings);
        if let Some(sid) = expected_sid
            && m.get(profile).is_none_or(|r| r.ctx.sid != sid)
        {
            return None;
        }
        m.remove(profile)?
    };
    rec.task.abort();
    if let Some(g) = &rec.guard {
        g.abort();
    }
    if let Some(run) = super::browser::running(d, profile) {
        if let Some(targets) = &rec.targets {
            super::crawl_browser::release_browser(&run, targets).await;
        }
        rec.ctx.close(&run).await;
    }
    Some(rec)
}

/// Ends `profile`'s recording using `d`: aborts tasks, releases any egress guard, closes ctx.
pub(super) async fn end_recording_daemon(d: &Daemon, profile: &str) -> Option<Recording> {
    end_recording_matching(d, profile, None).await
}

/// Ends `profile`'s recording: the task, then the context.
async fn end_recording(cx: &Cx, profile: &str) -> Option<Recording> {
    end_recording_daemon(&cx.d, profile).await
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("browser.record_start", Effect::Sends)
            .doc("Records a login in a fresh context of the profile: opens `url` (headed by default) and records clicks, form fills, selects, checkboxes and Enter presses with stable selectors, plus a wait for each navigation. With `account`, typed values equal to its password, username, email or current TOTP become {{acct:…}} placeholders; other password fields go into the vault. browser.record_stop turns it into a persona's browser login.")
            .arg("name", "string", "profile name")
            .arg("url", "string", "the login page")
            .returns("map")
            .opts(&[
                ("account", "string", "vault account whose values become placeholders"),
                ("headed", "bool", "show the window (default true)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.record_start", &v);
            let name = a.req_str("name")?;
            let url = a.req_str("url")?;
            let headed = a.get("headed").is_none() || a.bool("headed")?;
            let account = a.str("account").unwrap_or_default();
            // Validate profile, recording state, headed conflict, account, and egress BEFORE
            // spending budget or starting Chrome.
            profile_of(&cx.d, &name)?;
            if lock(&cx.d.recordings).contains_key(&name) {
                return Err(CallError::usage(format!("profile {name} is already recording"))
                    .with_hint(format!("kage browser record_stop {name}")));
            }
            check_headed_conflict(&cx.d, &name, Some(headed))?;
            if !account.is_empty() {
                let (vault, acct) = (Arc::clone(&cx.d.vault), account.clone());
                tokio::task::spawn_blocking(move || vault.account_get(&acct))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?
                    .map_err(super::vault::vault_err)?;
            }
            crate::egress::check(&cx, &url).await?;
            super::http::spend_async(&cx, 1).await?;
            let run = start_with_widevine(&cx, &name, Some(headed), None, None).await?;
            let ctx = BrowserCtx::open(&run).await?;
            let (guard, targets) = if crate::egress::EgressGate::for_session(&cx).is_some() {
                let targets = Arc::new(Mutex::new(super::crawl_browser::Targets::new(
                    &ctx.target,
                    &ctx.context,
                )));
                let g = spawn_egress_guard(&cx, &run, &ctx.sid, &targets);
                let ok = match super::crawl_browser::intercept(&run, &ctx.sid).await {
                    Ok(()) => super::crawl_browser::intercept_browser(&run, &targets).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = ok {
                    g.abort();
                    super::crawl_browser::release_browser(&run, &targets).await;
                    ctx.close(&run).await;
                    return Err(browser_err(e));
                }
                (Some(g), Some(targets))
            } else {
                (None, None)
            };
            let setup = async {
                run.call(Some(&ctx.sid), "Runtime.addBinding", json!({"name": "__kageRec", "executionContextName": RECORDER_WORLD})).await?;
                run.call(Some(&ctx.sid), "Page.addScriptToEvaluateOnNewDocument", json!({"source": RECORDER_JS, "worldName": RECORDER_WORLD})).await
            };
            if let Err(e) = setup.await {
                if let Some(g) = guard {
                    g.abort();
                }
                if let Some(t) = &targets {
                    super::crawl_browser::release_browser(&run, t).await;
                }
                ctx.close(&run).await;
                return Err(browser_err(e));
            }
            let initial_main_frame = run
                .call(Some(&ctx.sid), "Page.getFrameTree", json!({}))
                .await
                .ok()
                .and_then(|v| v["frameTree"]["frame"]["id"].as_str().map(str::to_owned))
                .unwrap_or_else(|| ctx.target.clone());
            let steps = Arc::new(Mutex::new(vec![BrowserStep::Goto { url: url.clone() }]));
            let last_url = Arc::new(Mutex::new(url.clone()));
            // Vault labels of this recording's secrets: unique, so another recording of the
            // profile never overwrites what an earlier macro refers to.
            let labels = format!("{name}-{}", crate::util::now_millis());
            let task = spawn_recorder(
                &cx,
                &run,
                &labels,
                &ctx.sid,
                initial_main_frame,
                &account,
                &steps,
                &last_url,
            );
            let sid = ctx.sid.clone();
            let raced = lock(&cx.d.recordings).insert(
                name.clone(),
                Recording { ctx, steps, last_url, account, task, guard, targets },
            );
            // A concurrent record_start of the same profile lost: end its recording.
            if let Some(old) = raced {
                old.task.abort();
                if let Some(g) = old.guard {
                    g.abort();
                }
                if let Some(t) = &old.targets {
                    super::crawl_browser::release_browser(&run, t).await;
                }
                old.ctx.close(&run).await;
            }
            if let Err(e) = run.goto_session(&sid, &url, Duration::from_secs(30)).await {
                end_recording_matching(&cx.d, &name, Some(&sid)).await;
                return Err(browser_err(e));
            }
            cx.d.events.emit(
                "browser-record",
                &cx.s.id,
                &format!("profile {name} recording at {url}"),
                json!({"profile": name, "recording": true}),
            );
            Ok(json!({"profile": name, "recording": true}))
        },
    );
    r.register(
        FnDesc::new("browser.record_show", Effect::Reads)
            .doc("The steps a recording holds so far (placeholders, never typed secrets).")
            .arg("name", "string", "profile name")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("browser.record_show", &v);
            let name = a.req_str("name")?;
            let m = lock(&cx.d.recordings);
            let rec = m
                .get(&name)
                .ok_or_else(|| CallError::not_found(format!("profile {name} is not recording")))?;
            Ok(json!({"profile": name, "url": *lock(&rec.last_url), "steps": *lock(&rec.steps)}))
        },
    );
    r.register(
        FnDesc::new("browser.record_stop", Effect::Mutates)
            .doc("Ends a recording and returns it as a browser login {profile, steps, success_url, …}; with `persona` it becomes that persona's refresh macro (indicators and refresh statuses kept) and the recording's account is linked to it.")
            .arg("name", "string", "profile name")
            .returns("map")
            .opts(&[
                ("persona", "string", "persona whose refresh macro this becomes"),
                ("success_url", "string", "the logged-in URL contains this (default: the final URL's path)"),
                ("success_selector", "string", "a selector of the logged-in page"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.record_stop", &v);
            let name = a.req_str("name")?;
            // Validate before tearing down the recording so a bad `success_url` or argument
            // never destroys a live recording.
            let (last, steps, account, rec_sid) = {
                let m = lock(&cx.d.recordings);
                let rec = m.get(&name).ok_or_else(|| {
                    CallError::not_found(format!("profile {name} is not recording"))
                })?;
                (
                    lock(&rec.last_url).clone(),
                    lock(&rec.steps).clone(),
                    rec.account.clone(),
                    rec.ctx.sid.clone(),
                )
            };
            let success_url = match a.str("success_url") {
                Some(s) => s,
                None => {
                    let live = if let Some(run) = super::browser::running(&cx.d, &name) {
                        run.eval_session(&rec_sid, "location.href")
                            .await
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .filter(|u| !u.is_empty() && u != "about:blank")
                    } else {
                        None
                    };
                    recorded_url_part(&live.unwrap_or(last))
                }
            };
            let login = BrowserLogin {
                profile: name.clone(),
                steps,
                success_url,
                success_selector: a.str("success_selector").unwrap_or_default(),
                ..BrowserLogin::default()
            };
            login.validate().map_err(CallError::usage)?;
            let persona = a.str("persona");
            if let Some(key) = &persona {
                super::persona::set_browser_login(&cx.d, key, login.clone())?;
                if !account.is_empty() {
                    let vault = Arc::clone(&cx.d.vault);
                    let (acct, k2) = (account.clone(), key.clone());
                    tokio::task::spawn_blocking(move || {
                        vault.account_set(&acct, &kage_vault::AccountPatch { persona: Some(k2), ..kage_vault::AccountPatch::default() })
                    })
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?
                    .map_err(super::vault::vault_err)?;
                }
            }
            let _ = end_recording(&cx, &name).await;
            cx.d.events.emit(
                "browser-record",
                &cx.s.id,
                &format!("profile {name} recorded {} steps", login.steps.len()),
                json!({"profile": name, "recording": false, "steps": login.steps.len()}),
            );
            Ok(json!({"profile": name, "persona": persona, "login": login}))
        },
    );
}

/// Recordings of a daemon (none at start).
pub(crate) fn recordings() -> Mutex<HashMap<String, Recording>> {
    Mutex::new(HashMap::new())
}

#[cfg(test)]
mod tests {
    use super::super::persona::tests::TestEnv;
    use super::*;

    #[test]
    fn record_navigation_waits_only_after_an_action() {
        let (steps, last) = (Mutex::new(Vec::new()), Mutex::new(String::new()));
        let mut acted = false;
        record_navigation("https://t/a".into(), &mut acted, &steps, &last);
        assert!(lock(&steps).is_empty());
        assert_eq!(*lock(&last), "https://t/a");
        acted = true;
        record_navigation("https://t/dashboard?x=1".into(), &mut acted, &steps, &last);
        assert!(!acted, "the action is spent");
        let st = lock(&steps);
        assert_eq!(st.len(), 1);
        assert!(
            matches!(&st[0], BrowserStep::WaitUrl { contains, .. } if contains == "/dashboard"),
            "{:?}",
            st[0]
        );
        assert_eq!(*lock(&last), "https://t/dashboard?x=1");
    }

    #[test]
    fn recorded_url_part_and_url_matches_handle_spa_hashes_and_root_landings() {
        assert_eq!(recorded_url_part("https://t/#/dashboard"), "/#/dashboard");
        assert_eq!(
            recorded_url_part("https://t/app#/dashboard"),
            "/app#/dashboard"
        );
        assert_eq!(recorded_url_part("https://t/app?nonce=1#/dash"), "#/dash");
        assert_eq!(recorded_url_part("https://t/?view=home"), "/?view=home");
        assert_eq!(
            recorded_url_part("https://t/?view=home#top"),
            "/?view=home#top"
        );
        assert_eq!(recorded_url_part("https://t/"), "/");
        assert_eq!(recorded_url_part("https://t/dashboard?x=1"), "/dashboard");

        // Bare "/" only matches exact root path with empty query and fragment.
        assert!(url_matches("https://t/", "/"));
        assert!(url_matches("https://t", "/"));
        assert!(!url_matches("https://t/login", "/"));
        assert!(!url_matches("https://t/#/login", "/"));
        assert!(!url_matches("https://t/?step=login", "/"));
        assert!(url_matches("https://t/#/dashboard", "/#/dashboard"));
        assert!(!url_matches("https://t/#/login", "/#/dashboard"));
    }

    #[test]
    fn harvest_cookies_includes_post_login_host_when_cookie_domains_empty() {
        let raw = json!([
            {"name": "sso", "value": "1", "domain": "auth.example.com", "path": "/", "secure": true, "expires": -1},
            {"name": "app", "value": "2", "domain": "app.example.com", "path": "/", "secure": true, "expires": 1_800_000_000.5},
            {"name": "evil", "value": "3", "domain": "evil.example.net", "path": "/", "secure": false, "expires": -1},
        ]);
        let hosts = vec!["auth.example.com".to_owned(), "app.example.com".to_owned()];
        let harvested = harvest_cookies(&raw, &[], &hosts);
        let names: Vec<&str> = harvested.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["sso", "app"]);
        assert_eq!(harvested[1].expires, Some(1_800_000_000));
    }

    #[tokio::test]
    async fn record_start_validates_before_spending_budget_and_end_matching_protects_winner() {
        let env = TestEnv::new("browser-record-tests");
        // Unknown profile fails before spending budget.
        let err = env
            .call(
                "browser.record_start",
                json!({"name": "missing", "url": "https://example.com/login"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "not_found");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // Existing profile + unknown account fails before spending budget.
        env.d
            .state
            .conn()
            .execute(
                "INSERT INTO profiles(name,shardx_id,account,tag,headless,template,created) VALUES('p1','sx1','','profile-p1',1,'',1)",
                [],
            )
            .unwrap();
        let err = env
            .call(
                "browser.record_start",
                json!({"name": "p1", "url": "https://example.com/login", "account": "nobody"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "not_found");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // Insert a mock active recording for sid-winner and verify:
        // 1) record_start rejects already-recording without spending budget.
        // 2) end_recording_matching with mismatched sid-loser does NOT remove sid-winner.
        // 3) end_recording_matching with sid-winner DOES remove it.
        let task = tokio::spawn(async {});
        lock(&env.d.recordings).insert(
            "p1".to_owned(),
            Recording {
                ctx: BrowserCtx {
                    context: "ctx1".to_owned(),
                    target: "tgt1".to_owned(),
                    sid: "sid-winner".to_owned(),
                },
                steps: Arc::new(Mutex::new(Vec::new())),
                last_url: Arc::new(Mutex::new("https://example.com/login".to_owned())),
                account: String::new(),
                task,
                guard: None,
                targets: None,
            },
        );
        let err = env
            .call(
                "browser.record_start",
                json!({"name": "p1", "url": "https://example.com/login"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "usage");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        assert!(
            end_recording_matching(&env.d, "p1", Some("sid-loser"))
                .await
                .is_none()
        );
        assert_eq!(
            recording_session(&env.d, "p1").as_deref(),
            Some("sid-winner")
        );
        assert!(
            end_recording_matching(&env.d, "p1", Some("sid-winner"))
                .await
                .is_some()
        );
        assert!(recording_session(&env.d, "p1").is_none());
    }
}
