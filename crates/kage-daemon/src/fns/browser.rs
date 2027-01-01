//! `browser.*`: ShardX browser profiles routed through the capture proxy with their own source
//! tag (`profile-<name>`), Kage's CA trusted by SPKI, and a WebAuthn virtual authenticator
//! synced with the vault passkeys of the profile's account.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use kage_browser::webauthn::{self, VaultSync, VirtualCredential};
use kage_browser::{Engine, Running, StartOptions};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_vault::passkey::{Alg, NewPasskey};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::daemon::{Cx, Daemon};
use crate::state::db_err;
use crate::util::now;

pub(crate) fn browser_err(e: kage_browser::Error) -> CallError {
    let hint = match &e {
        kage_browser::Error::Engine(m) if m.contains("install") || m.contains("download") => {
            "kage browser engine install"
        }
        kage_browser::Error::Transport(_) => "the browser exited: kage browser start NAME",
        _ => "",
    };
    CallError::runtime(e.to_string()).with_hint(hint)
}

/// The project's engine for `cx`: a read-only or scope-enforced session never makes it
/// download or update itself (the engine on disk is used, or the call fails).
async fn engine_for(cx: &Cx) -> Result<&Engine, CallError> {
    let e = engine(&cx.d).await?;
    if cx.s.ro || crate::egress::enforced(&cx.d, &cx.s) {
        e.use_installed().map_err(|err| {
            browser_err(err).with_hint(
                "install it first from a session without scope.enforce: kage browser engine install",
            )
        })?;
    }
    Ok(e)
}

/// The project's engine (created on first use).
async fn engine(d: &Daemon) -> Result<&Engine, CallError> {
    d.browser
        .get_or_try_init(|| async {
            Engine::new(
                d.paths.data.join("_browser").join("profiles"),
                &d.config.get().browser.engine,
            )
            .map_err(browser_err)
        })
        .await
}

#[derive(Debug, Clone)]
pub(super) struct Profile {
    name: String,
    shardx_id: String,
    account: String,
    tag: String,
    headless: bool,
    template: String,
    created: i64,
}

pub(super) fn profile_of(d: &Daemon, name: &str) -> Result<Profile, CallError> {
    d.state
        .conn()
        .query_row("SELECT name,shardx_id,account,tag,headless,template,created FROM profiles WHERE name=?", params![name], |r| {
            Ok(Profile {
                name: r.get(0)?,
                shardx_id: r.get(1)?,
                account: r.get(2)?,
                tag: r.get(3)?,
                headless: r.get::<_, i64>(4)? != 0,
                template: r.get(5)?,
                created: r.get(6)?,
            })
        })
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| CallError::not_found(format!("no browser profile {name:?}")).with_hint("kage browser ls / kage browser new NAME"))
}

fn valid_name(n: &str) -> Result<(), CallError> {
    if n.is_empty()
        || n.len() > 64
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(
            CallError::usage("profile names use letters, digits, - _ . (≤ 64)")
                .with_hint("e.g. alice or app-test-1"),
        );
    }
    Ok(())
}

pub(crate) fn running(d: &Daemon, name: &str) -> Option<Arc<Running>> {
    d.browsers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(name)
        .cloned()
        .filter(|r| r.alive())
}

/// Vault passkeys of an account the virtual authenticator can carry (ES256 only).
fn account_creds(d: &Daemon, account: &str) -> Vec<VirtualCredential> {
    if account.is_empty() {
        return Vec::new();
    }
    d.vault
        .passkey_ls(Some(account), None)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.alg == Alg::Es256.cose())
        .map(|p| VirtualCredential {
            credential_id: p.credential_id,
            rp_id: p.rp_id,
            user_handle: p.user_handle,
            user_name: p.user_name,
            private_key_pkcs8: p.private_key_pkcs8,
            sign_count: p.sign_count.unwrap_or(0),
            resident: p.discoverable,
            be: p.be,
            bs: p.bs,
        })
        .collect()
}

/// The RP IDs an account-bound profile's authenticator may serve: the account's passkey RP IDs
/// and the host of its `target`. `None` for an unbound profile (nothing syncs to the vault).
fn allowed_rps(d: &Daemon, account: &str) -> Option<Vec<String>> {
    if account.is_empty() {
        return None;
    }
    let mut rps: Vec<String> = d
        .vault
        .passkey_ls_meta(Some(account), None)
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.rp_id)
        .collect();
    if let Ok(a) = d.vault.account_get(account) {
        let target = a.target.trim();
        let host = url::Url::parse(target)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| {
                target
                    .split(['/', ':'])
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            });
        rps.push(host);
    }
    rps.retain(|r| !r.is_empty());
    rps.sort();
    rps.dedup();
    Some(rps)
}

/// Whether a page at `url` may get simulated user presence: always for unbound profiles;
/// for account-bound ones only on the account's RPs, so another site cannot have the
/// account's passkeys signed or new ones registered into its vault.
fn presence_for(url: &str, allowed: Option<&[String]>) -> bool {
    let Some(rps) = allowed else {
        return true;
    };
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    webauthn::rp_allowed(&host, rps)
}

/// Writes an authenticator event back to the vault.
fn sync_vault(d: &Daemon, account: &str, profile: &str, allowed: Option<&[String]>, s: VaultSync) {
    match s {
        VaultSync::Added(c) => {
            if account.is_empty()
                || !allowed.is_some_and(|rps| webauthn::rp_allowed(&c.rp_id, rps))
                || matches!(d.vault.passkey_by_credential(&c.credential_id), Ok(Some(_)))
            {
                return;
            }
            let r = d.vault.passkey_new(&NewPasskey {
                account: account.to_owned(),
                rp_id: c.rp_id.clone(),
                alg: Alg::Es256,
                credential_id: c.credential_id,
                user_handle: c.user_handle,
                user_name: c.user_name,
                sign_count: Some(c.sign_count),
                private_key_pkcs8: Some(c.private_key_pkcs8),
                discoverable: c.resident,
                be: c.be,
                bs: c.bs,
                origin: "browser".to_owned(),
                ..NewPasskey::default()
            });
            if let Ok(p) = r {
                d.events.emit(
                    "passkey",
                    "",
                    &format!("kage://acct/{account}/passkey/{} registered in browser profile {profile} rp={}", p.id, p.rp_id),
                    json!({"account": account, "passkey": p.id, "rp": p.rp_id, "profile": profile}),
                );
            }
        }
        VaultSync::Counter {
            credential_id,
            sign_count,
        } => {
            // One conditional UPDATE: a concurrent sign is never rolled back.
            let _ = d
                .vault
                .passkey_counter_raise(&credential_id, sign_count, now());
        }
        VaultSync::Deleted { .. } => {}
    }
}

/// Work the browser bridge's worker does in order.
enum BridgeWork {
    Arm {
        target: String,
        url: String,
        ctx_id: String,
    },
    Presence {
        target: String,
        url: String,
        ctx_id: String,
    },
    Destroyed(String),
    Sync(VaultSync),
    Resync,
}

/// Arms every page target (existing and new) with a virtual authenticator carrying the
/// account's passkeys, and syncs authenticator events back to the vault. In account-bound
/// profiles user presence follows the page's host (the account's RPs only).
fn spawn_bridge(d: &Arc<Daemon>, name: &str, account: &str, run: &Arc<Running>) {
    let (d, name, account, run) = (
        Arc::clone(d),
        name.to_owned(),
        account.to_owned(),
        Arc::clone(run),
    );
    tokio::spawn(async move {
        let mut ev = run.cdp.subscribe();
        // The event loop only queues work; one worker does it in order, so a slow attach or
        // vault write never makes the loop lag (and miss a navigation it must gate).
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<BridgeWork>();
        let worker = {
            let (d, run, name, account) = (
                Arc::clone(&d),
                Arc::clone(&run),
                name.clone(),
                account.clone(),
            );
            tokio::spawn(async move {
                let mut armed: HashSet<String> = HashSet::new();
                let arm = async |target: String,
                                 url: String,
                                 ctx_id: String,
                                 armed: &mut HashSet<String>| {
                    if armed.contains(&target) {
                        return;
                    }
                    let Ok(sid) = run.attach(&target).await else {
                        return;
                    };
                    let (d2, acc) = (Arc::clone(&d), account.clone());
                    let (creds, allowed_now) = tokio::task::spawn_blocking(move || {
                        (account_creds(&d2, &acc), allowed_rps(&d2, &acc))
                    })
                    .await
                    .unwrap_or_default();
                    let presence = presence_for(&url, allowed_now.as_deref());
                    // Armed only once its authenticator is in: a failed install is retried on
                    // the next event or resync.
                    match webauthn::install(&run, &sid, &creds, presence).await {
                        Ok(_) => {
                            armed.insert(target.clone());
                        }
                        Err(e) => tracing::debug!("webauthn on {target}: {e}"),
                    }
                    // Guarded contexts (crawl, browser login) release their own targets after
                    // Fetch.enable; calling runIfWaitingForDebugger here would race ahead of it.
                    if !super::crawl_browser::is_guarded_context(&run, &ctx_id) {
                        let _ = run
                            .call(Some(&sid), "Runtime.runIfWaitingForDebugger", json!({}))
                            .await;
                    }
                };
                let presence = async |target: &str, url: &str, armed: &HashSet<String>| {
                    if !armed.contains(target) {
                        return;
                    }
                    let (d2, acc) = (Arc::clone(&d), account.clone());
                    let allowed_now = tokio::task::spawn_blocking(move || allowed_rps(&d2, &acc))
                        .await
                        .ok()
                        .flatten();
                    if allowed_now.is_none() {
                        return;
                    }
                    if let Ok(sid) = run.attach(target).await {
                        let on = presence_for(url, allowed_now.as_deref());
                        if let Err(err) = webauthn::set_presence(&run, &sid, on).await {
                            tracing::debug!("webauthn presence on {target}: {err}");
                        }
                    }
                };
                while let Some(w) = rx.recv().await {
                    match w {
                        BridgeWork::Arm {
                            target,
                            url,
                            ctx_id,
                        } => arm(target, url, ctx_id, &mut armed).await,
                        BridgeWork::Presence {
                            target,
                            url,
                            ctx_id,
                        } => {
                            if armed.contains(&target) {
                                presence(&target, &url, &armed).await;
                            } else {
                                arm(target, url, ctx_id, &mut armed).await;
                            }
                        }
                        BridgeWork::Destroyed(target) => {
                            armed.remove(&target);
                            run.forget(&target).await;
                        }
                        BridgeWork::Sync(s) => {
                            let (d2, acc, n) = (Arc::clone(&d), account.clone(), name.clone());
                            let _ = tokio::task::spawn_blocking(move || {
                                let al = allowed_rps(&d2, &acc);
                                sync_vault(&d2, &acc, &n, al.as_deref(), s);
                            })
                            .await;
                        }
                        // Events were missed: arm what is new, set presence on the rest.
                        BridgeWork::Resync => {
                            if let Ok(pages) = run.pages().await {
                                for (t, url, ctx_id) in pages {
                                    if armed.contains(&t) {
                                        presence(&t, &url, &armed).await;
                                    } else {
                                        // Its context decides whether a guard releases it.
                                        arm(t, url, ctx_id, &mut armed).await;
                                    }
                                }
                            }
                        }
                    }
                }
            })
        };
        let _ = run
            .call(None, "Target.setDiscoverTargets", json!({"discover": true}))
            .await;
        let _ = tx.send(BridgeWork::Resync);
        loop {
            let e = match ev.recv().await {
                Ok(e) => e,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let _ = tx.send(BridgeWork::Resync);
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            let info = &e.params["targetInfo"];
            let target = info["targetId"].as_str().unwrap_or_default().to_owned();
            let url = info["url"].as_str().unwrap_or_default().to_owned();
            let ctx_id = info["browserContextId"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let work = match e.method.as_str() {
                "Target.targetCreated" if info["type"] == "page" => Some(BridgeWork::Arm {
                    target,
                    url,
                    ctx_id,
                }),
                "Target.targetInfoChanged" if info["type"] == "page" => {
                    Some(BridgeWork::Presence {
                        target,
                        url,
                        ctx_id,
                    })
                }
                "Target.targetDestroyed" => Some(BridgeWork::Destroyed(
                    e.params["targetId"].as_str().unwrap_or_default().to_owned(),
                )),
                _ => webauthn::sync_of(&e.method, &e.params).map(BridgeWork::Sync),
            };
            if let Some(w) = work {
                let _ = tx.send(w);
            }
        }
        drop(tx);
        let _ = worker.await;
        // Forget it only if the map still holds this browser (a restart may have replaced it).
        let ours = {
            let mut m = d.browsers.lock().unwrap_or_else(|e| e.into_inner());
            let same = m.get(&name).is_some_and(|r| Arc::ptr_eq(r, &run));
            if same {
                m.remove(&name);
            }
            same
        };
        if ours {
            super::browser_login::clear_recording(&d, &name);
            super::crawl_browser::forget_browser(&run);
            d.events.emit(
                "browser",
                "",
                &format!("profile {name} exited"),
                json!({"profile": name, "state": "exited"}),
            );
        }
    });
}

/// The profile named by `name`: a plain name or its `kage://profile/NAME` handle.
pub(super) fn profile_arg(a: &Args<'_>) -> Result<String, CallError> {
    let name = a.req_str("name")?;
    Ok(match name.strip_prefix("kage://profile/") {
        Some(n) => n.to_owned(),
        None => name,
    })
}

/// The `headed` / `headless` options of the functions that start a browser.
const WINDOW_OPTS: [(&str, &str, &str); 2] = [
    ("headed", "bool", "show a window"),
    ("headless", "bool", "run without a window"),
];

/// The window asked for by `headed` or `headless` (`Some(true)`: a visible one); `None` leaves
/// the profile's own setting.
fn window_arg(a: &Args<'_>) -> Result<Option<bool>, CallError> {
    let flag = |k| a.get(k).map(|_| a.bool(k)).transpose();
    match (flag("headed")?, flag("headless")?) {
        (Some(_), Some(_)) => Err(CallError::usage("give headed or headless, not both")
            .with_hint("pass headed: true or headless: true")),
        (headed, headless) => Ok(headed.or(headless.map(|h| !h))),
    }
}

/// Stops `name`, its recording first; whether it ran. The caller holds `browser_start`.
async fn stop_locked(d: &Daemon, name: &str) -> Result<bool, CallError> {
    super::browser_login::end_recording_daemon(d, name).await;
    let run = d
        .browsers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(name);
    let Some(run) = run else {
        return Ok(false);
    };
    super::crawl_browser::forget_browser(&run);
    run.stop().await.map_err(browser_err)?;
    Ok(true)
}

/// Rejects requests for a visible (`headed: true`) window when `name` is already running
/// headless so callers (notably `browser.start` and `browser.record_start`) never silently
/// attach to a hidden browser.
pub(super) fn check_headed_conflict(
    d: &Daemon,
    name: &str,
    headed: Option<bool>,
) -> Result<(), CallError> {
    if headed == Some(true)
        && let Some(r) = running(d, name)
        && r.headless
    {
        return Err(CallError::usage(format!(
            "browser profile {name} is already running headless"
        ))
        .with_hint(format!(
            "kage browser start {name} --headed --restart (its session-only cookies are lost)"
        )));
    }
    Ok(())
}

/// Starts a profile (no-op when it runs). `geo_auto` `None` looks the egress IP up unless
/// `scope.enforce` is on; a headed browser opens on Kage's `http://kage/` status page.
/// `widevine: false` defers to `config.browser.widevine`; `true` forces Widevine on.
pub(crate) async fn start(
    cx: &Cx,
    name: &str,
    headed: Option<bool>,
    geo_auto: Option<bool>,
    widevine: bool,
) -> Result<Arc<Running>, CallError> {
    start_with_widevine(cx, name, headed, geo_auto, widevine.then_some(true)).await
}

fn geo_auto_blocked() -> CallError {
    CallError::new(
        "scope_blocked",
        "geo_auto performs an external geo lookup outside scope.enforce",
        kage_rpc::exit::DAEMON,
    )
    .with_hint("start without geo_auto while scope.enforce is on")
}

/// Like [`start`], with an explicit tri-state `widevine` (`None` falls back to
/// `config.browser.widevine`).
pub(crate) async fn start_with_widevine(
    cx: &Cx,
    name: &str,
    headed: Option<bool>,
    geo_auto: Option<bool>,
    widevine: Option<bool>,
) -> Result<Arc<Running>, CallError> {
    if geo_auto == Some(true) && crate::egress::enforced(&cx.d, &cx.s) {
        return Err(geo_auto_blocked());
    }
    check_headed_conflict(&cx.d, name, headed)?;
    if let Some(r) = running(&cx.d, name) {
        return Ok(r);
    }
    // One start at a time: the check, the cap and the insert below see each other.
    let _starting = cx.d.browser_start.lock().await;
    if geo_auto == Some(true) && crate::egress::enforced(&cx.d, &cx.s) {
        return Err(geo_auto_blocked());
    }
    check_headed_conflict(&cx.d, name, headed)?;
    if let Some(r) = running(&cx.d, name) {
        return Ok(r);
    }
    let p = profile_of(&cx.d, name)?;
    let enforced = crate::egress::enforced(&cx.d, &cx.s);
    let geo_auto = geo_auto.unwrap_or(!enforced);
    let widevine = widevine.unwrap_or_else(|| cx.d.config.get().browser.widevine);
    let headless = headed.map_or(p.headless, |h| !h);
    // Each profile is a whole browser (~200-300 MB): a session may cap how many run.
    if let Some(max) =
        cx.s.setting("browser.max_running")
            .and_then(|v| v.parse::<usize>().ok())
    {
        let live =
            cx.d.browsers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .filter(|r| r.alive())
                .count();
        if live >= max {
            return Err(CallError::budget(format!(
                "{live} browser profiles run (browser.max_running={max})"
            ))
            .with_hint("kage browser stop NAME, or kage session set browser.max_running=N"));
        }
    }
    let eng = engine_for(cx).await?;
    let addr = cx.d.traffic.proxy_addr();
    let addr = addr.trim_start_matches("http://");
    let cert = cx.d.traffic.ca_cert_path();
    let ca = tokio::task::spawn_blocking(move || {
        let pem = std::fs::read_to_string(&cert)
            .map_err(|e| CallError::runtime(format!("read the Kage CA {}: {e}", cert.display())))?;
        match crate::ca::load(&cert, &pem).and_then(|ca| crate::ca::trusted_for_browsers(&ca)) {
            Ok(true) => Ok(None),
            Ok(false) => Ok(Some(pem)),
            Err(e) => {
                tracing::warn!(err = %e, "[kaged] CA trust store; falling back to the SPKI flag");
                Ok(Some(pem))
            }
        }
    })
    .await
    .map_err(|e| CallError::runtime(e.to_string()))??;
    let run = eng
        .start(
            &p.shardx_id,
            StartOptions {
                proxy: Some(format!("http://k:{}@{addr}", p.tag)),
                headless,
                ca_pem: ca,
                geo_auto,
                widevine,
                // Under scope.enforce the page runs its TLS check (an external echo) only on
                // request.
                start_url: (!headless).then(|| {
                    if enforced {
                        format!("{}?probe=0", kage_proxy::INTERNAL_PAGE_URL)
                    } else {
                        kage_proxy::INTERNAL_PAGE_URL.to_owned()
                    }
                }),
                extra_args: Vec::new(),
            },
        )
        .await
        .map_err(browser_err)?;
    let run = Arc::new(run);
    cx.d.browsers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(name.to_owned(), Arc::clone(&run));
    spawn_bridge(&cx.d, name, &p.account, &run);
    cx.d.events.emit(
        "browser",
        &cx.s.id,
        &format!(
            "profile {name} started pid={} tag={} trust={}",
            run.pid,
            p.tag,
            trust_mode(&run)
        ),
        json!({"profile": name, "state": "running", "pid": run.pid}),
    );
    Ok(run)
}

/// How `run` trusts the Kage CA: the OS store ([`crate::ca::STORE`]) or `spki` (the flag).
fn trust_mode(run: &Running) -> &'static str {
    if run.ca_by_spki {
        "spki"
    } else {
        crate::ca::STORE
    }
}

/// Redacts the stored values of a `browser.storage` result (`{local: {k: v}, session: {k: v}}`);
/// keys stay.
fn redact_leaves(v: &mut Value) {
    for area in ["local", "session"] {
        if let Some(m) = v.get_mut(area).and_then(Value::as_object_mut) {
            for val in m.values_mut() {
                if let Some(s) = val.as_str() {
                    *val = json!(kage_view::redact_value(s));
                }
            }
        }
    }
}

/// A running profile, for reads (never starts one).
fn need_running(cx: &Cx, a: &Args<'_>) -> Result<(String, Arc<Running>), CallError> {
    let name = profile_arg(a)?;
    let r = running(&cx.d, &name).ok_or_else(|| {
        CallError::not_found(format!("browser profile {name} is not running"))
            .with_hint(format!("kage browser start {name}"))
    })?;
    Ok((name, r))
}

async fn need(cx: &Cx, a: &Args<'_>) -> Result<(String, Arc<Running>), CallError> {
    let name = profile_arg(a)?;
    let r = start_with_widevine(cx, &name, None, None, None).await?;
    Ok((name, r))
}

fn should_show_browser_secrets(cx: &Cx, reveal_arg: bool) -> bool {
    !cx.s.reveal_never() && (reveal_arg || cx.s.reveal_always())
}

fn normalize_cookie_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn cookie_domain_matches(cookie_domain: &str, filter: &str) -> bool {
    let d = normalize_cookie_domain(cookie_domain);
    !d.is_empty() && (d == filter || d.ends_with(&format!(".{filter}")))
}

/// Stops every running profile (daemon shutdown).
pub(crate) async fn stop_all(d: &Daemon) {
    let _start_guard = d.browser_start.lock().await;
    let names: Vec<String> = d
        .recordings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect();
    // All at once, each bounded: the daemon's shutdown waits for this only so long, and one
    // unresponsive browser must not keep the others running.
    futures_util::future::join_all(names.iter().map(|name| {
        tokio::time::timeout(
            STOP_EACH,
            super::browser_login::end_recording_daemon(d, name),
        )
    }))
    .await;
    let all: Vec<Arc<Running>> = d
        .browsers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain()
        .map(|(_, r)| r)
        .collect();
    futures_util::future::join_all(all.iter().map(|r| async move {
        super::crawl_browser::forget_browser(r);
        let _ = tokio::time::timeout(STOP_EACH, r.stop()).await;
    }))
    .await;
}

/// Longest one browser (or recording) may take to stop during shutdown.
const STOP_EACH: std::time::Duration = std::time::Duration::from_secs(4);

/// The HTML of a running profile's page (captcha detection).
pub(crate) async fn page_html(cx: &Cx, name: &str) -> Result<(String, String), CallError> {
    let r = running(&cx.d, name).ok_or_else(|| {
        CallError::not_found(format!("browser profile {name} is not running"))
            .with_hint(format!("kage browser start {name}"))
    })?;
    let html = r.html().await.map_err(browser_err)?;
    let url = r
        .eval("location.href")
        .await
        .map_err(browser_err)?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    Ok((html, url))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("browser.new", Effect::Mutates)
            .doc("Creates a browser profile routed through the capture proxy as tag `profile-<name>`. Uses `template`, else a random template of `platform`, else any; linked to an account, carries its ES256 passkeys. Returns {name, h, tag, account, shardx_id, template, headless}.")
            .arg("name", "string", "profile name (letters, digits, - _ ., <= 64)")
            .returns("map")
            .example(r#"browser.new("alice", #{account: "alice", headed: true})"#)
            .opts(&[
                ("account", "string", "account to link"),
                ("template", "string", "fingerprint template id (kage browser templates)"),
                ("platform", "string", "navigator.platform filter when template is unset (macOS, Windows, Linux, Android)"),
                ("headed", "bool", "show a window by default (change later with browser.set)"),
                ("headless", "bool", "run without a window by default (default)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.new", &v);
            let name = a.req_str("name")?;
            valid_name(&name)?;
            let headed = window_arg(&a)?.unwrap_or(false);
            let template = a.str("template");
            let platform = a.str("platform");
            let account = a.str_or("account", "");
            if profile_of(&cx.d, &name).is_ok() {
                return Err(CallError::new("exists", format!("profile {name} exists"), 2)
                    .with_hint(format!(
                        "kage browser start {name} or kage browser rm {name}"
                    )));
            }
            if !account.is_empty() {
                let vault = Arc::clone(&cx.d.vault);
                let acc = account.clone();
                tokio::task::spawn_blocking(move || vault.account_get(&acc))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?
                    .map_err(super::vault::vault_err)?;
            }
            let eng = engine_for(&cx).await?;
            let created = eng
                .create(template.as_deref(), platform.as_deref())
                .await
                .map_err(browser_err)?;
            let tag = format!("profile-{name}");
            let insert_res = cx.d.state.conn().execute(
                "INSERT INTO profiles(name,shardx_id,account,tag,headless,template,created) VALUES(?,?,?,?,?,?,?)",
                params![name, created.id, account, tag, i64::from(!headed), created.template, now()],
            );
            if let Err(e) = insert_res {
                let _ = eng.delete(&created.id);
                if matches!(
                    e,
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation
                ) {
                    return Err(CallError::new("exists", format!("profile {name} exists"), 2)
                        .with_hint(format!(
                            "kage browser start {name} or kage browser rm {name}"
                        )));
                }
                return Err(db_err(e));
            }
            if !account.is_empty() {
                let vault = Arc::clone(&cx.d.vault);
                let (acc, n) = (account.clone(), name.clone());
                let link_res = tokio::task::spawn_blocking(move || {
                    vault.account_set(
                        &acc,
                        &kage_vault::AccountPatch {
                            browser_profile: Some(n),
                            ..kage_vault::AccountPatch::default()
                        },
                    )
                })
                .await
                .map_err(|e| CallError::runtime(e.to_string()))
                .and_then(|r| r.map_err(super::vault::vault_err));
                if let Err(e) = link_res {
                    let _ = cx
                        .d
                        .state
                        .conn()
                        .execute("DELETE FROM profiles WHERE name=?", params![name]);
                    let _ = eng.delete(&created.id);
                    return Err(e);
                }
            }
            Ok(json!({"name": name, "h": format!("kage://profile/{name}"), "tag": tag, "account": account, "shardx_id": created.id, "template": created.template, "headless": !headed}))
        },
    );
    r.register(
        FnDesc::new("browser.profile", Effect::Reads)
            .doc("Returns a script handle for a browser profile. Methods: p.start(), p.open(url), p.js(code), p.cookies(), p.set_cookies(arr), p.storage(origin), p.screenshot(), p.cdp(method, params), p.stop().")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .returns("Profile")
            .example(r#"let p = browser.profile("alice"); p.open("https://t.com/login"); p.js("document.title")"#),
        |cx: Cx, v| async move {
            let a = Args::new("browser.profile", &v);
            let p = profile_of(&cx.d, &profile_arg(&a)?)?;
            Ok(json!({"name": p.name, "account": p.account, "tag": p.tag}))
        },
    );
    r.register(
        FnDesc::new("browser.set", Effect::Mutates)
            .idempotent()
            .doc("Sets whether a profile starts headed or headless by default. Running browsers keep their current window until restarted (browser.start with restart=true); returns {name, headless}.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .returns("map")
            .example(r#"browser.set("alice", #{headed: true})"#)
            .opts(&WINDOW_OPTS),
        |cx: Cx, v| async move {
            let a = Args::new("browser.set", &v);
            let name = profile_arg(&a)?;
            let headed = window_arg(&a)?.ok_or_else(|| {
                CallError::usage("browser.set: give headed or headless")
                    .with_hint("e.g. kage browser set NAME --headed or --headless")
            })?;
            profile_of(&cx.d, &name)?;
            cx.d.state
                .conn()
                .execute(
                    "UPDATE profiles SET headless=? WHERE name=?",
                    params![i64::from(!headed), name],
                )
                .map_err(db_err)?;
            Ok(json!({"name": name, "headless": !headed}))
        },
    );
    r.register(
        FnDesc::new("browser.ls", Effect::Reads)
            .doc("Lists browser profiles with running state, PID, account and fingerprint. `headless` is the saved setting; `window` (headed or headless) is the running window.")
            .returns("map")
            .example(r#"browser.ls().items"#),
        |cx: Cx, _v| async move {
            let rows: Vec<Profile> = {
                let c = cx.d.state.conn();
                let mut st = c.prepare("SELECT name,shardx_id,account,tag,headless,template,created FROM profiles ORDER BY name").map_err(db_err)?;
                st.query_map([], |r| {
                    Ok(Profile {
                        name: r.get(0)?,
                        shardx_id: r.get(1)?,
                        account: r.get(2)?,
                        tag: r.get(3)?,
                        headless: r.get::<_, i64>(4)? != 0,
                        template: r.get(5)?,
                        created: r.get(6)?,
                    })
                })
                .map_err(db_err)?
                .collect::<rusqlite::Result<_>>()
                .map_err(db_err)?
            };
            let eng = engine(&cx.d).await.ok();
            let items: Vec<Value> = rows
                .iter()
                .map(|p| {
                    let run = running(&cx.d, &p.name);
                    let recording =
                        super::browser_login::recording_session(&cx.d, &p.name).is_some();
                    let fp = eng.and_then(|e| e.fingerprint(&p.shardx_id).ok());
                    let window = run.as_ref().map(|r| if r.headless { "headless" } else { "headed" });
                    json!({"name": p.name, "state": if run.is_some() { "running" } else { "stopped" }, "window": window, "pid": run.map(|r| r.pid), "recording": recording, "account": p.account, "tag": p.tag, "headless": p.headless, "template": p.template, "created": p.created, "fp": fp})
                })
                .collect();
            Ok(json!({"items": items}))
        },
    );
    r.register(
        FnDesc::new("browser.start", Effect::Mutates)
            .idempotent()
            .doc("Starts a browser profile through the capture proxy (QUIC off, WebRTC blocked). Uses the saved window setting unless `headed`/`headless` overrides it for this run; `trust` reports OS store vs SPKI CA trust. Returns {name, state, headless, pid, trust, hint?}.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .returns("map")
            .example(r#"browser.start("alice", #{headed: true, restart: true})"#)
            .opts(&WINDOW_OPTS)
            .opts(&[
                ("restart", "bool", "restart if running with another window than asked for or saved (loses session-only cookies)"),
                ("geo_auto", "bool", "geo-lookup egress IP for auto timezone/locale (default on unless scope.enforce)"),
                ("widevine", "bool", "add cached Widevine CDM (default: config browser.widevine)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.start", &v);
            let name = profile_arg(&a)?;
            let headed = window_arg(&a)?;
            let restart = a.bool("restart")?;
            let geo_auto = a.get("geo_auto").map(|_| a.bool("geo_auto")).transpose()?;
            let widevine = a.get("widevine").map(|_| a.bool("widevine")).transpose()?;
            if geo_auto == Some(true) && crate::egress::enforced(&cx.d, &cx.s) {
                return Err(geo_auto_blocked());
            }
            if restart {
                // Without a window asked for, the one `browser.set` chose.
                let headless = match headed {
                    Some(headed) => !headed,
                    None => profile_of(&cx.d, &name)?.headless,
                };
                let _start_guard = cx.d.browser_start.lock().await;
                if geo_auto == Some(true) && crate::egress::enforced(&cx.d, &cx.s) {
                    return Err(geo_auto_blocked());
                }
                if running(&cx.d, &name).is_some_and(|r| r.headless != headless) {
                    stop_locked(&cx.d, &name).await?;
                }
            }
            let r = start_with_widevine(&cx, &name, headed, geo_auto, widevine).await?;
            let trust = trust_mode(&r);
            let mut out = json!({"name": name, "state": "running", "headless": r.headless, "pid": r.pid, "trust": trust});
            let hint = if trust != "spki" {
                None
            } else if cfg!(target_os = "linux") {
                Some("kage ca trust puts the Kage CA in the NSS store profiles read (needs certutil: libnss3-tools or nss-tools); details in kaged.log")
            } else if cfg!(target_os = "macos") {
                Some("kage ca trust --keychain trusts the Kage CA in the login Keychain (every app of this user)")
            } else {
                None
            };
            if let Some(h) = hint {
                out["hint"] = json!(h);
            }
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("browser.stop", Effect::Mutates)
            .idempotent()
            .doc("Stops a running browser profile while keeping its state on disk. Returns {name, state, note?}.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .returns("map")
            .example(r#"browser.stop("alice")"#),
        |cx: Cx, v| async move {
            let a = Args::new("browser.stop", &v);
            let name = profile_arg(&a)?;
            let _start_guard = cx.d.browser_start.lock().await;
            Ok(if stop_locked(&cx.d, &name).await? {
                json!({"name": name, "state": "stopped"})
            } else {
                json!({"name": name, "state": "stopped", "note": "was not running"})
            })
        },
    );
    r.register(
        FnDesc::new("browser.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc(
                "Stops and deletes a browser profile and all its browser state. Returns {removed}.",
            )
            .arg("name", "string", "profile name or kage://profile/ handle")
            .returns("map")
            .example(r#"browser.rm("alice")"#),
        |cx: Cx, v| async move {
            let a = Args::new("browser.rm", &v);
            let name = profile_arg(&a)?;
            let _start_guard = cx.d.browser_start.lock().await;
            let p = profile_of(&cx.d, &name)?;
            stop_locked(&cx.d, &name).await?;
            engine(&cx.d)
                .await?
                .delete(&p.shardx_id)
                .map_err(browser_err)?;
            cx.d.state
                .conn()
                .execute("DELETE FROM profiles WHERE name=?", params![name])
                .map_err(db_err)?;
            Ok(json!({"removed": name}))
        },
    );
    r.register(
        FnDesc::new("browser.open", Effect::Sends)
            .doc("Navigates a profile's page to `url` and waits for load (starts the profile if needed). Traffic is tagged `profile-<name>`; returns final URL, title and `headless`.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .arg("url", "string", "URL")
            .returns("map")
            .example(r#"browser.open("alice", "https://t.com/login", #{headed: true, wait: 30})"#)
            .opts(&WINDOW_OPTS)
            .opts(&[("wait", "int", "load timeout in seconds, 1..120 (default 30)")]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.open", &v);
            let name = profile_arg(&a)?;
            let url = a.req_str("url")?;
            let wait = Duration::from_secs(u64::try_from(a.i64_or("wait", 30)?.clamp(1, 120)).unwrap_or(30));
            // Validate profile and egress BEFORE spending budget or launching Chrome.
            let headed = window_arg(&a)?;
            profile_of(&cx.d, &name)?;
            check_headed_conflict(&cx.d, &name, headed)?;
            crate::egress::check(&cx, &url).await?;
            super::http::spend_async(&cx, 1).await?;
            let r = start_with_widevine(&cx, &name, headed, None, None).await?;
            let mut page = r.goto(&url, wait).await.map_err(browser_err)?;
            page["headless"] = json!(r.headless);
            Ok(page)
        },
    );
    r.register(
        FnDesc::new("browser.eval", Effect::Sends)
            .doc("Evaluates JavaScript in a profile's page (awaits promises; starts the profile if needed). Returns {value}.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .arg("js", "string", "JavaScript expression")
            .returns("any")
            .example(r#"browser.eval("alice", "document.title").value"#),
        |cx: Cx, v| async move {
            let a = Args::new("browser.eval", &v);
            let name = profile_arg(&a)?;
            let js = a.req_str("js")?;
            profile_of(&cx.d, &name)?;
            super::http::spend_async(&cx, 1).await?;
            let r = start_with_widevine(&cx, &name, None, None, None).await?;
            let out = r.eval(&js).await.map_err(browser_err)?;
            Ok(json!({"value": out}))
        },
    );
    r.register(
        FnDesc::new("browser.trace", Effect::Sends)
            .doc("Loads `url` in a fresh context with DOM sink hooks and records navigations. Optional `post_message` sends canary messages from https://kage-attacker.example; returns {url, hits: [{sink, arg, tainted}], navigations, error?} (stays on url's host).")
            .arg("url", "string", "http(s) URL to load")
            .arg("tok", "string", "canary token (4..64 letters/digits)")
            .opt_arg("post_message", "bool", "also deliver canary postMessages")
            .returns("map")
            .example(r#"browser.trace("https://t.com/?q=KAGETOK1", "KAGETOK1", false, #{profile: "alice"}).hits"#)
            .opts(&[("profile", "string", "browser profile (default: the scan job's --browser)")]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.trace", &v);
            let (url, tok) = (a.req_str("url")?, a.req_str("tok")?);
            super::crawl_browser::valid_trace_token(&tok)?;
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(CallError::usage("browser.trace loads http(s) URLs")
                    .with_hint("pass an http:// or https:// URL"));
            }
            let profile = super::crawl_browser::trace_profile(a.str("profile"), cx.browser.as_deref())?;
            crate::egress::check(&cx, &url).await?;
            super::crawl_browser::dom_trace(&cx, &profile, &url, &tok, a.bool("post_message")?).await
        },
    );
    r.register(
        FnDesc::new("browser.shot", Effect::Mutates)
            .doc("Saves a PNG screenshot of a running profile's page under <data>/_browser/shots/. Returns {path, bytes}.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .returns("map")
            .example(r#"browser.shot("alice", #{full: true}).path"#)
            .opts(&[("full", "bool", "full page instead of viewport (default false)")]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.shot", &v);
            let (name, r) = need_running(&cx, &a)?;
            let png = r.screenshot(a.bool("full")?).await.map_err(browser_err)?;
            let dir = cx.d.paths.data.join("_browser").join("shots");
            std::fs::create_dir_all(&dir).map_err(|e| CallError::runtime(e.to_string()))?;
            let path = dir.join(format!("{name}-{}.png", crate::util::now_millis()));
            std::fs::write(&path, &png).map_err(|e| CallError::runtime(e.to_string()))?;
            Ok(json!({"path": path, "bytes": png.len()}))
        },
    );
    r.register(
        FnDesc::new("browser.cookies", Effect::Reads)
            .doc("Lists cookies of a running profile (values redacted unless reveal=true, audited). Returns {items}.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .returns("map")
            .example(r#"browser.cookies("alice", #{domain: "t.com"}).items"#)
            .opts(&[("domain", "string", "domain suffix filter"), ("reveal", "bool", "show cookie values (audited)")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            let a = Args::new("browser.cookies", &v);
            let show = should_show_browser_secrets(&cx, a.bool("reveal")?);
            let dom_filter = if let Some(raw_dom) = a.str("domain") {
                let dom = normalize_cookie_domain(&raw_dom);
                if dom.is_empty() {
                    return Err(CallError::usage("domain must not be empty")
                        .with_hint("pass a domain like \"t.com\" or omit domain"));
                }
                Some(dom)
            } else {
                None
            };
            let (name, r) = need_running(&cx, &a)?;
            let mut all = r.cookies().await.map_err(browser_err)?;
            if let (Some(dom), Some(arr)) = (&dom_filter, all.as_array_mut()) {
                arr.retain(|c| {
                    c["domain"]
                        .as_str()
                        .is_some_and(|d| cookie_domain_matches(d, dom))
                });
            }
            if !cx.exec || cx.s.reveal_never() {
                if show {
                    super::vault::audit_reveal(&cx, &format!("browser:{name}/cookies"));
                } else if let Some(arr) = all.as_array_mut() {
                    for c in arr {
                        if let Some(v) = c["value"].as_str() {
                            c["value"] = json!(kage_view::redact_value(v));
                        }
                    }
                }
            }
            Ok(json!({"items": all}))
        },
    );
    r.register(
        FnDesc::new("browser.set_cookies", Effect::Mutates)
            .idempotent()
            .doc("Sets CDP CookieParam cookies in a profile (starts it if needed). Returns {set}.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .arg("cookies", "array", "{name, value, domain|url, path?, secure?, httpOnly?, sameSite?, expires?}[]")
            .returns("map")
            .example(r#"browser.set_cookies("alice", [#{name: "sid", value: "<token>", domain: "t.com", path: "/"}])"#),
        |cx: Cx, v| async move {
            let a = Args::new("browser.set_cookies", &v);
            let (_, r) = need(&cx, &a).await?;
            let c = a.get("cookies").cloned().unwrap_or(json!([]));
            let n = c.as_array().map_or(0, Vec::len);
            r.set_cookies(c).await.map_err(browser_err)?;
            Ok(json!({"set": n}))
        },
    );
    r.register(
        FnDesc::new("browser.storage", Effect::Reads)
            .doc("Reads localStorage and sessionStorage of `origin` from a running profile. Values are redacted unless reveal=true (audited); returns {local, session}.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .arg("origin", "string", "https://… origin")
            .returns("map")
            .example(r#"browser.storage("alice", "https://t.com").local"#)
            .opts(&[("reveal", "bool", "show stored values (audited)")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            let a = Args::new("browser.storage", &v);
            let show = should_show_browser_secrets(&cx, a.bool("reveal")?);
            let (name, r) = need_running(&cx, &a)?;
            let origin = a.req_str("origin")?;
            let mut v = r.storage(&origin).await.map_err(browser_err)?;
            if !cx.exec || cx.s.reveal_never() {
                if show {
                    super::vault::audit_reveal(&cx, &format!("browser:{name}/storage/{origin}"));
                } else {
                    redact_leaves(&mut v);
                }
            }
            Ok(v)
        },
    );
    r.register(
        FnDesc::new("browser.cdp", Effect::Sends)
            .doc("Sends a raw CDP command to the browser, driven page (`page`) or recording page (`recording`). Includes ShardX's Motion.* domain; starts the profile if needed.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .arg("method", "string", "CDP method, e.g. Network.getAllCookies")
            .opt_arg("params", "map", "CDP parameters")
            .returns("any")
            .example(r#"browser.cdp("alice", "Network.getAllCookies", #{}, #{page: true})"#)
            .opts(&[
                ("page", "bool", "send on the driven page's session"),
                ("recording", "bool", "send on the profile's recording page (browser.record_start)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.cdp", &v);
            let name = profile_arg(&a)?;
            let method = a.req_str("method")?;
            let recording = a.bool("recording")?;
            let page = a.bool("page")?;
            profile_of(&cx.d, &name)?;
            let rec_sid = if recording {
                Some(
                    super::browser_login::recording_session(&cx.d, &name).ok_or_else(|| {
                        CallError::not_found(format!("profile {name} is not recording"))
                            .with_hint(format!("kage browser record start {name} URL"))
                    })?,
                )
            } else {
                None
            };
            super::http::spend_async(&cx, 1).await?;
            let r = start_with_widevine(&cx, &name, None, None, None).await?;
            let sid = if let Some(s) = rec_sid {
                Some(s)
            } else if page {
                Some(r.page().await.map_err(browser_err)?)
            } else {
                None
            };
            let params = a.get("params").cloned().unwrap_or(json!({}));
            r.call(sid.as_deref(), &method, params).await.map_err(browser_err)
        },
    );
    r.register(
        FnDesc::new("browser.webauthn", Effect::Mutates)
            .doc("Overrides the virtual authenticator's next ceremonies for negative tests. Starts the profile if needed; `reset=true` clears overrides and returns the bits sent.")
            .arg("name", "string", "profile name or kage://profile/ handle")
            .returns("map")
            .example(r#"browser.webauthn("alice", #{bad_uv: true})"#)
            .opts(&[
                ("bad_up", "bool", "clear UP flag"),
                ("bad_uv", "bool", "clear UV flag"),
                ("bogus_signature", "bool", "emit invalid signature"),
                ("reset", "bool", "clear all overrides"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.webauthn", &v);
            let (_, r) = need(&cx, &a).await?;
            let sid = r.page().await.map_err(browser_err)?;
            // The bridge arms pages asynchronously after attach: give it a moment.
            let mut auth = None;
            for _ in 0..20 {
                auth = r.authenticator(&sid).await;
                if auth.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let auth = auth.ok_or_else(|| CallError::runtime("the page has no virtual authenticator yet").with_hint("retry in a second"))?;
            let reset = a.bool("reset")?;
            let bits = webauthn::response_override_bits(
                &auth,
                !reset && a.bool("bad_up")?,
                !reset && a.bool("bad_uv")?,
                !reset && a.bool("bogus_signature")?,
            );
            r.call(Some(&sid), "WebAuthn.setResponseOverrideBits", bits.clone()).await.map_err(browser_err)?;
            Ok(bits)
        },
    );
    r.register(
        FnDesc::new("browser.templates", Effect::Reads)
            .doc("Lists engine fingerprint templates (id, platform, mobile, user agent, screen). Returns {items, meta: {total}}.")
            .returns("map")
            .example(r#"browser.templates(#{platform: "macOS"}).items"#)
            .opts(&[("platform", "string", "navigator.platform substring (macOS, Windows, Linux, Android)")]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.templates", &v);
            let t = engine_for(&cx).await?.templates(a.str("platform").as_deref()).await.map_err(browser_err)?;
            let items = t
                .iter()
                .map(|(id, fp)| {
                    let mut v = serde_json::to_value(fp).map_err(|e| CallError::runtime(e.to_string()))?;
                    v["template"] = json!(id);
                    Ok(v)
                })
                .collect::<Result<Vec<_>, CallError>>()?;
            Ok(json!({"items": items, "meta": {"total": t.len()}}))
        },
    );
    r.register(
        FnDesc::new("browser.engine_check", Effect::Reads)
            .doc("Reports the installed browser engine, SDK version and CDN version. `sync_needed` means the fork must sync upstream before fresh installs.")
            .returns("map")
            .example(r#"browser.engine_check()"#),
        |cx: Cx, _v| async move {
            let remote = !crate::egress::enforced(&cx.d, &cx.s);
            serde_json::to_value(engine(&cx.d).await?.info(remote).await.map_err(browser_err)?)
                .map_err(|e| CallError::runtime(e.to_string()))
        },
    );
    r.register(
        FnDesc::new("browser.engine_install", Effect::Mutates)
            .doc("Installs the browser engine into the per-user cache directly from CDN. `widevine` defaults to config browser.widevine.")
            .returns("map")
            .example(r#"browser.engine_install(#{force: false})"#)
            .opts(&[
                ("force", "bool", "reinstall even if present"),
                ("widevine", "bool", "also fetch the Widevine CDM"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("browser.engine_install", &v);
            if crate::egress::enforced(&cx.d, &cx.s) {
                return Err(CallError::new(
                    "scope_blocked",
                    "browser.engine_install fetches binaries from external CDNs outside scope.enforce",
                    kage_rpc::exit::DAEMON,
                )
                .with_hint("install the browser engine before enabling scope.enforce"));
            }
            let widevine = a
                .get("widevine")
                .map(|_| a.bool("widevine"))
                .transpose()?
                .unwrap_or_else(|| cx.d.config.get().browser.widevine);
            let info = engine(&cx.d).await?.install(a.bool("force")?, widevine).await.map_err(browser_err)?;
            serde_json::to_value(info).map_err(|e| CallError::runtime(e.to_string()))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::super::persona::tests::TestEnv;
    use super::*;

    #[test]
    fn cookie_domain_matching_enforces_dot_boundary() {
        assert!(cookie_domain_matches("example.com", "example.com"));
        assert!(cookie_domain_matches(".example.com", "example.com"));
        assert!(cookie_domain_matches("sub.example.com", "example.com"));
        assert!(cookie_domain_matches(".SUB.EXAMPLE.COM.", "example.com"));
        assert!(!cookie_domain_matches("notexample.com", "example.com"));
        assert!(!cookie_domain_matches(".notexample.com", "example.com"));
        assert!(!cookie_domain_matches("", "example.com"));
        assert_eq!(normalize_cookie_domain(" .Example.COM. "), "example.com");
        assert!(normalize_cookie_domain("...").is_empty());
    }

    #[tokio::test]
    async fn browser_validation_precedes_budget_and_creation() {
        let env = TestEnv::new("browser-validation");
        // browser.new validates account before creating a profile or touching DB.
        let err = env
            .call("browser.new", json!({"name": "p1", "account": "missing"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, "not_found");
        assert!(profile_of(&env.d, "p1").is_err());

        // browser.open on unknown profile burns 0 budget.
        let err = env
            .call(
                "browser.open",
                json!({"name": "missing", "url": "https://example.com"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "not_found");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // Insert a stopped profile to test eval and cdp validation ordering.
        env.d
            .state
            .conn()
            .execute(
                "INSERT INTO profiles(name,shardx_id,account,tag,headless,template,created) VALUES('p1','sx1','','profile-p1',1,'',1)",
                [],
            )
            .unwrap();
        // browser.eval with empty js burns 0 budget.
        let err = env
            .call("browser.eval", json!({"name": "p1", "js": ""}))
            .await
            .unwrap_err();
        assert_eq!(err.code, "usage");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // browser.cdp with recording=true on non-recording profile burns 0 budget.
        let err = env
            .call(
                "browser.cdp",
                json!({"name": "p1", "method": "Page.reload", "recording": true}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "not_found");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // browser.cookies rejects empty/dot-only domain upfront.
        let err = env
            .call("browser.cookies", json!({"name": "p1", "domain": "..."}))
            .await
            .unwrap_err();
        assert_eq!(err.code, "usage");
    }

    #[tokio::test]
    async fn the_window_setting_changes_after_creation() {
        let env = TestEnv::new("browser-window");
        env.d
            .state
            .conn()
            .execute(
                "INSERT INTO profiles(name,shardx_id,account,tag,headless,template,created) VALUES('p1','sx1','','profile-p1',1,'',1)",
                [],
            )
            .unwrap();
        let set = env
            .call(
                "browser.set",
                json!({"name": "kage://profile/p1", "headed": true}),
            )
            .await
            .unwrap();
        assert_eq!(set, json!({"name": "p1", "headless": false}));
        assert!(!profile_of(&env.d, "p1").unwrap().headless);
        let ls = env.call("browser.ls", json!({})).await.unwrap();
        assert_eq!(ls["items"][0]["headless"], json!(false));
        assert_eq!(ls["items"][0]["window"], Value::Null, "it is not running");
        env.call("browser.set", json!({"name": "p1", "headless": true}))
            .await
            .unwrap();
        assert!(profile_of(&env.d, "p1").unwrap().headless);

        for (f, args, code) in [
            ("browser.set", json!({"name": "p1"}), "usage"),
            (
                "browser.set",
                json!({"name": "nope", "headed": true}),
                "not_found",
            ),
            (
                "browser.start",
                json!({"name": "p1", "headed": true, "headless": false}),
                "usage",
            ),
            (
                "browser.open",
                json!({"name": "p1", "url": "https://e.test", "headed": true, "headless": true}),
                "usage",
            ),
        ] {
            assert_eq!(
                env.call(f, args.clone()).await.unwrap_err().code,
                code,
                "{f} {args}"
            );
        }
    }

    #[tokio::test]
    async fn allowed_rps_reads_sealed_vault_metadata_without_key() {
        let env = TestEnv::new("browser-sealed-rps");
        env.call(
            "account.new",
            json!({"name": "alice", "target": "https://app.example.com/login"}),
        )
        .await
        .unwrap();
        env.call(
            "passkey.new",
            json!({"account": "alice", "rp": "auth.example.com"}),
        )
        .await
        .unwrap();
        let key_file = env.d.vault.seal().unwrap().unwrap();
        std::fs::remove_file(&key_file).unwrap();
        let sealed = kage_vault::Vault::open(&env.dir.join("_vault")).unwrap();
        let rps: Vec<String> = sealed
            .passkey_ls_meta(Some("alice"), None)
            .unwrap()
            .into_iter()
            .map(|p| p.rp_id)
            .collect();
        assert_eq!(rps, vec!["auth.example.com".to_owned()]);
        // Also exercise allowed_rps directly on the unsealed daemon vault.
        assert_eq!(
            allowed_rps(&env.d, "alice").unwrap(),
            vec!["app.example.com".to_owned(), "auth.example.com".to_owned()]
        );
    }

    #[tokio::test]
    async fn widevine_config_default_is_read() {
        let env = TestEnv::new("browser-widevine-cfg");
        assert!(!env.d.config.get().browser.widevine);
        env.d.config.set("browser.widevine", "true").unwrap();
        assert!(env.d.config.get().browser.widevine);
        // Explicitly passing widevine=false overrides config; omitting falls back to config.
        let v_omit = json!({"name": "p1"});
        let a_omit = Args::new("browser.start", &v_omit);
        let opt_omit = a_omit
            .get("widevine")
            .map(|_| a_omit.bool("widevine"))
            .transpose()
            .unwrap();
        assert!(opt_omit.unwrap_or_else(|| env.d.config.get().browser.widevine));
        let v_false = json!({"name": "p1", "widevine": false});
        let a_false = Args::new("browser.start", &v_false);
        let opt_false = a_false
            .get("widevine")
            .map(|_| a_false.bool("widevine"))
            .transpose()
            .unwrap();
        assert!(!opt_false.unwrap_or_else(|| env.d.config.get().browser.widevine));
    }

    #[tokio::test]
    async fn browser_reveal_policy_honors_always_and_never() {
        let env = TestEnv::new("browser-reveal-policy");
        // Default session: requires explicit reveal=true.
        assert!(!should_show_browser_secrets(&env.cx, false));
        assert!(should_show_browser_secrets(&env.cx, true));
        // vault.reveal=always shows values even when reveal arg is false.
        env.set_setting("vault.reveal", "always");
        assert!(should_show_browser_secrets(&env.cx, false));
        assert!(should_show_browser_secrets(&env.cx, true));
        // vault.reveal=never suppresses reveal even when reveal arg is true.
        env.set_setting("vault.reveal", "never");
        assert!(!should_show_browser_secrets(&env.cx, false));
        assert!(!should_show_browser_secrets(&env.cx, true));
    }

    #[tokio::test]
    async fn browser_start_validates_restart_options_before_stopping() {
        let env = TestEnv::new("browser-start-validate");
        env.d
            .state
            .conn()
            .execute(
                "INSERT INTO profiles(name,shardx_id,account,tag,headless,template,created) VALUES('p1','sx1','','profile-p1',1,'',1)",
                [],
            )
            .expect("insert test profile");
        let ls = env
            .call("browser.ls", json!({}))
            .await
            .expect("browser.ls should succeed");
        assert_eq!(ls["items"][0]["recording"], json!(false));
        let err = env
            .call(
                "browser.start",
                json!({"name": "p1", "headed": true, "restart": true, "geo_auto": "maybe"}),
            )
            .await
            .expect_err("non-bool geo_auto must fail");
        assert_eq!(err.code, "usage");
        let err = env
            .call(
                "browser.start",
                json!({"name": "p1", "headed": true, "restart": true, "widevine": "maybe"}),
            )
            .await
            .expect_err("non-bool widevine must fail");
        assert_eq!(err.code, "usage");
        env.set_setting("scope.enforce", "true");
        let err = env
            .call(
                "browser.start",
                json!({"name": "p1", "headed": true, "restart": true, "geo_auto": true}),
            )
            .await
            .expect_err("geo_auto under scope.enforce must fail");
        assert_eq!(err.code, "scope_blocked");
    }
}
