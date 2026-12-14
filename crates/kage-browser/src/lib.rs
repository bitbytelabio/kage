//! Browser profiles for Kage on `kage_shardx` (`engine` feature, on by default): launch a saved
//! ShardX profile through Kage's capture proxy (its own source tag, Kage CA trusted through the
//! OS store, or by SPKI, QUIC off, WebRTC blocked), then drive it over CDP: pages, JS,
//! screenshots, cookies, DOM storage, raw CDP, and a WebAuthn virtual authenticator whose
//! credentials sync with the vault (see [`webauthn`]).
//!
//! Without `engine`, only the pure parts build, for any CDP driver: the WebAuthn parameters
//! ([`webauthn`]), the SPA crawl state model ([`spa`]) and DOM sink tracing ([`dom_trace`]).

#![forbid(unsafe_code)]

#[cfg(feature = "engine")]
pub mod cdp;
pub mod dom_trace;
#[cfg(feature = "engine")]
pub mod forward;
pub mod spa;
#[cfg(feature = "engine")]
pub mod trust;
pub mod webauthn;

#[cfg(feature = "engine")]
use std::collections::HashMap;
#[cfg(feature = "engine")]
use std::path::PathBuf;
#[cfg(feature = "engine")]
use std::sync::Arc;
#[cfg(feature = "engine")]
use std::time::Duration;

#[cfg(feature = "engine")]
use kage_shardx::{BrowserSession, EngineInfo, LaunchOptions, ShardX, ShardXOptions, WebRtcMode};
#[cfg(feature = "engine")]
use serde_json::{Value, json};
#[cfg(feature = "engine")]
use tokio::sync::Mutex;

#[cfg(feature = "engine")]
pub use cdp::{CdpClient, CdpEvent};

/// Browser errors.
#[cfg(feature = "engine")]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Engine(String),
    #[error("CDP transport: {0}")]
    Transport(String),
    #[error("CDP error {code}: {message}")]
    Cdp { code: i64, message: String },
    #[error("timed out: {0}")]
    Timeout(String),
    #[error("{0}")]
    Page(String),
}

#[cfg(feature = "engine")]
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(feature = "engine")]
fn engine_err(e: anyhow::Error) -> Error {
    Error::Engine(format!("{e:#}"))
}

/// Default CDP call timeout.
#[cfg(feature = "engine")]
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// What a fingerprint claims, for listings.
#[cfg(feature = "engine")]
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Fingerprint {
    /// `navigator.platform`: macOS, Windows, Linux, Android…
    pub platform: String,
    /// Claims a phone or tablet (`Profile::claims_mobile`).
    pub mobile: bool,
    /// `navigator.user_agent`.
    pub ua: String,
    /// `<screen.width>x<screen.height>`; empty when either is missing.
    pub screen: String,
}

#[cfg(feature = "engine")]
impl Fingerprint {
    /// Reads the claims from a template or saved profile config.
    pub fn of(p: &kage_shardx::Profile) -> Self {
        let c = &p.config;
        let dim = |k: &str| c.pointer(&format!("/screen/{k}")).and_then(Value::as_u64);
        Self {
            platform: p.platform(),
            mobile: p.claims_mobile(),
            ua: c
                .pointer("/navigator/user_agent")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            screen: match (dim("width"), dim("height")) {
                (Some(w), Some(h)) => format!("{w}x{h}"),
                _ => String::new(),
            },
        }
    }
}

/// A profile [`Engine::create`] saved.
#[cfg(feature = "engine")]
#[derive(Debug, Clone)]
pub struct Created {
    /// Its ShardX id.
    pub id: String,
    /// The library template it was copied from.
    pub template: String,
}

/// The engine and the profiles of one project.
#[cfg(feature = "engine")]
pub struct Engine {
    sdk: ShardX,
    provider: String,
}

/// How a profile starts.
#[cfg(feature = "engine")]
#[derive(Debug, Clone, Default)]
pub struct StartOptions {
    /// `http://k:profile-<name>@127.0.0.1:<port>`: credentials go up front through a
    /// [`forward::TagForwarder`] (Chromium only answers 407s, Kage never sends one).
    pub proxy: Option<String>,
    pub headless: bool,
    /// Kage's CA (PEM) when no trust store the engine reads holds it: trusted by SPKI flag for
    /// this browser only; `None` when the OS store trusts it.
    pub ca_pem: Option<String>,
    /// Look up `"auto"` geo fields directly instead of using the host's.
    pub geo_auto: bool,
    /// Put the cached Widevine CDM in the profile.
    pub widevine: bool,
    /// The first tab's URL (the engine's default page when `None`).
    pub start_url: Option<String>,
    pub extra_args: Vec<String>,
}

/// Makes the profile take its language and time zone from the egress IP (or the host when no
/// lookup runs) instead of the values its fingerprint template hard-codes. Only the launched
/// copy changes; the saved profile keeps its own.
#[cfg(feature = "engine")]
fn follow_ip_region(config: &mut Value) {
    config["timezone"] = json!("auto");
    if !config.get("navigator").is_some_and(Value::is_object) {
        config["navigator"] = json!({});
    }
    config["navigator"]["language"] = json!("auto");
}

#[cfg(feature = "engine")]
impl Engine {
    /// Uses the installed engine as is: no download or update check from now on (until an
    /// explicit [`Self::install`]). Fails when no engine is installed.
    pub fn use_installed(&self) -> Result<()> {
        self.sdk.runtime.use_installed().map_err(engine_err)
    }

    /// Profiles live under `profiles_dir`; the engine cache is per user.
    pub fn new(profiles_dir: PathBuf, provider: &str) -> Result<Self> {
        let sdk = ShardX::new(ShardXOptions {
            profiles_dir: Some(profiles_dir),
            ..ShardXOptions::default()
        })
        .map_err(engine_err)?;
        Ok(Self {
            sdk,
            provider: provider.to_owned(),
        })
    }

    fn provider(&self) -> Result<Box<dyn kage_shardx::EngineProvider>> {
        kage_shardx::provider(&self.provider, Arc::clone(&self.sdk.runtime)).map_err(engine_err)
    }

    /// The engine's state; `remote` also asks the CDN (sync check).
    pub async fn info(&self, remote: bool) -> Result<EngineInfo> {
        self.provider()?.resolve(remote).await.map_err(engine_err)
    }

    /// Installs the engine (and, with `widevine`, the CDM into the shared cache).
    pub async fn install(&self, force: bool, widevine: bool) -> Result<EngineInfo> {
        self.provider()?.install(force).await.map_err(engine_err)?;
        if widevine {
            self.sdk.install_widevine().await.map_err(engine_err)?;
        }
        self.info(false).await
    }

    /// Fingerprint templates with what each claims, optionally by `navigator.platform`
    /// substring. Templates that fail to load are skipped.
    pub async fn templates(&self, platform: Option<&str>) -> Result<Vec<(String, Fingerprint)>> {
        let ids = self.sdk.list_profiles(platform).await.map_err(engine_err)?;
        Ok(ids
            .into_iter()
            .filter_map(|id| {
                let fp = Fingerprint::of(&self.sdk.template(&id).ok()?);
                Some((id, fp))
            })
            .collect())
    }

    /// What the saved profile `id` claims.
    pub fn fingerprint(&self, id: &str) -> Result<Fingerprint> {
        self.sdk
            .open_profile(id)
            .map(|p| Fingerprint::of(&p))
            .map_err(engine_err)
    }

    /// A new saved profile from `template`, else from a random template of `platform`, else of
    /// the whole library.
    pub async fn create(&self, template: Option<&str>, platform: Option<&str>) -> Result<Created> {
        let template = match template {
            Some(t) => t.to_owned(),
            None => {
                self.sdk
                    .random_profile(platform)
                    .await
                    .map_err(engine_err)?
                    .id
            }
        };
        let id = self
            .sdk
            .create_profile(Some(&template))
            .await
            .map_err(engine_err)?
            .id;
        Ok(Created { id, template })
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        self.sdk.delete_profile(id).map_err(engine_err)
    }

    /// Launches a saved profile and connects CDP.
    pub async fn start(&self, id: &str, o: StartOptions) -> Result<Running> {
        let mut profile = self.sdk.open_profile(id).map_err(engine_err)?;
        follow_ip_region(&mut profile.config);
        if self.sdk.profile_in_use(id) {
            return Err(Error::Engine(format!(
                "profile {id} is held by another running browser (an engine left over from a crashed kaged?); quit it first"
            )));
        }
        let mut forwarder = None;
        let mut proxy = o.proxy.clone();
        if let Some(url) = &o.proxy {
            let p = kage_shardx::parse_proxy(url).map_err(engine_err)?;
            if !p.username.is_empty() || !p.password.is_empty() {
                let up = tokio::net::lookup_host((p.connect_host(), p.port))
                    .await
                    .map_err(|e| Error::Engine(format!("proxy {}: {e}", p.host)))?
                    .next()
                    .ok_or_else(|| Error::Engine(format!("proxy {} has no address", p.host)))?;
                let f = forward::TagForwarder::start(up, &p.username, &p.password).await?;
                proxy = Some(format!("http://{}", f.addr));
                forwarder = Some(f);
            }
        }
        let mut extra = o.extra_args.clone();
        // `<-loopback>` removes Chromium's implicit loopback bypass: loopback and single-label
        // hosts (the `http://kage/` start page) go through the capture proxy too. CDP is a pipe
        // or a direct connection, never proxied.
        extra.push("--proxy-bypass-list=<-loopback>".to_owned());
        if let Some(pem) = &o.ca_pem {
            extra.push(trust::spki_flag(pem)?);
        }
        if let Some(url) = &o.start_url {
            extra.push(url.clone());
        }
        let mut session = self
            .sdk
            .launch_cdp(
                profile,
                LaunchOptions {
                    proxy,
                    headless: o.headless,
                    // CDP over a pipe: no debugging port other local processes could drive.
                    cdp_pipe: cfg!(unix),
                    quic: Some(false),
                    webrtc: Some(WebRtcMode::Block),
                    geo_auto: o.geo_auto,
                    widevine: o.widevine,
                    extra_args: extra,
                    ..LaunchOptions::default()
                },
            )
            .await
            .map_err(engine_err)?;
        #[cfg(unix)]
        let cdp = {
            let p = session
                .take_cdp_pipe()
                .ok_or_else(|| Error::Engine("the engine exposed no CDP pipe".into()))?;
            Arc::new(CdpClient::from_pipe(p.to_browser, p.from_browser)?)
        };
        #[cfg(not(unix))]
        let cdp = {
            let ws = session
                .cdp_url
                .clone()
                .ok_or_else(|| Error::Engine("the engine exposed no CDP endpoint".into()))?;
            Arc::new(CdpClient::connect(&ws, Duration::from_secs(15)).await?)
        };
        Ok(Running {
            _forwarder: forwarder,
            pid: session.pid,
            headless: o.headless,
            ca_by_spki: o.ca_pem.is_some(),
            session: Mutex::new(Some(session)),
            cdp,
            page: Mutex::new(None),
            sessions: Mutex::new(HashMap::new()),
            authenticators: Mutex::new(HashMap::new()),
        })
    }
}

/// A started profile.
#[cfg(feature = "engine")]
pub struct Running {
    /// Lives as long as the browser.
    _forwarder: Option<forward::TagForwarder>,
    pub pid: u32,
    /// Started without a visible window (`StartOptions::headless`).
    pub headless: bool,
    /// Kage's CA is trusted by the SPKI flag (`StartOptions::ca_pem` was set).
    pub ca_by_spki: bool,
    session: Mutex<Option<BrowserSession>>,
    pub cdp: Arc<CdpClient>,
    /// The page target driven by `goto`/`eval`/`shot` and its flattened session.
    page: Mutex<Option<(String, String)>>,
    /// target id → session id of attached pages.
    sessions: Mutex<HashMap<String, String>>,
    /// session id → virtual authenticator id.
    authenticators: Mutex<HashMap<String, String>>,
}

#[cfg(feature = "engine")]
impl Running {
    /// A raw CDP call (browser-level when `session` is None).
    pub async fn call(&self, session: Option<&str>, method: &str, params: Value) -> Result<Value> {
        self.cdp.call(session, method, params, CALL_TIMEOUT).await
    }

    /// Attaches to a target (flattened) once; returns its session id.
    pub async fn attach(&self, target: &str) -> Result<String> {
        // Held across the attach: concurrent callers share one session per target.
        let mut sessions = self.sessions.lock().await;
        if let Some(s) = sessions.get(target) {
            return Ok(s.clone());
        }
        let r = self
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
            )
            .await?;
        let sid = r["sessionId"]
            .as_str()
            .ok_or_else(|| Error::Page("attachToTarget returned no sessionId".into()))?
            .to_owned();
        sessions.insert(target.to_owned(), sid.clone());
        Ok(sid)
    }

    /// Page targets: `(target id, url)`.
    /// Page targets as `(target id, url, browserContextId)`.
    pub async fn pages(&self) -> Result<Vec<(String, String, String)>> {
        let r = self.call(None, "Target.getTargets", json!({})).await?;
        let s = |t: &Value, k: &str| t[k].as_str().unwrap_or_default().to_owned();
        Ok(r["targetInfos"]
            .as_array()
            .map(|ts| {
                ts.iter()
                    .filter(|t| t["type"] == "page")
                    .map(|t| (s(t, "targetId"), s(t, "url"), s(t, "browserContextId")))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Forgets a target that went away: the driven page (when it was this one), its session
    /// and its authenticator.
    pub async fn forget(&self, target: &str) {
        let mut page = self.page.lock().await;
        if page.as_ref().is_some_and(|(t, _)| t == target) {
            *page = None;
        }
        self.drop_target(target).await;
    }

    async fn drop_target(&self, target: &str) {
        let sid = self.sessions.lock().await.remove(target);
        if let Some(sid) = sid {
            self.authenticators.lock().await.remove(&sid);
        }
    }

    /// The driven page's session (the first page, or a new one). A cached page whose target
    /// closed is replaced.
    pub async fn page(&self) -> Result<String> {
        let mut g = self.page.lock().await;
        if let Some((t, s)) = &*g {
            if self
                .call(None, "Target.getTargetInfo", json!({"targetId": t}))
                .await
                .is_ok()
            {
                return Ok(s.clone());
            }
            let t = t.clone();
            *g = None;
            self.drop_target(&t).await;
        }
        let target = match self.pages().await?.into_iter().next() {
            Some((t, _, _)) => t,
            None => self
                .call(None, "Target.createTarget", json!({"url": "about:blank"}))
                .await?["targetId"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        };
        let sid = self.attach(&target).await?;
        self.call(Some(&sid), "Page.enable", json!({})).await?;
        self.call(Some(&sid), "Runtime.enable", json!({})).await?;
        *g = Some((target, sid.clone()));
        Ok(sid)
    }

    /// Navigates the driven page and waits for its load event (≤ `wait`).
    pub async fn goto(&self, url: &str, wait: Duration) -> Result<Value> {
        let sid = self.page().await?;
        self.goto_session(&sid, url, wait).await
    }

    /// Navigates the page of session `sid` (attached, `Page` enabled) and waits for its load
    /// event (≤ `wait`).
    pub async fn goto_session(&self, sid: &str, url: &str, wait: Duration) -> Result<Value> {
        self.goto_session_ext(sid, url, wait, &|| Duration::ZERO)
            .await
    }

    /// [`Self::goto_session`] whose `wait` does not count time `paused` reports (a paused job).
    pub async fn goto_session_ext(
        &self,
        sid: &str,
        url: &str,
        wait: Duration,
        paused: &(dyn Fn() -> Duration + Send + Sync),
    ) -> Result<Value> {
        let mut ev = self.cdp.subscribe();
        let nav = self
            .cdp
            .call_ext(
                Some(sid),
                "Page.navigate",
                json!({"url": url}),
                CALL_TIMEOUT,
                paused,
            )
            .await?;
        if let Some(e) = nav["errorText"].as_str().filter(|e| !e.is_empty()) {
            return Err(Error::Page(format!("navigate {url}: {e}")));
        }
        let is_download = nav.get("isDownload").and_then(Value::as_bool) == Some(true);
        let loaded = if is_download {
            false
        } else if nav.get("loaderId").and_then(Value::as_str).is_none()
            && self
                .eval_session(sid, "document.readyState")
                .await
                .ok()
                .as_ref()
                .and_then(Value::as_str)
                == Some("complete")
        {
            true
        } else {
            let (start, p0) = (tokio::time::Instant::now(), paused());
            loop {
                let now = tokio::time::Instant::now();
                let end = start + wait + paused().saturating_sub(p0);
                // Checked here, not only on a timeout: unrelated events may never let one fire.
                if now >= end {
                    break false;
                }
                // A paused job moves `end` as fast as the clock: wait at least PAUSED_POLL, then
                // re-read it.
                match tokio::time::timeout_at(end.max(now + cdp::PAUSED_POLL), ev.recv()).await {
                    Ok(Ok(e))
                        if matches!(
                            e.method.as_str(),
                            "Page.loadEventFired" | "Page.navigatedWithinDocument"
                        ) && e.session_id.as_deref() == Some(sid) =>
                    {
                        break true;
                    }
                    Ok(Ok(_)) => {}
                    // A busy page overflowed the event buffer, maybe past the load event: ask.
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                        let state = self.eval_session(sid, "document.readyState").await.ok();
                        if state.as_ref().and_then(Value::as_str) == Some("complete") {
                            break true;
                        }
                    }
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break false,
                    // Timed out: the loop head decides (a pause meanwhile moved `end`).
                    Err(_) => {}
                }
            }
        };
        let href = self
            .eval_session(sid, "location.href")
            .await
            .unwrap_or(Value::Null);
        let title = self
            .eval_session(sid, "document.title")
            .await
            .unwrap_or(Value::Null);
        let mut out =
            json!({"url": href, "title": title, "loaded": loaded, "frame": nav["frameId"]});
        if is_download {
            out["download"] = json!(true);
        }
        Ok(out)
    }

    /// Evaluates JS in the driven page (promises awaited, value returned by value).
    pub async fn eval(&self, js: &str) -> Result<Value> {
        let sid = self.page().await?;
        self.eval_session(&sid, js).await
    }

    /// Evaluates JS in the page of session `sid` (promises awaited, value by value).
    pub async fn eval_session(&self, sid: &str, js: &str) -> Result<Value> {
        let r = self
            .call(Some(sid), "Runtime.evaluate", json!({"expression": js, "returnByValue": true, "awaitPromise": true, "userGesture": true}))
            .await?;
        if let Some(ex) = r.get("exceptionDetails") {
            let text = ex["exception"]["description"]
                .as_str()
                .or_else(|| ex["text"].as_str())
                .unwrap_or("exception");
            return Err(Error::Page(format!("JS: {text}")));
        }
        Ok(r["result"]["value"].clone())
    }

    /// A PNG screenshot of the driven page.
    pub async fn screenshot(&self, full_page: bool) -> Result<Vec<u8>> {
        use base64::Engine as _;
        let sid = self.page().await?;
        let r = self
            .call(
                Some(&sid),
                "Page.captureScreenshot",
                json!({"format": "png", "captureBeyondViewport": full_page}),
            )
            .await?;
        base64::engine::general_purpose::STANDARD
            .decode(r["data"].as_str().unwrap_or_default())
            .map_err(|e| Error::Page(format!("screenshot data: {e}")))
    }

    /// All cookies of the browser (CDP `Storage.getCookies`).
    pub async fn cookies(&self) -> Result<Value> {
        Ok(self.call(None, "Storage.getCookies", json!({})).await?["cookies"].clone())
    }

    /// Sets cookies (CDP `Network.CookieParam` objects).
    pub async fn set_cookies(&self, cookies: Value) -> Result<()> {
        self.call(None, "Storage.setCookies", json!({"cookies": cookies}))
            .await
            .map(drop)
    }

    /// `localStorage` and `sessionStorage` items of `origin` (from the driven page's frames).
    pub async fn storage(&self, origin: &str) -> Result<Value> {
        let sid = self.page().await?;
        self.call(Some(&sid), "DOMStorage.enable", json!({}))
            .await?;
        let mut out = serde_json::Map::new();
        for (k, local) in [("local", true), ("session", false)] {
            let r = self
                .call(
                    Some(&sid),
                    "DOMStorage.getDOMStorageItems",
                    json!({"storageId": {"securityOrigin": origin, "isLocalStorage": local}}),
                )
                .await?;
            let items: serde_json::Map<String, Value> = r["entries"]
                .as_array()
                .map(|es| {
                    es.iter()
                        .filter_map(|e| Some((e[0].as_str()?.to_owned(), e[1].clone())))
                        .collect()
                })
                .unwrap_or_default();
            out.insert(k.to_owned(), Value::Object(items));
        }
        Ok(Value::Object(out))
    }

    /// The driven page's HTML.
    pub async fn html(&self) -> Result<String> {
        Ok(self
            .eval("document.documentElement.outerHTML")
            .await?
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }

    /// Closes the browser (Browser.close, then signals) and waits for it to release the profile.
    pub async fn stop(&self) -> Result<()> {
        // Over a pipe the launcher cannot send Browser.close itself: ask, then close.
        let _ = self
            .cdp
            .call(None, "Browser.close", json!({}), Duration::from_secs(2))
            .await;
        self.cdp.close();
        if let Some(mut s) = self.session.lock().await.take() {
            s.stop().await.map_err(engine_err)?;
        }
        Ok(())
    }

    /// The virtual authenticator of a page session ([`webauthn::install`]).
    pub async fn authenticator(&self, session: &str) -> Option<String> {
        self.authenticators.lock().await.get(session).cloned()
    }

    /// Whether the engine is still connected.
    pub fn alive(&self) -> bool {
        !self.cdp.is_closed()
    }
}

#[cfg(all(test, feature = "engine"))]
mod tests {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::Message;

    use super::*;

    #[test]
    fn follow_ip_region_overrides_template_locale() {
        let mut config = json!({
            "navigator": {"language": "pl-PL", "languages": ["pl-PL"]},
            "timezone": "Europe/Warsaw",
        });
        follow_ip_region(&mut config);
        assert_eq!(config["timezone"], "auto");
        assert_eq!(config["navigator"]["language"], "auto");
        let mut bare = json!({"timezone": "auto"});
        follow_ip_region(&mut bare);
        assert_eq!(bare["navigator"]["language"], "auto");
    }

    /// A fake browser: target `dead` is gone, `T2` is the only page; navigation floods the
    /// client with junk events before answering and never fires a load event.
    async fn fake() -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        tokio::spawn(async move {
            let (s, _) = l.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(s).await.expect("ws");
            while let Some(Ok(Message::Text(t))) = ws.next().await {
                let v: Value = serde_json::from_str(t.as_str()).expect("json");
                let result = match v["method"].as_str().unwrap_or_default() {
                    "Target.getTargetInfo" if v["params"]["targetId"] == "dead" => {
                        let err = json!({"id": v["id"], "error": {"code": -32602, "message": "No target with given id"}});
                        ws.send(Message::Text(err.to_string().into()))
                            .await
                            .expect("send");
                        continue;
                    }
                    "Target.getTargets" => {
                        json!({"targetInfos": [{"type": "page", "targetId": "T2", "url": "about:blank"}]})
                    }
                    "Target.attachToTarget" => json!({"sessionId": "S2"}),
                    "Page.navigate" => {
                        for i in 0..1500 {
                            let junk = json!({"method": "Network.dataReceived", "params": {"i": i}, "sessionId": "S2"});
                            ws.send(Message::Text(junk.to_string().into()))
                                .await
                                .expect("send");
                        }
                        json!({"frameId": "F", "loaderId": "L1"})
                    }
                    "Runtime.evaluate" => json!({"result": {"value": "complete"}}),
                    _ => json!({}),
                };
                let reply = json!({"id": v["id"], "result": result});
                ws.send(Message::Text(reply.to_string().into()))
                    .await
                    .expect("send");
            }
        });
        format!("ws://{addr}/devtools/browser/x")
    }

    /// A fake browser whose page never loads (`document.readyState` stays `loading`) while
    /// unrelated events arrive every 20 ms.
    async fn chatty() -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        tokio::spawn(async move {
            let (s, _) = l.accept().await.expect("accept");
            let ws = tokio_tungstenite::accept_async(s).await.expect("ws");
            let (mut tx, mut rx) = ws.split();
            let (out, mut queued) = tokio::sync::mpsc::unbounded_channel::<String>();
            let ticker = out.clone();
            tokio::spawn(async move {
                let mut i = 0u64;
                loop {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    i += 1;
                    let junk = json!({"method": "Network.dataReceived", "params": {"i": i}, "sessionId": "S2"});
                    if ticker.send(junk.to_string()).is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                while let Some(t) = queued.recv().await {
                    if tx.send(Message::Text(t.into())).await.is_err() {
                        return;
                    }
                }
            });
            while let Some(Ok(Message::Text(t))) = rx.next().await {
                let v: Value = serde_json::from_str(t.as_str()).expect("json");
                let result = match v["method"].as_str().unwrap_or_default() {
                    "Page.navigate" => json!({"frameId": "F"}),
                    "Runtime.evaluate" => json!({"result": {"value": "loading"}}),
                    _ => json!({}),
                };
                let _ = out.send(json!({"id": v["id"], "result": result}).to_string());
            }
        });
        format!("ws://{addr}/devtools/browser/x")
    }

    async fn running() -> Running {
        running_with(fake().await).await
    }

    async fn running_with(ws: String) -> Running {
        let cdp = CdpClient::connect(&ws, Duration::from_secs(5))
            .await
            .expect("connect");
        Running {
            _forwarder: None,
            pid: 0,
            headless: false,
            ca_by_spki: false,
            session: Mutex::new(None),
            cdp: Arc::new(cdp),
            page: Mutex::new(Some(("dead".to_owned(), "S-dead".to_owned()))),
            sessions: Mutex::new(HashMap::from([("dead".to_owned(), "S-dead".to_owned())])),
            authenticators: Mutex::new(HashMap::from([("S-dead".to_owned(), "A".to_owned())])),
        }
    }

    #[tokio::test]
    async fn a_closed_page_is_replaced() {
        let r = running().await;
        assert_eq!(r.page().await.expect("page"), "S2");
        assert!(r.authenticator("S-dead").await.is_none());
    }

    #[tokio::test]
    async fn a_flood_of_events_does_not_hide_the_load() {
        let r = running().await;
        let out = r
            .goto("https://t.test/", Duration::from_secs(5))
            .await
            .expect("goto");
        assert_eq!(out["loaded"], true, "{out}");
    }

    #[tokio::test]
    async fn goto_times_out_while_unrelated_events_keep_coming() {
        let r = running_with(chatty().await).await;
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            r.goto_session("S2", "https://t.test/", Duration::from_millis(300)),
        )
        .await
        .expect("goto returns once its wait is over")
        .expect("goto");
        assert_eq!(out["loaded"], false, "{out}");
    }

    #[test]
    fn fingerprint_of_reads_claims() {
        let p = kage_shardx::Profile::new(
            json!({"navigator":{"platform":"macOS","user_agent":"UA"},"screen":{"width":1280,"height":800},"client_hints":{"mobile":false}}),
            Some("t".into()),
        );
        let fp = Fingerprint::of(&p);
        assert_eq!(fp.platform, "macOS");
        assert!(!fp.mobile, "client_hints.mobile is false");
        assert_eq!(fp.screen, "1280x800");
        assert_eq!(fp.ua, "UA");

        let phone =
            kage_shardx::Profile::new(json!({"client_hints":{"mobile":true}}), Some("m".into()));
        assert!(
            Fingerprint::of(&phone).mobile,
            "client_hints.mobile is true"
        );
    }

    #[cfg(unix)]
    async fn pipe_running<F>(headless: bool, mut handle: F) -> Running
    where
        F: FnMut(&Value) -> (Value, Vec<Value>) + Send + 'static,
    {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        use tokio::net::unix::pipe;

        let (to_r, to_w) = std::io::pipe().expect("pipe");
        let (from_r, from_w) = std::io::pipe().expect("pipe");
        let cdp = CdpClient::from_pipe(to_w.into(), from_r.into()).expect("cdp");
        let mut rx =
            tokio::io::BufReader::new(pipe::Receiver::from_owned_fd(to_r.into()).expect("rx"));
        let mut tx = pipe::Sender::from_owned_fd(from_w.into()).expect("tx");
        tokio::spawn(async move {
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match rx.read_until(0, &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if buf.last() == Some(&0) {
                            buf.pop();
                        }
                        let req: Value = serde_json::from_slice(&buf).expect("req json");
                        let (reply, events) = handle(&req);
                        if tx.write_all(reply.to_string().as_bytes()).await.is_err()
                            || tx.write_all(&[0]).await.is_err()
                        {
                            break;
                        }
                        for ev in events {
                            if tx.write_all(ev.to_string().as_bytes()).await.is_err()
                                || tx.write_all(&[0]).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            }
        });
        Running {
            _forwarder: None,
            pid: 0,
            headless,
            ca_by_spki: false,
            session: Mutex::new(None),
            cdp: Arc::new(cdp),
            page: Mutex::new(None),
            sessions: Mutex::new(HashMap::new()),
            authenticators: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn goto_returns_promptly_on_download_navigation() {
        let r = pipe_running(true, |req| {
            let res = match req["method"].as_str().unwrap_or_default() {
                "Page.navigate" => json!({"frameId": "F", "isDownload": true}),
                "Runtime.evaluate" => match req["params"]["expression"].as_str() {
                    Some("location.href") => json!({"result": {"value": "https://t.test/prev"}}),
                    Some("document.title") => json!({"result": {"value": "Prev"}}),
                    _ => json!({"result": {"value": "complete"}}),
                },
                _ => json!({}),
            };
            (json!({"id": req["id"], "result": res}), vec![])
        })
        .await;
        assert!(r.headless);
        let started = tokio::time::Instant::now();
        let out = r
            .goto_session("S2", "https://t.test/file.zip", Duration::from_secs(5))
            .await
            .expect("goto");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(out["loaded"], false, "{out}");
        assert_eq!(out["download"], true, "{out}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn goto_skips_wait_for_same_document_navigation_when_complete() {
        let r = pipe_running(false, |req| {
            let res = match req["method"].as_str().unwrap_or_default() {
                // Same-document hash navigation: no loaderId, no Page.loadEventFired.
                "Page.navigate" => json!({"frameId": "F"}),
                "Runtime.evaluate" => match req["params"]["expression"].as_str() {
                    Some("document.readyState") => json!({"result": {"value": "complete"}}),
                    Some("location.href") => json!({"result": {"value": "https://t.test/#/p2"}}),
                    Some("document.title") => json!({"result": {"value": "SPA"}}),
                    _ => json!({"result": {"value": Value::Null}}),
                },
                _ => json!({}),
            };
            (json!({"id": req["id"], "result": res}), vec![])
        })
        .await;
        assert!(!r.headless);
        let started = tokio::time::Instant::now();
        let out = r
            .goto_session("S2", "https://t.test/#/p2", Duration::from_secs(5))
            .await
            .expect("goto");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(out["loaded"], true, "{out}");
        assert!(out.get("download").is_none(), "{out}");
        assert_eq!(out["url"], "https://t.test/#/p2");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn goto_completes_on_navigated_within_document_event() {
        let r = pipe_running(false, |req| match req["method"].as_str().unwrap_or_default() {
            "Page.navigate" => (
                json!({"id": req["id"], "result": {"frameId": "F", "loaderId": "L1"}}),
                vec![
                    json!({"method": "Page.navigatedWithinDocument", "params": {"url": "https://other/"}, "sessionId": "S-other"}),
                    json!({"method": "Page.navigatedWithinDocument", "params": {"url": "https://t.test/#/next"}, "sessionId": "S2"}),
                ],
            ),
            "Runtime.evaluate" => (
                json!({"id": req["id"], "result": {"result": {"value": "https://t.test/#/next"}}}),
                vec![],
            ),
            _ => (json!({"id": req["id"], "result": {}}), vec![]),
        })
        .await;
        let started = tokio::time::Instant::now();
        let out = r
            .goto_session("S2", "https://t.test/#/next", Duration::from_secs(5))
            .await
            .expect("goto");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(out["loaded"], true, "{out}");
    }
}
