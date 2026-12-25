//! The registry: every domain function `kaged` serves through `Call`, `exec` and `ref`.

mod active;
mod api;
pub(crate) mod audit;
pub(crate) mod browser;
pub(crate) mod browser_login;
pub(crate) mod captcha;
mod codec;
mod compare;
mod config;
mod crawl;
mod crawl_browser;
pub(crate) mod environment;
pub(crate) mod expand;
mod files;
pub(crate) mod history;
pub(crate) mod http;
pub(crate) mod icpt;
mod intruder;
pub(crate) mod issues;
pub(crate) mod jobs;
pub(crate) mod listen;
pub(crate) mod mail;
pub(crate) mod net;
pub(crate) mod oast;
mod organizer;
pub(crate) mod pack;
mod payloads;
pub(crate) mod persona;
pub(crate) mod pool;
mod porting;
pub(crate) mod redirects;
mod report;
pub(crate) mod rewrite;
mod scope;
pub(crate) mod seq;
mod session;
mod snippet;
pub(crate) mod tap;
pub(crate) mod vault;
mod wireguard;
pub(crate) mod ws;

use kage_rpc::exit;
use kage_script::{Args, CallError, Effect, FnDesc, Registry, registry::CallGuard};
use serde_json::Value;

use crate::daemon::Cx;

/// Functions whose purpose is to return vault plaintext (or live OTP secrets).
const REVEALS: &[&str] = &[
    "account.reveal",
    "account.totp",
    "account.hotp",
    "vault.reveal",
    "passkey.export",
    "pack.export",
    // A pack of every exchange, unredacted, in <project>/backups/.
    "pack.backup",
    // Recorded credentials and bodies, unredacted, in a file or a replayable snippet.
    "export.har",
    "export.snippet",
    // Un-masks recorded traffic holding what scripts derived from secrets.
    "secret.forget_derived",
    // Page script and raw CDP results carry unredacted cookies and storage.
    "browser.eval",
    "browser.cdp",
];

/// Whether calling `fn_name` with `args` reveals vault or credential plaintext.
pub(crate) fn is_reveal(fn_name: &str, args: &Value) -> bool {
    let a = Args::new(fn_name, args);
    REVEALS.contains(&fn_name)
        || a.flag("reveal")
        || a.flag("include_secrets")
        || (fn_name == "seq.analyze" && seq::reads_traffic(args))
}

/// Session policy guard checked before every registry call (RPC, `exec`, `job.start script`).
/// A paused job's sends wait for it to resume (or fail when it is cancelled), whichever
/// function sends: `http.send` and the rest alike.
pub(crate) fn call_gate() -> kage_script::registry::CallGate<Cx> {
    std::sync::Arc::new(|cx: &Cx, effect: Effect| {
        if effect != Effect::Sends {
            return None;
        }
        let j = cx.job.as_ref().filter(|j| j.is_paused())?.clone();
        Some(Box::pin(async move { j.gate().await }))
    })
}

pub(crate) fn call_guard() -> CallGuard<Cx> {
    std::sync::Arc::new(|cx: &Cx, desc: &FnDesc, args: &Value| {
        let effect = desc.effect_of(args);
        if cx.s.ro && effect != Effect::Reads {
            return Err(CallError::new(
                "read_only",
                format!("{} {} in a read-only session", desc.name, effect.as_str()),
                exit::DAEMON,
            ));
        }
        let reveals = is_reveal(&desc.name, args);
        if cx.s.ro && reveals {
            return Err(CallError::new(
                "read_only",
                format!(
                    "{} reveals vault values: not in a read-only session",
                    desc.name
                ),
                exit::DAEMON,
            ));
        }
        if reveals && cx.s.reveal_never() {
            return Err(CallError::new(
                "reveal_denied",
                format!(
                    "{} reveals vault values: this session set vault.reveal=never",
                    desc.name
                ),
                exit::DAEMON,
            )
            .with_hint(
                "clear it with `kage session set vault.reveal=` to allow audited per-call reveals",
            ));
        }
        Ok(())
    })
}

/// Builds the full registry.
pub(crate) fn build() -> Registry<Cx> {
    let mut r = Registry::new();
    history::register(&mut r);
    codec::register(&mut r);
    scope::register(&mut r);
    session::register(&mut r);
    config::register(&mut r);
    http::register(&mut r);
    icpt::register(&mut r);
    persona::register(&mut r);
    vault::register(&mut r);
    oast::register(&mut r);
    mail::register(&mut r);
    jobs::register(&mut r);
    intruder::register(&mut r);
    issues::register(&mut r);
    browser::register(&mut r);
    browser_login::register(&mut r);
    captcha::register(&mut r);
    pack::register(&mut r);
    seq::register(&mut r);
    active::register(&mut r);
    api::register(&mut r);
    audit::register(&mut r);
    report::register(&mut r);
    porting::register(&mut r);
    rewrite::register(&mut r);
    ws::register(&mut r);
    tap::register(&mut r);
    net::register(&mut r);
    wireguard::register(&mut r);
    pool::register(&mut r);
    organizer::register(&mut r);
    snippet::register(&mut r);
    environment::register(&mut r);
    files::register(&mut r);
    compare::register(&mut r);
    listen::register(&mut r);
    r
}

/// Runs a blocking (store) handler on the blocking pool.
pub(crate) async fn blocking<F>(cx: Cx, f: F) -> Result<Value, CallError>
where
    F: FnOnce(Cx) -> Result<Value, CallError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || f(cx))
        .await
        .map_err(|e| CallError::runtime(format!("handler panicked: {e}")))?
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn browser_eval_and_cdp_are_reveals() {
        assert!(super::is_reveal("browser.eval", &json!({})));
        assert!(super::is_reveal("browser.cdp", &json!({})));
        assert!(!super::is_reveal("browser.ls", &json!({})));
    }
}
