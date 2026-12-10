//! The registry: every domain function `kaged` serves through `Call`, `exec` and `ref`.

mod active;
mod api;
pub(crate) mod audit;
pub(crate) mod browser;
pub(crate) mod browser_login;
pub(crate) mod captcha;
mod codec;
mod config;
mod crawl;
mod crawl_browser;
pub(crate) mod expand;
pub(crate) mod history;
pub(crate) mod http;
pub(crate) mod icpt;
pub(crate) mod issues;
pub(crate) mod jobs;
pub(crate) mod mail;
pub(crate) mod net;
pub(crate) mod oast;
pub(crate) mod pack;
mod payloads;
pub(crate) mod persona;
mod pool;
mod porting;
mod report;
pub(crate) mod rewrite;
mod scope;
pub(crate) mod seq;
mod session;
pub(crate) mod tap;
pub(crate) mod vault;
mod ws;

use kage_script::{CallError, Registry};
use serde_json::Value;

use crate::daemon::Cx;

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
    pool::register(&mut r);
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
