//! Runs addon hooks for request and response events.

use std::sync::Arc;

use crate::addon::Addon;
use crate::error::ProxyError;
use crate::flow::Flow;

pub(super) async fn run_request_headers(addons: &[Arc<dyn Addon>], mut flow: Flow) -> (Flow, bool) {
    if addons.is_empty() {
        return (flow, false);
    }
    let addons = addons.to_vec();
    let fallback_ctx = Arc::clone(&flow.conn_context);
    let fallback_req = flow.request.clone();
    let fallback_id = flow.id;
    match tokio::task::spawn_blocking(move || {
        for addon in &addons {
            addon.request_headers(&mut flow);
            if flow.response.is_some() {
                return (flow, true);
            }
        }
        (flow, false)
    })
    .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!("addon panicked in request_headers: {err}");
            (
                Flow::new(fallback_ctx, fallback_req).with_id(fallback_id),
                false,
            )
        }
    }
}

pub(super) async fn run_request_hook(addons: &[Arc<dyn Addon>], mut flow: Flow) -> (Flow, bool) {
    if addons.is_empty() {
        return (flow, false);
    }
    let addons = addons.to_vec();
    let fallback_ctx = Arc::clone(&flow.conn_context);
    let fallback_req = flow.request.clone();
    let fallback_id = flow.id;
    match tokio::task::spawn_blocking(move || {
        for addon in &addons {
            addon.request(&mut flow);
            if flow.response.is_some() {
                return (flow, true);
            }
        }
        (flow, false)
    })
    .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!("addon panicked in request: {err}");
            (
                Flow::new(fallback_ctx, fallback_req).with_id(fallback_id),
                false,
            )
        }
    }
}

pub(super) async fn run_response_headers(
    addons: &[Arc<dyn Addon>],
    mut flow: Flow,
) -> (Flow, bool) {
    if addons.is_empty() {
        return (flow, false);
    }
    let addons = addons.to_vec();
    let fallback_ctx = Arc::clone(&flow.conn_context);
    let fallback_req = flow.request.clone();
    let fallback_resp = flow.response.clone();
    let fallback_id = flow.id;
    match tokio::task::spawn_blocking(move || {
        for addon in &addons {
            addon.response_headers(&mut flow);
            if flow.response.as_ref().is_some_and(|r| r.body.is_some()) {
                return (flow, true);
            }
        }
        (flow, false)
    })
    .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!("addon panicked in response_headers: {err}");
            let mut f = Flow::new(fallback_ctx, fallback_req).with_id(fallback_id);
            f.response = fallback_resp;
            (f, false)
        }
    }
}

pub(super) async fn run_sse_start(addons: &[Arc<dyn Addon>], mut flow: Flow) -> Flow {
    if addons.is_empty() {
        return flow;
    }
    let addons = addons.to_vec();
    let fallback_ctx = Arc::clone(&flow.conn_context);
    let fallback_req = flow.request.clone();
    let fallback_resp = flow.response.clone();
    let fallback_sse = flow.sse.clone();
    let fallback_id = flow.id;
    match tokio::task::spawn_blocking(move || {
        for addon in &addons {
            addon.sse_start(&mut flow);
        }
        flow
    })
    .await
    {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!("addon panicked in sse_start: {err}");
            let mut f = Flow::new(fallback_ctx, fallback_req).with_id(fallback_id);
            f.response = fallback_resp;
            f.sse = fallback_sse;
            f.stream = true;
            f
        }
    }
}

pub(super) async fn run_response_hook(addons: &[Arc<dyn Addon>], mut flow: Flow) -> Flow {
    if addons.is_empty() {
        return flow;
    }
    let addons = addons.to_vec();
    let fallback_ctx = Arc::clone(&flow.conn_context);
    let fallback_req = flow.request.clone();
    let fallback_resp = flow.response.clone();
    let fallback_id = flow.id;
    match tokio::task::spawn_blocking(move || {
        for addon in &addons {
            addon.response(&mut flow);
        }
        flow
    })
    .await
    {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!("addon panicked in response: {err}");
            let mut f = Flow::new(fallback_ctx, fallback_req).with_id(fallback_id);
            f.response = fallback_resp;
            f
        }
    }
}

pub(super) async fn run_request_error(addons: &[Arc<dyn Addon>], flow: &Flow, err: &ProxyError) {
    for addon in addons {
        addon.request_error(flow, err);
    }
}
