//! Runs addon hooks for request and response events.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use crate::addon::Addon;
use crate::error::ProxyError;
use crate::flow::Flow;

pub(super) async fn run_request_headers(addons: &[Arc<dyn Addon>], mut flow: Flow) -> (Flow, bool) {
    if addons.is_empty() {
        return (flow, false);
    }
    let addons = addons.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut short_circuit = false;
        for addon in &addons {
            match catch_unwind(AssertUnwindSafe(|| addon.request_headers(&mut flow))) {
                Ok(()) => {
                    if flow.response.is_some() {
                        short_circuit = true;
                        break;
                    }
                }
                Err(_) => {
                    tracing::warn!("addon panicked in request_headers");
                }
            }
        }
        (flow, short_circuit)
    })
    .await
    .expect("catch_unwind prevents panics inside request_headers")
}

pub(super) async fn run_request_hook(addons: &[Arc<dyn Addon>], mut flow: Flow) -> (Flow, bool) {
    if addons.is_empty() {
        return (flow, false);
    }
    let addons = addons.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut short_circuit = false;
        for addon in &addons {
            match catch_unwind(AssertUnwindSafe(|| addon.request(&mut flow))) {
                Ok(()) => {
                    if flow.response.is_some() {
                        short_circuit = true;
                        break;
                    }
                }
                Err(_) => {
                    tracing::warn!("addon panicked in request");
                }
            }
        }
        (flow, short_circuit)
    })
    .await
    .expect("catch_unwind prevents panics inside request")
}

pub(super) async fn run_response_headers(
    addons: &[Arc<dyn Addon>],
    mut flow: Flow,
) -> (Flow, bool) {
    if addons.is_empty() {
        return (flow, false);
    }
    let addons = addons.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut short_circuit = false;
        for addon in &addons {
            match catch_unwind(AssertUnwindSafe(|| addon.response_headers(&mut flow))) {
                Ok(()) => {
                    if flow.response.as_ref().is_some_and(|r| r.body.is_some()) {
                        short_circuit = true;
                        break;
                    }
                }
                Err(_) => {
                    tracing::warn!("addon panicked in response_headers");
                }
            }
        }
        (flow, short_circuit)
    })
    .await
    .expect("catch_unwind prevents panics inside response_headers")
}

pub(super) async fn run_sse_start(addons: &[Arc<dyn Addon>], mut flow: Flow) -> Flow {
    if addons.is_empty() {
        return flow;
    }
    let addons = addons.to_vec();
    tokio::task::spawn_blocking(move || {
        for addon in &addons {
            if catch_unwind(AssertUnwindSafe(|| addon.sse_start(&mut flow))).is_err() {
                tracing::warn!("addon panicked in sse_start");
            }
        }
        flow
    })
    .await
    .expect("catch_unwind prevents panics inside sse_start")
}

pub(super) async fn run_response_hook(addons: &[Arc<dyn Addon>], mut flow: Flow) -> Flow {
    if addons.is_empty() {
        return flow;
    }
    let addons = addons.to_vec();
    tokio::task::spawn_blocking(move || {
        for addon in &addons {
            if catch_unwind(AssertUnwindSafe(|| addon.response(&mut flow))).is_err() {
                tracing::warn!("addon panicked in response");
            }
        }
        flow
    })
    .await
    .expect("catch_unwind prevents panics inside response")
}

pub(super) async fn run_request_error(addons: &[Arc<dyn Addon>], flow: &Flow, err: &ProxyError) {
    for addon in addons {
        addon.request_error(flow, err);
    }
}
