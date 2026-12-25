//! A notification of failed requests to the embedder.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use kage_engine::{Flow, ProxyError, ProxyErrorKind};

use crate::store::Traffic;

/// One proxied request as a [`FailureHook`] sees it.
#[derive(Debug, Clone)]
pub struct FailedRequest<'a> {
    /// Source tag of the client, never empty.
    pub tag: &'a str,
    /// Method of the request.
    pub method: &'a str,
    /// Absolute URL of the request.
    pub url: String,
}

/// Called when a tagged request failed before an exchange was recorded: a dial, I/O, TLS or
/// other upstream failure.
pub type FailureHook = Arc<dyn Fn(&FailedRequest<'_>) + Send + Sync>;

impl Traffic {
    /// Sets (or clears) the hook notified of failed tagged requests.
    pub fn set_failure_hook(&self, hook: Option<FailureHook>) {
        *self.failure_hook.write().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// Tells the failure hook about `flow`'s failure `err`; requests without a tag, policy
    /// blocks, proxy authentication demands and protocol errors are not reported.
    pub(crate) fn failed(&self, tag: &str, flow: &Flow, err: &ProxyError) {
        if tag.is_empty() || err.kind() == ProxyErrorKind::Protocol {
            return;
        }
        if matches!(
            err,
            ProxyError::Blocked { .. } | ProxyError::ProxyAuthRequired(_)
        ) {
            return;
        }
        let hook = self
            .failure_hook
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(hook) = hook else {
            return;
        };
        let req = FailedRequest {
            tag,
            method: &flow.request.method,
            url: flow.request.url.to_string(),
        };
        let _ = catch_unwind(AssertUnwindSafe(|| hook(&req)));
    }
}
