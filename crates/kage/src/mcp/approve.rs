//! The approval gate: calls the policy covers are confirmed with the user through elicitation,
//! as an `input_required` round trip on 2026-07-28 and a server request before it.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use kage_script::Effect;
use rmcp::RoleServer;
use rmcp::model::{
    CallToolRequestParams, ElicitRequest, ElicitRequestParams, ElicitResult, ElicitationAction,
    InputRequest, InputRequiredResult,
};
use rmcp::service::RequestContext;
use serde_json::json;

use super::{Inner, Policy};

/// How long an approval prompt waits for its answer.
const PROMPT_TTL: Duration = Duration::from_secs(600);
/// Most prompts awaiting a retry at once; the oldest go first.
const MAX_PENDING: usize = 256;
/// The `inputRequests` key of the approval prompt.
const KEY: &str = "approval";

/// An approval prompt awaiting its `input_required` retry.
pub(super) struct Pending {
    what: String,
    created: Instant,
}

/// What a call does next.
pub(super) enum Gate {
    Go,
    /// Not allowed: the text says why.
    Refuse(String),
    /// Ask the client (2026-07-28): retry with the answer.
    Ask(InputRequiredResult),
}

/// Whether `policy` asks before a call with `effect`.
fn needed(policy: Policy, effect: Effect) -> bool {
    match policy {
        Policy::None | Policy::Auto => false,
        Policy::Sends => effect == Effect::Sends,
        Policy::Mutates => effect != Effect::Reads,
    }
}

/// An elicitation answer approves only when accepted with `approve: true` (a missing or
/// malformed field is a no).
fn approved(r: &ElicitResult) -> bool {
    r.action == ElicitationAction::Accept
        && r.content.as_ref().and_then(|c| c.get("approve")) == Some(&json!(true))
}

fn prompt(what: &str, effect: Effect) -> ElicitRequestParams {
    serde_json::from_value(json!({
        "mode": "form",
        "message": format!("kage wants to run {what} ({}). Allow?", effect.as_str()),
        "requestedSchema": {
            "type": "object",
            "properties": {"approve": {"type": "boolean", "title": "Allow", "default": true}},
            "required": ["approve"],
        },
    }))
    .expect("the approval form is a valid elicitation")
}

fn nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Asks the user to allow `what` when the policy covers `effect`.
pub(super) async fn gate(
    sh: &Inner,
    request: &CallToolRequestParams,
    ctx: &RequestContext<RoleServer>,
    what: &str,
    effect: Effect,
) -> Gate {
    let can_prompt = ctx
        .client_capabilities()
        .is_some_and(|c| c.elicitation.is_some());
    let policy = match sh.policy {
        Policy::Auto if can_prompt => Policy::Sends,
        p => p,
    };
    if !needed(policy, effect) {
        return Gate::Go;
    }
    if !can_prompt {
        return Gate::Refuse(format!(
            "approval required for {what} ({}), but this MCP client cannot prompt (no elicitation capability); restart kage mcp with --approve none to allow it",
            effect.as_str()
        ));
    }
    let mrtr = ctx.protocol_version().is_some_and(|v| !v.has_initialize());
    if mrtr {
        return round_trip(sh, request, what, effect);
    }
    match ctx
        .peer
        .create_elicitation_with_timeout(prompt(what, effect), Some(PROMPT_TTL))
        .await
    {
        Ok(r) if approved(&r) => Gate::Go,
        Ok(_) => Gate::Refuse(format!("the user declined {what}")),
        Err(_) => Gate::Refuse(format!("no answer to the approval prompt for {what}")),
    }
}

/// The 2026-07-28 gate: a retry carrying the answer to our prompt goes (or is refused);
/// anything else gets a new prompt.
fn round_trip(sh: &Inner, request: &CallToolRequestParams, what: &str, effect: Effect) -> Gate {
    let mut pending = sh.approvals.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    pending.retain(|_, p| now.duration_since(p.created) < PROMPT_TTL);
    let asked = request
        .request_state
        .as_deref()
        .is_some_and(|n| pending.get(n).is_some_and(|p| p.what == what));
    if asked {
        if let Some(n) = request.request_state.as_deref() {
            pending.remove(n);
        }
        let answer = request
            .input_responses
            .as_ref()
            .and_then(|r| r.get(KEY))
            .cloned()
            .map(serde_json::from_value::<ElicitResult>);
        match answer {
            Some(Ok(r)) if approved(&r) => return Gate::Go,
            Some(_) => return Gate::Refuse(format!("the user declined {what}")),
            // No answer: ask again.
            None => {}
        }
    }
    while pending.len() >= MAX_PENDING {
        let Some(oldest) = pending
            .iter()
            .min_by_key(|(_, p)| p.created)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        pending.remove(&oldest);
    }
    let id = nonce();
    pending.insert(
        id.clone(),
        Pending {
            what: what.to_owned(),
            created: now,
        },
    );
    let ask = InputRequest::Elicitation(ElicitRequest::new(prompt(what, effect)));
    Gate::Ask(InputRequiredResult::new(
        Some(BTreeMap::from([(KEY.to_owned(), ask)])),
        Some(id),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(v: serde_json::Value) -> ElicitResult {
        serde_json::from_value(v).expect("an elicitation result")
    }

    #[test]
    fn approval_needs_an_explicit_yes() {
        assert!(!approved(&answer(
            json!({"action": "accept", "content": {}})
        )));
        assert!(!approved(&answer(
            json!({"action": "accept", "content": {"approve": "yes"}})
        )));
        assert!(!approved(&answer(
            json!({"action": "decline", "content": {"approve": true}})
        )));
        assert!(approved(&answer(
            json!({"action": "accept", "content": {"approve": true}})
        )));
    }

    #[test]
    fn the_prompt_is_a_form() {
        let v = serde_json::to_value(prompt("exec", Effect::Sends)).expect("serializes");
        assert_eq!(v["mode"], "form");
        assert_eq!(v["requestedSchema"]["required"], json!(["approve"]));
    }
}
