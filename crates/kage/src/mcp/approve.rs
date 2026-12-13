//! The approval gate: calls the policy covers are confirmed with the user through elicitation,
//! as an `input_required` round trip on 2026-07-28 and a server request before it.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use kage_script::Effect;
use rmcp::RoleServer;
use rmcp::model::{
    CallToolRequestParams, ElicitRequest, ElicitRequestParams, ElicitResult, ElicitationAction,
    InputRequest, InputRequiredResult, JsonObject,
};
use rmcp::service::RequestContext;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::{Inner, Policy};

/// How long an approval prompt waits for its answer.
const PROMPT_TTL: Duration = Duration::from_secs(600);
/// Most prompts awaiting a retry at once; the oldest go first.
const MAX_PENDING: usize = 256;
/// The `inputRequests` key of the approval prompt.
const KEY: &str = "approval";

/// An approval prompt awaiting its `input_required` retry.
pub(super) struct Pending {
    /// [`binding`] of the call it asked about.
    bound: [u8; 32],
    created: Instant,
}

/// What an approval covers: SHA-256 of the tool name and its whole arguments as canonical
/// JSON (key-sorted maps), so the retry must be the very call approved: same session, same
/// arguments past what the prompt shows.
fn binding(name: &str, args: Option<&JsonObject>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([0]);
    match args {
        Some(a) => h.update(
            serde_json::to_vec(&canonical(&serde_json::Value::Object(a.clone())))
                .unwrap_or_default(),
        ),
        None => h.update(b"{}"),
    }
    h.finalize().into()
}

/// `v` with every object's keys sorted, whatever serde_json's `preserve_order` (the desktop
/// app turns it on for whole-workspace builds).
fn canonical(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut e: Vec<_> = m.iter().collect();
            e.sort_unstable_by(|a, b| a.0.cmp(b.0));
            Value::Object(
                e.into_iter()
                    .map(|(k, v)| (k.clone(), canonical(v)))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(canonical).collect()),
        _ => v.clone(),
    }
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

/// Whether the policy asks before a call with `effect`; `Err` when it must but this client
/// cannot be asked. A `cross`-session call (one acting as a session this client did not open)
/// is always asked unless the operator chose `--approve none`.
fn must_ask(
    sh: &Inner,
    ctx: &RequestContext<RoleServer>,
    what: &str,
    effect: Effect,
    cross: bool,
) -> Result<bool, String> {
    let can_prompt = ctx
        .client_capabilities()
        .is_some_and(|c| c.elicitation.is_some());
    let policy = match sh.policy {
        Policy::Auto if can_prompt => Policy::Sends,
        p => p,
    };
    if !needed(policy, effect) && !(cross && policy != Policy::None) {
        return Ok(false);
    }
    if !can_prompt {
        return Err(format!(
            "approval required for {what} ({}), but this MCP client cannot prompt (no elicitation capability); restart kage mcp with --approve none to allow it",
            effect.as_str()
        ));
    }
    Ok(true)
}

/// Whether the client speaks 2026-07-28 (`input_required` round trips, no server requests).
fn mrtr(ctx: &RequestContext<RoleServer>) -> bool {
    ctx.protocol_version().is_some_and(|v| !v.has_initialize())
}

/// Asks with a server-initiated elicitation request (before 2026-07-28).
async fn elicit(
    ctx: &RequestContext<RoleServer>,
    what: &str,
    effect: Effect,
) -> Result<(), String> {
    match ctx
        .peer
        .create_elicitation_with_timeout(prompt(what, effect), Some(PROMPT_TTL))
        .await
    {
        Ok(r) if approved(&r) => Ok(()),
        Ok(_) => Err(format!("the user declined {what}")),
        Err(_) => Err(format!("no answer to the approval prompt for {what}")),
    }
}

/// Asks the user to allow `what` when the policy covers `effect`.
pub(super) async fn gate(
    sh: &Inner,
    request: &CallToolRequestParams,
    ctx: &RequestContext<RoleServer>,
    what: &str,
    effect: Effect,
    cross: bool,
) -> Gate {
    match must_ask(sh, ctx, what, effect, cross) {
        Err(why) => Gate::Refuse(why),
        Ok(false) => Gate::Go,
        Ok(true) if mrtr(ctx) => round_trip(sh, request, what, effect),
        Ok(true) => match elicit(ctx, what, effect).await {
            Ok(()) => Gate::Go,
            Err(why) => Gate::Refuse(why),
        },
    }
}

/// The gate of a request that cannot carry an `input_required` answer (`tasks/cancel`):
/// a server elicitation before 2026-07-28, a refusal on it.
pub(super) async fn confirm(
    sh: &Inner,
    ctx: &RequestContext<RoleServer>,
    what: &str,
    effect: Effect,
) -> Result<(), String> {
    if !must_ask(sh, ctx, what, effect, false)? {
        return Ok(());
    }
    if mrtr(ctx) {
        return Err(format!(
            "approval required for {what} ({}); tasks/cancel cannot carry the approval: cancel through the `call` tool with func job.cancel",
            effect.as_str()
        ));
    }
    elicit(ctx, what, effect).await
}

/// The 2026-07-28 gate: a retry carrying the answer to our prompt goes (or is refused);
/// anything else gets a new prompt.
fn round_trip(sh: &Inner, request: &CallToolRequestParams, what: &str, effect: Effect) -> Gate {
    let bound = binding(&request.name, request.arguments.as_ref());
    let mut pending = sh.approvals.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    pending.retain(|_, p| now.duration_since(p.created) < PROMPT_TTL);
    // Single use: the presented nonce is spent whether or not it matches this call.
    let asked = request
        .request_state
        .as_deref()
        .and_then(|n| pending.remove(n))
        .is_some_and(|p| p.bound == bound);
    if asked {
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
            bound,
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

    fn args(v: serde_json::Value) -> JsonObject {
        v.as_object().cloned().expect("an object")
    }

    #[test]
    fn the_binding_is_canonical_and_unclipped() {
        let a = args(json!({"func": "f", "args": {"x": 1, "y": 2}}));
        let b: JsonObject = serde_json::from_str(r#"{"args":{"y":2,"x":1},"func":"f"}"#).unwrap();
        assert_eq!(binding("call", Some(&a)), binding("call", Some(&b)));
        let long = |tail: &str| args(json!({"code": format!("{}{tail}", "a".repeat(5000))}));
        assert_ne!(
            binding("exec", Some(&long("1"))),
            binding("exec", Some(&long("2")))
        );
        assert_ne!(binding("exec", None), binding("call", None));
    }

    fn request(arguments: serde_json::Value, state: Option<&str>) -> CallToolRequestParams {
        let mut v = json!({"name": "call", "arguments": arguments});
        if let Some(n) = state {
            v["requestState"] = json!(n);
            v["inputResponses"] =
                json!({"approval": {"action": "accept", "content": {"approve": true}}});
        }
        serde_json::from_value(v).expect("a call request")
    }

    fn ask_state(g: Gate) -> String {
        match g {
            Gate::Ask(r) => r.request_state.expect("a nonce"),
            Gate::Go => panic!("went without asking"),
            Gate::Refuse(w) => panic!("refused: {w}"),
        }
    }

    #[test]
    fn an_approval_covers_only_the_call_it_was_asked_for() {
        let sh = Inner::for_tests(Policy::Sends);
        let call = json!({"func": "http.send", "args": {"url": "https://a.test/"}});
        let n = ask_state(round_trip(
            &sh,
            &request(call.clone(), None),
            "x",
            Effect::Sends,
        ));
        let mut other = call.clone();
        other["session"] = json!("kage://s/other");
        let n2 = ask_state(round_trip(
            &sh,
            &request(other, Some(&n)),
            "x",
            Effect::Sends,
        ));
        // The first nonce was spent on the mismatched retry.
        ask_state(round_trip(
            &sh,
            &request(call.clone(), Some(&n)),
            "x",
            Effect::Sends,
        ));
        let _ = n2;
        let fresh = ask_state(round_trip(
            &sh,
            &request(call.clone(), None),
            "x",
            Effect::Sends,
        ));
        assert!(matches!(
            round_trip(&sh, &request(call, Some(&fresh)), "x", Effect::Sends),
            Gate::Go
        ));
    }

    #[test]
    fn the_prompt_is_a_form() {
        let v = serde_json::to_value(prompt("exec", Effect::Sends)).expect("serializes");
        assert_eq!(v["mode"], "form");
        assert_eq!(v["requestedSchema"]["required"], json!(["approve"]));
    }
}
