//! MCP tasks backed by kage jobs: the task id is the job id.

use kage_script::Effect;
use rmcp::ErrorData as McpError;
use rmcp::RoleServer;
use rmcp::model::{DetailedTask, GetTaskResult, JsonObject, Task, TaskPayload, TaskStatus};
use rmcp::service::RequestContext;
use serde_json::{Value, json};

use super::Inner;
use super::approve;
use super::tools::{call_fn, call_summary, effect_of};

/// Suggested `tasks/get` polling interval.
const POLL_MS: u64 = 2000;

fn rfc3339(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix, 0)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// The seed task of a job that just started.
pub(super) fn started(job: i64) -> Task {
    let t = now();
    Task::new(job.to_string(), TaskStatus::Working, t.clone(), t).with_poll_interval_ms(POLL_MS)
}

fn object(v: Value) -> JsonObject {
    match v {
        Value::Object(m) => m,
        _ => JsonObject::new(),
    }
}

/// The task view of a `job.show` result.
fn task_of(id: &str, job: &Value) -> DetailedTask {
    let created = job["created"].as_i64().unwrap_or(0);
    let finished = job["finished"].as_i64().unwrap_or(0);
    let updated = if finished > 0 {
        rfc3339(finished)
    } else {
        now()
    };
    let mut task = Task::new(id, TaskStatus::Working, rfc3339(created), updated)
        .with_poll_interval_ms(POLL_MS);
    let state = job["state"].as_str().unwrap_or_default();
    let payload = match state {
        "paused" => {
            task = task.with_status_message("paused");
            TaskPayload::Working
        }
        // The result has the shape of the call that started the task: a tool result.
        "done" => TaskPayload::Completed {
            result: object(json!({
                "content": [{"type": "text", "text": serde_json::to_string_pretty(job).unwrap_or_default()}],
                "structuredContent": job,
                "isError": false,
            })),
        },
        // Finished, but degraded: a tool result flagged as an error.
        "partial" => {
            task = task.with_status_message("partial");
            TaskPayload::Completed {
                result: object(json!({
                    "content": [{"type": "text", "text": format!("partial: {}", serde_json::to_string_pretty(job).unwrap_or_default())}],
                    "structuredContent": job,
                    "isError": true,
                })),
            }
        }
        "failed" | "interrupted" => {
            let message = match job["error"].as_str() {
                Some(e) if !e.is_empty() => e.to_owned(),
                _ if state == "interrupted" => "interrupted; job.resume continues it".to_owned(),
                _ => "failed".to_owned(),
            };
            TaskPayload::Failed {
                error: object(json!({"code": -32603, "message": message})),
            }
        }
        "cancelled" => TaskPayload::Cancelled,
        _ => TaskPayload::Working,
    };
    DetailedTask::new(task, payload)
}

fn job_arg(task_id: &str) -> Result<String, McpError> {
    task_id
        .parse::<i64>()
        .map(|n| n.to_string())
        .map_err(|_| McpError::invalid_params(format!("no task {task_id}"), None))
}

fn kage_err(e: &kage_rpc::RpcError) -> McpError {
    if e.code == "not_found" {
        McpError::invalid_params(e.message.clone(), None)
    } else {
        McpError::internal_error(format!("{}: {}", e.code, e.message), None)
    }
}

pub(super) async fn get(sh: &Inner, task_id: &str) -> Result<GetTaskResult, McpError> {
    let job = job_arg(task_id)?;
    let v = call_fn(sh, sh.key.clone(), "job.show", json!({"job": job}), None)
        .await
        .map_err(|e| kage_err(&e))?;
    Ok(GetTaskResult::new(task_of(task_id, &v)))
}

pub(super) async fn cancel(
    sh: &Inner,
    task_id: &str,
    ctx: &RequestContext<RoleServer>,
) -> Result<(), McpError> {
    let job = job_arg(task_id)?;
    let args = json!({"job": job});
    approve::confirm(
        sh,
        ctx,
        &call_summary("job.cancel", &args),
        effect_of("job.cancel", &args).unwrap_or(Effect::Sends),
    )
    .await
    .map_err(|w| McpError::invalid_request(w, None))?;
    call_fn(sh, sh.key.clone(), "job.cancel", args, None)
        .await
        .map(drop)
        .map_err(|e| kage_err(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_states_map_to_task_states() {
        let job = |state: &str| json!({"state": state, "created": 1_700_000_000, "finished": 0, "error": ""});
        assert_eq!(task_of("1", &job("running")).status(), TaskStatus::Working);
        let paused = task_of("1", &job("paused"));
        assert_eq!(
            (paused.status(), paused.task.status_message.as_deref()),
            (TaskStatus::Working, Some("paused"))
        );
        assert_eq!(task_of("1", &job("done")).status(), TaskStatus::Completed);
        let partial = task_of("1", &job("partial"));
        assert_eq!(partial.status(), TaskStatus::Completed);
        assert!(matches!(
            &partial.payload,
            TaskPayload::Completed { result } if result["isError"] == json!(true)
        ));
        let interrupted = task_of("1", &job("interrupted"));
        assert_eq!(interrupted.status(), TaskStatus::Failed);
        assert!(matches!(
            &interrupted.payload,
            TaskPayload::Failed { error } if error["message"].as_str().is_some_and(|m| m.contains("job.resume"))
        ));
        assert_eq!(
            task_of("1", &job("cancelled")).status(),
            TaskStatus::Cancelled
        );
        assert_eq!(
            task_of("1", &job("done")).task.created_at,
            "2023-11-14T22:13:20Z"
        );
    }
}
