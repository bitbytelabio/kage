//! GraphQL engine fingerprinting by error-message probes (graphw00f technique).

use serde::Serialize;
use serde_json::Value;

use super::{GqlReply, empty_query_body, post, post_raw, send};
use crate::http::Transport;

/// Probe documents in send order; `None` sends `{"query": ""}`.
const PROBES: [Option<&str>; 8] = [
    Some("query @skip { __typename }"),
    Some("query @deprecated { __typename }"),
    Some("query { __schema }"),
    Some("queryy  {__typename}"),
    None,
    Some("query { __typename @abc }"),
    Some("query { __typename {"),
    Some("aaa"),
];

/// A probe and what it got back.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeAttempt {
    pub probe: String,
    pub status: u16,
    pub first_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Fingerprint {
    /// Engine name, or `unknown`.
    pub engine: String,
    /// The probe that identified it.
    pub probe: Option<String>,
    /// The matching error message.
    pub evidence: Option<String>,
    pub attempts: Vec<ProbeAttempt>,
}

fn any_error<'a>(r: &'a GqlReply, needle: &str) -> Option<&'a str> {
    r.errors
        .iter()
        .find(|e| e.contains(needle))
        .map(String::as_str)
}

fn has_extension_code(r: &GqlReply, code: &str) -> bool {
    r.json
        .as_ref()
        .and_then(|j| j.get("errors"))
        .and_then(Value::as_array)
        .is_some_and(|errs| {
            errs.iter().any(|e| {
                e.get("extensions")
                    .and_then(|x| x.get("code"))
                    .and_then(Value::as_str)
                    == Some(code)
            })
        })
}

/// Engine identified by probe `index` from `r`, with the evidence message.
pub fn match_probe(index: usize, r: &GqlReply) -> Option<(&'static str, String)> {
    let hit = |needle: &str| any_error(r, needle).map(str::to_owned);
    match index {
        0 => {
            if let Some(e) = hit("MisplacedDirective") {
                return Some(("aws-appsync", e));
            }
            if let Some(e) = hit("Directive \"@skip\" argument \"if\" of type \"Boolean!\" is required") {
                let engine = if has_extension_code(r, "GRAPHQL_VALIDATION_FAILED") {
                    "apollo"
                } else {
                    "graphql-js"
                };
                return Some((engine, e));
            }
            hit("Directive 'skip' may not be used on Query.").map(|e| ("graphql-dotnet", e))
        }
        1 => hit("'@deprecated' can't be applied to queries")
            .map(|e| ("graphql-ruby", e))
            .or_else(|| hit("Directive \"@deprecated\" may not be used on QUERY.").map(|e| ("graphql-js", e))),
        2 => hit("missing selection set for \"__Schema\"").map(|e| ("hasura", e)),
        3 => hit("Unexpected token: Name.").map(|e| ("hotchocolate", e)).or_else(|| {
            r.json
                .as_ref()
                .and_then(|j| j.get("syntaxError"))
                .and_then(Value::as_str)
                .filter(|s| s.contains("Syntax error while parsing GraphQL query"))
                .map(|s| ("sangria", s.to_owned()))
        }),
        4 => hit("The query must be a string.").map(|e| ("ariadne", e)).or_else(|| {
            hit("GraphQL Request must include at least one of those two parameters: \"query\" or \"queryId\"")
                .map(|e| ("wpgraphql|lighthouse|graphql-php", e))
        }),
        5 => {
            let no_data = r.json.as_ref().is_some_and(|j| j.get("data").is_none());
            hit("Unknown directive '@abc'.")
                .filter(|_| no_data)
                .map(|e| ("ariadne", e))
        }
        6 => hit("expected at least one definition")
            .map(|e| ("gqlgen", e))
            .or_else(|| hit("expected executable_definition").map(|e| ("tailcall", e))),
        7 => hit("Syntax Error GraphQL (1:1)").map(|e| ("graphene", e)),
        _ => None,
    }
}

/// Sends the probes in order until one identifies the engine (at most 8 requests).
pub async fn fingerprint(
    t: &dyn Transport,
    url: &str,
    headers: &[(String, String)],
) -> Result<Fingerprint, String> {
    let mut attempts = Vec::new();
    let mut first_error = None;
    for (i, probe) in PROBES.iter().enumerate() {
        let reply = match probe {
            Some(q) => post(t, url, headers, q).await,
            None => send(t, post_raw(url, headers, &empty_query_body())).await,
        };
        let label = probe.unwrap_or("(empty query)").to_owned();
        let reply = match reply {
            Ok(r) => r,
            Err(e) => {
                attempts.push(ProbeAttempt {
                    probe: label,
                    status: 0,
                    first_error: Some(format!("error: {e}")),
                });
                first_error.get_or_insert(e);
                continue;
            }
        };
        attempts.push(ProbeAttempt {
            probe: label.clone(),
            status: reply.status,
            first_error: reply.errors.first().cloned(),
        });
        if let Some((engine, evidence)) = match_probe(i, &reply) {
            return Ok(Fingerprint {
                engine: engine.into(),
                probe: Some(label),
                evidence: Some(evidence),
                attempts,
            });
        }
    }
    if attempts.iter().all(|a| a.status == 0) {
        return Err(first_error.unwrap_or_else(|| "no request sent".into()));
    }
    Ok(Fingerprint {
        engine: "unknown".into(),
        probe: None,
        evidence: None,
        attempts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(body: &str) -> GqlReply {
        GqlReply::from_body(200, body.as_bytes().to_vec(), false)
    }

    #[test]
    fn matcher_table() {
        let cases: &[(usize, &str, Option<&str>)] = &[
            (
                0,
                r#"{"errors":[{"message":"Validation error of type MisplacedDirective"}]}"#,
                Some("aws-appsync"),
            ),
            (
                0,
                r#"{"errors":[{"message":"Directive \"@skip\" argument \"if\" of type \"Boolean!\" is required, but it was not provided."}]}"#,
                Some("graphql-js"),
            ),
            (
                0,
                r#"{"errors":[{"message":"Directive \"@skip\" argument \"if\" of type \"Boolean!\" is required, but it was not provided.","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}"#,
                Some("apollo"),
            ),
            (
                0,
                r#"{"errors":[{"message":"Directive 'skip' may not be used on Query."}]}"#,
                Some("graphql-dotnet"),
            ),
            (
                1,
                r#"{"errors":[{"message":"'@deprecated' can't be applied to queries (allowed: fields)"}]}"#,
                Some("graphql-ruby"),
            ),
            (
                2,
                r#"{"errors":[{"message":"missing selection set for \"__Schema\""}]}"#,
                Some("hasura"),
            ),
            (
                3,
                r#"{"errors":[{"message":"Unexpected token: Name."}]}"#,
                Some("hotchocolate"),
            ),
            (
                3,
                r#"{"syntaxError":"Syntax error while parsing GraphQL query. Invalid input"}"#,
                Some("sangria"),
            ),
            (
                4,
                r#"{"errors":[{"message":"The query must be a string."}]}"#,
                Some("ariadne"),
            ),
            (
                5,
                r#"{"errors":[{"message":"Unknown directive '@abc'."}]}"#,
                Some("ariadne"),
            ),
            (
                5,
                r#"{"data":null,"errors":[{"message":"Unknown directive '@abc'."}]}"#,
                None,
            ),
            (
                6,
                r#"{"errors":[{"message":"expected at least one definition, found {"}]}"#,
                Some("gqlgen"),
            ),
            (
                7,
                r#"{"errors":[{"message":"Syntax Error GraphQL (1:1) Unexpected Name \"aaa\""}]}"#,
                Some("graphene"),
            ),
            (7, r#"{"errors":[{"message":"other"}]}"#, None),
        ];
        for (i, body, want) in cases {
            assert_eq!(
                match_probe(*i, &reply(body)).map(|m| m.0),
                *want,
                "probe {i}: {body}"
            );
        }
    }
}
