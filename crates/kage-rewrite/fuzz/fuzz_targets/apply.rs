//! `Set::compile` and one to three chained `Set::apply` phases keep the documented properties
//! of the result and the trace.
#![no_main]

mod common;

use std::sync::Arc;

use arbitrary::{Result, Unstructured};
use kage_rewrite::{
    ErrorLog, Input, OUTCOME_APPLIED, OUTCOME_ERROR, OUTCOME_SKIPPED, Options, PHASE_REQUEST,
    Request, Response, RewriteRule, Set, validate,
};
use libfuzzer_sys::fuzz_target;

/// How a step classifies bodies as binary.
#[derive(Debug, Clone, Copy)]
enum Binary {
    /// The engine's default: a NUL byte in the first 512 bytes.
    Default,
    Never,
    Always,
    ContentType,
}

#[derive(Debug)]
struct Step {
    phase: String,
    request: Request,
    response: Response,
    stream: bool,
    binary: Binary,
    /// Feed the previous step's result instead of `request` and `response`.
    chain: bool,
}

fn generate(u: &mut Unstructured<'_>) -> Result<(Vec<RewriteRule>, Vec<u8>, Vec<Step>)> {
    let rules = (0..u.int_in_range(1..=5)?)
        .map(|_| common::rule(u))
        .collect::<Result<_>>()?;
    let trace_key = if u.ratio(1, 2)? {
        common::pick(u, common::KEYS)?.into_bytes()
    } else {
        Vec::new()
    };
    let mut steps = Vec::new();
    for i in 0..u.int_in_range(1..=3)? {
        steps.push(Step {
            phase: common::phase(u)?,
            request: common::request(u)?,
            response: common::response(u)?,
            stream: u.ratio(1, 8)?,
            binary: *u.choose(&[
                Binary::Default,
                Binary::Default,
                Binary::Never,
                Binary::Always,
                Binary::ContentType,
            ])?,
            chain: i > 0 && u.ratio(1, 2)?,
        });
    }
    Ok((rules, trace_key, steps))
}

fn never(_: &[u8], _: &[u8]) -> bool {
    false
}

fn always(_: &[u8], _: &[u8]) -> bool {
    true
}

fn zip_content_type(content_type: &[u8], _: &[u8]) -> bool {
    content_type == b"application/zip"
}

fuzz_target!(|data: &[u8]| {
    let Ok((rules, trace_key, steps)) = generate(&mut Unstructured::new(data)) else {
        return;
    };
    let set = Set::compile(
        &rules,
        Options {
            trace_key,
            errors: Some(Arc::new(ErrorLog::default())),
        },
    );
    let enabled: Vec<&RewriteRule> = rules.iter().filter(|r| r.enabled).collect();
    let valid = enabled.iter().filter(|r| validate(r).is_ok()).count();
    assert_eq!(set.len("request") + set.len("response"), valid);
    for r in &enabled {
        if validate(r).is_err() {
            assert!(set.load_errors().contains_key(&r.id), "{r:?}");
        }
    }

    let mut previous: Option<(Request, Response)> = None;
    for step in steps {
        let (request, response) = match previous.take() {
            Some(prev) if step.chain => prev,
            _ => (step.request, step.response),
        };
        let input = Input {
            request: request.clone(),
            response: response.clone(),
            stream: step.stream,
            is_binary: match step.binary {
                Binary::Default => None,
                Binary::Never => Some(&never),
                Binary::Always => Some(&always),
                Binary::ContentType => Some(&zip_content_type),
            },
            in_scope: None,
        };
        let res = set.apply(&step.phase, input);

        assert_eq!(
            res.changed,
            res.lines.iter().any(|l| l.outcome == OUTCOME_APPLIED),
            "{res:?}"
        );
        if !res.changed {
            assert_eq!((&res.request, &res.response), (&request, &response));
        }
        if step.phase == PHASE_REQUEST {
            assert_eq!(
                res.response, response,
                "the request phase rewrote the response"
            );
        } else {
            assert_eq!(
                res.request, request,
                "the response phase rewrote the request"
            );
        }
        for l in &res.lines {
            assert_eq!(l.phase, step.phase);
            assert!(
                [OUTCOME_APPLIED, OUTCOME_SKIPPED, OUTCOME_ERROR].contains(&l.outcome.as_str()),
                "{l:?}"
            );
        }
        let kept_bodies = res
            .lines
            .iter()
            .filter(|l| l.field == "body" && !l.after.is_empty())
            .count();
        assert!(kept_bodies <= 1, "more than one body kept in the trace");
        previous = Some((res.request, res.response));
    }
});
