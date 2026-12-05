//! `compile_matchers` agrees with rule validation, and a rule runs only when its compiled
//! matchers match.
#![no_main]

mod common;

use arbitrary::{Result, Unstructured};
use kage_rewrite::{
    ACTION_SET_HEADER, Action, Input, Matchers, Options, Request, Response, RewriteRule, Set,
    compile_matchers, header_values, validate,
};
use libfuzzer_sys::fuzz_target;

const PROBE_HEADER: &str = "X-Fuzz-Probe";

fn generate(u: &mut Unstructured<'_>) -> Result<(String, Matchers, Request, Response)> {
    let phase = common::phase(u)?;
    Ok((
        phase.clone(),
        common::matchers(u, &phase)?,
        common::request(u)?,
        common::response(u)?,
    ))
}

fuzz_target!(|data: &[u8]| {
    let Ok((phase, matchers, request, response)) = generate(&mut Unstructured::new(data)) else {
        return;
    };
    let rule = RewriteRule {
        id: 1,
        name: "m".to_owned(),
        enabled: true,
        phase: phase.clone(),
        matchers: matchers.clone(),
        actions: Some(vec![Action {
            typ: ACTION_SET_HEADER.to_owned(),
            name: PROBE_HEADER.to_owned(),
            value: "1".to_owned(),
            ..Action::default()
        }]),
        ..RewriteRule::default()
    };
    let compiled = compile_matchers(&phase, &matchers);
    assert_eq!(
        compiled.as_ref().map(|_| ()).map_err(Clone::clone),
        validate(&rule),
        "{matchers:?} in {phase:?}"
    );
    let Ok(compiled) = compiled else {
        return;
    };

    let head = compiled.match_head(&request, &response);
    let body = compiled.match_body(&request, &response);
    let set = Set::compile(std::slice::from_ref(&rule), Options::default());
    let input = Input {
        request: request.clone(),
        response: response.clone(),
        ..Input::default()
    };
    let res = set.apply(&phase, input);
    if !head {
        assert!(
            res.lines.is_empty(),
            "a rule ran without a head match: {res:?}"
        );
    }
    if head && body && res.lines.is_empty() {
        let target = if phase == "request" {
            &request.header
        } else {
            &response.header
        };
        assert_eq!(
            header_values(target, PROBE_HEADER),
            [b"1".to_vec()],
            "a matching rule left no line: {res:?}"
        );
    }
});
