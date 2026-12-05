//! `validate` agrees with `Set::compile`, and a rule survives a JSON round trip.
#![no_main]

mod common;

use arbitrary::Unstructured;
use kage_rewrite::{Options, RewriteRule, Set, validate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(rule) = common::rule(&mut Unstructured::new(data)) else {
        return;
    };

    let json = serde_json::to_string(&rule).expect("a rule serializes");
    let back: RewriteRule = serde_json::from_str(&json).expect("a serialized rule parses");
    assert_eq!(back, rule, "JSON round trip changed {json}");

    let verdict = validate(&rule);
    let enabled = RewriteRule {
        enabled: true,
        ..rule.clone()
    };
    let set = Set::compile(std::slice::from_ref(&enabled), Options::default());
    match &verdict {
        Ok(()) => {
            assert!(set.load_errors().is_empty(), "{json}");
            assert_eq!(set.len(&rule.phase), 1, "{json}");
        }
        Err(e) => {
            assert_eq!(set.load_errors().get(&rule.id), Some(e), "{json}");
            assert!(
                set.is_empty("request") && set.is_empty("response"),
                "{json}"
            );
        }
    }
    let disabled = RewriteRule {
        enabled: false,
        ..rule
    };
    let set = Set::compile(&[disabled], Options::default());
    assert!(set.load_errors().is_empty() && set.is_empty("request") && set.is_empty("response"));
});
