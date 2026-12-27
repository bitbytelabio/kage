//! `timing_verdict`, `sqli_verdict`, `race_answer` and `race_verdict`: the proved decisions of [`kage_verdict`] for scripts.

use kage_verdict::race::{self, Answer, Race, Volley};
use kage_verdict::sqli::{self, Kind, Page, Sqli, Trial};
use kage_verdict::timing::{self, Delayed, Timing};
use rhai::{Array, Dynamic, Engine, EvalAltResult};

type Fallible<T> = Result<T, Box<EvalAltResult>>;

/// Longest series one call takes; every delayed answer is compared with every other one.
const MAX_SERIES: usize = 64;

pub(crate) fn register(engine: &mut Engine) {
    engine
        .register_fn("timing_verdict", timing_verdict)
        .register_fn("sqli_verdict", sqli_verdict)
        .register_fn("race_answer", race_answer)
        .register_fn("race_verdict", race_verdict);
}

fn bounded(items: &Array, func: &str) -> Fallible<()> {
    if items.len() > MAX_SERIES {
        return Err(format!("{func}: more than {MAX_SERIES} answers").into());
    }
    Ok(())
}

/// The two items of `item`, an array.
fn pair(item: Dynamic, func: &str, what: &str) -> Fallible<[Dynamic; 2]> {
    item.into_array()
        .ok()
        .and_then(|a| <[Dynamic; 2]>::try_from(a).ok())
        .ok_or_else(|| format!("{func}: each item is an array {what}").into())
}

/// Milliseconds; `None` for a missing (`()`), negative or absurd time.
fn millis(v: &Dynamic) -> Fallible<Option<u32>> {
    if v.is_unit() {
        return Ok(None);
    }
    let ms = v
        .as_int()
        .map_err(|t| format!("timing_verdict: a time is an integer, not {t}"))?;
    Ok(u32::try_from(ms).ok())
}

/// `controls`: times of the answers without a delay; `delayed`: `[delay, time]` of the answers
/// between them, all in milliseconds and in the order sent.
fn timing_verdict(controls: Array, delayed: Array) -> Fallible<&'static str> {
    bounded(&controls, "timing_verdict")?;
    bounded(&delayed, "timing_verdict")?;
    let controls: Option<Vec<u32>> = controls
        .iter()
        .map(millis)
        .collect::<Fallible<Vec<_>>>()?
        .into_iter()
        .collect();
    let delayed: Option<Vec<Delayed>> = delayed
        .into_iter()
        .map(|d| {
            let [delay, took] = pair(d, "timing_verdict", "[delay, time]")?;
            let (delay, took) = (millis(&delay)?, millis(&took)?);
            Ok(delay
                .filter(|d| *d > 0)
                .zip(took)
                .map(|(delay, took)| Delayed { delay, took }))
        })
        .collect::<Fallible<Vec<_>>>()?
        .into_iter()
        .collect();
    let (Some(controls), Some(delayed)) = (controls, delayed) else {
        return Ok("inconclusive");
    };
    Ok(match timing::judge(&controls, &delayed) {
        Timing::Confirmed => "confirmed",
        Timing::NotDelayed => "not_delayed",
        Timing::Inconclusive => "inconclusive",
    })
}

fn page(v: Dynamic) -> Fallible<Page> {
    let name = v
        .into_immutable_string()
        .map_err(|t| format!("sqli_verdict: a page is a string, not {t}"))?;
    Ok(match name.as_str() {
        "same" => Page::Same,
        "other" => Page::Other,
        "error" => Page::Error,
        "db_error" => Page::DbError,
        "blocked" => Page::Blocked,
        "lost" => Page::Lost,
        _ => {
            return Err(format!(
                "sqli_verdict: unknown page {name:?}; same, other, error, db_error, blocked or lost"
            )
            .into());
        }
    })
}

/// `kind`: `quote` or `value`; `trials`: `[broken, mended]` pages, in the order sent.
fn sqli_verdict(kind: &str, trials: Array) -> Fallible<&'static str> {
    let kind = match kind {
        "quote" => Kind::Quote,
        "value" => Kind::Value,
        _ => {
            return Err(format!("sqli_verdict: unknown kind {kind:?}; quote or value").into());
        }
    };
    bounded(&trials, "sqli_verdict")?;
    let trials = trials
        .into_iter()
        .map(|t| {
            let [broken, mended] = pair(t, "sqli_verdict", "[broken, mended]")?;
            Ok(Trial {
                broken: page(broken)?,
                mended: page(mended)?,
            })
        })
        .collect::<Fallible<Vec<_>>>()?;
    Ok(match sqli::judge(kind, &trials) {
        Sqli::Confirmed => "confirmed",
        Sqli::Likely => "likely",
        Sqli::Filtered => "filtered",
        Sqli::NotDetected => "not_detected",
        Sqli::Inconclusive => "inconclusive",
    })
}

/// What the status of an answer to the raced request means: `accepted`, `refused` or `unclear`.
fn race_answer(status: i64) -> &'static str {
    match u16::try_from(status).map_or(Answer::Unclear, race::answer) {
        Answer::Accepted => "accepted",
        Answer::Refused => "refused",
        Answer::Unclear => "unclear",
    }
}

/// `accepted`, `refused`, `unclear`: how many requests of one release got that answer; `repeat`:
/// the answer to the same request sent alone afterwards, `()` when it was not sent.
fn race_verdict(
    accepted: i64,
    refused: i64,
    unclear: i64,
    repeat: Dynamic,
) -> Fallible<&'static str> {
    let count =
        |n: i64| u32::try_from(n).map_err(|_| format!("race_verdict: {n} is no number of answers"));
    let volley = Volley {
        accepted: count(accepted)?,
        refused: count(refused)?,
        unclear: count(unclear)?,
    };
    let repeat = if repeat.is_unit() {
        None
    } else {
        let name = repeat
            .into_immutable_string()
            .map_err(|t| format!("race_verdict: the repeat is a string or (), not {t}"))?;
        Some(match name.as_str() {
            "accepted" => Answer::Accepted,
            "refused" => Answer::Refused,
            "unclear" => Answer::Unclear,
            _ => {
                return Err(format!(
                    "race_verdict: unknown answer {name:?}; accepted, refused or unclear"
                )
                .into());
            }
        })
    };
    Ok(match race::judge(volley, repeat) {
        Race::Shown => "shown",
        Race::NotShown => "not_shown",
        Race::Doubt => "doubt",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(script: &str) -> Fallible<String> {
        let mut engine = Engine::new();
        register(&mut engine);
        engine.eval::<String>(script)
    }

    #[test]
    fn verdicts_reach_scripts() {
        for (script, want) in [
            (
                "timing_verdict([40, 41, 42], [[3000, 3040], [6000, 6040]])",
                "confirmed",
            ),
            ("timing_verdict([40, 5041], [[3000, 5040]])", "not_delayed"),
            (
                r#"sqli_verdict("quote", [["db_error", "other"], ["db_error", "same"]])"#,
                "confirmed",
            ),
            (
                r#"sqli_verdict("value", [["other", "same"], ["other", "same"]])"#,
                "likely",
            ),
            (
                r#"sqli_verdict("quote", [["blocked", "same"]])"#,
                "filtered",
            ),
            (
                r#"sqli_verdict("quote", [["error", "error"]])"#,
                "not_detected",
            ),
            ("race_answer(201)", "accepted"),
            ("race_answer(409)", "refused"),
            ("race_answer(429)", "unclear"),
            ("race_answer(-1)", "unclear"),
            ("race_verdict(3, 17, 0, ())", "shown"),
            ("race_verdict(1, 19, 0, ())", "not_shown"),
            ("race_verdict(20, 0, 0, ())", "doubt"),
            (r#"race_verdict(20, 0, 0, "accepted")"#, "not_shown"),
            (r#"race_verdict(20, 0, 0, "refused")"#, "shown"),
        ] {
            assert_eq!(eval(script).expect(script), want, "{script}");
        }
    }

    #[test]
    fn missing_or_negative_times_are_inconclusive() {
        for script in [
            "timing_verdict([], [])",
            "timing_verdict([40, (), 42], [[3000, 3040], [6000, 6040]])",
            "timing_verdict([40, 41, 42], [[3000, 3040], [6000, ()]])",
            "timing_verdict([-1, 41, 42], [[3000, 3040], [6000, 6040]])",
            "timing_verdict([40, 41], [[-3000, 3040]])",
            "timing_verdict([40, 41], [[0, 3040]])",
            "timing_verdict([40, 41], [[3000, 9223372036854775807]])",
        ] {
            assert_eq!(eval(script).expect(script), "inconclusive", "{script}");
        }
    }

    #[test]
    fn bad_arguments_are_script_errors() {
        for script in [
            r#"timing_verdict(["40"], [])"#,
            "timing_verdict([40, 41], [3000])",
            "timing_verdict([40, 41], [[3000]])",
            "timing_verdict([1.5], [])",
            "let a = []; a.pad(65, 1); timing_verdict(a, [])",
            r#"sqli_verdict("other", [])"#,
            r#"sqli_verdict("quote", [["odd", "same"]])"#,
            r#"sqli_verdict("quote", [[1, 2]])"#,
            r#"sqli_verdict("quote", ["error"])"#,
            "race_verdict(-1, 0, 0, ())",
            r#"race_verdict(2, 0, 0, "gone")"#,
            "race_verdict(2, 0, 0, 409)",
        ] {
            assert!(eval(script).is_err(), "{script}");
        }
    }
}
