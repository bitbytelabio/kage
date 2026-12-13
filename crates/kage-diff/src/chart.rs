//! Chart data of a token report as JSON ([`crate::token::report_value`]): per-position bars,
//! the FIPS 140-2 rows and the numeric pattern.

use serde_json::Value;

/// One chart bar.
#[derive(Debug, Clone, PartialEq)]
pub struct Bar {
    /// The position, as text.
    pub label: String,
    pub value: f64,
    /// The position passed its tests.
    pub pass: bool,
}

/// `char_level.detail`: entropy bits per position, in position order.
#[must_use]
pub fn char_bars(r: &Value) -> Vec<Bar> {
    let mut bars: Vec<(u64, Bar)> = r["char_level"]["detail"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            let pos = p["pos"].as_u64().unwrap_or(0);
            (
                pos,
                Bar {
                    label: pos.to_string(),
                    value: p["entropy_bits"].as_f64().unwrap_or(0.),
                    pass: p["pass"].as_bool().unwrap_or(false),
                },
            )
        })
        .collect();
    bars.sort_by_key(|(pos, _)| *pos);
    bars.into_iter().map(|(_, b)| b).collect()
}

/// `bit_level.all` (else `failing`): the count test's p-value per bit; a bit passes when both
/// its tests do at 1 %.
#[must_use]
pub fn bit_bars(r: &Value) -> Vec<Bar> {
    let bl = &r["bit_level"];
    let list = bl["all"].as_array().or_else(|| bl["failing"].as_array());
    list.into_iter()
        .flatten()
        .map(|p| {
            let pc = p["p_count"].as_f64().unwrap_or(0.);
            let pt = p["p_transitions"].as_f64().unwrap_or(0.);
            Bar {
                label: p["pos"].as_u64().unwrap_or(0).to_string(),
                value: pc,
                pass: pc >= 0.01 && pt >= 0.01,
            }
        })
        .collect()
}

/// FIPS 140-2 rows of the report's `fips`: name, `passed/blocks`, first block statistic,
/// `"1"` when every block passed (else `"0"`); none without FIPS results.
#[must_use]
pub fn fips_rows(f: &Value) -> Vec<[String; 4]> {
    if f.is_null() {
        return Vec::new();
    }
    [
        ("Monobit", "monobit"),
        ("Poker", "poker"),
        ("Runs", "runs"),
        ("Long run", "long_run"),
    ]
    .into_iter()
    .map(|(name, key)| {
        let t = &f[key];
        let (passed, blocks) = (
            t["passed"].as_u64().unwrap_or(0),
            t["blocks"].as_u64().unwrap_or(0),
        );
        [
            name.to_owned(),
            format!("{passed}/{blocks}"),
            t["first"]
                .as_f64()
                .map_or_else(|| "—".into(), |x| format!("{x:.2}")),
            if blocks > 0 && passed == blocks {
                "1"
            } else {
                "0"
            }
            .to_owned(),
        ]
    })
    .collect()
}

/// The numeric pattern of the report's `numeric`: increasing, constant step, or none; `—`
/// for tokens that are not numbers.
#[must_use]
pub fn numeric_summary(v: &Value) -> String {
    if v.is_null() {
        return "—".into();
    }
    let mut parts = Vec::new();
    if v["increasing"].as_bool() == Some(true) {
        parts.push("increasing".to_owned());
    }
    if let Some(d) = v["constant_delta"].as_i64() {
        parts.push(format!("constant step {d}"));
    }
    if parts.is_empty() {
        "numeric, no pattern".into()
    } else {
        parts.join(" · ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bar(label: &str, value: f64, pass: bool) -> Bar {
        Bar {
            label: label.to_owned(),
            value,
            pass,
        }
    }

    #[test]
    fn report_charts() {
        let r = json!({
            "char_level": {"detail": [{"pos": 1, "entropy_bits": 3.5, "pass": false}, {"pos": 0, "entropy_bits": 4.0, "pass": true}]},
            "bit_level": {"failing": [{"pos": 3, "p_count": 0.0, "p_transitions": 0.5}],
                          "all": [{"pos": 0, "p_count": 0.5, "p_transitions": 0.5}, {"pos": 3, "p_count": 0.0, "p_transitions": 0.5}]},
            "fips": {"monobit": {"passed": 2, "blocks": 2, "first": 9999.0}, "poker": {"passed": 1, "blocks": 2, "first": 2.16}}
        });
        assert_eq!(char_bars(&r), [bar("0", 4.0, true), bar("1", 3.5, false)]);
        assert_eq!(bit_bars(&r).len(), 2, "every bit when listed");
        assert!(!bit_bars(&r)[1].pass);
        let f = fips_rows(&r["fips"]);
        assert_eq!(f[0][1], "2/2");
        assert_eq!(f[0][2], "9999.00");
        assert_eq!(f[0][3], "1");
        assert_eq!(f[1][3], "0");
        assert_eq!(f[2][2], "—", "no runs result");
        assert!(fips_rows(&Value::Null).is_empty());
        assert_eq!(
            numeric_summary(&json!({"increasing": true, "constant_delta": 1})),
            "increasing · constant step 1"
        );
        assert_eq!(numeric_summary(&json!({})), "numeric, no pattern");
        assert_eq!(numeric_summary(&Value::Null), "—");
    }
}
