//! Intruder payloads: sets (lists, files and generators), processing rules and the four
//! attack types over several positions (sniper, battering ram, pitchfork, cluster bomb).

use base64::Engine as _;
use kage_script::CallError;
use sha2::Digest as _;

/// Payloads one generator may produce.
const MAX_SET: usize = 1_000_000;
/// Longest payload a processing chain may produce.
const MAX_PAYLOAD: usize = 64 << 10;
/// Longest `date:` FORMAT.
const MAX_DATE_FORMAT: usize = 64;
/// Requests one marker attack may plan.
pub(super) const MAX_COMBOS: usize = 1_000_000;
/// Zero-padding width of `num:`.
const MAX_WIDTH: usize = 64;
/// Length of `chars:` strings.
const MAX_CHARS_LEN: u32 = 12;
/// Largest `file:` payload list.
const MAX_PAYLOAD_FILE: u64 = 64 << 20;

/// Reads a `file:` payload list.
pub(super) type ReadFile<'a> = &'a dyn Fn(&str) -> Result<Vec<u8>, CallError>;

/// The `file:` reader of `d`: a regular project file (DR-3) of at most 64 MiB.
pub(super) fn file_reader(
    d: &crate::daemon::Daemon,
) -> impl Fn(&str) -> Result<Vec<u8>, CallError> + '_ {
    move |p| crate::confine::read_confined(d, p, MAX_PAYLOAD_FILE, "payload file").map(|(_, b)| b)
}

/// One payload set: a list, or a generator spec string:
/// `num:FROM..TO[:STEP[:WIDTH]]`, `date:YYYY-MM-DD..YYYY-MM-DD[:FORMAT][/STEPd]`
/// (FORMAT tokens YYYY, MM, DD; e.g. `date:2024-01-01..2024-01-31:DD/MM/YYYY/7d`),
/// `null:N` (N empty payloads), `file:PATH` (one per line), `wordlist:NAME` (a bundled
/// wordlist, `intruder.wordlists`), `list:a,b,c`, `chars:SET:LEN`
/// (every string of LEN characters from SET), `url:LIST[:TAG[:ATTACKER[:ALLOWED]]]`
/// (PortSwigger URL cheat sheet; LIST `all` or a list name), `xss:CATEGORY[:BROWSER[:INTERACTION]]`
/// (PortSwigger XSS cheat sheet; CATEGORY `all` or a category, BROWSER chrome/firefox/safari/
/// edge, INTERACTION `none` for vectors without user interaction). `url:` and `xss:` write CR,
/// LF and \x1f as `%0D`, `%0A`, `%1F`.
pub(super) fn set_of(
    spec: &serde_json::Value,
    read: ReadFile<'_>,
) -> Result<Vec<String>, CallError> {
    match spec {
        serde_json::Value::Array(a) => Ok(a
            .iter()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
            .collect()),
        serde_json::Value::String(s) => generate(s, read),
        _ => Err(CallError::usage(
            "a payload set is an array or a generator string (num:1..100)",
        )),
    }
}

fn generate(spec: &str, read: ReadFile<'_>) -> Result<Vec<String>, CallError> {
    let bad = |m: &str| CallError::usage(format!("payload set {spec:?}: {m}"));
    let (kind, rest) = spec.split_once(':').ok_or_else(|| {
        bad("expected KIND:ARGS (num, date, null, file, list, chars, url, xss, wordlist)")
    })?;
    match kind {
        "wordlist" => {
            let text = kage_intruder::wordlist(rest.trim()).ok_or_else(|| {
                let names: Vec<&str> = kage_intruder::WORDLISTS.iter().map(|(n, _)| *n).collect();
                CallError::usage(format!(
                    "unknown wordlist {}; available: {}",
                    rest.trim(),
                    names.join(", ")
                ))
            })?;
            let out: Vec<String> = text
                .lines()
                .map(str::trim_end)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .take(MAX_SET)
                .map(str::to_owned)
                .collect();
            Ok(out)
        }
        "num" => {
            let mut parts = rest.split(':');
            let range = parts.next().unwrap_or_default();
            let (from, to) = range
                .split_once("..")
                .ok_or_else(|| bad("expected num:FROM..TO"))?;
            let from: i64 = from
                .trim()
                .parse()
                .map_err(|_| bad("FROM is not an integer"))?;
            let to: i64 = to.trim().parse().map_err(|_| bad("TO is not an integer"))?;
            let step: i64 = parts
                .next()
                .map_or(Ok(1), |s| s.parse())
                .map_err(|_| bad("STEP is not an integer"))?;
            let width: usize = parts
                .next()
                .map_or(Ok(0), |s| s.parse())
                .map_err(|_| bad("WIDTH is not an integer"))?;
            if step <= 0 {
                return Err(bad("STEP must be positive"));
            }
            if width > MAX_WIDTH {
                return Err(bad("WIDTH is at most 64"));
            }
            let mut out = Vec::new();
            let mut n = from;
            let down = to < from;
            while if down { n >= to } else { n <= to } {
                if out.len() >= MAX_SET {
                    return Err(bad("more than 1000000 payloads"));
                }
                out.push(format!("{n:0width$}"));
                let next = if down {
                    n.checked_sub(step)
                } else {
                    n.checked_add(step)
                };
                match next {
                    Some(v) => n = v,
                    None => break,
                }
            }
            Ok(out)
        }
        "date" => {
            // A trailing `/Nd` is the step; a FORMAT may itself hold `/` and `:`.
            let (rest, step) = match rest.rsplit_once('/') {
                Some((r, s))
                    if s.len() > 1
                        && s.ends_with('d')
                        && s[..s.len() - 1].bytes().all(|b| b.is_ascii_digit()) =>
                {
                    let n: i64 = s[..s.len() - 1]
                        .parse()
                        .map_err(|_| bad("STEP is not a number of days"))?;
                    (r, n)
                }
                _ => (rest, 1),
            };
            let mut parts = rest.splitn(2, ':');
            let range = parts.next().unwrap_or_default();
            let (from, to) = range
                .split_once("..")
                .ok_or_else(|| bad("expected date:YYYY-MM-DD..YYYY-MM-DD"))?;
            let day = |s: &str| -> Result<i64, CallError> {
                let p: Vec<&str> = s.trim().split('-').collect();
                match p.as_slice() {
                    [y, m, d] => {
                        let (y, m, d) = (
                            y.parse::<i64>().map_err(|_| bad("bad year"))?,
                            m.parse::<i64>().map_err(|_| bad("bad month"))?,
                            d.parse::<i64>().map_err(|_| bad("bad day"))?,
                        );
                        if !(-9999..=9999).contains(&y)
                            || !(1..=12).contains(&m)
                            || !(1..=31).contains(&d)
                        {
                            return Err(bad("bad date"));
                        }
                        let days = days_from_civil(y, m, d).ok_or_else(|| bad("bad date"))?;
                        if civil_from_days(days) != Some((y, m, d)) {
                            return Err(bad("bad date"));
                        }
                        Ok(days)
                    }
                    _ => Err(bad("dates are YYYY-MM-DD")),
                }
            };
            let (a, b) = (day(from)?, day(to)?);
            let format = parts
                .next()
                .filter(|f| !f.is_empty())
                .unwrap_or("YYYY-MM-DD");
            if format.len() > MAX_DATE_FORMAT {
                return Err(bad("the FORMAT is at most 64 bytes"));
            }
            let diff = b
                .checked_sub(a)
                .and_then(i64::checked_abs)
                .ok_or_else(|| bad("date range overflows"))?;
            if step <= 0 || diff / step >= MAX_SET as i64 {
                return Err(bad(
                    "the /STEPd step must be positive and the range at most 1000000 dates",
                ));
            }
            let dir = if b < a {
                step.checked_neg().ok_or_else(|| bad("bad date step"))?
            } else {
                step
            };
            let mut out = Vec::new();
            let mut n = a;
            while if dir < 0 { n >= b } else { n <= b } {
                let (y, m, d) =
                    civil_from_days(n).ok_or_else(|| bad("date out of supported range"))?;
                out.push(
                    format
                        .replace("YYYY", &format!("{y:04}"))
                        .replace("MM", &format!("{m:02}"))
                        .replace("DD", &format!("{d:02}")),
                );
                let Some(next) = n.checked_add(dir) else {
                    break;
                };
                n = next;
            }
            Ok(out)
        }
        "null" => {
            let n: usize = rest.trim().parse().map_err(|_| bad("expected null:N"))?;
            if n > MAX_SET {
                return Err(bad("more than 1000000 payloads"));
            }
            Ok(vec![String::new(); n])
        }
        "file" => {
            let bytes = read(rest)?;
            let raw = String::from_utf8_lossy(&bytes);
            let mut out = Vec::new();
            for line in raw.lines() {
                let line = line.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                if out.len() >= MAX_SET {
                    return Err(bad("more than 1000000 payloads"));
                }
                out.push(line.to_owned());
            }
            Ok(out)
        }
        "list" => {
            let mut out = Vec::new();
            for item in rest.split(',') {
                if out.len() >= MAX_SET {
                    return Err(bad("more than 1000000 payloads"));
                }
                out.push(item.to_owned());
            }
            Ok(out)
        }
        "chars" => {
            let (set, len) = rest
                .rsplit_once(':')
                .ok_or_else(|| bad("expected chars:SET:LEN"))?;
            let len: u32 = len.parse().map_err(|_| bad("LEN is not an integer"))?;
            let set: Vec<char> = set.chars().collect();
            let count = set.len().checked_pow(len).filter(|c| *c <= MAX_SET);
            if set.is_empty() || len > MAX_CHARS_LEN || count.is_none() {
                return Err(bad("empty SET or more than 1000000 strings"));
            }
            let mut out = vec![String::new()];
            for _ in 0..len {
                out = out
                    .iter()
                    .flat_map(|p| set.iter().map(move |c| format!("{p}{c}")))
                    .collect();
            }
            Ok(out)
        }
        "url" => {
            // ALLOWED comes last so it may hold `:port`. An empty or missing host keeps its
            // `<attacker>` / `<allowed>` slot for a later `replace:` rule.
            let mut parts = rest.splitn(4, ':');
            let list = parts
                .next()
                .filter(|l| !l.is_empty())
                .ok_or_else(|| bad("expected url:LIST[:TAG[:ATTACKER[:ALLOWED]]]"))?;
            let tag = kage_scan::url_bypass::tag(parts.next().unwrap_or_default())
                .ok_or_else(|| bad("TAG is URL, HOST, CORS or empty"))?;
            let attacker = parts.next().filter(|s| !s.is_empty());
            let allowed = parts.next().filter(|s| !s.is_empty());
            Ok(kage_scan::url_bypass::select(list, tag)
                .map_err(|e| bad(&e))?
                .map(|p| marker_safe(p.render(attacker, allowed, "")))
                .collect())
        }
        "xss" => {
            use kage_scan::xss_cheatsheet::{self, Filter};
            let mut parts = rest.splitn(3, ':');
            let category = parts
                .next()
                .filter(|c| !c.is_empty())
                .ok_or_else(|| bad("expected xss:CATEGORY[:BROWSER[:INTERACTION]]"))?;
            let browsers = xss_cheatsheet::browser(parts.next().unwrap_or_default())
                .ok_or_else(|| bad("BROWSER is chrome, firefox, safari, edge, any or empty"))?;
            let no_interaction = match parts.next().unwrap_or_default() {
                "" | "any" => false,
                "none" => true,
                _ => return Err(bad("INTERACTION is none, any or empty")),
            };
            let filter = Filter {
                browsers,
                no_interaction,
                ..Filter::default()
            };
            let mut seen = std::collections::HashSet::new();
            Ok(xss_cheatsheet::select(category, filter)
                .map_err(|e| bad(&e))?
                .map(|v| marker_safe(v.code.to_owned()))
                .filter(|s| seen.insert(s.clone()))
                .take(MAX_SET)
                .collect())
        }
        _ => Err(bad(
            "unknown generator (num, date, null, file, list, chars, url, xss)",
        )),
    }
}

/// A marker payload cannot carry CR, LF or \x1f raw (they would split the request or the
/// combo), so payloads holding them go out with those written as `%0D`, `%0A`, `%1F`.
fn marker_safe(s: String) -> String {
    if s.contains(['\r', '\n', '\x1f']) {
        s.replace('\r', "%0D")
            .replace('\n', "%0A")
            .replace('\x1f', "%1F")
    } else {
        s
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> Option<i64> {
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y.div_euclid(400);
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

fn civil_from_days(z: i64) -> Option<(i64, i64, i64)> {
    let z = z.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.checked_sub(era.checked_mul(146_097)?)?;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe
        .checked_add(era.checked_mul(400)?)?
        .checked_add(i64::from(m <= 2))?;
    Some((y, m, d))
}

/// One processing rule, applied to every payload in order.
#[derive(Debug, Clone)]
pub(super) enum Rule {
    Prefix(String),
    Suffix(String),
    Replace(String, String),
    Encode(String),
    Hash(String),
    Upper,
    Lower,
    Reverse,
    /// Drops payloads the regex matches.
    Skip(regex::Regex),
}

/// Parses `prefix:X`, `suffix:X`, `replace:FROM=>TO`, `encode:url|urlall|base64|base64url|hex|html`,
/// `hash:md5|sha1|sha256`, `upper`, `lower`, `reverse`, `skip:REGEX` (drops matching payloads).
pub(super) fn rules(specs: &[String]) -> Result<Vec<Rule>, CallError> {
    specs
        .iter()
        .map(|s| {
            let (k, v) = s.split_once(':').unwrap_or((s.as_str(), ""));
            Ok(match k {
                "prefix" => Rule::Prefix(v.to_owned()),
                "suffix" => Rule::Suffix(v.to_owned()),
                "replace" => {
                    let (a, b) = v.split_once("=>").ok_or_else(|| CallError::usage("replace:FROM=>TO"))?;
                    Rule::Replace(a.to_owned(), b.to_owned())
                }
                "encode" if ["url", "urlall", "base64", "base64url", "hex", "html"].contains(&v) => Rule::Encode(v.to_owned()),
                "hash" if ["md5", "sha1", "sha256"].contains(&v) => Rule::Hash(v.to_owned()),
                "upper" => Rule::Upper,
                "lower" => Rule::Lower,
                "reverse" => Rule::Reverse,
                "skip" => Rule::Skip(
                    regex::Regex::new(v).map_err(|e| CallError::usage(format!("skip:{v}: {e}")))?,
                ),
                _ => {
                    return Err(CallError::usage(format!(
                        "unknown processing rule {s:?}: prefix:X, suffix:X, replace:FROM=>TO, encode:url|urlall|base64|base64url|hex|html, hash:md5|sha1|sha256, upper, lower, reverse, skip:REGEX"
                    )));
                }
            })
        })
        .collect()
}

/// `p` through the processing `rules`, `None` when a `skip` rule drops it; refused when a
/// step would make it longer than [`MAX_PAYLOAD`] (each step at most multiplies a bounded
/// input by a constant, except `replace`, checked before it runs).
pub(super) fn process(p: &str, rules: &[Rule]) -> Result<Option<String>, CallError> {
    let too_long = || {
        CallError::usage(format!(
            "processing makes a payload longer than {MAX_PAYLOAD} bytes"
        ))
    };
    let mut s = p.to_owned();
    for r in rules {
        if s.len() > MAX_PAYLOAD {
            return Err(too_long());
        }
        s = match r {
            Rule::Prefix(x) => format!("{x}{s}"),
            Rule::Suffix(x) => format!("{s}{x}"),
            Rule::Replace(a, b) if !a.is_empty() => {
                let grows = b.len().saturating_sub(a.len());
                if grows > 0
                    && s.len()
                        .saturating_add(s.matches(a.as_str()).count().saturating_mul(grows))
                        > MAX_PAYLOAD
                {
                    return Err(too_long());
                }
                s.replace(a.as_str(), b)
            }
            Rule::Replace(..) => s,
            Rule::Encode(e) => match e.as_str() {
                // A literal `+` is `%2B`, so every `+` left is a space: `%20` fits any URL part.
                "url" => url::form_urlencoded::byte_serialize(s.as_bytes())
                    .collect::<String>()
                    .replace('+', "%20"),
                "urlall" => s.bytes().map(|b| format!("%{b:02X}")).collect(),
                "base64" => base64::engine::general_purpose::STANDARD.encode(s.as_bytes()),
                "base64url" => {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes())
                }
                "hex" => hex::encode(s.as_bytes()),
                _ => s
                    .chars()
                    .map(|c| match c {
                        '&' => "&amp;".to_owned(),
                        '<' => "&lt;".to_owned(),
                        '>' => "&gt;".to_owned(),
                        '"' => "&quot;".to_owned(),
                        '\'' => "&#39;".to_owned(),
                        c => c.to_string(),
                    })
                    .collect(),
            },
            Rule::Hash(h) => match h.as_str() {
                "md5" => hex::encode(md5::Md5::digest(s.as_bytes())),
                "sha1" => hex::encode(sha1::Sha1::digest(s.as_bytes())),
                _ => hex::encode(sha2::Sha256::digest(s.as_bytes())),
            },
            Rule::Upper => s.to_uppercase(),
            Rule::Lower => s.to_lowercase(),
            Rule::Reverse => s.chars().rev().collect(),
            Rule::Skip(r) if r.is_match(&s) => return Ok(None),
            Rule::Skip(_) => s,
        };
    }
    if s.len() > MAX_PAYLOAD {
        return Err(too_long());
    }
    Ok(Some(s))
}

/// `set` through `rules`, without the payloads a `skip` rule dropped.
pub(super) fn process_set(set: &mut Vec<String>, rules: &[Rule]) -> Result<(), CallError> {
    if rules.is_empty() {
        return Ok(());
    }
    let mut out = Vec::with_capacity(set.len());
    for p in set.iter() {
        if let Some(p) = process(p, rules)? {
            out.push(p);
        }
    }
    *set = out;
    Ok(())
}

/// The payload tuples (one value per position) of an attack, at most `max`.
/// `originals` are the positions' recorded values (sniper leaves the other positions as is).
pub(super) fn combos(
    attack: &str,
    originals: &[String],
    sets: &[Vec<String>],
    max: usize,
) -> Result<Vec<Vec<String>>, CallError> {
    let n = originals.len();
    let first = sets
        .first()
        .ok_or_else(|| CallError::usage("pass --payloads or --sets"))?;
    let mut out = Vec::new();
    match attack {
        "sniper" => {
            if sets.len() != 1 {
                return Err(CallError::usage(format!(
                    "{attack}: takes 1 payload set, got {}",
                    sets.len()
                )));
            }
            'all: for pos in 0..n {
                for p in first {
                    if out.len() >= max {
                        break 'all;
                    }
                    let mut row = originals.to_vec();
                    row[pos].clone_from(p);
                    out.push(row);
                }
            }
        }
        "battering_ram" | "ram" => {
            if sets.len() != 1 {
                return Err(CallError::usage(format!(
                    "{attack}: takes 1 payload set, got {}",
                    sets.len()
                )));
            }
            out.extend(first.iter().take(max).map(|p| vec![p.clone(); n]));
        }
        "pitchfork" | "cluster_bomb" | "cluster" => {
            if sets.len() != n {
                return Err(CallError::usage(format!(
                    "{attack}: {n} positions need {n} payload sets (--sets), got {}",
                    sets.len()
                )));
            }
            if attack == "pitchfork" {
                let len = sets.iter().map(Vec::len).min().unwrap_or(0).min(max);
                out.extend((0..len).map(|i| sets.iter().map(|s| s[i].clone()).collect()));
            } else {
                if sets.iter().any(Vec::is_empty) {
                    return Ok(out);
                }
                // Odometer over the sets, last position fastest.
                let mut idx = vec![0usize; n];
                'odo: while out.len() < max {
                    out.push(idx.iter().zip(sets).map(|(&i, s)| s[i].clone()).collect());
                    for k in (0..n).rev() {
                        idx[k] += 1;
                        if idx[k] < sets[k].len() {
                            continue 'odo;
                        }
                        idx[k] = 0;
                    }
                    break;
                }
            }
        }
        o => {
            return Err(CallError::usage(format!(
                "attack must be sniper, battering_ram, pitchfork or cluster_bomb, got {o:?}"
            )));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn set_of(spec: &serde_json::Value) -> Result<Vec<String>, CallError> {
        super::set_of(spec, &|p| Err(CallError::not_found(p.to_owned())))
    }

    #[test]
    fn generators() {
        assert_eq!(
            set_of(&json!("num:8..11:1:3")).unwrap(),
            ["008", "009", "010", "011"]
        );
        assert_eq!(set_of(&json!("num:5..1:2")).unwrap(), ["5", "3", "1"]);
        assert_eq!(
            set_of(&json!("date:2024-02-28..2024-03-01")).unwrap(),
            ["2024-02-28", "2024-02-29", "2024-03-01"]
        );
        assert_eq!(
            set_of(&json!("date:1999-12-31..2000-01-01:DD/MM/YYYY")).unwrap(),
            ["31/12/1999", "01/01/2000"]
        );
        assert_eq!(
            set_of(&json!("date:2024-01-01..2024-01-10:DD/MM/YYYY/4d")).unwrap(),
            ["01/01/2024", "05/01/2024", "09/01/2024"]
        );
        assert_eq!(
            set_of(&json!("date:2024-01-01..2024-01-03/2d")).unwrap(),
            ["2024-01-01", "2024-01-03"]
        );
        // A format with `:` keeps it: the old `:STEP` suffix is format text now.
        assert_eq!(
            set_of(&json!("date:2024-01-01..2024-01-01:YYYY:MM")).unwrap(),
            ["2024:01"]
        );
        assert!(set_of(&json!("date:2024-01-01..2024-01-03/0d")).is_err());
        assert_eq!(set_of(&json!("null:2")).unwrap(), ["", ""]);
        let common = set_of(&json!("wordlist:common")).unwrap();
        assert!(
            !common.is_empty() && common.iter().all(|w| !w.is_empty() && !w.starts_with('#')),
            "bundled lines, without blanks or comments"
        );
        let err = set_of(&json!("wordlist:nope")).unwrap_err().message;
        assert!(
            err.starts_with("unknown wordlist nope; available: "),
            "{err}"
        );
        assert!(err.contains("common"), "{err}");
        assert_eq!(
            set_of(&json!("chars:ab:2")).unwrap(),
            ["aa", "ab", "ba", "bb"]
        );
        assert_eq!(set_of(&json!(["x", 1])).unwrap(), ["x", "1"]);
        assert!(set_of(&json!("num:1..x")).is_err());
        assert!(set_of(&json!("chars:0123456789:7")).is_err());
        assert!(set_of(&json!("chars:a:100000000")).is_err());
        assert!(set_of(&json!("chars:ab:4294967295")).is_err());
        assert!(set_of(&json!("num:1..2:1:100000")).is_err());
        assert_eq!(
            set_of(&json!(format!("num:{}..{}:5", i64::MAX - 7, i64::MAX)))
                .unwrap()
                .len(),
            2
        );
        // Extreme years and huge ranges return usage error instead of panicking/wrapping.
        assert!(set_of(&json!("date:999999999999999-01-01..2024-01-01")).is_err());
        assert!(set_of(&json!("date:-999999999999999-01-01..999999999999999-01-01")).is_err());
        assert!(set_of(&json!("date:0001-01-01..9999-12-31")).is_err());
    }

    #[test]
    fn url_cheatsheet_generator() {
        let cors = set_of(&json!("url:loopback:CORS")).unwrap();
        assert!(cors.iter().any(|p| p == "127.0.0.1"), "{cors:?}");
        let filled = set_of(&json!(
            "url:domain-allow-list-bypass:URL:evil.example:shop.example"
        ))
        .unwrap();
        assert!(
            filled.iter().any(|p| p == "shop.example:@evil.example"),
            "{filled:?}"
        );
        // Intruder refuses raw CR/LF/\x1f payloads: URL-splitting entries come percent-encoded.
        let all = set_of(&json!("url:all")).unwrap();
        assert!(all.iter().all(|p| !p.contains(['\r', '\n', '\x1f'])));
        assert!(all.iter().any(|p| p.contains("%0D%0A")), "{all:?}");
        assert!(set_of(&json!("url:nope")).is_err());
        assert!(set_of(&json!("url:loopback:BAD")).is_err());
    }

    #[test]
    fn xss_cheatsheet_generator() {
        let chrome = set_of(&json!("xss:events:chrome:none")).unwrap();
        assert!(
            chrome.iter().any(|p| p == "<img src/onerror=alert(1)>"),
            "{chrome:?}"
        );
        assert!(chrome.iter().all(|p| !p.contains(['\r', '\n', '\x1f'])));
        let all = set_of(&json!("xss:all")).unwrap();
        let distinct: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(distinct.len(), all.len(), "xss:all repeats a payload");
        assert!(set_of(&json!("xss:nope")).is_err());
        assert!(set_of(&json!("xss:events:opera")).is_err());
        assert!(set_of(&json!("xss:events::sometimes")).is_err());
    }

    #[test]
    fn processing_chain() {
        let r = rules(&["prefix:a=".into(), "encode:url".into(), "suffix:!".into()]).unwrap();
        assert_eq!(
            process("b c&", &r).unwrap().as_deref(),
            Some("a%3Db%20c%26!")
        );
        let r = rules(&["encode:url".into()]).unwrap();
        assert_eq!(process("x y+", &r).unwrap().as_deref(), Some("x%20y%2B"));
        let r = rules(&["skip:^a".into(), "upper".into()]).unwrap();
        let mut set = vec!["a1".to_owned(), "b1".to_owned()];
        process_set(&mut set, &r).unwrap();
        assert_eq!(set, ["B1"], "skip drops a1 before upper runs");
        assert_eq!(rules(&["skip:(".into()]).unwrap_err().code, "usage");
        let r = rules(&["hash:md5".into()]).unwrap();
        assert_eq!(
            process("admin", &r).unwrap().as_deref(),
            Some("21232f297a57a5a743894a0e4a801fc3")
        );
        let r = rules(&["encode:base64".into(), "reverse".into()]).unwrap();
        assert_eq!(process("hi", &r).unwrap().as_deref(), Some("=kGa"));
        assert!(rules(&["encode:rot13".into()]).is_err());
    }

    #[test]
    fn attack_types() {
        let orig = vec!["u".to_owned(), "p".to_owned()];
        let a = vec!["1".to_owned(), "2".to_owned()];
        let b = vec!["x".to_owned(), "y".to_owned(), "z".to_owned()];
        let s = |v: Vec<Vec<String>>| v.into_iter().map(|r| r.join("/")).collect::<Vec<_>>();
        assert_eq!(
            s(combos("sniper", &orig, std::slice::from_ref(&a), 100).unwrap()),
            ["1/p", "2/p", "u/1", "u/2"]
        );
        assert_eq!(
            s(combos("battering_ram", &orig, std::slice::from_ref(&a), 100).unwrap()),
            ["1/1", "2/2"]
        );
        assert_eq!(
            s(combos("pitchfork", &orig, &[a.clone(), b.clone()], 100).unwrap()),
            ["1/x", "2/y"]
        );
        assert_eq!(
            s(combos("cluster_bomb", &orig, &[a.clone(), b.clone()], 100).unwrap()),
            ["1/x", "1/y", "1/z", "2/x", "2/y", "2/z"]
        );
        assert_eq!(
            combos("cluster_bomb", &orig, &[a.clone(), b], 4)
                .unwrap()
                .len(),
            4
        );
        assert!(combos("pitchfork", &orig, std::slice::from_ref(&a), 10).is_err());
        for atk in ["sniper", "battering_ram", "ram"] {
            let err = combos(atk, &orig, &[a.clone(), vec!["x".to_owned()]], 10)
                .expect_err("extra sets must be rejected");
            assert_eq!(err.code, "usage", "{atk}");
        }
        assert_eq!(
            s(combos("ram", &orig, std::slice::from_ref(&a), 100).unwrap()),
            ["1/1", "2/2"]
        );
    }

    #[test]
    fn date_rejects_nonexistent_calendar_dates() {
        for bad in [
            "date:2024-02-31..2024-03-01",
            "date:2023-02-29..2023-03-01",
            "date:1900-02-29..1900-03-01",
            "date:2024-04-31..2024-05-01",
            "date:2024-01-01..2024-02-30",
        ] {
            let err = set_of(&json!(bad)).expect_err(bad);
            assert_eq!(err.code, "usage", "{bad}");
            assert!(err.message.contains("bad date"), "{bad}: {}", err.message);
        }
        assert_eq!(
            set_of(&json!("date:2024-02-29..2024-02-29")).unwrap(),
            ["2024-02-29"]
        );
        assert_eq!(
            set_of(&json!("date:2000-02-29..2000-02-29")).unwrap(),
            ["2000-02-29"]
        );
    }

    #[test]
    fn file_generator_tolerates_non_utf8_and_errors_past_max_set() {
        let non_utf8 = b"admin\r\n\n\xff\xfe\n\r\npass\r\r\n".to_vec();
        let got = super::set_of(&json!("file:rockyou.txt"), &|_| Ok(non_utf8.clone()))
            .expect("lossy decode");
        assert_eq!(got, ["admin", "\u{FFFD}\u{FFFD}", "pass"]);

        let too_many = "a\n".repeat(MAX_SET + 1).into_bytes();
        let err = super::set_of(&json!("file:huge.txt"), &|_| Ok(too_many.clone()))
            .expect_err("over MAX_SET must error instead of truncating");
        assert_eq!(err.code, "usage");
        assert!(
            err.message.contains("more than 1000000 payloads"),
            "{}",
            err.message
        );
    }
}
