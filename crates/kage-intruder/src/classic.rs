//! Classic (Burp-style) Intruder attacks over marked positions of a request: the four attack
//! types (sniper, battering ram, pitchfork, cluster bomb), the positions themselves, and the
//! Rhai script that sends the planned requests.

use std::collections::HashMap;
use std::ops::Range;

use regex::Regex;
use serde_json::json;

/// Separates the payloads of one request in the `combos` wordlist [`marker_script`] reads.
pub const COMBO_SEP: char = '\x1f';
/// Positions one request may have.
pub const MAX_OFFSETS: usize = 1024;

/// How the payload sets fill the positions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Attack {
    /// One position at a time with the first set, the others at their recorded values.
    Sniper,
    /// Every position with the same payload of the first set.
    BatteringRam,
    /// Position `i` with set `i`, all sets in step (as long as the shortest).
    Pitchfork,
    /// Every combination of the sets, the last position fastest.
    ClusterBomb,
}

impl Attack {
    /// Parses `sniper`, `battering_ram` (or `ram`), `pitchfork` or `cluster_bomb` (or
    /// `cluster`), lowercase.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "sniper" => Ok(Self::Sniper),
            "battering_ram" | "ram" => Ok(Self::BatteringRam),
            "pitchfork" => Ok(Self::Pitchfork),
            "cluster_bomb" | "cluster" => Ok(Self::ClusterBomb),
            o => Err(format!(
                "attack must be sniper, battering_ram, pitchfork or cluster_bomb, got {o:?}"
            )),
        }
    }

    /// The canonical name [`Attack::parse`] reads back.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sniper => "sniper",
            Self::BatteringRam => "battering_ram",
            Self::Pitchfork => "pitchfork",
            Self::ClusterBomb => "cluster_bomb",
        }
    }
}

/// The payload tuples (one value per position) of an attack, at most `max`.
/// `originals` are the positions' recorded values (sniper leaves the other positions as is).
/// Sniper and battering ram take exactly one set; pitchfork and cluster bomb need one set per
/// position.
pub fn combos(
    attack: Attack,
    originals: &[String],
    sets: &[Vec<String>],
    max: usize,
) -> Result<Vec<Vec<String>>, String> {
    let n = originals.len();
    let first = sets
        .first()
        .ok_or_else(|| "an attack needs at least one payload set".to_owned())?;
    if matches!(attack, Attack::Sniper | Attack::BatteringRam) && sets.len() != 1 {
        return Err(format!(
            "{}: takes 1 payload set, got {}",
            attack.as_str(),
            sets.len()
        ));
    }
    let mut out = Vec::new();
    match attack {
        Attack::Sniper => {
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
        Attack::BatteringRam => out.extend(first.iter().take(max).map(|p| vec![p.clone(); n])),
        Attack::Pitchfork | Attack::ClusterBomb => {
            if sets.len() != n {
                return Err(format!(
                    "{}: {n} positions need {n} payload sets, got {}",
                    attack.as_str(),
                    sets.len()
                ));
            }
            if attack == Attack::Pitchfork {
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
    }
    Ok(out)
}

/// Each marker's offset in request order, as `(offset, marker index)`; a repeated marker
/// text takes its next occurrence. Refused when a marker is missing or markers overlap.
pub fn marker_positions(request: &str, markers: &[String]) -> Result<Vec<(usize, usize)>, String> {
    let mut next: HashMap<&str, usize> = HashMap::new();
    let mut at = Vec::with_capacity(markers.len());
    for (i, m) in markers.iter().enumerate() {
        let from = next.get(m.as_str()).copied().unwrap_or(0);
        let off = request
            .get(from..)
            .and_then(|r| r.find(m.as_str()))
            .map(|o| o + from)
            .filter(|_| !m.is_empty())
            .ok_or_else(|| {
                let nth = markers[..=i].iter().filter(|x| *x == m).count();
                format!("marker {m:?} is not in the request (occurrence {nth})")
            })?;
        next.insert(m.as_str(), off + m.len());
        at.push((off, i));
    }
    at.sort_unstable();
    if at
        .windows(2)
        .any(|w| w[0].0 + markers[w[0].1].len() > w[1].0)
    {
        return Err("markers overlap in the request".to_owned());
    }
    Ok(at)
}

/// `[start, end]` byte `pairs` as ranges of `request`: sorted, not overlapping, in bounds and
/// on character boundaries, at most [`MAX_OFFSETS`]. An empty range is an insertion point; a
/// range may start where the one before it ends, so insertion points may share an offset.
pub fn offsets(request: &str, pairs: &[(usize, usize)]) -> Result<Vec<Range<usize>>, String> {
    if pairs.is_empty() {
        return Err("offsets is a non-empty array of [start, end] byte ranges".to_owned());
    }
    if pairs.len() > MAX_OFFSETS {
        return Err(format!("offsets: at most {MAX_OFFSETS} positions"));
    }
    let mut out: Vec<Range<usize>> = Vec::with_capacity(pairs.len());
    for &(start, end) in pairs {
        let bad = |why: &str| format!("offsets: [{start},{end}] {why}");
        if start > end {
            return Err(bad("ends before it starts"));
        }
        if end > request.len() {
            return Err(bad(&format!(
                "is past the end of raw ({} bytes)",
                request.len()
            )));
        }
        if !request.is_char_boundary(start) || !request.is_char_boundary(end) {
            return Err(bad("splits a UTF-8 character"));
        }
        if out.last().is_some_and(|p| start < p.end) {
            return Err(bad("overlaps or precedes the range before it"));
        }
        out.push(start..end);
    }
    Ok(out)
}

/// `template` with each `%s` replaced by the next of `words`, in order; a `%s` left without a
/// word stays.
pub fn fill(template: &str, words: &[String]) -> String {
    let mut out =
        String::with_capacity(template.len() + words.iter().map(String::len).sum::<usize>());
    let mut words = words.iter();
    let mut rest = template;
    while let Some(at) = rest.find("%s") {
        out.push_str(&rest[..at]);
        match words.next() {
            Some(w) => out.push_str(w),
            None => out.push_str("%s"),
        }
        rest = &rest[at + 2..];
    }
    out.push_str(rest);
    out
}

/// The `extra` of an intruder row: which `grep` patterns match the response, what each
/// `extract` pattern captures (group 1, else the whole match, at most 200 chars) and how many
/// `redirects` were followed, as JSON text; empty when none of them applies.
pub fn grep_extract(response: &str, grep: &[Regex], extract: &[Regex], redirects: usize) -> String {
    if grep.is_empty() && extract.is_empty() && redirects == 0 {
        return String::new();
    }
    let mut v = json!({});
    if redirects > 0 {
        v["redirects"] = json!(redirects);
    }
    if !grep.is_empty() {
        let hits: Vec<&str> = grep
            .iter()
            .filter(|r| r.is_match(response))
            .map(Regex::as_str)
            .collect();
        v["grep"] = json!(hits);
    }
    if !extract.is_empty() {
        let got: Vec<String> = extract
            .iter()
            .map(|r| {
                r.captures(response)
                    .and_then(|c| c.get(1).or_else(|| c.get(0)))
                    .map(|m| m.as_str().chars().take(200).collect())
                    .unwrap_or_default()
            })
            .collect();
        v["extract"] = json!(got);
    }
    v.to_string()
}

/// Intruder rows hold the raw response as Latin-1 text: back to bytes, then read as a message
/// whose body is in its Content-Type's charset ([`kage_charset::decode_message`]), so patterns
/// with non-ASCII characters match.
pub fn row_text(s: &str) -> String {
    let bytes: Vec<u8> = s
        .chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect();
    kage_charset::decode_message(&bytes)
}

/// The Rhai script of a marker attack: a threaded engine queues `target.req` once per line
/// of `wordlists.combos` (the row label, then the payloads, split by [`COMBO_SEP`]) and adds
/// every response to the table.
pub fn marker_script(concurrency: i64, retries: i64) -> String {
    format!(
        r#"fn queue_requests(target, wordlists) {{
    let engine = request_engine(#{{endpoint: target.endpoint, concurrent_connections: {concurrency}, max_retries_per_request: {retries}, engine: "threaded"}});
    for w in wordlists.combos {{
        let p = w.split("\x1f");
        let i = p.shift();
        engine.queue(target.req, p, #{{label: i}});
    }}
}}
fn handle_response(req, interesting) {{
    table.add(req);
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn attack_types() {
        let orig = words(&["u", "p"]);
        let a = words(&["1", "2"]);
        let b = words(&["x", "y", "z"]);
        let s = |v: Vec<Vec<String>>| v.into_iter().map(|r| r.join("/")).collect::<Vec<_>>();
        assert_eq!(
            s(combos(Attack::Sniper, &orig, std::slice::from_ref(&a), 100).unwrap()),
            ["1/p", "2/p", "u/1", "u/2"]
        );
        assert_eq!(
            s(combos(Attack::BatteringRam, &orig, std::slice::from_ref(&a), 100).unwrap()),
            ["1/1", "2/2"]
        );
        assert_eq!(
            s(combos(Attack::Pitchfork, &orig, &[a.clone(), b.clone()], 100).unwrap()),
            ["1/x", "2/y"]
        );
        assert_eq!(
            s(combos(Attack::ClusterBomb, &orig, &[a.clone(), b.clone()], 100).unwrap()),
            ["1/x", "1/y", "1/z", "2/x", "2/y", "2/z"]
        );
        assert_eq!(
            combos(Attack::ClusterBomb, &orig, &[a.clone(), b], 4)
                .unwrap()
                .len(),
            4
        );
        assert!(combos(Attack::Pitchfork, &orig, std::slice::from_ref(&a), 10).is_err());
        assert!(combos(Attack::Sniper, &orig, &[], 10).is_err());
        for atk in [Attack::Sniper, Attack::BatteringRam] {
            let err = combos(atk, &orig, &[a.clone(), words(&["x"])], 10)
                .expect_err("extra sets must be rejected");
            assert_eq!(err, format!("{}: takes 1 payload set, got 2", atk.as_str()));
        }
    }

    #[test]
    fn attack_names_round_trip() {
        for a in [
            Attack::Sniper,
            Attack::BatteringRam,
            Attack::Pitchfork,
            Attack::ClusterBomb,
        ] {
            assert_eq!(Attack::parse(a.as_str()), Ok(a));
        }
        assert_eq!(Attack::parse("ram"), Ok(Attack::BatteringRam));
        assert_eq!(Attack::parse("cluster"), Ok(Attack::ClusterBomb));
        assert!(Attack::parse("shotgun").is_err());
    }

    #[test]
    fn repeated_markers_take_successive_occurrences() {
        let ones = |n: usize| vec!["1".to_owned(); n];
        assert_eq!(
            marker_positions("GET /?a=1&b=1", &ones(2)).unwrap(),
            [(8, 0), (12, 1)]
        );
        assert!(marker_positions("GET /?a=1&b=1", &ones(3)).is_err());
        let err = marker_positions("GET /?ab=1", &words(&["ab", "b="])).unwrap_err();
        assert_eq!(err, "markers overlap in the request");
    }

    #[test]
    fn fill_replaces_slots_in_order() {
        assert_eq!(fill("a=%s&b=%s", &words(&["1", "2"])), "a=1&b=2");
        assert_eq!(
            fill("%s%s", &words(&["x", "%s"])),
            "x%s",
            "a literal %s goes back"
        );
        assert_eq!(fill("no slots", &words(&["1"])), "no slots");
        assert_eq!(fill("%s and %s", &words(&["only"])), "only and %s");
    }

    const RAW: &str = "GET /?a=1&b=é HTTP/1.1\r\n\r\n";

    #[test]
    fn offsets_mark_ranges_and_insertion_points() {
        assert_eq!(
            offsets(RAW, &[(8, 9), (12, 14), (14, 14)]).unwrap(),
            [8..9, 12..14, 14..14]
        );
        assert_eq!(&RAW[12..14], "é");
        // Two insertion points at one offset; ranges may also touch.
        assert_eq!(
            offsets(RAW, &[(5, 5), (5, 5), (5, 8), (8, 9)]).unwrap(),
            [5..5, 5..5, 5..8, 8..9]
        );
    }

    #[test]
    fn offsets_refuse_bad_ranges() {
        for (pairs, why) in [
            (vec![(6, 9), (8, 10)], "overlaps"),
            (vec![(8, 9), (6, 7)], "precedes"),
            (vec![(8, 99)], "past the end"),
            (vec![(13, 14)], "splits a UTF-8"),
            (vec![(9, 8)], "ends before"),
            (vec![], "non-empty"),
        ] {
            let msg = offsets(RAW, &pairs).unwrap_err();
            assert!(msg.contains(why), "{pairs:?}: {msg}");
        }
        // The bad pair is named.
        let msg = offsets(RAW, &[(1, 2), (8, 99)]).unwrap_err();
        assert!(msg.contains("[8,99]"), "{msg}");
        let many = vec![(8, 8); MAX_OFFSETS + 1];
        let msg = offsets(RAW, &many).unwrap_err();
        assert!(msg.contains("at most"), "{msg}");
    }

    #[test]
    fn grep_and_extract_describe_a_response() {
        assert_eq!(grep_extract("x", &[], &[], 0), "");
        let grep = [Regex::new("ok").unwrap(), Regex::new("fail").unwrap()];
        let extract = [
            Regex::new(r"id=(\d+)").unwrap(),
            Regex::new("none").unwrap(),
        ];
        let v: serde_json::Value =
            serde_json::from_str(&grep_extract("ok id=42", &grep, &extract, 2)).unwrap();
        assert_eq!(
            v,
            json!({"redirects": 2, "grep": ["ok"], "extract": ["42", ""]})
        );
    }

    #[test]
    fn latin1_rows_read_in_their_charset() {
        // `é` in UTF-8 is C3 A9, held as the Latin-1 chars Ã and ©.
        assert_eq!(row_text("caf\u{c3}\u{a9}"), "café");
        assert_eq!(row_text("\u{263a}"), "?");
        // `é` in windows-1252 is E9.
        let row =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=windows-1252\r\n\r\ncaf\u{e9}";
        assert!(row_text(row).ends_with("\r\n\r\ncafé"), "{}", row_text(row));
    }

    #[test]
    fn marker_script_splits_combos_on_the_separator() {
        let s = marker_script(4, 2);
        assert!(s.contains("concurrent_connections: 4"), "{s}");
        assert!(s.contains("max_retries_per_request: 2"), "{s}");
        // Rhai reads the `\x1f` escape as `COMBO_SEP`.
        assert!(s.contains(r#"w.split("\x1f")"#), "{s}");
    }
}
