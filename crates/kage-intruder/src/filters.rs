//! The `decorators()` map: upstream's Python decorators as match/filter/unique predicates.

use std::collections::HashMap;
use std::sync::Mutex;

use regex::Regex;
use rhai::{Dynamic, Map};

use crate::record::ReqRecord;
use kage_wire::bytes::latin1_decode;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Attr {
    Status,
    Size,
    WordCount,
    LineCount,
}

impl Attr {
    fn of(self, rec: &ReqRecord) -> i64 {
        match self {
            Attr::Status => rec.status(),
            Attr::Size => rec.length(),
            Attr::WordCount => rec.word_count(),
            Attr::LineCount => rec.line_count(),
        }
    }
}

#[derive(Debug)]
enum Test {
    In(Attr, Vec<i64>),
    Range(Attr, i64, i64),
    Regex(Regex),
}

impl Test {
    fn holds(&self, rec: &ReqRecord) -> bool {
        match self {
            Test::In(attr, values) => values.contains(&attr.of(rec)),
            Test::Range(attr, lo, hi) => (*lo..=*hi).contains(&attr.of(rec)),
            Test::Regex(re) => {
                re.is_match(&latin1_decode(rec.response.as_deref().unwrap_or_default()))
            }
        }
    }
}

/// `match_*` predicates must hold and `filter_*` ones must not; `unique_*` admits the first
/// `instances` responses per `(status, attribute)` key.
#[derive(Debug)]
pub(crate) struct Filters {
    tests: Vec<(bool, Test)>,
    unique: Vec<(Attr, i64)>,
    seen: Mutex<HashMap<(Attr, i64, i64), i64>>,
}

fn ints(key: &str, value: &Dynamic) -> Result<Vec<i64>, String> {
    if let Ok(i) = value.as_int() {
        return Ok(vec![i]);
    }
    let bad = || format!("decorator '{key}' takes an integer or an array of integers");
    let arr = value.read_lock::<rhai::Array>().ok_or_else(bad)?;
    arr.iter().map(|v| v.as_int().map_err(|_| bad())).collect()
}

impl Filters {
    pub(crate) fn from_map(map: &Map) -> Result<Filters, String> {
        let mut tests = Vec::new();
        let mut unique = Vec::new();
        for (key, value) in map {
            let key = key.as_str();
            let (keep, rest) = if let Some(rest) = key.strip_prefix("match_") {
                (true, rest)
            } else if let Some(rest) = key.strip_prefix("filter_") {
                (false, rest)
            } else if let Some(rest) = key.strip_prefix("unique_") {
                let attr = match rest {
                    "size" => Attr::Size,
                    "word_count" => Attr::WordCount,
                    "line_count" => Attr::LineCount,
                    _ => return Err(format!("unknown decorator '{key}'")),
                };
                let n = value
                    .as_int()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| format!("decorator '{key}' takes an integer >= 1"))?;
                unique.push((attr, n));
                continue;
            } else {
                return Err(format!("unknown decorator '{key}'"));
            };
            let test = match rest {
                "status" => Test::In(Attr::Status, ints(key, value)?),
                "size" => Test::In(Attr::Size, ints(key, value)?),
                "word_count" => Test::In(Attr::WordCount, ints(key, value)?),
                "line_count" => Test::In(Attr::LineCount, ints(key, value)?),
                "size_range" | "word_count_range" | "line_count_range" => {
                    let attr = match rest {
                        "size_range" => Attr::Size,
                        "word_count_range" => Attr::WordCount,
                        _ => Attr::LineCount,
                    };
                    match ints(key, value)?.as_slice() {
                        [lo, hi] => Test::Range(attr, *lo, *hi),
                        _ => return Err(format!("decorator '{key}' takes [min, max]")),
                    }
                }
                "regex" => {
                    let pattern = value
                        .clone()
                        .into_string()
                        .map_err(|_| format!("decorator '{key}' takes a string"))?;
                    let re = Regex::new(&format!("(?ism)\\A(?:{pattern})"))
                        .map_err(|e| format!("decorator '{key}': {e}"))?;
                    Test::Regex(re)
                }
                _ => return Err(format!("unknown decorator '{key}'")),
            };
            tests.push((keep, test));
        }
        let order = |a: &Attr| match a {
            Attr::Size => 0,
            Attr::WordCount => 1,
            _ => 2,
        };
        unique.sort_by_key(|(a, _)| order(a));
        Ok(Filters {
            tests,
            unique,
            seen: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn admit(&self, rec: &ReqRecord) -> bool {
        if !self.tests.iter().all(|(keep, t)| t.holds(rec) == *keep) {
            return false;
        }
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        // Check every `unique_*` cap BEFORE mutating any counter so a rejected record does not
        // consume quota on earlier `unique_*` attributes.
        for &(attr, instances) in &self.unique {
            let count = seen
                .get(&(attr, rec.status(), attr.of(rec)))
                .copied()
                .unwrap_or(0);
            if count >= instances {
                return false;
            }
        }
        for &(attr, _) in &self.unique {
            *seen.entry((attr, rec.status(), attr.of(rec))).or_insert(0) += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(resp: &str) -> ReqRecord {
        ReqRecord {
            response: Some(resp.as_bytes().to_vec()),
            ..ReqRecord::default()
        }
    }

    fn filters(pairs: &[(&str, Dynamic)]) -> Filters {
        let map: Map = pairs
            .iter()
            .map(|(k, v)| ((*k).into(), v.clone()))
            .collect();
        Filters::from_map(&map).expect("valid decorators")
    }

    #[test]
    fn regex_is_anchored() {
        let f = filters(&[("match_regex", "HTTP/1.1 200".into())]);
        assert!(f.admit(&rec("HTTP/1.1 200 OK\r\n\r\n")));
        assert!(!f.admit(&rec("HTTP/1.1 404 Not Found\r\n\r\nHTTP/1.1 200")));
    }

    #[test]
    fn unique_size_admits_instances() {
        let f = filters(&[("unique_size", Dynamic::from_int(2))]);
        let r = rec("HTTP/1.1 200 OK\r\n\r\nsame");
        assert_eq!([f.admit(&r), f.admit(&r), f.admit(&r)], [true, true, false]);
    }

    #[test]
    fn status_lists_and_unknown_keys() {
        let f = filters(&[(
            "filter_status",
            Dynamic::from_array(vec![404.into(), 500.into()]),
        )]);
        assert!(f.admit(&rec("HTTP/1.1 200 OK\r\n\r\n")));
        assert!(!f.admit(&rec("HTTP/1.1 404 Not Found\r\n\r\n")));
        let map: Map = [("bogus".into(), Dynamic::UNIT)].into_iter().collect();
        assert_eq!(
            Filters::from_map(&map).unwrap_err(),
            "unknown decorator 'bogus'"
        );
    }
}
