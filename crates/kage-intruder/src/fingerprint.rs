//! Native `learn`: responses are compared on status, word count, line count and the set of
//! header names instead of Burp's attribute set.

use std::collections::BTreeSet;

use crate::record::ReqRecord;
use kage_wire::http1::split_message;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    pub(crate) status: i64,
    pub(crate) word_count: i64,
    pub(crate) line_count: i64,
    pub(crate) header_names: BTreeSet<String>,
}

impl Fingerprint {
    pub(crate) fn of(rec: &ReqRecord) -> Fingerprint {
        let header_names = rec
            .response
            .as_deref()
            .and_then(split_message)
            .map(|(_, headers, _)| {
                headers
                    .iter()
                    .map(|(n, _)| String::from_utf8_lossy(n).to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        Fingerprint {
            status: rec.status(),
            word_count: rec.word_count(),
            line_count: rec.line_count(),
            header_names,
        }
    }
}

/// The attributes all learnt responses agreed on; `None` marks one that varied.
#[derive(Debug, Clone)]
pub(crate) struct Baseline {
    status: Option<i64>,
    word_count: Option<i64>,
    line_count: Option<i64>,
    header_names: Option<BTreeSet<String>>,
}

fn keep<T: PartialEq>(slot: &mut Option<T>, value: &T) {
    if slot.as_ref().is_some_and(|v| v != value) {
        *slot = None;
    }
}

fn agrees<T: PartialEq>(slot: &Option<T>, value: &T) -> bool {
    slot.as_ref().is_none_or(|v| v == value)
}

impl Baseline {
    pub(crate) fn new(fp: &Fingerprint) -> Baseline {
        Baseline {
            status: Some(fp.status),
            word_count: Some(fp.word_count),
            line_count: Some(fp.line_count),
            header_names: Some(fp.header_names.clone()),
        }
    }

    pub(crate) fn update(&mut self, fp: &Fingerprint) {
        keep(&mut self.status, &fp.status);
        keep(&mut self.word_count, &fp.word_count);
        keep(&mut self.line_count, &fp.line_count);
        keep(&mut self.header_names, &fp.header_names);
    }

    pub(crate) fn matches(&self, fp: &Fingerprint) -> bool {
        agrees(&self.status, &fp.status)
            && agrees(&self.word_count, &fp.word_count)
            && agrees(&self.line_count, &fp.line_count)
            && agrees(&self.header_names, &fp.header_names)
    }
}

/// Upstream `processResponse` over [`Baseline`]s, one per `learn` level.
#[derive(Debug, Default)]
pub(crate) struct Learner {
    baselines: Vec<Option<Baseline>>,
}

impl Learner {
    /// Returns whether the response is interesting; `fp` is only computed while learning or
    /// once a baseline exists.
    pub(crate) fn process(&mut self, learn: u32, fp: impl FnOnce() -> Fingerprint) -> bool {
        if learn == 0 && self.baselines.is_empty() {
            return true;
        }
        let fp = &fp();
        if self.baselines.iter().flatten().any(|b| b.matches(fp)) {
            return false;
        }
        if learn > 0 {
            let at = learn as usize - 1;
            if self.baselines.len() <= at {
                self.baselines.resize(at + 1, None);
            }
            match &mut self.baselines[at] {
                Some(b) => b.update(fp),
                slot @ None => *slot = Some(Baseline::new(fp)),
            }
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(status: i64, words: i64) -> Fingerprint {
        Fingerprint {
            status,
            word_count: words,
            line_count: 3,
            header_names: BTreeSet::from(["content-length".to_owned()]),
        }
    }

    #[test]
    fn learns_variant_attributes() {
        let mut l = Learner::default();
        assert!(!l.process(1, || fp(200, 10)));
        assert!(!l.process(1, || fp(200, 20)));
        assert!(
            !l.process(0, || fp(200, 99)),
            "word count varied while learning"
        );
        assert!(
            l.process(0, || fp(500, 10)),
            "status never varied while learning"
        );
    }

    #[test]
    fn without_learning_everything_is_interesting() {
        let mut l = Learner::default();
        assert!(l.process(0, || fp(200, 10)));
        assert!(l.process(0, || fp(200, 10)));
    }

    #[test]
    fn fingerprint_lowercases_header_names() {
        let rec = ReqRecord {
            response: Some(b"HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 0\r\n\r\n".to_vec()),
            ..ReqRecord::default()
        };
        let names: Vec<_> = Fingerprint::of(&rec).header_names.into_iter().collect();
        assert_eq!(names, ["content-length", "x-a"]);
    }
}
