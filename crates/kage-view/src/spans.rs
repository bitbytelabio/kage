//! Where values to hide stand in a text, overlapping ones taken together.
//!
//! A masker that drops a match because it overlaps another one shows the rest of it, and nothing
//! in the output tells. `union`, which decides what is hidden, is proved with Verus
//! (`scripts/verus.sh -p kage-view`): a byte is hidden exactly when it lies inside a match.
//! Finding the matches ([`find`]), sorting them ([`join`]) and cutting the text ([`replace`]) are
//! outside the proof and covered by the tests.

#![allow(
    clippy::len_zero,
    reason = "Verus has no specification for is_empty of a slice"
)]

use std::cmp::Reverse;
use std::ops::Range;

use vstd::prelude::*;

verus! {

/// The bytes `start..end` of a text, and what they are to the caller (the mask to show there).
#[derive(Clone, Copy)]
pub struct Span<T> {
    pub start: usize,
    pub end: usize,
    pub tag: T,
}

/// The byte at `i` lies inside one of `spans`.
pub open spec fn covers<T>(spans: Seq<Span<T>>, i: int) -> bool {
    exists|k: int| 0 <= k < spans.len() && (#[trigger] spans[k]).start <= i < spans[k].end
}

/// `span` begins where one of `hits` does, and has its tag.
pub open spec fn begins<T>(hits: Seq<Span<T>>, span: Span<T>) -> bool {
    exists|k: int|
        0 <= k < hits.len() && (#[trigger] hits[k]).start == span.start && hits[k].tag == span.tag
}

proof fn covers_push<T>(spans: Seq<Span<T>>, span: Span<T>, i: int)
    ensures
        covers(spans.push(span), i) <==> covers(spans, i) || span.start <= i < span.end,
{
    let all = spans.push(span);
    assert(all[spans.len() as int] == span);
    if covers(spans, i) {
        let k = choose|k: int|
            0 <= k < spans.len() && (#[trigger] spans[k]).start <= i < spans[k].end;
        assert(all[k] == spans[k]);
    }
    if covers(all, i) {
        let k = choose|k: int| 0 <= k < all.len() && (#[trigger] all[k]).start <= i < all[k].end;
        assert(k < spans.len() ==> all[k] == spans[k]);
    }
}

/// Makes one span of those of `spans` that overlap, in place: they are the first `n` ones then.
/// Spans that only touch stay apart.
fn union<T: Copy>(spans: &mut [Span<T>]) -> (n: usize)
    requires
        forall|i: int, j: int|
            0 <= i <= j < old(spans)@.len() ==> (#[trigger] old(spans)@[i]).start <= (
            #[trigger] old(spans)@[j]).start,
    ensures
        n <= final(spans)@.len() == old(spans)@.len(),
        // Nothing of a span is left out, and nothing else is taken in.
        forall|i: int| #[trigger]
            covers(final(spans)@.take(n as int), i) <==> covers(old(spans)@, i),
        // In order and apart.
        forall|i: int, j: int|
            0 <= i < j < n ==> (#[trigger] final(spans)@[i]).end <= (
            #[trigger] final(spans)@[j]).start,
        forall|k: int| 0 <= k < n ==> begins(old(spans)@, #[trigger] final(spans)@[k]),
{
    let ghost hits = spans@;
    if spans.len() == 0 {
        assert(spans@.take(0) =~= hits);
        return 0;
    }
    let mut n = 1;
    let mut i = 1;
    assert(begins(hits, hits[0]));
    while i < spans.len()
        invariant
            1 <= n <= i <= spans@.len() == hits.len(),
            forall|j: int, k: int|
                0 <= j <= k < hits.len() ==> (#[trigger] hits[j]).start <= (
                #[trigger] hits[k]).start,
            forall|k: int| i <= k < hits.len() ==> #[trigger] spans@[k] == hits[k],
            spans@[n - 1].start <= hits[i - 1].start,
            forall|x: int| #[trigger]
                covers(spans@.take(n as int), x) <==> covers(hits.take(i as int), x),
            forall|j: int, k: int|
                0 <= j < k < n ==> (#[trigger] spans@[j]).end <= (#[trigger] spans@[k]).start,
            forall|k: int| 0 <= k < n ==> begins(hits, #[trigger] spans@[k]),
        decreases spans@.len() - i,
    {
        let hit = spans[i];
        let last = spans[n - 1];
        let ghost before = spans@.take(n - 1);
        assert(hit == hits[i as int]);
        assert(spans@.take(n as int) =~= before.push(last));
        assert(hits.take(i + 1) =~= hits.take(i as int).push(hit));
        if hit.start < last.end {
            let end = if last.end < hit.end {
                hit.end
            } else {
                last.end
            };
            let joined = Span { start: last.start, end, tag: last.tag };
            spans[n - 1] = joined;
            assert(spans@.take(n as int) =~= before.push(joined));
            assert forall|x: int| #[trigger]
                covers(spans@.take(n as int), x) <==> covers(hits.take(i + 1), x) by {
                covers_push(hits.take(i as int), hit, x);
                covers_push(before, last, x);
                covers_push(before, joined, x);
            }
        } else {
            let ghost kept = spans@.take(n as int);
            spans[n] = hit;
            n += 1;
            assert(spans@.take(n as int) =~= kept.push(hit));
            assert forall|x: int| #[trigger]
                covers(spans@.take(n as int), x) <==> covers(hits.take(i + 1), x) by {
                covers_push(hits.take(i as int), hit, x);
                covers_push(kept, hit, x);
            }
        }
        i += 1;
    }
    assert(hits.take(i as int) =~= hits);
    n
}

} // verus!

/// `hits` in order and apart: a byte lies inside one of these exactly when it lies inside a hit.
/// Hits that overlap are one span, with the tag of the one that starts first, and of the longest
/// that starts there.
pub fn join<T: Copy>(mut hits: Vec<Span<T>>) -> Vec<Span<T>> {
    hits.sort_by_key(|h| (h.start, Reverse(h.end)));
    let n = union(&mut hits);
    hits.truncate(n);
    hits
}

/// Every place where `pattern` stands in `text` that `keep` takes, in order, also where it
/// overlaps itself (`1a1a1a` stands twice in `1a1a1a1a`); overlapping ones are one range.
///
/// `search` gives the first place of its second argument in its first (`memmem::find`). It
/// always goes on behind the last place found: for a pattern whose end is also its start, the
/// places inside that one come from matching on with Knuth, Morris and Pratt's table. So each
/// byte is read a fixed number of times, however long a run of repeated bytes is, and there are
/// at most `text.len() / pattern.len()` ranges.
pub fn find(
    text: &[u8],
    pattern: &[u8],
    search: impl Fn(&[u8], &[u8]) -> Option<usize>,
    keep: impl Fn(Range<usize>) -> bool,
) -> Vec<Range<usize>> {
    let mut found: Vec<Range<usize>> = Vec::new();
    if pattern.is_empty() {
        return found;
    }
    let mut borders = Vec::new();
    let mut from = 0;
    while let Some(at) = search(&text[from..], pattern) {
        if borders.is_empty() {
            borders = self::borders(pattern);
        }
        // The first `matched` bytes of the pattern end at `at`; the last place found, at `end`.
        let mut matched = pattern.len();
        let mut at = from + at + matched;
        let mut end = at;
        loop {
            if matched == pattern.len() {
                end = at;
                let hit = at - matched..at;
                if keep(hit.clone()) {
                    match found.last_mut() {
                        Some(last) if hit.start < last.end => last.end = hit.end,
                        _ => found.push(hit),
                    }
                }
                matched = borders[matched];
            }
            if at - matched >= end || at == text.len() {
                break;
            }
            while matched > 0 && pattern[matched] != text[at] {
                matched = borders[matched];
            }
            if pattern[matched] == text[at] {
                matched += 1;
            }
            at += 1;
        }
        from = at - matched;
    }
    found
}

/// For the first `n` bytes of `pattern`, at `n`: the length of the longest shorter start of it
/// that they end in.
fn borders(pattern: &[u8]) -> Vec<usize> {
    let mut out = vec![0; pattern.len() + 1];
    let mut matched = 0;
    for (i, b) in pattern.iter().enumerate().skip(1) {
        while matched > 0 && pattern[matched] != *b {
            matched = out[matched];
        }
        if pattern[matched] == *b {
            matched += 1;
        }
        out[i + 1] = matched;
    }
    out
}

/// `text` without any byte of a place where a pattern of `masks` (`(pattern, mask)`) stands: the
/// mask of a [`join`]ed span is there instead. `None` when no pattern stands in it. `search` is
/// that of [`find`].
pub fn replace<'m, P: AsRef<str>>(
    text: &str,
    masks: impl IntoIterator<Item = (P, &'m str)>,
    search: impl Fn(&[u8], &[u8]) -> Option<usize>,
) -> Option<String> {
    let mut hits = Vec::new();
    for (pattern, tag) in masks {
        let found = find(
            text.as_bytes(),
            pattern.as_ref().as_bytes(),
            &search,
            |_| true,
        );
        hits.extend(found.into_iter().map(|r| Span {
            start: r.start,
            end: r.end,
            tag,
        }));
    }
    if hits.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for s in join(hits) {
        out.push_str(&text[at..s.start]);
        out.push_str(s.tag);
        at = s.end;
    }
    out.push_str(&text[at..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    fn search(text: &[u8], pattern: &[u8]) -> Option<usize> {
        text.windows(pattern.len()).position(|w| w == pattern)
    }

    /// `len` letters out of few, so that most patterns overlap themselves and each other.
    fn letters(seed: &mut u64, len: u64) -> String {
        (0..len)
            .map(|_| char::from(b"ab1"[usize::try_from(next(seed, 3)).unwrap()]))
            .collect()
    }

    fn next(seed: &mut u64, below: u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (*seed >> 33) % below
    }

    /// The bytes of `text` outside every place where one of `patterns` stands, found one by one.
    fn outside(text: &str, patterns: &[String]) -> Vec<Option<char>> {
        let mut out: Vec<Option<char>> = text.chars().map(Some).collect();
        for p in patterns {
            for at in 0..text.len() {
                if text[at..].starts_with(p.as_str()) {
                    out[at..at + p.len()].fill(None);
                }
            }
        }
        out
    }

    #[test]
    fn nothing_inside_a_match_is_left_and_nothing_else_is_gone() {
        let seed = &mut 1;
        for _ in 0..20_000 {
            let len = next(seed, 24);
            let text = letters(seed, len);
            let patterns: Vec<String> = (0..1 + next(seed, 4))
                .map(|_| {
                    let len = 1 + next(seed, 7);
                    letters(seed, len)
                })
                .collect();
            let masks = patterns.iter().map(|p| (p, "#"));
            let shown = replace(&text, masks, search).unwrap_or_else(|| text.clone());
            let left = outside(&text, &patterns);
            // A run of hidden bytes shows as one mask or more, and never as none.
            let runs: Vec<&[Option<char>]> = left.split(Option::is_some).collect();
            let gaps: Vec<&str> = shown.split(|c| c != '#').collect();
            assert_eq!(gaps.len(), runs.len(), "{text} {patterns:?}: {shown}");
            for (gap, run) in gaps.iter().zip(runs) {
                assert_eq!(
                    gap.is_empty(),
                    run.is_empty(),
                    "{text} {patterns:?}: {shown}"
                );
            }
            assert_eq!(
                shown.replace('#', ""),
                left.iter().flatten().collect::<String>(),
                "{text} {patterns:?}"
            );
        }
    }

    #[test]
    fn overlapping_hits_show_the_mask_of_the_first_and_longest() {
        let shown = |text: &str, masks: &[(&str, &str)]| {
            replace(text, masks.iter().copied(), search).unwrap_or_default()
        };
        // Whatever the order of the patterns.
        let (long, decoy) = (("hunter2secret", "‹A›"), ("token\":\"h", "‹B›"));
        for masks in [[long, decoy], [decoy, long]] {
            let text = r#"{"token":"hunter2secret"}"#;
            assert_eq!(shown(text, &masks), r#"{"‹B›"}"#);
        }
        assert_eq!(shown("abc1", &[("abc", "‹A›"), ("abc1", "‹B›")]), "‹B›");
        // Two that only touch are two.
        assert_eq!(shown("x1a1a", &[("1a", "‹A›")]), "x‹A›‹A›");
        assert_eq!(shown("x1a1a1a1ay", &[("1a1a1a", "‹A›")]), "x‹A›y");
        assert_eq!(replace("abc", [("", "‹A›"), ("x", "‹B›")], search), None);
    }

    #[test]
    fn find_gives_keep_every_place_the_pattern_stands() {
        let seed = &mut 2;
        for _ in 0..20_000 {
            let len = next(seed, 30);
            let text = letters(seed, len).into_bytes();
            let len = 1 + next(seed, 8);
            let pattern = letters(seed, len).into_bytes();
            let seen = RefCell::new(Vec::new());
            let found = find(&text, &pattern, search, |r| {
                seen.borrow_mut().push(r);
                false
            });
            assert!(found.is_empty(), "keep took none");
            let all: Vec<Range<usize>> = (0..text.len())
                .filter(|&at| text[at..].starts_with(&pattern))
                .map(|at| at..at + pattern.len())
                .collect();
            assert_eq!(seen.into_inner(), all, "{text:?} {pattern:?}");
        }
    }

    /// Searching again one byte behind each hit would read 25,000 bytes 75,000 times.
    #[test]
    fn a_run_of_one_byte_is_searched_once() {
        let text = vec![b'a'; 100_000];
        let pattern = &text[..25_000];
        let searches = Cell::new(0);
        let found = find(
            &text,
            pattern,
            |t, p| {
                searches.set(searches.get() + 1);
                search(t, p)
            },
            |_| true,
        );
        assert_eq!(found, std::iter::once(0..text.len()).collect::<Vec<_>>());
        assert!(searches.get() <= 2, "{}", searches.get());
    }
}
