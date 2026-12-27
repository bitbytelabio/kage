//! What pairs of a payload that breaks SQL and one that mends it again show.

#![allow(
    clippy::len_zero,
    reason = "Verus has no specification for is_empty of a slice"
)]

use vstd::prelude::*;

verus! {

/// An answer, compared with the answers to the unchanged request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// Like the unchanged request.
    Same,
    /// Another page, but no failure.
    Other,
    /// A failure without a cause, such as a bare status 500.
    Error,
    /// A database error message.
    DbError,
    /// A block page of a filter in front of the application.
    Blocked,
    /// No answer, or one that cannot be compared because the page changes by itself.
    Lost,
}

/// The payload that breaks a query, then the one that keeps it whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trial {
    pub broken: Page,
    pub mended: Page,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `'` against `''`: an error that the escaped quote cures. The value changes, so the mended
    /// page may be another one. Any parser that pairs quotes fails like this; only a database
    /// error message says that it was SQL.
    Quote,
    /// An expression that keeps the value against one that does not: `5-0` and `5-`, or a true
    /// and a false condition.
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sqli {
    Confirmed,
    Likely,
    /// A filter answered instead of the application.
    Filtered,
    NotDetected,
    Inconclusive,
}

pub open spec fn shown(kind: Kind, t: Trial) -> bool {
    match kind {
        Kind::Quote => (t.broken is Error || t.broken is DbError) && (t.mended is Same
            || t.mended is Other),
        Kind::Value => t.mended is Same && (t.broken is Other || t.broken is Error
            || t.broken is DbError),
    }
}

pub open spec fn all_shown(kind: Kind, trials: Seq<Trial>) -> bool {
    forall|i: int| 0 <= i < trials.len() ==> shown(kind, #[trigger] trials[i])
}

pub open spec fn none_shown(kind: Kind, trials: Seq<Trial>) -> bool {
    forall|i: int| 0 <= i < trials.len() ==> !shown(kind, #[trigger] trials[i])
}

/// Every broken payload got a database error message.
pub open spec fn all_named(trials: Seq<Trial>) -> bool {
    forall|i: int| 0 <= i < trials.len() ==> (#[trigger] trials[i]).broken == Page::DbError
}

/// Some answer of the trials was `page`.
pub open spec fn some(trials: Seq<Trial>, page: Page) -> bool {
    exists|i: int|
        0 <= i < trials.len() && ((#[trigger] trials[i]).broken == page || trials[i].mended == page)
}

fn is_shown(kind: Kind, t: Trial) -> (r: bool)
    ensures
        r == shown(kind, t),
{
    match kind {
        Kind::Quote => matches!(t.broken, Page::Error | Page::DbError) && matches!(
            t.mended,
            Page::Same | Page::Other
        ),
        Kind::Value => matches!(t.mended, Page::Same) && matches!(
            t.broken,
            Page::Other | Page::Error | Page::DbError
        ),
    }
}

/// Judges every trial of one pair of payloads.
pub fn judge(kind: Kind, trials: &[Trial]) -> (r: Sqli)
    ensures
        // A positive answer repeats, without exception.
        r is Confirmed || r is Likely <==> trials@.len() >= 2 && all_shown(kind, trials@),
        // Only the database's own message proves that the value reached a database.
        r is Confirmed <==> kind is Quote && trials@.len() >= 2 && all_shown(kind, trials@)
            && all_named(trials@),
        // A block page says nothing about the query behind the filter.
        r is Filtered <==> some(trials@, Page::Blocked),
        // An injection is ruled out only by answers that all came from the application, that never
        // showed the effect and never a database error.
        r is NotDetected <==> trials@.len() > 0 && none_shown(kind, trials@) && !some(
            trials@,
            Page::Blocked,
        ) && !some(trials@, Page::Lost) && !some(trials@, Page::DbError),
{
    let mut all = true;
    let mut none = true;
    let mut named = true;
    let mut blocked = false;
    let mut unclear = false;
    let mut i = 0;
    while i < trials.len()
        invariant
            i <= trials@.len(),
            all <==> forall|k: int| 0 <= k < i ==> shown(kind, #[trigger] trials@[k]),
            none <==> forall|k: int| 0 <= k < i ==> !shown(kind, #[trigger] trials@[k]),
            named <==> forall|k: int|
                0 <= k < i ==> (#[trigger] trials@[k]).broken == Page::DbError,
            blocked <==> some(trials@.take(i as int), Page::Blocked),
            unclear <==> some(trials@.take(i as int), Page::Lost) || some(
                trials@.take(i as int),
                Page::DbError,
            ),
        decreases trials@.len() - i,
    {
        let t = trials[i];
        proof {
            step(trials@, i as int, Page::Blocked);
            step(trials@, i as int, Page::Lost);
            step(trials@, i as int, Page::DbError);
        }
        let shows = is_shown(kind, t);
        all = all && shows;
        none = none && !shows;
        named = named && matches!(t.broken, Page::DbError);
        blocked = blocked || matches!(t.broken, Page::Blocked) || matches!(t.mended, Page::Blocked);
        unclear = unclear || matches!(t.broken, Page::Lost | Page::DbError) || matches!(
            t.mended,
            Page::Lost | Page::DbError
        );
        i += 1;
    }
    proof {
        assert(trials@.take(i as int) =~= trials@);
        if trials@.len() > 0 && all {
            assert(shown(kind, trials@[0]));
        }
    }
    if blocked {
        Sqli::Filtered
    } else if all && trials.len() >= 2 {
        match kind {
            Kind::Quote if named => Sqli::Confirmed,
            Kind::Quote | Kind::Value => Sqli::Likely,
        }
    } else if none && !unclear && trials.len() > 0 {
        Sqli::NotDetected
    } else {
        Sqli::Inconclusive
    }
}

/// One more trial adds only its own two pages.
proof fn step(trials: Seq<Trial>, i: int, page: Page)
    requires
        0 <= i < trials.len(),
    ensures
        some(trials.take(i + 1), page) <==> some(trials.take(i), page) || trials[i].broken == page
            || trials[i].mended == page,
{
    let before = trials.take(i);
    let after = trials.take(i + 1);
    assert(after[i] == trials[i]);
    if some(before, page) {
        let k = choose|k: int|
            0 <= k < before.len() && ((#[trigger] before[k]).broken == page || before[k].mended
                == page);
        assert(after[k] == before[k]);
    }
    if some(after, page) {
        let k = choose|k: int|
            0 <= k < after.len() && ((#[trigger] after[k]).broken == page || after[k].mended
                == page);
        if k < i {
            assert(before[k] == after[k]);
        }
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn trial(broken: Page, mended: Page) -> Trial {
        Trial { broken, mended }
    }

    #[test]
    fn a_cured_error_is_confirmed_only_when_it_repeats() {
        let t = trial(Page::DbError, Page::Other);
        assert_eq!(judge(Kind::Quote, &[t, t]), Sqli::Confirmed);
        assert_eq!(judge(Kind::Quote, &[t]), Sqli::Inconclusive);
        let flaky = trial(Page::Same, Page::Same);
        assert_eq!(judge(Kind::Quote, &[t, flaky]), Sqli::Inconclusive);
    }

    #[test]
    fn a_cured_error_without_a_database_message_is_only_likely() {
        let bare = trial(Page::Error, Page::Other);
        assert_eq!(judge(Kind::Quote, &[bare, bare]), Sqli::Likely);
        let named = trial(Page::DbError, Page::Other);
        assert_eq!(judge(Kind::Quote, &[named, bare]), Sqli::Likely);
    }

    #[test]
    fn an_error_for_both_payloads_is_not_an_injection() {
        let bare = trial(Page::Error, Page::Error);
        assert_eq!(judge(Kind::Quote, &[bare]), Sqli::NotDetected);
        let database = trial(Page::DbError, Page::DbError);
        assert_eq!(judge(Kind::Quote, &[database]), Sqli::Inconclusive);
    }

    #[test]
    fn a_kept_value_is_likely_only_on_the_same_page() {
        let t = trial(Page::Other, Page::Same);
        assert_eq!(judge(Kind::Value, &[t, t]), Sqli::Likely);
        let changed = trial(Page::Other, Page::Other);
        assert_eq!(judge(Kind::Value, &[changed]), Sqli::NotDetected);
    }

    #[test]
    fn a_block_page_or_a_lost_answer_never_settles_it() {
        let blocked = trial(Page::Blocked, Page::Same);
        assert_eq!(judge(Kind::Value, &[blocked, blocked]), Sqli::Filtered);
        let lost = trial(Page::Lost, Page::Same);
        assert_eq!(judge(Kind::Value, &[lost]), Sqli::Inconclusive);
        assert_eq!(judge(Kind::Quote, &[]), Sqli::Inconclusive);
    }
}
