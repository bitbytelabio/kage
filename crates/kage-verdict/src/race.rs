//! Whether the answers of a race attempt show a race condition.

#![allow(
    clippy::manual_range_contains,
    reason = "Verus has no specification for Range::contains"
)]

use vstd::prelude::*;

verus! {

/// What an answer to the raced request means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Accepted,
    /// The application turned the request down, as it does once a limit is used up.
    Refused,
    /// Says nothing about the limit: not logged in, timed out, throttled, or a server error.
    Unclear,
}

/// Classifies a status code. 401, 408 and 429 are no refusal by the limit under test.
pub fn answer(status: u16) -> (r: Answer)
    ensures
        r is Accepted <==> 200 <= status < 300,
        status == 401 || status == 408 || status == 429 ==> r is Unclear,
        r is Refused <==> 400 <= status < 500 && status != 401 && status != 408 && status != 429,
{
    if 200 <= status && status < 300 {
        Answer::Accepted
    } else if 400 <= status && status < 500 && status != 401 && status != 408 && status != 429 {
        Answer::Refused
    } else {
        Answer::Unclear
    }
}

/// The answers to identical requests released together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Volley {
    pub accepted: u32,
    pub refused: u32,
    pub unclear: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Race {
    /// More requests passed at once than the limit allows.
    Shown,
    /// The limit held, or there is none to break.
    NotShown,
    /// The run cannot tell.
    Doubt,
}

/// Judges one release. `repeat` is the answer to the same request sent alone afterwards, `None`
/// when nobody sent it.
pub fn judge(volley: Volley, repeat: Option<Answer>) -> (r: Race)
    ensures
        // Twice accepted in one release, with a limit that refuses otherwise.
        r is Shown <==> volley.accepted >= 2 && !(repeat == Some(Answer::Accepted)) && (
        volley.refused > 0 || repeat == Some(Answer::Refused)),
        // One acceptance is what the limit allows.
        volley.accepted <= 1 && volley.unclear == 0 ==> r is NotShown,
        // A request that also passes alone needs no race.
        volley.accepted >= 2 && volley.refused == 0 && repeat == Some(Answer::Accepted) ==> r is NotShown,
        // Many acceptances without a control may be an idempotent request.
        volley.accepted >= 2 && volley.refused == 0 && repeat is None ==> r is Doubt,
        // An unclear answer never helps to rule a race out.
        volley.accepted <= 1 && volley.unclear > 0 ==> r is Doubt,
{
    if volley.accepted <= 1 {
        return if volley.unclear == 0 {
            Race::NotShown
        } else {
            Race::Doubt
        };
    }
    match repeat {
        Some(Answer::Accepted) => if volley.refused == 0 {
            Race::NotShown
        } else {
            Race::Doubt
        },
        Some(Answer::Refused) => Race::Shown,
        Some(Answer::Unclear) | None => if volley.refused > 0 {
            Race::Shown
        } else {
            Race::Doubt
        },
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn judged(accepted: u32, refused: u32, unclear: u32, repeat: Option<Answer>) -> Race {
        judge(
            Volley {
                accepted,
                refused,
                unclear,
            },
            repeat,
        )
    }

    #[test]
    fn more_acceptances_than_the_limit_allows_are_a_race() {
        assert_eq!(judged(3, 17, 0, None), Race::Shown);
        assert_eq!(judged(20, 0, 0, Some(Answer::Refused)), Race::Shown);
        assert_eq!(judged(1, 19, 0, None), Race::NotShown);
    }

    #[test]
    fn an_idempotent_request_is_no_race() {
        assert_eq!(judged(20, 0, 0, Some(Answer::Accepted)), Race::NotShown);
        assert_eq!(judged(20, 0, 0, None), Race::Doubt);
    }

    #[test]
    fn login_timeout_and_throttling_are_no_refusal() {
        for status in [401, 408, 429, 302, 500, 0] {
            assert_eq!(answer(status), Answer::Unclear, "{status}");
        }
        assert_eq!(answer(409), Answer::Refused);
        assert_eq!(judged(3, 0, 17, None), Race::Doubt);
    }
}
