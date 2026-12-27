//! Whether answers are late because the payload asked the server to wait.

#![allow(
    clippy::len_zero,
    reason = "Verus has no specification for is_empty of a slice"
)]

use vstd::prelude::*;

verus! {

/// The answer to a payload that asks for a delay, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delayed {
    pub delay: u32,
    pub took: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timing {
    /// Only the asked delays explain the times.
    Confirmed,
    /// An answer did not wait for its delay, or a control was as slow.
    NotDelayed,
    /// Every answer waited so far, but too few were measured.
    Inconclusive,
}

/// `d` is later than a control by at least four fifths of its delay.
pub open spec fn later(d: Delayed, control: u32) -> bool {
    d.took * 5 >= control * 5 + d.delay * 4
}

/// The longer delay took longer, by at least half of what was added.
pub open spec fn grows(short: Delayed, long: Delayed) -> bool {
    short.delay < long.delay ==> long.took * 2 >= short.took * 2 + (long.delay - short.delay)
}

/// Every delayed answer lies between two controls: `controls[i]`, `delayed[i]`, `controls[i + 1]`.
pub open spec fn interleaved(controls: Seq<u32>, delayed: Seq<Delayed>) -> bool {
    controls.len() == delayed.len() + 1
}

pub open spec fn all_later(controls: Seq<u32>, delayed: Seq<Delayed>) -> bool {
    forall|i: int|
        0 <= i < delayed.len() ==> later(#[trigger] delayed[i], controls[i]) && later(
            delayed[i],
            controls[i + 1],
        )
}

pub open spec fn all_grow(delayed: Seq<Delayed>) -> bool {
    forall|i: int, j: int|
        0 <= i < delayed.len() && 0 <= j < delayed.len() ==> grows(
            #[trigger] delayed[i],
            #[trigger] delayed[j],
        )
}

/// One delay is at least twice another one.
pub open spec fn two_levels(delayed: Seq<Delayed>) -> bool {
    exists|i: int, j: int|
        0 <= i < delayed.len() && 0 <= j < delayed.len() && 0 < (#[trigger] delayed[i]).delay
            && delayed[i].delay * 2 <= (#[trigger] delayed[j]).delay
}

fn is_later(d: Delayed, control: u32) -> (r: bool)
    ensures
        r == later(d, control),
{
    d.took as u64 * 5 >= control as u64 * 5 + d.delay as u64 * 4
}

fn does_grow(short: Delayed, long: Delayed) -> (r: bool)
    ensures
        r == grows(short, long),
{
    short.delay >= long.delay || long.took as u64 * 2 >= short.took as u64 * 2 + (long.delay
        - short.delay) as u64
}

/// Compares `delayed[at]` with every answer: whether it grows with each of them, and whether one
/// of them asked for at least twice its delay.
fn against_all(delayed: &[Delayed], at: usize) -> (r: (bool, bool))
    requires
        at < delayed@.len(),
    ensures
        r.0 <==> forall|j: int|
            0 <= j < delayed@.len() ==> grows(delayed@[at as int], #[trigger] delayed@[j]),
        r.1 <==> 0 < delayed@[at as int].delay && exists|j: int|
            0 <= j < delayed@.len() && delayed@[at as int].delay * 2 <= (
            #[trigger] delayed@[j]).delay,
{
    let d = delayed[at];
    let mut grow = true;
    let mut double = false;
    let mut j = 0;
    while j < delayed.len()
        invariant
            j <= delayed@.len(),
            d == delayed@[at as int],
            grow <==> forall|k: int| 0 <= k < j ==> grows(d, #[trigger] delayed@[k]),
            double <==> exists|k: int|
                0 <= k < j && d.delay * 2 <= (#[trigger] delayed@[k]).delay,
        decreases delayed@.len() - j,
    {
        let other = delayed[j];
        assert(other == delayed@[j as int]);
        grow = grow && does_grow(d, other);
        double = double || d.delay as u64 * 2 <= other.delay as u64;
        j += 1;
    }
    (grow, d.delay > 0 && double)
}

/// Judges a series measured so far, in the order it was sent.
pub fn judge(controls: &[u32], delayed: &[Delayed]) -> (r: Timing)
    ensures
        r is Confirmed <==> interleaved(controls@, delayed@) && all_later(controls@, delayed@)
            && all_grow(delayed@) && two_levels(delayed@),
        r is NotDelayed <==> interleaved(controls@, delayed@) && !(all_later(controls@, delayed@)
            && all_grow(delayed@)),
        // A control as slow as the delayed answer next to it: the server is slow, not the payload.
        forall|i: int|
            0 <= i < delayed@.len() && 0 < (#[trigger] delayed@[i]).delay && interleaved(
                controls@,
                delayed@,
            ) && (controls@[i] >= delayed@[i].took || controls@[i + 1] >= delayed@[i].took)
                ==> r is NotDelayed,
        // One slow answer, or one level of delay, is never enough.
        delayed@.len() < 2 ==> !(r is Confirmed),
        // A confirmed longer delay took longer than every shorter one.
        r is Confirmed ==> forall|i: int, j: int|
            0 <= i < delayed@.len() && 0 <= j < delayed@.len() && (#[trigger] delayed@[i]).delay < (
            #[trigger] delayed@[j]).delay ==> delayed@[i].took < delayed@[j].took,
{
    if controls.len() == 0 || controls.len() - 1 != delayed.len() {
        return Timing::Inconclusive;
    }
    let mut levels = false;
    let mut i = 0;
    while i < delayed.len()
        invariant
            i <= delayed@.len(),
            interleaved(controls@, delayed@),
            forall|k: int|
                0 <= k < i ==> later(#[trigger] delayed@[k], controls@[k]) && later(
                    delayed@[k],
                    controls@[k + 1],
                ),
            forall|k: int, j: int|
                0 <= k < i && 0 <= j < delayed@.len() ==> grows(
                    #[trigger] delayed@[k],
                    #[trigger] delayed@[j],
                ),
            levels <==> exists|k: int, j: int|
                0 <= k < i && 0 <= j < delayed@.len() && 0 < (#[trigger] delayed@[k]).delay
                    && delayed@[k].delay * 2 <= (#[trigger] delayed@[j]).delay,
        decreases delayed@.len() - i,
    {
        let d = delayed[i];
        assert(d == delayed@[i as int]);
        if !is_later(d, controls[i]) || !is_later(d, controls[i + 1]) {
            assert(!all_later(controls@, delayed@));
            return Timing::NotDelayed;
        }
        let (grow, double) = against_all(delayed, i);
        if !grow {
            assert(!all_grow(delayed@));
            return Timing::NotDelayed;
        }
        levels = levels || double;
        i += 1;
    }
    if levels {
        Timing::Confirmed
    } else {
        Timing::Inconclusive
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn at(delay: u32, took: u32) -> Delayed {
        Delayed { delay, took }
    }

    #[test]
    fn two_levels_between_fast_controls_are_confirmed() {
        let r = judge(&[40, 55, 48], &[at(3000, 3050), at(6000, 6047)]);
        assert_eq!(r, Timing::Confirmed);
    }

    #[test]
    fn a_server_that_got_slower_is_not_delayed() {
        assert_eq!(judge(&[40, 5040], &[at(3000, 5041)]), Timing::NotDelayed);
        let r = judge(&[40, 41, 5040], &[at(3000, 3045), at(6000, 6050)]);
        assert_eq!(r, Timing::NotDelayed);
    }

    #[test]
    fn a_fixed_wait_does_not_grow_with_the_delay() {
        let r = judge(&[40, 41, 42], &[at(3000, 10_000), at(6000, 10_000)]);
        assert_eq!(r, Timing::NotDelayed);
    }

    #[test]
    fn one_level_or_a_missing_control_settles_nothing() {
        assert_eq!(judge(&[40, 41], &[at(3000, 3040)]), Timing::Inconclusive);
        let same = [at(3000, 3040), at(3000, 3050)];
        assert_eq!(judge(&[40, 41, 42], &same), Timing::Inconclusive);
        let two = [at(3000, 3040), at(6000, 6050)];
        assert_eq!(judge(&[40, 41], &two), Timing::Inconclusive);
        assert_eq!(judge(&[], &[]), Timing::Inconclusive);
    }

    #[test]
    fn extreme_times_do_not_overflow() {
        let max = u32::MAX;
        assert_eq!(judge(&[max, max], &[at(max, max)]), Timing::NotDelayed);
    }
}
