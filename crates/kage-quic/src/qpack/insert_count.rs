//! The Required Insert Count of a field section (RFC 9204 §4.5.1.1), proved with Verus
//! (`cargo verus verify -p kage-quic`).
//!
//! The wire carries the count modulo twice the table's entries. A wrong reconstruction is silent:
//! the section decodes against other table entries, or waits for inserts that never come.

#[cfg(verus_only)]
use vstd::arithmetic::div_mod::lemma_fundamental_div_mod;
#[cfg(verus_only)]
use vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse;
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub(super) enum Invalid {
    OutOfRange,
    Zero,
}

/// `EncodedInsertCount` of the RFC for a table of at most `max_entries` entries.
pub(super) open spec fn encoded(count: int, max_entries: int) -> int {
    if count == 0 {
        0
    } else {
        count % (2 * max_entries) + 1
    }
}

/// The counts an encoder may refer to after `total` inserts: it cannot use an entry that was
/// evicted already, nor run further ahead than the table holds.
pub(super) open spec fn in_window(count: int, max_entries: int, total: int) -> bool {
    total - max_entries < count <= total + max_entries
}

/// Two counts of one window with the same encoding are the same count.
proof fn unique_in_window(a: int, b: int, max_entries: int, total: int)
    requires
        max_entries > 0,
        a > 0,
        b > 0,
        in_window(a, max_entries, total),
        in_window(b, max_entries, total),
        encoded(a, max_entries) == encoded(b, max_entries),
    ensures
        a == b,
{
    let full = 2 * max_entries;
    lemma_fundamental_div_mod(a, full);
    lemma_fundamental_div_mod(b, full);
    let (i, j) = (a / full, b / full);
    assert(a - b == full * i - full * j);
    assert(i == j) by (nonlinear_arith)
        requires
            full > 0,
            -full < full * i - full * j < full,
    ;
}

/// The count that `enc` stands for, given the table capacity we advertised and the inserts
/// received so far.
pub(super) fn decode(enc: u64, max_capacity: u64, total: u64) -> (r: Result<u64, Invalid>)
    ensures
        enc == 0 ==> r == Ok::<u64, Invalid>(0),
        // Sound: a decoded count encodes to `enc` and lies in the window.
        enc != 0 ==> match r {
            Ok(count) => count > 0 && encoded(count as int, max_capacity as int / 32) == enc
                && in_window(count as int, max_capacity as int / 32, total as int),
            Err(_) => true,
        },
        // Complete: whatever a correct encoder sent is decoded to just that.
        total <= u64::MAX / 2 ==> forall|count: u64|
            count > 0 && max_capacity >= 32 && in_window(
                count as int,
                max_capacity as int / 32,
                total as int,
            ) && #[trigger] encoded(count as int, max_capacity as int / 32) == enc ==> r == Ok::<
                u64,
                Invalid,
            >(count),
{
    if enc == 0 {
        return Ok(0);
    }
    let max_entries = max_capacity / 32;
    let full_range = 2 * max_entries;
    if enc > full_range {
        return Err(Invalid::OutOfRange);
    }
    let Some(max_value) = total.checked_add(max_entries) else {
        return Err(Invalid::OutOfRange);
    };
    let wraps = max_value / full_range;
    proof {
        lemma_fundamental_div_mod(max_value as int, full_range as int);
        assert(wraps * full_range == full_range * wraps) by (nonlinear_arith);
    }
    let max_wrapped = wraps * full_range;
    let Some(count) = max_wrapped.checked_add(enc - 1) else {
        return Err(Invalid::OutOfRange);
    };
    let ghost (e, full, q) = (enc - 1, full_range as int, wraps as int);
    proof {
        lemma_fundamental_div_mod_converse(count as int, full, q, e);
        if q >= 1 {
            assert((q - 1) * full + e == count - full) by (nonlinear_arith)
                requires
                    count == q * full + e,
            ;
            lemma_fundamental_div_mod_converse(count - full, full, q - 1, e);
            assert(q * full >= full) by (nonlinear_arith)
                requires
                    q >= 1,
                    full > 0,
            ;
        } else {
            assert(q * full == 0) by (nonlinear_arith)
                requires
                    q == 0,
            ;
        }
    }
    let count = if count <= max_value {
        count
    } else if count <= full_range {
        // Only a count of at most 0 would have this encoding.
        assert forall|c: u64|
            c > 0 && in_window(c as int, max_entries as int, total as int) && #[trigger] encoded(
                c as int,
                max_entries as int,
            ) == enc implies false by {
            lemma_fundamental_div_mod(c as int, full);
            let k = c as int / full;
            assert(k >= 1 ==> full * k >= full) by (nonlinear_arith)
                requires
                    full > 0,
            ;
        }
        return Err(Invalid::OutOfRange);
    } else {
        count - full_range
    };
    if count == 0 {
        assert forall|c: u64|
            c > 0 && in_window(c as int, max_entries as int, total as int) && #[trigger] encoded(
                c as int,
                max_entries as int,
            ) == enc implies false by {
            lemma_fundamental_div_mod(c as int, full);
            let k = c as int / full;
            assert(k >= 1 ==> full * k >= full) by (nonlinear_arith)
                requires
                    full > 0,
            ;
        }
        return Err(Invalid::Zero);
    }
    assert forall|c: u64|
        c > 0 && in_window(c as int, max_entries as int, total as int) && #[trigger] encoded(
            c as int,
            max_entries as int,
        ) == enc implies c == count by {
        unique_in_window(c as int, count as int, max_entries as int, total as int);
    }
    Ok(count)
}

} // verus!
