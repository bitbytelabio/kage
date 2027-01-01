//! The full packet number behind the one to four bytes a packet carries (RFC 9000 §A.3),
//! proved with Verus (`cargo verus verify -p kage-quic`).
//!
//! A wrong packet number is silent: the packet does not decrypt, and the connection is relayed
//! without being intercepted.

#[cfg(verus_only)]
use vstd::arithmetic::div_mod::{
    lemma_fundamental_div_mod, lemma_fundamental_div_mod_converse, lemma_mod_decreases,
};
#[cfg(verus_only)]
use vstd::arithmetic::power2::{lemma_pow2_adds, lemma2_to64, pow2};
use vstd::prelude::*;

use crate::varint::MAX;
#[cfg(verus_only)]
use crate::varint::be;

verus! {

/// How many packet numbers `len` bytes can tell apart.
pub(super) open spec fn window(len: nat) -> int {
    pow2(8 * len) as int
}

/// The packet number a receiver expects next.
pub(super) open spec fn expected(largest: Option<u64>) -> int {
    match largest {
        Some(l) => l + 1,
        None => 0,
    }
}

/// `pn` ends in the bytes `sent`.
pub(super) open spec fn ends_in(pn: int, sent: Seq<u8>) -> bool {
    pn % window(sent.len()) == be(sent)
}

/// Two packet numbers less than a window apart that end in the same bytes are the same.
proof fn unique_in_window(a: int, b: int, win: int)
    requires
        win > 0,
        a % win == b % win,
        -win < a - b < win,
    ensures
        a == b,
{
    lemma_fundamental_div_mod(a, win);
    lemma_fundamental_div_mod(b, win);
    let (i, j) = (a / win, b / win);
    assert(i == j) by (nonlinear_arith)
        requires
            win > 0,
            -win < win * i - win * j < win,
    ;
}

/// The packet number that ends in `sent` and is closest to the one after `largest`; `None` when
/// it is above [`MAX`], which no packet number may be.
pub(super) fn decode(largest: Option<u64>, sent: &[u8]) -> (r: Option<u64>)
    requires
        1 <= sent@.len() <= 4,
        largest matches Some(l) ==> l <= MAX,
    ensures
        // Sound.
        r matches Some(pn) ==> pn <= MAX && ends_in(pn as int, sent@),
        // Complete: whatever a correct sender encoded is decoded to just that.
        forall|pn: u64|
            pn <= MAX && #[trigger] ends_in(pn as int, sent@) && expected(largest) - window(
                sent@.len(),
            ) / 2 < pn <= expected(largest) + window(sent@.len()) / 2 ==> r == Some(pn),
{
    let expected = match largest {
        Some(l) => l + 1,
        None => 0,
    };
    let (mut low, mut win) = (0u64, 1u64);
    let mut i = 0;
    proof {
        lemma2_to64();
    }
    while i < sent.len()
        invariant
            i <= sent@.len() <= 4,
            low < win <= 0x1_0000_0000,
            low == be(sent@.take(i as int)),
            win == window(i as nat),
        decreases sent@.len() - i,
    {
        proof {
            lemma2_to64();
            lemma_pow2_adds(8 * i as nat, 8);
            assert(sent@.take(i + 1).drop_last() =~= sent@.take(i as int));
        }
        low = low * 256 + sent[i] as u64;
        win *= 256;
        i += 1;
    }
    assert(sent@.take(i as int) =~= sent@);
    proof {
        lemma_mod_decreases(expected as nat, win as nat);
    }
    let near = expected - expected % win + low;
    proof {
        let (q, w, l) = (expected as int / win as int, win as int, low as int);
        lemma_fundamental_div_mod(expected as int, w);
        assert(q * w == w * q && (q + 1) * w == w * q + w && (q - 1) * w == w * q - w)
            by (nonlinear_arith);
        lemma_fundamental_div_mod_converse(near as int, w, q, l);
        lemma_fundamental_div_mod_converse(near + w, w, q + 1, l);
        lemma_fundamental_div_mod_converse(near - w, w, q - 1, l);
        // The only number of the window with these last bytes.
        let inside = if near + w / 2 <= expected {
            near + w
        } else if near > expected + w / 2 {
            near - w
        } else {
            near as int
        };
        assert forall|pn: u64| #[trigger]
            ends_in(pn as int, sent@) && expected - w / 2 < pn <= expected + w / 2 implies pn
            == inside by {
            unique_in_window(pn as int, inside, w);
        }
    }
    let pn = if near + win / 2 <= expected && near < MAX + 1 - win {
        near + win
    } else if near > expected + win / 2 && near >= win {
        near - win
    } else {
        near
    };
    if pn > MAX {
        return None;
    }
    Some(pn)
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pn_decoding_rfc9000_example() {
        assert_eq!(decode(Some(0xa82f30ea), &[0x9b, 0x32]), Some(0xa82f9b32));
        assert_eq!(decode(None, &[0, 0, 0, 2]), Some(2));
        // The next number would be the first above the limit.
        assert_eq!(decode(Some(MAX), &[0]), None);
    }
}
