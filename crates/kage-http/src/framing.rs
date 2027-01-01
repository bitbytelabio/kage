//! The numbers that say how long an HTTP/1 message body or chunk is, proved with Verus
//! (`scripts/verus.sh -p kage-http`).
//!
//! A wrong length is silent: the bytes after it are read as the next message, or are not read
//! as one.

use vstd::prelude::*;

verus! {

/// The value of the digit `b`. A sign, a space and every other octet is no digit.
pub open spec fn digit(b: u8, hex: bool) -> Option<int> {
    if 0x30 <= b <= 0x39 {
        Some(b - 0x30)
    } else if hex && 0x41 <= b <= 0x46 {
        Some(b - 0x41 + 10)
    } else if hex && 0x61 <= b <= 0x66 {
        Some(b - 0x61 + 10)
    } else {
        None
    }
}

pub open spec fn all_digits(text: Seq<u8>, hex: bool) -> bool {
    forall|i: int| 0 <= i < text.len() ==> digit(#[trigger] text[i], hex) is Some
}

pub open spec fn radix(hex: bool) -> int {
    if hex {
        16
    } else {
        10
    }
}

/// The number that the digits of `text` write, the most significant one first.
pub open spec fn value(text: Seq<u8>, hex: bool) -> int
    decreases text.len(),
{
    if text.len() == 0 {
        0
    } else {
        value(text.drop_last(), hex) * radix(hex) + digit(text.last(), hex)->0
    }
}

/// More digits never make a number smaller.
proof fn value_grows(text: Seq<u8>, i: int, hex: bool)
    requires
        all_digits(text, hex),
        0 <= i <= text.len(),
    ensures
        0 <= value(text.take(i), hex) <= value(text, hex),
    decreases text.len(),
{
    if i == text.len() {
        assert(text.take(i) =~= text);
    }
    if text.len() > 0 {
        let rest = text.drop_last();
        let j = if i < text.len() {
            i
        } else {
            i - 1
        };
        value_grows(rest, j, hex);
        assert(rest.take(j) =~= text.take(j));
        assert(digit(text.last(), hex) is Some);
        let v = value(rest, hex);
        assert(v * radix(hex) >= v) by (nonlinear_arith)
            requires
                v >= 0,
                radix(hex) >= 1,
        ;
    }
}

fn digit_value(b: u8, hex: bool) -> (r: Option<u64>)
    ensures
        r is Some <==> digit(b, hex) is Some,
        r matches Some(d) ==> digit(b, hex) == Some(d as int),
{
    match b {
        b'0'..=b'9' => Some((b - b'0') as u64),
        b'A'..=b'F' if hex => Some((b - b'A') as u64 + 10),
        b'a'..=b'f' if hex => Some((b - b'a') as u64 + 10),
        _ => None,
    }
}

/// The number that `text` writes as `1*DIGIT` (`Content-Length`, RFC 9110 §8.6) or, with `hex`,
/// as `1*HEXDIG` (a chunk size, RFC 9112 §7.1). `None` when it is anything else, a sign included,
/// or does not fit.
pub fn number(text: &[u8], hex: bool) -> (r: Option<u64>)
    ensures
        r is Some <==> text@.len() > 0 && all_digits(text@, hex) && value(text@, hex) <= u64::MAX,
        r matches Some(n) ==> n == value(text@, hex),
{
    if text.is_empty() {
        return None;
    }
    let base: u64 = if hex {
        16
    } else {
        10
    };
    let mut n: u64 = 0;
    let mut i = 0;
    while i < text.len()
        invariant
            i <= text@.len(),
            base == radix(hex),
            all_digits(text@.take(i as int), hex),
            n == value(text@.take(i as int), hex),
        decreases text@.len() - i,
    {
        let d = digit_value(text[i], hex)?;
        proof {
            let read = text@.take(i + 1);
            assert(read.drop_last() =~= text@.take(i as int));
            assert(read.last() == text@[i as int]);
            if all_digits(text@, hex) {
                value_grows(text@, i + 1, hex);
            }
        }
        n = n.checked_mul(base)?.checked_add(d)?;
        i += 1;
    }
    assert(text@.take(i as int) =~= text@);
    Some(n)
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_is_digits_only() {
        assert_eq!(number(b"0042", false), Some(42));
        assert_eq!(number(b"1aF", true), Some(0x1af));
        assert_eq!(number(b"18446744073709551615", false), Some(u64::MAX));
        for text in [
            "",
            "+3",
            "-3",
            " 3",
            "3 ",
            "1f",
            "0x3",
            "18446744073709551616",
        ] {
            assert_eq!(number(text.as_bytes(), false), None, "{text:?}");
        }
        for text in ["", "+3", "0x3", "1g", "10000000000000000"] {
            assert_eq!(number(text.as_bytes(), true), None, "{text:?}");
        }
    }
}
