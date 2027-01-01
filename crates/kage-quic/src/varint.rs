//! QUIC variable-length integers (RFC 9000 §16), shared by transport parameters and HTTP/3,
//! proved with Verus (`cargo verus verify -p kage-quic`).

#[cfg(verus_only)]
use vstd::arithmetic::power2::{
    lemma_pow2_adds, lemma_pow2_strictly_increases, lemma2_to64, lemma2_to64_rest, pow2,
};
use vstd::prelude::*;

verus! {

/// Largest encodable value (2^62 - 1).
pub const MAX: u64 = 0x3fff_ffff_ffff_ffff;

/// Length of the encoding that starts with `first`.
pub open spec fn size(first: u8) -> int {
    if first < 0x40 {
        1
    } else if first < 0x80 {
        2
    } else if first < 0xc0 {
        4
    } else {
        8
    }
}

/// The big-endian value of `bytes`.
pub open spec fn be(bytes: Seq<u8>) -> int
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        0
    } else {
        be(bytes.drop_last()) * 256 + bytes.last()
    }
}

/// `enc` is exactly one encoding, and it stands for `v`: its bytes without the two bits that
/// hold the length.
pub open spec fn encodes(enc: Seq<u8>, v: int) -> bool {
    enc.len() > 0 && enc.len() == size(enc[0]) && v == be(enc.update(0, enc[0] & 0x3f))
}

/// The bytes after the first one only fill the gap to the next first byte.
proof fn be_below(bytes: Seq<u8>)
    requires
        bytes.len() > 0,
    ensures
        0 <= be(bytes) < (bytes[0] + 1) * pow2((8 * (bytes.len() - 1)) as nat),
    decreases bytes.len(),
{
    lemma2_to64();
    let (init, last) = (bytes.drop_last(), bytes.last());
    if init.len() == 0 {
        assert(be(init) == 0);
    } else {
        be_below(init);
        let (b, f, e) = (be(init), bytes[0] + 1, (8 * (init.len() - 1)) as nat);
        lemma_pow2_adds(8, e);
        assert(b * 256 + last < f * (256 * pow2(e))) by (nonlinear_arith)
            requires
                b + 1 <= f * pow2(e),
                last <= 255,
        ;
    }
}

/// An encoding of `n` bytes holds 8 * `n` - 2 bits.
proof fn encodes_below(enc: Seq<u8>, v: int)
    requires
        encodes(enc, v),
    ensures
        0 <= v <= MAX,
        enc.len() == 1 ==> v < 0x40,
        enc.len() == 2 ==> v < 0x4000,
        enc.len() == 4 ==> v < 0x4000_0000,
{
    let first = enc[0];
    assert(first & 0x3f < 0x40) by (bit_vector);
    be_below(enc.update(0, first & 0x3f));
    lemma2_to64();
    lemma2_to64_rest();
    let p = pow2((8 * (enc.len() - 1)) as nat);
    assert(((first & 0x3f) + 1) * p <= 0x40 * p) by (nonlinear_arith)
        requires
            first & 0x3f < 0x40,
            0 <= p,
    ;
}

/// Each byte of `v` and the bytes above it.
proof fn split(v: u64, shift: u64)
    requires
        shift <= 48,
    ensures
        v >> shift == (v >> (shift + 8)) * 256 + (v >> shift) as u8,
{
    assert(v >> shift == (v >> add(shift, 8)) * 256 + (v >> shift) as u8) by (bit_vector)
        requires
            shift <= 48,
    ;
}

/// The bytes of `v`, most significant first, have the value `v`.
proof fn be_of_shifts(v: u64, bytes: Seq<u8>, k: nat)
    requires
        1 <= k <= bytes.len() <= 8,
        bytes[0] == v >> ((8 * (bytes.len() - 1)) as u64),
        forall|i: int|
            1 <= i < bytes.len() ==> #[trigger] bytes[i] == (v >> ((8 * (bytes.len() - 1
                - i)) as u64)) as u8,
    ensures
        be(bytes.take(k as int)) == v >> ((8 * (bytes.len() - k)) as u64),
    decreases k,
{
    let taken = bytes.take(k as int);
    if k == 1 {
        assert(be(taken.drop_last()) == 0);
    } else {
        be_of_shifts(v, bytes, (k - 1) as nat);
        assert(taken.drop_last() =~= bytes.take(k - 1));
        split(v, (8 * (bytes.len() - k)) as u64);
    }
}

/// Encoded size of `v` in bytes.
pub fn len(v: u64) -> (n: usize)
    ensures
        n == if v < 0x40 {
            1usize
        } else if v < 0x4000 {
            2
        } else if v < 0x4000_0000 {
            4
        } else {
            8
        },
{
    match v {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// The shortest encoding of `v`: the first bytes of the array, and how many. Values above
/// [`MAX`] are clamped to it.
fn encode(v: u64) -> (r: ([u8; 8], usize))
    ensures
        1 <= r.1 <= 8,
        encodes(
            r.0@.take(r.1 as int),
            if v <= MAX {
                v as int
            } else {
                MAX as int
            },
        ),
        forall|enc: Seq<u8>| #[trigger] encodes(enc, v as int) ==> r.1 <= enc.len(),
{
    let ghost asked = v;
    let v = if v <= MAX {
        v
    } else {
        MAX
    };
    let (bytes, n) = match len(v) {
        1 => ([v as u8, 0, 0, 0, 0, 0, 0, 0], 1),
        2 => ([0x40 | (v >> 8) as u8, v as u8, 0, 0, 0, 0, 0, 0], 2),
        4 => (
            [0x80 | (v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8, v as u8, 0, 0, 0, 0],
            4,
        ),
        _ => (
            [
                0xc0 | (v >> 56) as u8,
                (v >> 48) as u8,
                (v >> 40) as u8,
                (v >> 32) as u8,
                (v >> 24) as u8,
                (v >> 16) as u8,
                (v >> 8) as u8,
                v as u8,
            ],
            8,
        ),
    };
    proof {
        let enc = bytes@.take(n as int);
        let bare = enc.update(0, enc[0] & 0x3f);
        assert(v >> 0 == v) by (bit_vector);
        assert(v < 0x40 ==> v as u8 == v && v as u8 & 0x3f == v) by (bit_vector);
        assert(v < 0x4000 ==> 0x40 <= (0x40 | (v >> 8) as u8) < 0x80 && (0x40 | (v >> 8) as u8)
            & 0x3f == v >> 8) by (bit_vector);
        assert(v < 0x4000_0000 ==> 0x80 <= (0x80 | (v >> 24) as u8) < 0xc0 && (0x80 | (v
            >> 24) as u8) & 0x3f == v >> 24) by (bit_vector);
        assert(v <= 0x3fff_ffff_ffff_ffff ==> 0xc0 <= (0xc0 | (v >> 56) as u8) && (0xc0 | (v
            >> 56) as u8) & 0x3f == v >> 56) by (bit_vector);
        be_of_shifts(v, bare, bare.len());
        assert(bare.take(bare.len() as int) =~= bare);
        assert forall|other: Seq<u8>| #[trigger] encodes(other, asked as int) implies n
            <= other.len() by {
            encodes_below(other, asked as int);
        }
    }
    (bytes, n)
}

/// Decodes one varint from the front of `buf` without consuming it: `(value, encoded length)`.
pub fn peek(buf: &[u8]) -> (r: Option<(u64, usize)>)
    ensures
        r is None <==> buf@.len() == 0 || buf@.len() < size(buf@[0]),
        r matches Some((v, n)) ==> v <= MAX && n <= buf@.len() && encodes(
            buf@.take(n as int),
            v as int,
        ),
{
    let first = *buf.first()?;
    assert(first >> 6 <= 3 && 1usize << (first >> 6) == if first < 0x40 {
        1usize
    } else if first < 0x80 {
        2
    } else if first < 0xc0 {
        4
    } else {
        8
    }) by (bit_vector);
    let n = 1usize << (first >> 6);
    let bytes = buf.get(..n)?;
    let mut v = (first & 0x3f) as u64;
    let mut i = 1;
    let ghost enc = bytes@.update(0, first & 0x3f);
    proof {
        assert(first & 0x3f < 0x40) by (bit_vector);
        reveal_with_fuel(be, 2);
        assert(bytes@ =~= buf@.take(n as int));
    }
    while i < n
        invariant
            1 <= i <= n <= 8,
            n == bytes@.len() == enc.len(),
            enc == bytes@.update(0, first & 0x3f),
            enc[0] < 0x40,
            v == be(enc.take(i as int)),
        decreases n - i,
    {
        proof {
            be_below(enc.take(i as int));
            lemma2_to64();
            lemma2_to64_rest();
            let p = pow2((8 * (i - 1)) as nat);
            lemma_pow2_strictly_increases((8 * (i - 1)) as nat, 56);
            assert((enc[0] + 1) * p <= 0x40 * p) by (nonlinear_arith)
                requires
                    enc[0] < 0x40,
                    0 <= p,
            ;
            assert(enc.take(i + 1).drop_last() =~= enc.take(i as int));
        }
        v = v * 256 + bytes[i] as u64;
        i += 1;
    }
    proof {
        assert(enc.take(n as int) =~= enc);
        encodes_below(bytes@, v as int);
    }
    Some((v, n))
}

/// Decodes one varint from the front of `buf` and advances it; `None` when truncated.
pub fn take(buf: &mut &[u8]) -> (r: Option<u64>)
    ensures
        r is None <==> old(buf)@.len() == 0 || old(buf)@.len() < size(old(buf)@[0]),
        r is None ==> final(buf)@ == old(buf)@,
        r matches Some(v) ==> v <= MAX && encodes(
            old(buf)@.take(size(old(buf)@[0])),
            v as int,
        ) && final(buf)@ == old(buf)@.skip(size(old(buf)@[0])),
{
    let (v, n) = peek(buf)?;
    *buf = &buf[n..];
    Some(v)
}

/// What [`encode`] wrote, [`peek`] gives back.
#[cfg(verus_only)]
fn round_trip(v: u64)
    requires
        v <= MAX,
{
    let (bytes, n) = encode(v);
    let r = peek(&bytes);
    assert(r == Some((v, n)));
}

} // verus!

/// Appends `v` in its shortest encoding. Values above [`MAX`] are clamped to it.
pub fn put(buf: &mut Vec<u8>, v: u64) {
    let (bytes, n) = encode(v);
    buf.extend_from_slice(&bytes[..n]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_examples() {
        for (hex_in, v) in [
            ("c2197c5eff14e88c", 151_288_809_941_952_652u64),
            ("9d7f3e7d", 494_878_333),
            ("7bbd", 15_293),
            ("25", 37),
        ] {
            let raw: Vec<u8> = (0..hex_in.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex_in[i..i + 2], 16).unwrap())
                .collect();
            let mut s = &raw[..];
            assert_eq!(take(&mut s), Some(v));
            assert!(s.is_empty());
            let mut out = Vec::new();
            put(&mut out, v);
            assert_eq!(out, raw);
        }
    }
}
