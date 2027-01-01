//! QPACK (RFC 9204): a stateless encoder (static table and literals only) and a full decoder
//! with dynamic table, blocked streams and decoder-stream acknowledgments. The prefixed integers
//! are proved with Verus (`cargo verus verify -p kage-quic`).

pub mod decoder;
pub mod encoder;
pub mod huffman;
mod insert_count;
pub mod static_table;

#[cfg(verus_only)]
use vstd::arithmetic::power2::{
    lemma_pow2_adds, lemma_pow2_strictly_increases, lemma2_to64, lemma2_to64_rest, pow2,
};
#[cfg(verus_only)]
use vstd::bits::lemma_u64_shl_is_mul;
use vstd::prelude::*;

pub use decoder::{DecodeError, DecodedSection, Decoder};
pub use encoder::{encode_fields, encode_literal};

verus! {

/// The bits of the first byte that hold the value.
pub(crate) open spec fn field(prefix: u8) -> u64 {
    ((1u64 << prefix) - 1) as u64
}

/// The value of the bytes after the first one: 7 bits each, least significant first.
pub(crate) open spec fn groups(bytes: Seq<u8>) -> int
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        0
    } else {
        groups(bytes.drop_last()) + (bytes.last() % 128) * pow2((7 * (bytes.len() - 1)) as nat)
    }
}

/// `bytes` ends before the prefixed integer it starts with does.
pub(crate) open spec fn unfinished(bytes: Seq<u8>, prefix: u8) -> bool {
    bytes.len() == 0 || (bytes[0] as u64 & field(prefix) == field(prefix) && forall|i: int|
        1 <= i < bytes.len() ==> #[trigger] bytes[i] >= 0x80)
}

/// `enc` is exactly one prefixed integer (RFC 7541 §5.1), and it stands for `v`.
pub(crate) open spec fn encodes(enc: Seq<u8>, prefix: u8, v: int) -> bool {
    enc.len() > 0 && unfinished(enc.drop_last(), prefix) && !unfinished(enc, prefix) && v == (
    enc[0] as u64 & field(prefix)) + groups(enc.skip(1))
}

/// An integer that goes on past `bytes` does not end earlier either.
proof fn unfinished_before(bytes: Seq<u8>, n: int, prefix: u8)
    requires
        0 <= n <= bytes.len(),
        unfinished(bytes, prefix),
    ensures
        unfinished(bytes.take(n), prefix),
{
}

proof fn field_bounds(prefix: u8)
    requires
        1 <= prefix <= 8,
    ensures
        1 <= field(prefix) <= 0xff,
        1u64 << prefix == field(prefix) + 1,
{
    assert(2 <= 1u64 << prefix <= 0x100) by (bit_vector)
        requires
            1 <= prefix <= 8,
    ;
}

proof fn groups_below(bytes: Seq<u8>)
    ensures
        0 <= groups(bytes) < pow2((7 * bytes.len()) as nat),
    decreases bytes.len(),
{
    lemma2_to64();
    if bytes.len() > 0 {
        let (init, last) = (bytes.drop_last(), bytes.last() as int % 128);
        groups_below(init);
        let p = pow2((7 * init.len()) as nat);
        lemma_pow2_adds(7, (7 * init.len()) as nat);
        assert(0 <= last * p <= 127 * p) by (nonlinear_arith)
            requires
                0 <= last <= 127,
                0 <= p,
        ;
    }
}

proof fn groups_push(bytes: Seq<u8>, next: u8)
    ensures
        groups(bytes.push(next)) == groups(bytes) + (next % 128) * pow2((7 * bytes.len()) as nat),
{
    assert(bytes.push(next).drop_last() =~= bytes);
}

/// A group that is not 0 stands for at least its power of two.
proof fn not_past(rest: u64, k: nat)
    requires
        rest >= 1,
        rest * pow2(k) < 0x1_0000_0000_0000_0000,
    ensures
        k < 64,
        rest * pow2(k) < 0x8000_0000_0000_0000 ==> k < 63,
{
    lemma2_to64();
    lemma2_to64_rest();
    assert(rest * pow2(k) >= pow2(k)) by (nonlinear_arith)
        requires
            rest >= 1,
    ;
    if k > 64 {
        lemma_pow2_strictly_increases(64, k);
    }
}

/// The prefixed integer for `v`: the first bytes of the array, and how many. `flags` holds the
/// bits above the `prefix`-bit field.
fn encode_int(flags: u8, prefix: u8, v: u64) -> (r: ([u8; 11], usize))
    requires
        1 <= prefix <= 8,
        flags as u64 & field(prefix) == 0,
    ensures
        1 <= r.1 <= 11,
        encodes(r.0@.take(r.1 as int), prefix, v as int),
        // The bits above the field are the flags.
        r.0@[0] as u64 & !field(prefix) == flags,
        // Short enough for [`take_int_res`].
        v < 0x8000_0000_0000_0000 ==> r.1 <= 10,
{
    proof {
        field_bounds(prefix);
        lemma2_to64();
        lemma2_to64_rest();
    }
    let max = (1u64 << prefix) - 1;
    let low = if v < max {
        v
    } else {
        max
    };
    let first = flags | low as u8;
    assert(first as u64 & max == low && first as u64 & !max == flags) by (bit_vector)
        requires
            1 <= prefix <= 8,
            max == sub(1u64 << prefix, 1),
            low <= max,
            flags as u64 & max == 0,
            first == flags | low as u8,
    ;
    let mut bytes = [0u8; 11];
    bytes[0] = first;
    if v < max {
        return (bytes, 1);
    }
    let mut rest = v - max;
    let mut n = 1;
    assert(rest * pow2(0) == rest);
    while rest >= 128
        invariant
            1 <= n <= 10,
            bytes@[0] == first,
            forall|i: int| 1 <= i < n ==> #[trigger] bytes@[i] >= 0x80,
            groups(bytes@.subrange(1, n as int)) + rest * pow2((7 * (n - 1)) as nat) == v - max,
            n > 1 ==> rest >= 1,
        decreases rest,
    {
        let next = (rest as u8 & 0x7f) | 0x80;
        proof {
            assert(rest >> 7 == rest / 128 && next >= 0x80 && next % 128 == rest % 128)
                by (bit_vector)
                requires
                    next == (rest as u8 & 0x7f) | 0x80,
            ;
            let (sent, k) = (bytes@.subrange(1, n as int), (7 * (n - 1)) as nat);
            lemma2_to64();
            lemma_pow2_adds(7, k);
            assert(rest * pow2(k) == (rest % 128) * pow2(k) + (rest / 128) * (128 * pow2(k)))
                by (nonlinear_arith);
            groups_push(sent, next);
            groups_below(sent);
            not_past(rest / 128, (k + 7) as nat);
            assert(bytes@.update(n as int, next).subrange(1, n + 1) =~= sent.push(next));
        }
        bytes[n] = next;
        n += 1;
        rest >>= 7;
    }
    let ghost sent = bytes@.subrange(1, n as int);
    bytes[n] = rest as u8;
    n += 1;
    proof {
        let enc = bytes@.take(n as int);
        assert(enc.skip(1) =~= sent.push(rest as u8));
        groups_push(sent, rest as u8);
        groups_below(sent);
        assert(enc.last() == rest && !unfinished(enc, prefix));
        if rest >= 1 {
            not_past(rest, (7 * (n - 2)) as nat);
        }
    }
    (bytes, n)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntError {
    NeedMore,
    Overflow,
}

/// Reads a prefixed integer from `buf[*pos..]`, distinguishing truncation from overflow.
pub(crate) fn take_int_res(buf: &[u8], pos: &mut usize, prefix: u8) -> (r: Result<u64, IntError>)
    requires
        1 <= prefix <= 8,
        *old(pos) <= buf@.len(),
    ensures
        *old(pos) <= *final(pos) <= buf@.len(),
        match r {
            Ok(v) => v <= 0x8000_0000_0000_00fe && encodes(
                buf@.subrange(*old(pos) as int, *final(pos) as int),
                prefix,
                v as int,
            ),
            Err(IntError::NeedMore) => unfinished(buf@.skip(*old(pos) as int), prefix),
            // Nine groups and no end.
            Err(IntError::Overflow) => *old(pos) + 10 <= buf@.len() && unfinished(
                buf@.subrange(*old(pos) as int, *old(pos) + 10),
                prefix,
            ),
        },
{
    proof {
        field_bounds(prefix);
    }
    let max = (1u64 << prefix) - 1;
    if *pos >= buf.len() {
        return Err(IntError::NeedMore);
    }
    let first = buf[*pos];
    let mut v = first as u64 & max;
    assert(first as u64 & max <= max) by (bit_vector);
    *pos += 1;
    if v < max {
        return Ok(v);
    }
    let mut shift = 0u32;
    let ghost from = *old(pos) + 1;
    loop
        invariant
            buf@[from - 1] as u64 & field(prefix) == field(prefix),
            1 <= field(prefix) <= 0xff,
            from == *old(pos) + 1,
            from <= *pos <= buf@.len(),
            shift == 7 * (*pos - from) <= 56,
            forall|i: int| from <= i < *pos ==> #[trigger] buf@[i] >= 0x80,
            v == field(prefix) + groups(buf@.subrange(from, *pos as int)),
        decreases 63 - shift,
    {
        if *pos >= buf.len() {
            return Err(IntError::NeedMore);
        }
        let b = buf[*pos];
        proof {
            let (read, group) = (buf@.subrange(from, *pos as int), (b & 0x7f) as u64);
            let p = pow2(shift as nat);
            assert(group == b % 128) by (bit_vector)
                requires
                    group == (b & 0x7f) as u64,
            ;
            lemma2_to64();
            lemma2_to64_rest();
            if shift < 56 {
                lemma_pow2_strictly_increases(shift as nat, 56);
            }
            assert(0 <= group * p <= 127 * p) by (nonlinear_arith)
                requires
                    0 <= group <= 127,
                    0 <= p,
            ;
            lemma_u64_shl_is_mul(group, shift as u64);
            groups_below(read);
            groups_push(read, b);
            assert(buf@.subrange(from, *pos + 1) =~= read.push(b));
        }
        *pos += 1;
        v += ((b & 0x7f) as u64) << shift;
        if b < 0x80 {
            proof {
                let enc = buf@.subrange(from - 1, *pos as int);
                assert(enc.skip(1) =~= buf@.subrange(from, *pos as int));
                assert(enc.last() == b && !unfinished(enc, prefix));
                groups_below(enc.skip(1));
                lemma2_to64_rest();
                if shift < 56 {
                    lemma_pow2_strictly_increases((shift + 7) as nat, 63);
                }
            }
            return Ok(v);
        }
        shift += 7;
        if shift > 62 {
            return Err(IntError::Overflow);
        }
    }
}

/// Reads a prefixed integer from `buf[*pos..]`; `None` when truncated or overflowing.
pub(crate) fn take_int(buf: &[u8], pos: &mut usize, prefix: u8) -> (r: Option<u64>)
    requires
        1 <= prefix <= 8,
        *old(pos) <= buf@.len(),
    ensures
        *old(pos) <= *final(pos) <= buf@.len(),
        r matches Some(v) ==> v <= 0x8000_0000_0000_00fe && encodes(
            buf@.subrange(*old(pos) as int, *final(pos) as int),
            prefix,
            v as int,
        ),
{
    take_int_res(buf, pos, prefix).ok()
}

/// What [`encode_int`] wrote, [`take_int_res`] gives back: every stream id, length and index.
#[cfg(verus_only)]
fn round_trip(flags: u8, prefix: u8, v: u64)
    requires
        1 <= prefix <= 8,
        flags as u64 & field(prefix) == 0,
        v < 0x8000_0000_0000_0000,
{
    let (bytes, n) = encode_int(flags, prefix, v);
    let mut pos = 0;
    let r = take_int_res(&bytes, &mut pos, prefix);
    proof {
        let (sent, read) = (bytes@.take(n as int), bytes@.subrange(0, pos as int));
        match r {
            Ok(_) => if pos < n {
                unfinished_before(sent.drop_last(), pos as int, prefix);
                assert(sent.drop_last().take(pos as int) =~= read);
            } else if n < pos {
                unfinished_before(read.drop_last(), n as int, prefix);
                assert(read.drop_last().take(n as int) =~= sent);
            },
            Err(IntError::NeedMore) => {
                unfinished_before(bytes@.skip(0), n as int, prefix);
                assert(bytes@.skip(0).take(n as int) =~= sent);
            },
            Err(IntError::Overflow) => {
                unfinished_before(bytes@.subrange(0, 10), n as int, prefix);
                assert(bytes@.subrange(0, 10).take(n as int) =~= sent);
            },
        }
    }
    assert(r == Ok::<u64, IntError>(v));
    assert(pos == n);
}

} // verus!

/// Appends an HPACK-style prefixed integer: `flags` holds the bits above the `prefix`-bit field.
pub(crate) fn put_int(out: &mut Vec<u8>, flags: u8, prefix: u8, v: u64) {
    let (bytes, n) = encode_int(flags, prefix, v);
    out.extend_from_slice(&bytes[..n]);
}

/// Appends a string literal whose length uses a `prefix`-bit integer with the Huffman flag just
/// above it; `flags` holds the bits above that.
pub(crate) fn put_string(out: &mut Vec<u8>, flags: u8, prefix: u8, s: &[u8], huffman: bool) {
    if huffman && huffman::encoded_len(s) < s.len() {
        let enc = huffman::encode(s);
        put_int(out, flags | (1 << prefix), prefix, enc.len() as u64);
        out.extend_from_slice(&enc);
    } else {
        put_int(out, flags, prefix, s.len() as u64);
        out.extend_from_slice(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_ints() {
        let mut out = Vec::new();
        put_int(&mut out, 0, 5, 1337);
        assert_eq!(out, [0x1f, 0x9a, 0x0a]); // RFC 7541 C.1.2
        let mut pos = 0;
        assert_eq!(take_int(&out, &mut pos, 5), Some(1337));
        assert_eq!(pos, out.len());
    }
}
