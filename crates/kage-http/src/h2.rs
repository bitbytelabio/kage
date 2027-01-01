//! Where the data of an HTTP/2 frame sits in its payload, proved with Verus
//! (`scripts/verus.sh -p kage-http`).
//!
//! A wrong cut is silent: a body loses bytes, or the HPACK tables of the two ends part ways and
//! later header blocks decode to other fields.

use vstd::prelude::*;

verus! {

/// The octets in front of the fragment: the pad length, then the priority fields.
pub open spec fn front(padded: bool, priority: bool) -> int {
    (if padded {
        1int
    } else {
        0
    }) + (if priority {
        5int
    } else {
        0
    })
}

/// The padding octets behind the fragment: as many as the first octet says.
pub open spec fn padding(payload: Seq<u8>, padded: bool) -> int {
    if padded && payload.len() > 0 {
        payload[0] as int
    } else {
        0
    }
}

/// The range of the data or field block fragment in the payload of a DATA or HEADERS frame
/// (RFC 9113 §6.1, §6.2), given the frame's PADDED and PRIORITY flags. `None` when the padding
/// and the priority fields do not fit the payload, which is a connection error.
pub fn fragment(payload: &[u8], padded: bool, priority: bool) -> (r: Option<(usize, usize)>)
    ensures
        r is None <==> front(padded, priority) + padding(payload@, padded) > payload@.len(),
        r matches Some((start, end)) ==> start == front(padded, priority) && end == payload@.len()
            - padding(payload@, padded) && start <= end,
{
    let len = payload.len();
    let pad = if padded && len > 0 {
        payload[0] as usize
    } else {
        0
    };
    let start = (if padded {
        1
    } else {
        0
    }) + (if priority {
        5
    } else {
        0
    });
    if start + pad > len {
        None
    } else {
        Some((start, len - pad))
    }
}

} // verus!
