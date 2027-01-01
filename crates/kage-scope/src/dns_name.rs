//! Names in DNS messages (RFC 1035 §4.1.4), proved with Verus
//! (`cargo verus verify -p kage-scope`).
//!
//! A name that reads wrong is silent: the records after it are taken from other bytes. So the
//! proofs cover the labels and where the name ends, for every message.

use vstd::prelude::*;

verus! {

/// One label of a name in a message: `len` bytes (1 to 63) from `at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label {
    pub at: usize,
    pub len: usize,
}

/// A name in a message.
#[derive(Clone, Copy, Debug)]
pub struct Name {
    /// Only the first `count` are labels of this name.
    buf: [Label; 127],
    count: usize,
}

impl Name {
    pub closed spec fn wf(&self) -> bool {
        self.count <= 127
    }

    pub closed spec fn view(&self) -> Seq<Label> {
        self.buf@.take(self.count as int)
    }

    /// The labels without the root, pointers followed.
    pub fn labels(&self) -> (r: &[Label])
        requires
            self.wf(),
        ensures
            r@ == self@,
    {
        &self.buf[..self.count]
    }
}

/// The labels of the name at `pos` of `msg`. `None` when there is none: it runs past the
/// message, has a label of a reserved type, takes more than `room` octets or follows more than
/// `hops` pointers.
pub open spec fn labels_at(msg: Seq<u8>, pos: int, hops: nat, room: nat) -> Option<Seq<Label>>
    decreases hops, room,
{
    if !(0 <= pos < msg.len()) {
        None
    } else if msg[pos] == 0 {
        Some(Seq::empty())
    } else if msg[pos] < 64 {
        let len = msg[pos] as int;
        if pos + 1 + len > msg.len() || len + 1 > room {
            None
        } else {
            match labels_at(msg, pos + 1 + len, hops, (room - len - 1) as nat) {
                Some(rest) => Some(
                    seq![Label { at: (pos + 1) as usize, len: len as usize }] + rest,
                ),
                None => None,
            }
        }
    } else if msg[pos] >= 0xc0 && pos + 1 < msg.len() && hops > 0 {
        labels_at(msg, (msg[pos] - 0xc0) * 256 + msg[pos + 1], (hops - 1) as nat, room)
    } else {
        None
    }
}

/// The labels of the name at `pos` of `msg`. They take at most 254 octets with their length
/// octets: 255 (RFC 1035 §2.3.4) without the root's. 128 pointers are one before each of up to
/// 127 labels and one before the root; only pointers to pointers need more.
pub open spec fn name_at(msg: Seq<u8>, pos: int) -> Option<Seq<Label>> {
    labels_at(msg, pos, 128, 254)
}

/// Where the name at `pos` of `msg` ends: after the root or after the first pointer.
pub open spec fn end_of(msg: Seq<u8>, pos: int) -> int
    decreases msg.len() - pos,
{
    if !(0 <= pos < msg.len()) {
        pos
    } else if msg[pos] == 0 {
        pos + 1
    } else if msg[pos] >= 64 {
        pos + 2
    } else if pos + 1 + msg[pos] > msg.len() {
        msg.len() as int
    } else {
        end_of(msg, pos + 1 + msg[pos])
    }
}

/// `label` lies in `msg`, behind the octet with its length.
pub open spec fn lies_in(label: Label, msg: Seq<u8>) -> bool {
    0 < label.at && label.at + label.len <= msg.len() && 0 < label.len < 64 && msg[label.at - 1]
        == label.len
}

/// Octets of a name without pointers, the root's included.
pub open spec fn wire_len(labels: Seq<Label>) -> int
    decreases labels.len(),
{
    if labels.len() == 0 {
        1
    } else {
        wire_len(labels.drop_last()) + 1 + labels.last().len
    }
}

/// Reads the name at `pos` of `msg`, pointers followed; and where the next field starts.
pub fn read(msg: &[u8], pos: usize) -> (r: Option<(Name, usize)>)
    ensures
        r is None <==> name_at(msg@, pos as int) is None,
        r matches Some((name, after)) ==> {
            &&& name.wf()
            &&& name_at(msg@, pos as int) == Some(name@)
            &&& after == end_of(msg@, pos as int)
            &&& pos < after <= msg@.len()
            // What callers slice and copy.
            &&& forall|i: int|
                0 <= i < name@.len() ==> lies_in(#[trigger] name@[i], msg@)
            &&& wire_len(name@) <= 255
        },
{
    let mut buf = [Label { at: 0, len: 0 }; 127];
    let (mut at, mut count, mut hops, mut room) = (pos, 0usize, 128usize, 254usize);
    let mut after: Option<usize> = None;
    assert(forall|rest: Seq<Label>| buf@.take(0) + rest =~= rest);
    loop
        invariant
            // A label takes two octets or more.
            2 * count + room <= 254,
            wire_len(buf@.take(count as int)) + room == 255,
            forall|i: int| 0 <= i < count ==> lies_in(#[trigger] buf@[i], msg@),
            name_at(msg@, pos as int) == match labels_at(
                msg@,
                at as int,
                hops as nat,
                room as nat,
            ) {
                Some(rest) => Some(buf@.take(count as int) + rest),
                None => None,
            },
            match after {
                Some(end) => end == end_of(msg@, pos as int) && pos < end <= msg@.len(),
                None => pos <= at && end_of(msg@, at as int) == end_of(msg@, pos as int),
            },
        decreases hops, room,
    {
        if at >= msg.len() {
            return None;
        }
        let first = msg[at];
        let ghost got = buf@.take(count as int);
        if first == 0 {
            let after = match after {
                Some(end) => end,
                None => at + 1,
            };
            assert(got + Seq::empty() =~= got);
            return Some((Name { buf, count }, after));
        }
        if first < 64 {
            let len = first as usize;
            if len >= msg.len() - at || len >= room {
                return None;
            }
            let label = Label { at: at + 1, len };
            buf[count] = label;
            count += 1;
            at += 1 + len;
            room -= 1 + len;
            proof {
                let now = buf@.take(count as int);
                assert(now.drop_last() =~= got);
                assert(forall|rest: Seq<Label>|
                    #![trigger now + rest]
                    now + rest =~= got + (seq![label] + rest));
            }
        } else {
            // 0x40 and 0x80 are reserved (RFC 6891 obsoleted extended labels).
            if first < 0xc0 || msg.len() - at < 2 || hops == 0 {
                return None;
            }
            if after.is_none() {
                after = Some(at + 2);
            }
            at = (first - 0xc0) as usize * 256 + msg[at + 1] as usize;
            hops -= 1;
        }
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of RFC 1035 §4.1.4, moved to the start of the message.
    #[test]
    fn rfc1035_compressed_names() {
        let msg = b"\x01F\x03ISI\x04ARPA\x00\x03FOO\xc0\x00\xc0\x06\x00";
        let text = |pos| {
            let (name, after) = read(msg, pos).expect("a name");
            let labels: Vec<_> = name
                .labels()
                .iter()
                .map(|l| std::str::from_utf8(&msg[l.at..l.at + l.len]).expect("ASCII"))
                .collect();
            (labels.join("."), after)
        };
        assert_eq!(text(0), ("F.ISI.ARPA".to_owned(), 12));
        assert_eq!(text(12), ("FOO.F.ISI.ARPA".to_owned(), 18));
        assert_eq!(text(18), ("ARPA".to_owned(), 20));
        assert_eq!(text(20), (String::new(), 21));
    }
}
