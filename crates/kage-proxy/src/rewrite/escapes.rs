//! Text read without its escapes, so that a value is found however a server spelled it: every byte
//! of it raw or escaped, each in its own way, and escaped again as a string within a string is.

use std::ops::Range;

/// Longest escape read, in bytes.
const LONGEST: usize = 12;
/// How often a text is read again without its escapes.
const DEPTH: usize = 3;
/// Bytes of a text one byte of a value takes at most, escaped at every depth.
pub(crate) const WIDEST: usize = LONGEST;

/// An escape: where it stood and what it was read as.
struct Mark {
    /// In the text read.
    plain: Range<usize>,
    /// In the text it was read from.
    from: Range<usize>,
}

/// A text without its escapes, and where its bytes come from.
struct Plain {
    text: Vec<u8>,
    marks: Vec<Mark>,
}

impl Plain {
    /// Where the byte at `i` comes from.
    fn origin(&self, i: usize) -> Range<usize> {
        let n = self.marks.partition_point(|m| m.plain.start <= i);
        let Some(m) = n.checked_sub(1).map(|n| &self.marks[n]) else {
            return i..i + 1;
        };
        if i < m.plain.end {
            return m.from.clone();
        }
        let at = m.from.end + (i - m.plain.end);
        at..at + 1
    }
}

fn hex(b: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(b).ok()?;
    let digits = !b.is_empty() && b.iter().all(u8::is_ascii_hexdigit);
    digits.then(|| u32::from_str_radix(text, 16).ok()).flatten()
}

/// The escape at the start of `b`: its length, and what it stands for in `out`.
fn escape(b: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    let mut push = |c: u32| {
        let c = char::from_u32(c)?;
        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        Some(())
    };
    match b.first()? {
        b'%' => {
            out.push(u8::try_from(hex(b.get(1..3)?)?).ok()?);
            Some(3)
        }
        b'\\' => {
            let c = match b.get(1)? {
                b'u' => {
                    let high = hex(b.get(2..6)?)?;
                    let low = b
                        .get(6..12)
                        .filter(|l| l.starts_with(b"\\u"))
                        .and_then(|l| hex(&l[2..]));
                    if (0xD800..0xDC00).contains(&high)
                        && let Some(low) = low.filter(|l| (0xDC00..0xE000).contains(l))
                    {
                        push(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))?;
                        return Some(12);
                    }
                    push(high)?;
                    return Some(6);
                }
                b'x' => {
                    push(hex(b.get(2..4)?)?)?;
                    return Some(4);
                }
                c @ (b'/' | b'"' | b'\\' | b'\'') => *c,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'b' => 8,
                b'f' => 12,
                _ => return None,
            };
            out.push(c);
            Some(2)
        }
        b'&' => {
            let window = &b[..b.len().min(LONGEST)];
            let end = window.iter().position(|&c| c == b';')?;
            match &b[1..end] {
                [b'#', b'x' | b'X', digits @ ..] => push(hex(digits)?)?,
                [b'#', digits @ ..] if digits.iter().all(u8::is_ascii_digit) => {
                    push(std::str::from_utf8(digits).ok()?.parse().ok()?)?;
                }
                name => out.push(match name {
                    b"amp" => b'&',
                    b"lt" => b'<',
                    b"gt" => b'>',
                    b"quot" => b'"',
                    b"apos" => b'\'',
                    b"sol" => b'/',
                    b"plus" => b'+',
                    b"equals" => b'=',
                    _ => return None,
                }),
            }
            Some(end + 1)
        }
        _ => None,
    }
}

/// `b` without its escapes; `None` when it has none.
fn read(b: &[u8]) -> Option<Plain> {
    let mut out: Option<Plain> = None;
    let mut done = 0;
    for at in memchr::memchr3_iter(b'%', b'\\', b'&', b) {
        // Within the escape before.
        if at < done {
            continue;
        }
        let mut c = Vec::new();
        let Some(len) = escape(&b[at..], &mut c) else {
            continue;
        };
        let plain = out.get_or_insert_with(|| Plain {
            text: Vec::with_capacity(b.len()),
            marks: Vec::new(),
        });
        plain.text.extend_from_slice(&b[done..at]);
        let start = plain.text.len();
        plain.text.extend_from_slice(&c);
        plain.marks.push(Mark {
            plain: start..plain.text.len(),
            from: at..at + len,
        });
        done = at + len;
    }
    if let Some(plain) = &mut out {
        plain.text.extend_from_slice(&b[done..]);
    }
    out
}

/// Calls `look` with `b` and with every reading of it without escapes, which gives the places in
/// it that count; where they are in `b`.
pub(crate) fn search(
    b: &[u8],
    mut look: impl FnMut(&[u8]) -> Vec<Range<usize>>,
) -> Vec<Range<usize>> {
    let mut found = look(b);
    let mut read_so_far: Vec<Plain> = Vec::new();
    for _ in 0..DEPTH {
        let text = read_so_far.last().map_or(b, |p| &p.text);
        let Some(plain) = read(text) else { break };
        read_so_far.push(plain);
        let text = &read_so_far[read_so_far.len() - 1].text;
        found.extend(look(text).into_iter().map(|r| {
            let back =
                |r: Range<usize>, p: &Plain| p.origin(r.start).start..p.origin(r.end - 1).end;
            read_so_far.iter().rev().fold(r, back)
        }));
    }
    found
}

/// Every reading of `v` without its escapes, itself first.
pub(crate) fn readings(v: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    search(v, |text| {
        out.push(text.to_vec());
        Vec::new()
    });
    out
}

/// The last place at or before `at` that no escape runs over.
pub(crate) fn between(b: &[u8], at: usize) -> usize {
    let runs_over = |&i: &usize| {
        // Of a run of backslashes, every other one escapes the next.
        let run = b[..i].iter().rev().take_while(|&&c| c == b'\\').count();
        !(b[i] == b'\\' && run % 2 == 1)
            && escape(&b[i..], &mut Vec::new()).is_some_and(|n| i + n > at)
    };
    (at.saturating_sub(LONGEST)..at)
        .find(runs_over)
        .unwrap_or(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_in_a_reading_leads_back_to_the_text() {
        let text = br"a%2Fb \\u002F &#x2F;&amp;#47; \ud83d\ude00 %zz".as_slice();
        let find = |what: &[u8]| {
            let found = search(text, |t| {
                let at = memchr::memmem::find_iter(t, what);
                at.map(|i| i..i + what.len()).collect()
            });
            let found = found.into_iter().map(|r| String::from_utf8_lossy(&text[r]));
            found.collect::<std::collections::BTreeSet<_>>()
        };
        let set = |v: &[&'static str]| v.iter().map(|&s| s.into()).collect();
        assert_eq!(find(b"/ "), set(&[r"\\u002F ", "&amp;#47; "]));
        assert_eq!(find(b"a/b"), set(&["a%2Fb"]));
        assert_eq!(find("\u{1F600}".as_bytes()), set(&[r"\ud83d\ude00"]));
        assert_eq!(between(br"ab%2Fcd", 4), 2);
        assert_eq!(between(br"ab%2Fcd", 5), 5);
        assert_eq!(between(br"a\\\\n", 3), 3);
        assert_eq!(between(br"a\\\\n", 4), 3);
    }
}
