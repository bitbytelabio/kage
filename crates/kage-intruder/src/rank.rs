//! Ranks the rows of a run while they arrive: which rows got the same answer, and which stand
//! out and why.
//!
//! [`ResponseShape`] reduces a response to hashes that ignore the reflected payload and
//! volatile tokens (numbers, UUIDs, timestamps, random ids). The numbers are kept beside them,
//! each with its place in the body, so that a rare one counts where the others are steady.
//! [`Ranker::observe`] counts a row and returns a small [`Placed`] the caller keeps with it;
//! [`Ranker::scores`] freezes the counts so far, and [`Scores::of`] rates each placed row. The
//! ranker itself holds counters only, capped however many rows it sees.
//!
//! Every feature is scored by how rare its value is, so a run where it varies on every row (or
//! never) rates none of them: see `rare_share`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt;

use kage_wire::bytes::latin1_decode;
use kage_wire::http1::split_message;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize, Serializer};

/// Rows scoring at least this stand out; such a row has at least one [`Reasons`] entry.
pub const ANOMALY_AT: f64 = 1.0;

/// Groups of like responses told apart in one run.
const MAX_GROUPS: usize = 1024;
/// Clusters told apart in one run, over all its groups.
const MAX_CLUSTERS: usize = 8192;
/// Values told apart per `grep` or `extract` tally.
const MAX_VALUES: usize = 8192;
/// Body hashes kept beside the two each cluster always has (see [`ResponseShape::choose`]).
const MAX_ALIASES: usize = 1 << 16;
/// Bytes of a body that are hashed; the length covers the rest.
const MAX_SCANNED: usize = 256 << 10;
/// Payloads of one request looked for in its response.
const MAX_PAYLOADS: usize = 16;
/// A longer payload counts as reflected once this much of it is (targets truncate).
const PAYLOAD_PREFIX: usize = 64;
/// Distinct segments holding a payload that are masked independently.
const MAX_MASKS: usize = 32;
/// Up to this many masks every combination is tried; beyond, none, all, singles and pairs.
const ALL_CHOICES: usize = 6;
/// Numbers and payloads of a body that have a place of their own; later ones share
/// [`SHARED_PLACES`].
const MAX_HOLES: usize = 48;
const SHARED_PLACES: u64 = 16;
/// Places counted in one cluster, and in one run over all its clusters.
const MAX_CLUSTER_PLACES: usize = 128;
const MAX_PLACES: usize = 1 << 16;
/// Values told apart per place.
const MAX_PLACE_VALUES: usize = 64;
/// Bytes of a token looked at to tell whether it is random.
const TOKEN_LOOKAHEAD: usize = 256;
/// Rows of a group before its times and lengths have a norm to deviate from.
const MIN_SAMPLES: u32 = 20;
/// Least deviation of a time that matters, in microseconds.
const TIME_FLOOR: f64 = 50_000.0;
/// Least deviation of a length that matters, in bytes.
const LENGTH_FLOOR: f64 = 64.0;

/// Stands for a number, a random token or (in a masked hash) a reflected payload. One mark for
/// all: a hex id may consist of digits only, and a payload may be a number.
const HOLE: u8 = b'#';

const SEED: u64 = 0xcbf2_9ce4_8422_2325;

fn step(h: u64, b: u8) -> u64 {
    (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
}

fn mix(mut h: u64) -> u64 {
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

fn hash(bytes: impl IntoIterator<Item = u8>) -> u64 {
    mix(bytes.into_iter().fold(SEED, step))
}

/// What a response looks like once the reflected payload and volatile tokens are masked. Its
/// text form (`Display`, serde) can be stored with the row and read back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct ResponseShape {
    /// The media type and the set of tag names or JSON keys.
    structure: u64,
    /// `structure` with the payload left in the keys that hold it.
    literal: u64,
    /// The body as the sum of its segments' hashes, reflected payloads left in.
    base: u64,
    /// Per distinct segment holding a payload, what masking it there adds to `base`. Which of
    /// them reflect it and which hold the same word anyway only other rows can tell.
    masks: Vec<u64>,
    /// Bytes the payload takes in the body.
    reflected: u32,
    /// A payload with markup characters came back with them unescaped.
    unescaped: bool,
    /// The numbers and reflected payloads of the body, in order.
    holes: Vec<Hole>,
}

/// A number or payload and where it is: in which text, under which JSON key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hole {
    place: u16,
    content: Content,
}

/// What a [`HOLE`] stands for; the default is a token or a clock, which tell nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Content {
    /// It may be the payload; as for [`ResponseShape::masks`], only other rows can tell.
    payload: bool,
    /// 15 bits of a number's hash; 0 when it is no number.
    value: u16,
}

impl Content {
    fn number(digits: &[u8]) -> u16 {
        Self::value(hash(digits.iter().copied()))
    }

    fn value(hash: u64) -> u16 {
        (hash as u16 & 0x7fff).max(1)
    }
}

impl From<Hole> for u32 {
    fn from(h: Hole) -> Self {
        let Content { payload, value } = h.content;
        Self::from(h.place) << 16 | Self::from(payload) << 15 | Self::from(value)
    }
}

impl From<u32> for Hole {
    fn from(bits: u32) -> Self {
        Self {
            place: (bits >> 16) as u16,
            content: Content {
                payload: bits >> 15 & 1 == 1,
                value: bits as u16 & 0x7fff,
            },
        }
    }
}

impl ResponseShape {
    /// The shape of `message`, a raw HTTP response in Latin-1 text
    /// ([`crate::TableRow::response`]), to a request carrying `payloads`.
    pub fn of_response(message: &str, payloads: &[String]) -> Self {
        let needles = Needles::new(payloads, Encoding::Latin1);
        let mut scan = Scan::default();
        let Some((_, headers, body)) = split_message(message.as_bytes()) else {
            return scan.finish(message.as_bytes(), &[], &needles);
        };
        let mut mime: &[u8] = b"";
        for (name, value) in headers {
            if name.eq_ignore_ascii_case(b"content-type") {
                mime = value.split(|&b| b == b';').next().unwrap_or_default();
            } else if name.eq_ignore_ascii_case(b"location") {
                scan.text(b"location ", &Needles::default(), Syntax::Other);
                scan.text(value, &needles, Syntax::Other);
            } else if name.eq_ignore_ascii_case(b"set-cookie") {
                let cookie = value.split(|&b| b == b'=').next().unwrap_or_default();
                scan.text(cookie, &needles, Syntax::Other);
            }
        }
        scan.finish(&message.as_bytes()[body..], mime.trim_ascii(), &needles)
    }

    /// The shape of `text` (the replies of a WebSocket, an error) to `payloads`.
    pub fn of_text(text: &str, payloads: &[String]) -> Self {
        Scan::default().finish(
            text.as_bytes(),
            &[],
            &Needles::new(payloads, Encoding::Utf8),
        )
    }

    /// Calls `f` with the body hash of each way to mask the payload, the likeliest first,
    /// until it returns a value.
    fn choose<T>(&self, mut f: impl FnMut(u64) -> Option<T>) -> Option<T> {
        let masks = &self.masks;
        let first = f(self.base);
        if first.is_some() || masks.is_empty() {
            return first;
        }
        let all = f(masks.iter().fold(self.base, |h, m| h.wrapping_add(*m)));
        if all.is_some() || masks.len() == 1 {
            return all;
        }
        if masks.len() <= ALL_CHOICES {
            return (1..(1u32 << masks.len()) - 1).find_map(|chosen| {
                let masks = masks.iter().enumerate();
                f(masks.fold(self.base, |h, (i, m)| match chosen >> i & 1 {
                    1 => h.wrapping_add(*m),
                    _ => h,
                }))
            });
        }
        masks.iter().enumerate().find_map(|(i, one)| {
            let one = self.base.wrapping_add(*one);
            f(one).or_else(|| {
                masks[i + 1..]
                    .iter()
                    .find_map(|two| f(one.wrapping_add(*two)))
            })
        })
    }
}

impl fmt::Display for ResponseShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let unescaped = u8::from(self.unescaped);
        write!(
            f,
            "{:x}.{:x}.{:x}.{:x}.{unescaped}.",
            self.structure,
            self.structure ^ self.literal,
            self.base,
            self.reflected
        )?;
        for hole in &self.holes {
            write!(f, "{:08x}", u32::from(*hole))?;
        }
        self.masks.iter().try_for_each(|m| write!(f, ".{m:x}"))
    }
}

impl From<ResponseShape> for String {
    fn from(s: ResponseShape) -> Self {
        s.to_string()
    }
}

impl TryFrom<String> for ResponseShape {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let bad = || format!("bad response shape {text:?}");
        let hex = |part: &str| u64::from_str_radix(part, 16).map_err(|_| bad());
        let mut parts = text.split('.');
        let mut next = || parts.next().ok_or_else(bad);
        let (structure, literal, base) = (hex(next()?)?, hex(next()?)?, hex(next()?)?);
        let (reflected, unescaped) = (hex(next()?)?, hex(next()?)?);
        let holes = next()?;
        if holes.len() % 8 != 0 {
            return Err(bad());
        }
        let hole = |digits: &[u8]| {
            let digits = std::str::from_utf8(digits).map_err(|_| bad())?;
            Ok(Hole::from(hex(digits)? as u32))
        };
        Ok(Self {
            structure,
            literal: structure ^ literal,
            base,
            reflected: u32::try_from(reflected).unwrap_or(u32::MAX),
            unescaped: unescaped != 0,
            holes: holes
                .as_bytes()
                .chunks(8)
                .map(hole)
                .collect::<Result<_, String>>()?,
            masks: parts.map(hex).collect::<Result<_, _>>()?,
        })
    }
}

/// One payload as it may appear in a response.
struct Needle {
    bytes: Vec<u8>,
    /// Short and alphanumeric: counts only as a whole word.
    word: bool,
    markup: bool,
}

/// How a response's text holds the bytes the target sent.
#[derive(Clone, Copy)]
enum Encoding {
    /// One char per byte.
    Latin1,
    Utf8,
}

/// What the text of a segment scan is.
#[derive(Clone, Copy, PartialEq)]
enum Syntax {
    Json,
    Other,
}

/// The payloads looked for in a response.
struct Needles {
    list: Vec<Needle>,
    /// The bytes a reflection can start with.
    starts: [bool; 256],
}

impl Default for Needles {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            starts: [false; 256],
        }
    }
}

impl Needles {
    /// `payloads`, also URL-decoded, as a response in `encoding` shows them.
    fn new(payloads: &[String], encoding: Encoding) -> Self {
        let mut out = Self::default();
        for p in payloads.iter().take(MAX_PAYLOADS) {
            out.push(p, encoding);
            if p.contains('%') {
                out.push(&percent_decode_str(p).decode_utf8_lossy(), encoding);
            }
        }
        out
    }

    fn push(&mut self, payload: &str, encoding: Encoding) {
        let bytes = match encoding {
            Encoding::Latin1 if !payload.is_ascii() => {
                latin1_decode(payload.as_bytes()).into_bytes()
            }
            _ => payload.as_bytes().to_vec(),
        };
        let Some(&lead) = bytes.first() else {
            return;
        };
        if self.list.iter().any(|n| n.bytes == bytes) {
            return;
        }
        self.starts[usize::from(lead.to_ascii_lowercase())] = true;
        self.starts[usize::from(lead.to_ascii_uppercase())] = true;
        if !lead.is_ascii_alphanumeric() {
            for b in *b"&%\\+" {
                self.starts[usize::from(b)] = true;
            }
        }
        self.list.push(Needle {
            word: bytes.len() < 8 && bytes.iter().all(u8::is_ascii_alphanumeric),
            markup: bytes.iter().any(|b| b"<>\"'".contains(b)),
            bytes,
        });
    }

    /// Where the longest reflection starting at `at` ends, and whether its markup is unescaped.
    fn find(&self, body: &[u8], at: usize) -> Option<(usize, bool)> {
        if !self.starts[usize::from(body[at])] {
            return None;
        }
        self.list.iter().filter_map(|n| n.find(body, at)).max()
    }
}

impl Needle {
    fn find(&self, body: &[u8], at: usize) -> Option<(usize, bool)> {
        if self.word && !starts_word(body, at) {
            return None;
        }
        let mut end = at;
        let mut as_is = true;
        for (i, want) in self.bytes.iter().enumerate() {
            let rest = &body[end..];
            let escaped = unescape(rest).filter(|(b, _)| b.eq_ignore_ascii_case(want));
            if let Some((_, len)) = escaped {
                as_is = false;
                end += len;
            } else if rest.first().is_some_and(|b| b.eq_ignore_ascii_case(want)) {
                end += 1;
            } else if i >= PAYLOAD_PREFIX {
                break;
            } else {
                return None;
            }
        }
        let cut = self.word && body.get(end).is_some_and(u8::is_ascii_alphanumeric);
        (!cut).then_some((end, self.markup && as_is))
    }
}

/// Whether a word may start at `at`: after a non-alphanumeric byte or a `%XX` escape.
fn starts_word(body: &[u8], at: usize) -> bool {
    match body[..at] {
        [.., b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => true,
        [.., b] => !b.is_ascii_alphanumeric(),
        [] => true,
    }
}

/// The ASCII byte an HTML entity, a percent escape, a JSON or JavaScript escape or a form `+`
/// at the start of `s` stands for, and the escape's length.
fn unescape(s: &[u8]) -> Option<(u8, usize)> {
    let hex = |digits: &[u8]| {
        let digits = std::str::from_utf8(digits).ok()?;
        u8::from_str_radix(digits, 16).ok()
    };
    let (byte, len) = match *s.first()? {
        b'+' => (b' ', 1),
        b'%' => (hex(s.get(1..3)?)?, 3),
        b'\\' => match *s.get(1)? {
            b'n' => (b'\n', 2),
            b'r' => (b'\r', 2),
            b't' => (b'\t', 2),
            b'x' => (hex(s.get(2..4)?)?, 4),
            b'u' if s.get(2..4)? == b"00" => (hex(s.get(4..6)?)?, 6),
            c @ (b'"' | b'\'' | b'\\' | b'/') => (c, 2),
            _ => return None,
        },
        b'&' => {
            let end = s.iter().take(10).position(|&b| b == b';')?;
            let byte = match &s[1..end] {
                b"lt" => b'<',
                b"gt" => b'>',
                b"amp" => b'&',
                b"quot" => b'"',
                b"apos" => b'\'',
                [b'#', b'x' | b'X', digits @ ..] => hex(digits)?,
                [b'#', digits @ ..] => std::str::from_utf8(digits).ok()?.parse().ok()?,
                _ => return None,
            };
            (byte, end + 1)
        }
        _ => return None,
    };
    byte.is_ascii().then_some((byte, len))
}

/// Where the number starting at `at` ends, its decimals and thousands groups included.
fn number_end(body: &[u8], at: usize) -> usize {
    let digits = |from: usize| {
        let rest = body.get(from..).unwrap_or_default();
        rest.iter().take_while(|b| b.is_ascii_digit()).count()
    };
    let mut end = at + digits(at);
    loop {
        let more = digits(end + 1);
        match body.get(end) {
            Some(b'.') if more > 0 => end += 1 + more,
            Some(b',') if more == 3 => end += 4,
            _ => return end,
        }
    }
}

/// Whether the number at `at..end` is part of a time of day or a Unix time: those change while
/// a run goes on, whatever the payload.
fn is_clock(body: &[u8], at: usize, end: usize) -> bool {
    let after = match body[end..] {
        [b':', a, b, ref rest @ ..] => {
            let two = a.is_ascii_digit() && b.is_ascii_digit();
            two && !rest.first().is_some_and(u8::is_ascii_digit)
        }
        _ => false,
    };
    let before = match body[..at] {
        [.., a, b, b':'] => a.is_ascii_digit() && b.is_ascii_digit(),
        _ => false,
    };
    // Seconds, milli-, micro- or nanoseconds from 2017 to 2033.
    let digits = body[at..end].iter().take_while(|b| b.is_ascii_digit());
    let unix = matches!(digits.count(), 10 | 13 | 16 | 19)
        && matches!(body[at..], [b'1', b'5'..=b'9', ..]);
    after || before || unix
}

/// Where the UUID, hex id or random-looking token (session, CSRF, base64) starting at `at`
/// ends; `None` when an ordinary word starts there.
fn token_end(body: &[u8], at: usize) -> Option<usize> {
    let ahead = &body[at..body.len().min(at + TOKEN_LOOKAHEAD)];
    // The runs of alphanumerics, of those with `-_`, and of those with `+/=` too.
    let mut all = Run::default();
    let (mut word, mut slug) = (None, None);
    for &b in ahead {
        match b {
            b'a'..=b'z' => all.push(LOWER),
            b'A'..=b'Z' => all.push(UPPER),
            b'0'..=b'9' => all.push(DIGIT),
            b'-' | b'_' => {
                word.get_or_insert(all);
                all.push(0);
            }
            b'+' | b'/' | b'=' => {
                word.get_or_insert(all);
                slug.get_or_insert(all);
                all.push(0);
            }
            _ => break,
        }
    }
    if all.len < 8 {
        return None;
    }
    let (word, slug) = (word.unwrap_or(all), slug.unwrap_or(all));
    let hyphen = |i: usize| matches!(i, 8 | 13 | 18 | 23);
    let uuid = |(i, b): (usize, &u8)| {
        if hyphen(i) {
            *b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    };
    if slug.len >= 36 && ahead[..36].iter().enumerate().all(uuid) {
        return Some(at + 36);
    }
    // A token longer than the lookahead ends where its characters do.
    let end = |run: Run, extra: &[u8]| {
        let rest = body[at + run.len..].iter();
        let more = rest.take_while(|b| b.is_ascii_alphanumeric() || extra.contains(b));
        let cut = run.len == ahead.len();
        Some(at + run.len + if cut { more.count() } else { 0 })
    };
    if all.len >= 16 && all.classes == LOWER | UPPER | DIGIT && all.switches * 3 >= all.len {
        return end(all, b"-_+/=");
    }
    let random = if slug.classes & DIGIT != 0 {
        slug.len >= 16 && slug.switches * 5 >= slug.len
    } else {
        slug.len >= 20 && slug.classes == LOWER | UPPER && slug.switches * 5 >= slug.len * 2
    };
    if random {
        return end(slug, b"-_");
    }
    // Digits only are a number, decimals included; both leave the same mark.
    let hex = word.len >= 8 && word.classes != DIGIT;
    if hex && ahead[..word.len].iter().all(u8::is_ascii_hexdigit) {
        return end(word, b"");
    }
    None
}

const LOWER: u8 = 1;
const UPPER: u8 = 2;
const DIGIT: u8 = 4;

/// The start of a token: which character classes it has, and how often neighbours differ.
#[derive(Clone, Copy, Default)]
struct Run {
    len: usize,
    classes: u8,
    switches: usize,
    last: u8,
}

impl Run {
    /// Adds a character of `class`, 0 for punctuation.
    fn push(&mut self, class: u8) {
        self.len += 1;
        self.classes |= class;
        self.switches += usize::from(class != self.last && class != 0 && self.last != 0);
        self.last = class;
    }
}

/// Hashes a response segment by segment (text between markup, quotes, commas and newlines).
#[derive(Default)]
struct Scan {
    /// The tag names or JSON keys seen, as a bitmap of their hashes.
    names: [u64; 16],
    /// The same with the payload left in the keys.
    literal: [u64; 16],
    sum: u64,
    /// Per distinct payload segment: what masking one adds, and what masking all of them does.
    masks: Vec<(u64, u64)>,
    reflected: usize,
    unescaped: bool,
    segment: Segment,
    /// What each [`HOLE`] of the segment stands for.
    contents: Vec<Content>,
    /// The holes of the ended segments, each with the hash of its text and position there.
    holes: Vec<(u64, Hole)>,
    /// The JSON key the segment belongs to.
    key: Hashes,
}

/// The hashes of an ended segment.
#[derive(Clone, Copy, Default)]
struct Hashes {
    raw: u64,
    /// With the payload masked, when it holds one.
    masked: Option<u64>,
}

impl Hashes {
    /// With the payload masked, if any.
    fn likely(self) -> u64 {
        self.masked.unwrap_or(self.raw)
    }
}

struct Segment {
    empty: bool,
    raw: u64,
    /// The hash with the payload masked, once the segment held one.
    masked: Option<u64>,
}

impl Default for Segment {
    fn default() -> Self {
        Self {
            empty: true,
            raw: SEED,
            masked: None,
        }
    }
}

impl Scan {
    fn finish(mut self, body: &[u8], mime: &[u8], needles: &Needles) -> ResponseShape {
        let lead = body.iter().find(|b| !b.is_ascii_whitespace());
        let json = mime.windows(4).any(|w| w.eq_ignore_ascii_case(b"json"))
            || matches!(lead, Some(b'{' | b'['));
        let syntax = if json { Syntax::Json } else { Syntax::Other };
        self.text(&body[..body.len().min(MAX_SCANNED)], needles, syntax);
        let mime = hash(mime.iter().map(u8::to_ascii_lowercase));
        let structure =
            |names: [u64; 16]| mix(mime ^ hash(names.iter().flat_map(|w| w.to_le_bytes())));
        ResponseShape {
            structure: structure(self.names),
            literal: structure(self.literal),
            base: self.sum,
            masks: self.masks.into_iter().map(|(_, all)| all).collect(),
            reflected: u32::try_from(self.reflected).unwrap_or(u32::MAX),
            unescaped: self.unescaped,
            holes: self.holes.into_iter().map(|(_, hole)| hole).collect(),
        }
    }

    fn text(&mut self, body: &[u8], needles: &Needles, syntax: Syntax) {
        let mut i = 0;
        // Up to here the bytes belong to a reflected payload.
        let mut payload_end = 0;
        // Whether `i` is in a JSON string.
        let mut string = false;
        while let Some(&b) = body.get(i) {
            let alnum = b.is_ascii_alphanumeric();
            let starts = alnum && (i == 0 || !body[i - 1].is_ascii_alphanumeric());
            let token = if starts { token_end(body, i) } else { None };
            if i >= payload_end
                && let Some((end, unescaped)) = needles.find(body, i)
                // A random token that merely contains the payload stays a token.
                && token.is_none_or(|t| t <= end)
            {
                payload_end = end;
                self.reflected += end - i;
                self.unescaped |= unescaped;
                let masked = self.segment.masked.unwrap_or(self.segment.raw);
                self.segment.masked = Some(step(masked, HOLE));
                // The page may have the same number whatever the payload.
                let number = if b.is_ascii_digit() {
                    number_end(body, i)
                } else {
                    0
                };
                self.contents.push(Content {
                    payload: true,
                    value: if number >= end {
                        Content::number(&body[i..number])
                    } else {
                        0
                    },
                });
            }
            let inside = i < payload_end;
            // Closing brackets say nothing the opening ones did not: without them, the order
            // of the keys does not matter.
            let closing = syntax == Syntax::Json && !string && matches!(b, b'}' | b']');
            let mark = matches!(b, b'<' | b'>' | b'"' | b'\'' | b'\n' | b',' | b';');
            if !inside && (mark || closing) {
                let quote = syntax == Syntax::Json && b == b'"' && !is_escaped(body, i);
                let mut rest = body[i + 1..].iter();
                if quote && string && rest.find(|b| !b.is_ascii_whitespace()) == Some(&b':') {
                    self.end_key();
                } else {
                    self.end_segment();
                }
                string = string != quote && b != b'\n';
                if b == b'<' {
                    let name = body[i + 1..].iter().take(24).take_while(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'!' | b'-')
                    });
                    let raw = hash(name.map(u8::to_ascii_lowercase));
                    self.name(Hashes { raw, masked: None });
                }
                i += 1;
            } else if b.is_ascii_whitespace() {
                i += 1;
                let more = body.get(i).is_some_and(u8::is_ascii_whitespace);
                if !more && !self.segment.empty {
                    self.push(b' ', inside);
                }
            } else if let Some(end) = token {
                self.push(HOLE, inside);
                if !inside {
                    self.contents.push(Content::default());
                }
                i = end;
            } else if b.is_ascii_digit() {
                let end = number_end(body, i);
                self.push(HOLE, inside);
                if !inside {
                    let mut content = Content::default();
                    if !is_clock(body, i, end) {
                        content.value = Content::number(&body[i..end]);
                    }
                    self.contents.push(content);
                }
                i = end;
            } else {
                self.push(b, inside);
                i += 1;
                // The rest of a word starts nothing, unless a payload can.
                while !inside
                    && alnum
                    && let Some(&b) = body.get(i)
                    && b.is_ascii_alphabetic()
                    && !needles.starts[usize::from(b)]
                {
                    self.push(b, inside);
                    i += 1;
                }
            }
        }
        self.end_segment();
        self.key = Hashes::default();
    }

    fn push(&mut self, b: u8, inside_payload: bool) {
        let s = &mut self.segment;
        s.empty = false;
        s.raw = step(s.raw, b);
        if !inside_payload {
            s.masked = s.masked.map(|h| step(h, b));
        }
    }

    fn name(&mut self, name: Hashes) {
        let (likely, raw) = (name.likely(), name.raw);
        self.names[(likely >> 6) as usize % 16] |= 1 << (likely % 64);
        self.literal[(raw >> 6) as usize % 16] |= 1 << (raw % 64);
    }

    /// Ends the segment, a JSON key: what follows belongs to it until the next one.
    fn end_key(&mut self) {
        self.key = Hashes::default();
        self.key = self.end_segment();
        self.name(self.key);
    }

    /// Adds the segment to the sum, mixed with the key it belongs to.
    fn end_segment(&mut self) -> Hashes {
        let s = std::mem::take(&mut self.segment);
        if s.empty {
            self.contents.clear();
            return Hashes::default();
        }
        let raw = mix(s.raw ^ self.key.raw);
        self.sum = self.sum.wrapping_add(raw);
        let holds_payload = s.masked.is_some() || self.key.masked.is_some();
        let masked = holds_payload.then(|| mix(s.masked.unwrap_or(s.raw) ^ self.key.likely()));
        let hashes = Hashes { raw, masked };
        self.place_holes(hashes.likely());
        self.mask(hashes.likely().wrapping_sub(raw));
        hashes
    }

    /// Notes that masking the payload in a segment adds `one` to the sum.
    fn mask(&mut self, one: u64) {
        if one == 0 {
            return;
        }
        let full = self.masks.len() == MAX_MASKS;
        match self.masks.iter_mut().find(|(unit, _)| *unit == one) {
            Some((_, all)) => *all = all.wrapping_add(one),
            None if full => {
                let (_, all) = &mut self.masks[MAX_MASKS - 1];
                *all = all.wrapping_add(one);
            }
            None => self.masks.push((one, one)),
        }
    }

    /// Gives the holes of an ended segment their places.
    fn place_holes(&mut self, segment: u64) {
        for (nth, content) in self.contents.drain(..).enumerate() {
            if content == Content::default() {
                continue;
            }
            let text = mix(segment ^ nth as u64);
            if self.holes.len() < MAX_HOLES {
                // The cells of a table have the same text around them.
                let repeats = self.holes.iter().filter(|(t, _)| *t == text).count();
                let place = mix(text ^ mix(repeats as u64 + 1)) as u16;
                self.holes.push((text, Hole { place, content }));
                continue;
            }
            if content.value == 0 {
                continue;
            }
            let place = (text % SHARED_PLACES) as u16;
            let one = mix(text ^ u64::from(content.value));
            let mut shared = self.holes[MAX_HOLES..].iter_mut();
            if let Some((_, hole)) = shared.find(|(_, h)| h.place == place) {
                let sum = u64::from(hole.content.value).wrapping_add(one);
                hole.content.value = Content::value(sum);
            } else {
                let content = Content {
                    payload: false,
                    value: Content::value(one),
                };
                self.holes.push((text, Hole { place, content }));
            }
        }
    }
}

/// Whether the byte at `at` follows an odd number of backslashes.
fn is_escaped(body: &[u8], at: usize) -> bool {
    let before = body[..at].iter().rev();
    before.take_while(|b| **b == b'\\').count() % 2 == 1
}

/// What a row's `extra` ([`crate::classic::grep_extract`]) says, with the shape stored beside
/// it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Found {
    /// The `grep` patterns that match; `None` when none were given.
    pub grep: Option<Vec<String>>,
    /// What each `extract` pattern captured; `None` when none were given.
    pub extract: Option<Vec<String>>,
    /// `None` when the body was not looked at: the row then ranks by status and length.
    pub shape: Option<ResponseShape>,
}

/// One row to rank.
#[derive(Debug, Clone, Copy)]
pub struct Observation<'a> {
    pub status: i64,
    /// Bytes of the response.
    pub length: i64,
    /// How long the answer took, in microseconds; 0 leaves the row out of the timing norm.
    pub time_us: i64,
    /// Why there was no answer; empty when there was one.
    pub error: &'a str,
    pub found: &'a Found,
}

/// Slot of a feature the row does not have.
const ABSENT: u32 = u32::MAX;
/// Slot of a value that came after its tally was full; it counts as seen once.
const OTHER: u32 = u32::MAX - 1;

/// Where the ranker put a row: kept by the caller, rated by [`Scores::of`].
#[derive(Debug, Clone)]
pub struct Placed {
    group: u32,
    cluster: u32,
    status: u32,
    grep: u32,
    extract: u32,
    time: u32,
    length: u32,
    failed: bool,
    unescaped: bool,
    reflected: bool,
    /// Its numbers that were not the usual ones of their places.
    numbers: Box<[Number]>,
}

/// A number of a row: the slot of its value at a [`Place`] of the row's cluster.
#[derive(Debug, Clone, Copy)]
struct Number {
    place: u16,
    /// [`OTHER_VALUE`] for one the place does not tell apart.
    slot: u8,
    /// See [`Content::payload`].
    payload: bool,
}

const OTHER_VALUE: u8 = u8::MAX;

/// Rows that got the same answer; equal for two rows of one cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cluster {
    group: u32,
    /// `None` for a whole group whose bodies all differ.
    shape: Option<u32>,
}

impl Cluster {
    /// Whether the bodies of its rows differ from each other.
    pub fn is_varied(&self) -> bool {
        self.shape.is_none()
    }
}

/// The share of `n` rows up to which a value counts as rare: ten rows of a small run (at most
/// half of it), 2 % of a large one.
fn rare_share(n: u32) -> f64 {
    (10.0 / f64::from(n)).clamp(0.02, 0.5)
}

/// Scores a value by `tail`, the share of rows whose values are as rare or rarer: 1 to 3 when
/// that is at most `limit`, a tie-breaker below 0.1 else, 0 when every row is as rare.
fn rarity(tail: f64, limit: f64) -> f64 {
    let times = limit / tail;
    if tail >= 1.0 {
        0.0
    } else if times >= 1.0 {
        1.0 + times.log10().min(2.0)
    } else {
        0.1 * times
    }
}

/// Counts rows per value.
#[derive(Default)]
struct Tally {
    slots: HashMap<u64, u32>,
    counts: Vec<u32>,
    /// Rows whose value came after the tally was full.
    other: u32,
    total: u32,
}

impl Tally {
    fn add(&mut self, value: u64, cap: usize) -> u32 {
        let found = self.slots.get(&value).copied();
        let open = self.counts.len() < cap;
        let slot = self.count(found, open);
        if found.is_none() && open {
            self.slots.insert(value, slot);
        }
        slot
    }

    /// Counts a row by a list of texts; [`ABSENT`] without one.
    fn add_list(&mut self, values: Option<&[String]>) -> u32 {
        values.map_or(ABSENT, |v| {
            let bytes = v.iter().flat_map(|s| s.bytes().chain([0]));
            self.add(hash(bytes), MAX_VALUES)
        })
    }

    /// Counts a row in slot `found`, else in a new one when `open`.
    fn count(&mut self, found: Option<u32>, open: bool) -> u32 {
        self.total += 1;
        match found {
            Some(slot) => {
                self.counts[slot as usize] += 1;
                slot
            }
            None if open => {
                self.counts.push(1);
                self.counts.len() as u32 - 1
            }
            None => {
                self.other += 1;
                OTHER
            }
        }
    }

    fn rarities(&self) -> Rarities {
        rarities(&self.counts, self.other, rare_share(self.total))
    }
}

/// Scores values by how many rows have each (`counts`) or one seen nowhere else (`other`).
fn rarities(counts: &[u32], other: u32, limit: f64) -> Rarities {
    let total = counts.iter().sum::<u32>() + other;
    let score = |rows: u32| rarity(f64::from(rows) / f64::from(total), limit);
    let mut order: Vec<usize> = (0..counts.len()).collect();
    order.sort_unstable_by_key(|&s| counts[s]);
    let mut slots = vec![0.0; order.len()];
    let mut rows = other;
    let mut other = score(rows);
    for same in order.chunk_by(|&a, &b| counts[a] == counts[b]) {
        let count = counts[same[0]];
        rows += count * same.len() as u32;
        let s = score(rows);
        for &slot in same {
            slots[slot] = s;
        }
        if count == 1 {
            other = s;
        }
    }
    Rarities { slots, other }
}

/// What the rows of a cluster have at one place of their common body.
struct Place {
    id: u16,
    /// The numbers told apart, after 0 for the payload.
    values: Vec<u16>,
    /// Rows per value; a payload that is a number counts as payload only.
    counts: Vec<u32>,
    /// Rows whose number came after `values` was full.
    other: u32,
    total: u32,
    /// Its numbers differ in most rows (an id, a counter): no longer counted.
    volatile: bool,
}

impl Place {
    fn new(id: u16) -> Self {
        Self {
            id,
            values: vec![0],
            counts: vec![0],
            other: 0,
            total: 0,
            volatile: false,
        }
    }

    /// Counts a row; returns the slot of its value, `None` when nothing is to be told from it.
    fn add(&mut self, content: Content) -> Option<u8> {
        if self.volatile {
            return None;
        }
        self.total += 1;
        let half = self.total.div_ceil(2);
        let known = self.values.iter().position(|v| *v == content.value);
        let slot = if known.is_none() && self.values.len() < MAX_PLACE_VALUES {
            self.values.push(content.value);
            self.counts.push(0);
            Some(self.values.len() - 1)
        } else {
            known
        };
        let counted = if content.payload { Some(0) } else { slot };
        match counted {
            Some(slot) => self.counts[slot] += 1,
            None if self.counts.iter().all(|&n| n < half) => {
                self.volatile = true;
                (self.values, self.counts) = (Vec::new(), Vec::new());
                return None;
            }
            None => self.other += 1,
        }
        // Rows with the usual value are the bulk of a run: they need no slot.
        let usual = |slot: Option<usize>| slot.is_some_and(|s| self.counts[s] >= half);
        if self.total > 32 && (usual(slot) || usual(counted)) {
            return None;
        }
        Some(slot.map_or(OTHER_VALUE, |s| s as u8))
    }

    /// The scores of its values in a cluster of `rows`; `None` when no value is the norm: it
    /// takes one that nearly all rows have, or up to three when even fewer rows stray.
    fn rarities(&self, rows: u32) -> Option<Rarities> {
        if self.volatile || self.total < rows.div_ceil(2) {
            return None;
        }
        let mut counts = self.counts.clone();
        counts.sort_unstable_by_key(|&n| Reverse(n));
        let strays = |usual: usize| {
            let usual: u32 = counts.iter().take(usual).sum();
            f64::from(self.total - usual) / f64::from(self.total)
        };
        let rare = rare_share(self.total);
        let few = (10.0 / f64::from(self.total)).clamp(0.005, 0.02);
        let limit = if strays(1) <= rare {
            rare
        } else if strays(3) <= few {
            few
        } else {
            return None;
        };
        Some(rarities(&self.counts, self.other, limit))
    }
}

/// Counts the numbers of a row's `holes` at the `places` of its cluster, up to `room` new ones;
/// returns those that may be rare.
fn count_numbers(places: &mut Vec<Place>, holes: &[Hole], room: usize) -> Vec<Number> {
    let most = MAX_CLUSTER_PLACES.min(places.len() + room);
    let mut numbers = Vec::new();
    for (at, hole) in holes.iter().enumerate() {
        // The rows of a cluster have the same places, nearly always in the same order.
        let same = places.get(at).is_some_and(|p| p.id == hole.place);
        let known = if same {
            Some(at)
        } else {
            places.iter().position(|p| p.id == hole.place)
        };
        let at = known.unwrap_or(places.len());
        if at == places.len() {
            if at >= most {
                continue;
            }
            places.push(Place::new(hole.place));
        }
        if let Some(slot) = places[at].add(hole.content) {
            numbers.push(Number {
                place: at as u16,
                slot,
                payload: hole.content.payload,
            });
        }
    }
    numbers
}

/// The score of each value of a [`Tally`].
struct Rarities {
    slots: Vec<f64>,
    other: f64,
}

impl Rarities {
    fn of(&self, slot: u32) -> f64 {
        match slot {
            ABSENT => 0.0,
            OTHER => self.other,
            slot => self.slots[slot as usize],
        }
    }
}

/// How a quantity is distributed: a histogram with 32 buckets per power of two.
#[derive(Default)]
struct Spread {
    buckets: BTreeMap<u16, u32>,
    total: u32,
}

impl Spread {
    fn add(&mut self, v: u32) {
        let bucket = if v < 32 {
            v
        } else {
            let top = v.ilog2() - 5;
            (top << 5) + (v >> top)
        };
        *self.buckets.entry(bucket as u16).or_default() += 1;
        self.total += 1;
    }

    /// The value in the middle of `bucket`.
    fn middle(bucket: u16) -> f64 {
        if bucket < 32 {
            return f64::from(bucket);
        }
        let top = u32::from(bucket >> 5) - 1;
        let low = u64::from(bucket - (top << 5) as u16) << top;
        low as f64 + ((1u64 << top) - 1) as f64 / 2.0
    }

    /// The norm rows deviate from; `None` before there are [`MIN_SAMPLES`]. At most
    /// `max(10, 0.5 %)` of the rows lie outside, however heavy the tail: the width covers three
    /// times what the rows inside deviate.
    fn norm(&self, floor: f64) -> Option<Norm> {
        if self.total < MIN_SAMPLES {
            return None;
        }
        // `sorted` holds values and how many rows have each.
        let quantile = |sorted: &[(f64, u32)], share: f64| {
            let rank = (f64::from(self.total) * share).ceil() as u32;
            let mut seen = 0;
            let at = sorted.iter().find(|(_, n)| {
                seen += n;
                seen >= rank
            });
            at.map_or(0.0, |(v, _)| *v)
        };
        let buckets = self.buckets.iter();
        let mut rows: Vec<(f64, u32)> = buckets.map(|(&b, &n)| (Self::middle(b), n)).collect();
        let median = quantile(&rows, 0.5);
        for (value, _) in &mut rows {
            *value = (*value - median).abs();
        }
        rows.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        let mad = quantile(&rows, 0.5);
        let strays = (10.0 / f64::from(self.total)).clamp(0.005, 0.1);
        let usual = quantile(&rows, 1.0 - strays);
        // Buckets are up to 1/32 of their value wide.
        let floor = floor + median / 32.0;
        Some(Norm {
            median,
            width: floor.max(9.0 * mad).max(3.0 * usual),
        })
    }
}

struct Norm {
    median: f64,
    width: f64,
}

impl Norm {
    /// 0 inside the norm, 1 to 2 outside.
    fn score(&self, v: u32) -> f64 {
        let off = (f64::from(v) - self.median).abs();
        if off <= self.width {
            0.0
        } else {
            1.0 + (off / self.width).log10().min(1.0)
        }
    }
}

/// Rows with the same status, media type, tags or keys, and roughly the same length.
#[derive(Default)]
struct Group {
    clusters: Tally,
    /// Per cluster, its rows whose response does not hold their payload anywhere.
    plain: Vec<u32>,
    /// Per cluster, its rows with [`ResponseShape::unescaped`].
    unescaped: Vec<u32>,
    /// Per cluster, the places of its body that hold numbers.
    places: Vec<Vec<Place>>,
    time: Spread,
    length: Spread,
}

/// Rows with the same status and structure.
#[derive(Clone, Copy)]
struct Kind {
    id: u64,
    /// The length of the first one.
    length: i64,
}

/// Counts the rows of one run.
#[derive(Default)]
pub struct Ranker {
    rows: u32,
    failed: u32,
    statuses: Tally,
    groups: Tally,
    /// By slot of `groups`.
    group: Vec<Group>,
    /// The first row of each status and structure.
    kinds: HashMap<u64, Kind>,
    clusters: usize,
    aliases: usize,
    places: usize,
    grep: Tally,
    extract: Tally,
}

impl Ranker {
    /// Counts a row.
    pub fn observe(&mut self, row: &Observation<'_>) -> Placed {
        self.rows += 1;
        let failed = !row.error.is_empty();
        self.failed += u32::from(failed);
        let shape = row.found.shape.as_ref();
        let reflected = shape.map_or(0, |s| s.reflected);
        let length = row.length.saturating_sub(i64::from(reflected)).max(0);
        let group = if failed {
            // Failures are alike when their messages are.
            let error = ResponseShape::of_text(row.error, &[]);
            self.groups.add(mix(!error.base), MAX_GROUPS)
        } else {
            let kind = self.kind(row.status, shape, length);
            // Lengths around the first one share a bucket; the others are powers of two away.
            let ratio = (length as f64 + 64.0) / (kind.length as f64 + 64.0);
            let size = ratio.log2().round() as i64;
            self.groups.add(mix(kind.id ^ size as u64), MAX_GROUPS)
        };
        if group as usize == self.group.len() {
            self.group.push(Group::default());
        }
        let time = u32::try_from(row.time_us.max(0)).unwrap_or(u32::MAX);
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        let mut cluster = ABSENT;
        let mut numbers = Vec::new();
        if let Some(g) = self.group.get_mut(group as usize) {
            if !failed {
                if time > 0 {
                    g.time.add(time);
                }
                g.length.add(length);
            }
            if let (Some(shape), false) = (shape, failed) {
                let known = shape.choose(|h| g.clusters.slots.get(&h).copied());
                cluster = g.clusters.count(known, self.clusters < MAX_CLUSTERS);
                if known.is_none() && cluster != OTHER {
                    self.clusters += 1;
                    g.plain.push(0);
                    g.unescaped.push(0);
                    g.places.push(Vec::new());
                    let mut always = 2;
                    shape.choose(|h| {
                        if always > 0 {
                            always -= 1;
                        } else if self.aliases < MAX_ALIASES {
                            self.aliases += 1;
                        } else {
                            return Some(());
                        }
                        g.clusters.slots.insert(h, cluster);
                        None
                    });
                }
                if let Some(plain) = g.plain.get_mut(cluster as usize) {
                    *plain += u32::from(shape.reflected == 0);
                    g.unescaped[cluster as usize] += u32::from(shape.unescaped);
                    let places = &mut g.places[cluster as usize];
                    let before = places.len();
                    numbers = count_numbers(places, &shape.holes, MAX_PLACES - self.places);
                    self.places += places.len() - before;
                }
            }
        }
        let grep = self.grep.add_list(row.found.grep.as_deref());
        let extract = self.extract.add_list(row.found.extract.as_deref());
        Placed {
            group,
            cluster,
            status: if failed {
                ABSENT
            } else {
                self.statuses.add(row.status as u64, MAX_VALUES)
            },
            grep,
            extract,
            time: if failed { 0 } else { time },
            length,
            failed,
            unescaped: shape.is_some_and(|s| s.unescaped),
            reflected: shape.is_some_and(|s| s.reflected > 0),
            numbers: numbers.into_boxed_slice(),
        }
    }

    /// The kind of a row. A key that holds the payload may be one that every row has: that is
    /// so when the row is of a known kind with the payload left in.
    fn kind(&mut self, status: i64, shape: Option<&ResponseShape>, length: i64) -> Kind {
        let id = |structure: u64| mix(mix(status as u64).wrapping_add(structure));
        let (literal, id) = shape.map_or((id(0), id(0)), |s| (id(s.literal), id(s.structure)));
        let known = self.kinds.get(&literal).or_else(|| self.kinds.get(&id));
        known.copied().unwrap_or_else(|| {
            let kind = Kind { id, length };
            if self.kinds.len() < 2 * MAX_GROUPS {
                self.kinds.insert(literal, kind);
                self.kinds.insert(id, kind);
            }
            kind
        })
    }

    /// The scores of the rows counted so far.
    pub fn scores(&self) -> Scores {
        let failed = rarity(
            f64::from(self.failed) / f64::from(self.rows.max(1)),
            rare_share(self.rows),
        );
        let group = self.group.iter().map(|g| {
            let c = &g.clusters;
            let distinct = c.counts.len() + c.other as usize;
            let largest = c.counts.iter().copied().max().unwrap_or(0);
            let unescaped = g.unescaped.iter().zip(&c.counts).map(|(&some, &all)| {
                let share = f64::from(some) / f64::from(all);
                if some == 0 {
                    0.0
                } else {
                    rarity(share, rare_share(all))
                }
            });
            let places = g.places.iter().zip(&c.counts);
            let places =
                places.map(|(places, &rows)| places.iter().map(|p| p.rarities(rows)).collect());
            GroupScores {
                varied: distinct > 8 && largest < c.total / 2,
                clusters: c.rarities(),
                reflects: g.plain.iter().map(|&n| n == 0).collect(),
                unescaped: unescaped.collect(),
                places: places.collect(),
                time: g.time.norm(TIME_FLOOR),
                length: g.length.norm(LENGTH_FLOOR),
            }
        });
        Scores {
            failed,
            statuses: self.statuses.rarities(),
            groups: self.groups.rarities(),
            group: group.collect(),
            grep: self.grep.rarities(),
            extract: self.extract.rarities(),
        }
    }
}

struct GroupScores {
    /// Most bodies of the group differ from each other.
    varied: bool,
    clusters: Rarities,
    /// Per cluster, whether every row's response holds its payload.
    reflects: Vec<bool>,
    unescaped: Vec<f64>,
    /// Per cluster, the scores of its [`Place`]s.
    places: Vec<Vec<Option<Rarities>>>,
    time: Option<Norm>,
    length: Option<Norm>,
}

impl GroupScores {
    /// The score of the rarest number of row `p`.
    fn number(&self, p: &Placed) -> f64 {
        let Some(places) = self.places.get(p.cluster as usize) else {
            return 0.0;
        };
        let scores = p.numbers.iter().filter_map(|n| {
            let rarities = places[usize::from(n.place)].as_ref()?;
            let value = match n.slot {
                OTHER_VALUE => rarities.other,
                slot => rarities.slots[usize::from(slot)],
            };
            // Usual either as the payload or as the number it is.
            Some(if n.payload {
                value.min(rarities.slots[0])
            } else {
                value
            })
        });
        scores.fold(0.0, f64::max)
    }
}

/// The counts of a [`Ranker`] at one moment, turned into scores.
pub struct Scores {
    failed: f64,
    statuses: Rarities,
    groups: Rarities,
    group: Vec<GroupScores>,
    grep: Rarities,
    extract: Rarities,
}

impl Scores {
    /// How much row `p` stands out, and why.
    pub fn of(&self, p: &Placed) -> Score {
        let mut score = Score::default();
        let group = self.group.get(p.group as usize);
        if p.failed {
            score.add(Reason::Error, self.failed.max(self.groups.of(p.group)));
        } else {
            score.add(Reason::Status, self.statuses.of(p.status));
            let within = group.map_or(0.0, |g| g.clusters.of(p.cluster));
            let shape = self.groups.of(p.group).max(within);
            score.add(Reason::Shape, shape);
            if shape >= ANOMALY_AT && self.reflects(p) {
                score.add(Reason::Reflected, 1.0);
            }
        }
        if let Some(g) = group {
            if p.unescaped {
                let rare = g.unescaped.get(p.cluster as usize);
                score.add(Reason::Unescaped, rare.copied().unwrap_or(0.0));
            }
            let number = g.number(p);
            if number >= ANOMALY_AT {
                score.add(Reason::Number, number);
            }
            if let Some(norm) = g.time.as_ref().filter(|_| p.time > 0) {
                let slow = f64::from(p.time) > norm.median;
                let reason = if slow { Reason::Slow } else { Reason::Fast };
                score.add(reason, norm.score(p.time));
            }
            if let Some(norm) = g.length.as_ref().filter(|_| !p.failed) {
                score.add(Reason::Length, norm.score(p.length));
            }
        }
        score.add(Reason::Grep, self.grep.of(p.grep));
        score.add(Reason::Extract, self.extract.of(p.extract));
        score.anomaly = (score.anomaly * 1000.0).round() / 1000.0;
        score
    }

    /// The cluster row `p` belongs to; a group whose bodies all differ is one cluster.
    pub fn cluster(&self, p: &Placed) -> Cluster {
        let varied = self.group.get(p.group as usize).is_none_or(|g| g.varied);
        Cluster {
            group: p.group,
            shape: (!varied).then_some(p.cluster),
        }
    }

    /// Whether the response holds the payload because the target reflects it, not because the
    /// page has the same word.
    pub fn reflects(&self, p: &Placed) -> bool {
        let group = self.group.get(p.group as usize);
        let every = group.and_then(|g| g.reflects.get(p.cluster as usize));
        p.reflected && every.copied().unwrap_or(true)
    }
}

/// How much a row stands out.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Score {
    /// 0 for a row like the others; [`ANOMALY_AT`] and up for one that stands out.
    pub anomaly: f64,
    /// Why, empty below [`ANOMALY_AT`].
    pub reasons: Reasons,
}

impl Score {
    fn add(&mut self, reason: Reason, points: f64) {
        self.anomaly += points;
        if points >= ANOMALY_AT {
            self.reasons.0 |= 1 << reason as u16;
        }
    }
}

#[derive(Clone, Copy)]
enum Reason {
    Status,
    Shape,
    Error,
    Grep,
    Extract,
    Reflected,
    Unescaped,
    Slow,
    Fast,
    Length,
    Number,
}

/// Why a row stands out, as short names: `status`, `shape` (body, tags, keys or size), `error`,
/// `grep` and `extract` (few rows match or capture the same), `reflected` (with `shape`),
/// `unescaped` (markup of the payload), `slow`, `fast` and `length` (among like responses) and
/// `number` (one that is nearly always the same in the body).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reasons(u16);

impl Reasons {
    /// By [`Reason`].
    const NAMES: [&'static str; 11] = [
        "status",
        "shape",
        "error",
        "grep",
        "extract",
        "reflected",
        "unescaped",
        "slow",
        "fast",
        "length",
        "number",
    ];

    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = &'static str> {
        let names = Self::NAMES.into_iter().enumerate();
        names
            .filter(move |(i, _)| self.0 >> i & 1 == 1)
            .map(|(_, name)| name)
    }
}

impl Serialize for Reasons {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// One answer to rank.
    #[derive(Clone)]
    struct Answer {
        status: i64,
        body: String,
        payload: String,
        time_us: i64,
        error: String,
        grep: Option<Vec<String>>,
    }

    fn answer(payload: impl Into<String>, status: i64, body: impl Into<String>) -> Answer {
        Answer {
            status,
            body: body.into(),
            payload: payload.into(),
            time_us: 40_000,
            error: String::new(),
            grep: None,
        }
    }

    fn message(a: &Answer) -> String {
        let (status, body) = (a.status, &a.body);
        format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n\r\n{body}")
    }

    /// The scores of `rows`, and their clusters.
    fn rank(rows: &[Answer]) -> (Vec<Score>, Vec<Cluster>) {
        let mut ranker = Ranker::default();
        let placed: Vec<Placed> = rows
            .iter()
            .map(|a| {
                let text = message(a);
                let shape = ResponseShape::of_response(&text, std::slice::from_ref(&a.payload));
                ranker.observe(&Observation {
                    status: a.status,
                    length: text.len() as i64,
                    time_us: a.time_us,
                    error: &a.error,
                    found: &Found {
                        grep: a.grep.clone(),
                        extract: None,
                        shape: a.error.is_empty().then_some(shape),
                    },
                })
            })
            .collect();
        let scores = ranker.scores();
        placed
            .iter()
            .map(|p| (scores.of(p), scores.cluster(p)))
            .unzip()
    }

    fn reasons(s: &Score) -> Vec<&'static str> {
        s.reasons.iter().collect()
    }

    /// The rows that stand out, by index.
    fn outliers(scores: &[Score]) -> Vec<usize> {
        let rows = scores.iter().enumerate();
        rows.filter(|(_, s)| s.anomaly >= ANOMALY_AT)
            .map(|(i, _)| i)
            .collect()
    }

    fn distinct(clusters: &[Cluster]) -> usize {
        let set: std::collections::HashSet<_> = clusters.iter().collect();
        set.len()
    }

    /// Deterministic noise in `0.0..1.0`.
    fn noise(seed: usize) -> f64 {
        (mix(seed as u64 + 1) >> 11) as f64 / (1u64 << 53) as f64
    }

    /// 5,000 login failures: a request id, a clock and a CSRF token differ in each, the payload
    /// comes back, and the time jitters.
    fn failures() -> Vec<Answer> {
        (0..5000)
            .map(|i| {
                let id = mix(i as u64 + 1);
                let body = format!(
                    "<html><form action=\"/login\"><input name=csrf value=\"{id:016x}{:x}\"></form>\
                     <p class=err>No user user{i} at 2026-12-22T10:{:02}:{:02}Z, try {}</p></html>",
                    mix(id),
                    i / 60 % 60,
                    i % 60,
                    i * 7,
                );
                Answer {
                    time_us: 40_000 + (noise(i) * 15_000.0) as i64,
                    ..answer(format!("user{i}"), 200, body)
                }
            })
            .collect()
    }

    #[test]
    fn a_uniform_run_is_one_cluster_without_outliers() {
        let (scores, clusters) = rank(&failures());
        assert_eq!(distinct(&clusters), 1);
        assert_eq!(outliers(&scores), Vec::<usize>::new());
    }

    #[test]
    fn one_different_status_body_or_time_in_5000_rows_stands_out() {
        let mut rows = failures();
        rows[3999].status = 500;
        let (scores, _) = rank(&rows);
        assert_eq!(outliers(&scores), [3999]);
        assert_eq!(reasons(&scores[3999])[..2], ["status", "shape"]);

        // The same status and the same length.
        let mut rows = failures();
        rows[3999].body = rows[3999].body.replace("No user", "Welcome");
        assert_eq!(rows[3999].body.len(), failures()[3999].body.len());
        let (scores, clusters) = rank(&rows);
        assert_eq!(outliers(&scores), [3999]);
        assert_eq!(reasons(&scores[3999]), ["shape", "reflected"]);
        assert_eq!(distinct(&clusters), 2);

        let mut rows = failures();
        rows[3999].time_us = 900_000;
        let (scores, clusters) = rank(&rows);
        assert_eq!(outliers(&scores), [3999]);
        assert_eq!(reasons(&scores[3999]), ["slow"]);
        assert_eq!(distinct(&clusters), 1);
    }

    #[test]
    fn one_different_number_in_500_rows_stands_out() {
        let cases = [
            (r#"{"code":1001,"data":null}"#, r#"{"code":0,"data":null}"#),
            (r#"{"success":0}"#, r#"{"success":1}"#),
            ("<p>0 results</p>", "<p>5 results</p>"),
            ("<td>3</td><td>4</td>", "<td>3</td><td>7</td>"),
        ];
        for (usual, odd) in cases {
            for at in [0, 321, 499] {
                let mut rows: Vec<Answer> = (0..500)
                    .map(|i| answer(format!("user{i}"), 200, usual))
                    .collect();
                rows[at].body = odd.to_owned();
                let (scores, _) = rank(&rows);
                assert_eq!(outliers(&scores), [at], "{odd}");
                assert_eq!(reasons(&scores[at]), ["number"], "{odd}");
            }
        }
    }

    #[test]
    fn a_telling_number_stands_out_beside_volatile_ones() {
        // Two usual codes; a clock that turns over near the end, a counter, a noisy duration.
        let body = |i: usize, code: usize| {
            let took = (noise(i) * 3.0).exp() as u32;
            format!(
                r#"{{"ts":{},"at":"2026-12-22T10:{:02}:{:02}Z","id":{},"took":{took},"code":{code}}}"#,
                1_766_400_000 + i / 165,
                i / 495,
                i % 60,
                i * 7,
            )
        };
        let usual = |i: usize| body(i, 1001 + i % 5 / 3);
        let mut rows: Vec<Answer> = (0..500)
            .map(|i| answer(format!("user{i}"), 200, usual(i)))
            .collect();
        assert_eq!(outliers(&rank(&rows).0), Vec::<usize>::new());
        rows[321].body = body(321, 0);
        let (scores, clusters) = rank(&rows);
        assert_eq!(outliers(&scores), [321]);
        assert_eq!(reasons(&scores[321]), ["number"]);
        assert_eq!(distinct(&clusters), 1);
    }

    #[test]
    fn numbers_equal_to_the_payload_are_no_outliers_by_themselves() {
        // `32` and `6` are on every page; the payload comes back as the item's number.
        let page = |shown: usize, found: usize| {
            format!("<h6>Item {shown}</h6><input size=32><p>{found} of 6</p>")
        };
        let mut rows: Vec<Answer> = (0..500)
            .map(|i| answer(i.to_string(), 200, page(i, 0)))
            .collect();
        assert_eq!(outliers(&rank(&rows).0), Vec::<usize>::new());
        // Payload 1 finds 1 item, and payload 200 gets another item than it asked for.
        rows[1].body = page(1, 1);
        rows[200].body = page(77, 0);
        let (scores, _) = rank(&rows);
        assert_eq!(outliers(&scores), [1, 200]);
        assert_eq!(reasons(&scores[1]), ["number"]);
        assert_eq!(reasons(&scores[200]), ["number"]);
    }

    #[test]
    fn noisy_numbers_alone_flag_next_to_nothing() {
        // Durations of a few milliseconds, most of them alike.
        let took: [fn(f64) -> f64; 3] = [
            |n| 0.6 - 0.8 * (1.0 - n).ln(),
            |n| 3.0 - 2.0 * (1.0 - n).ln(),
            |n| if n < 0.9 { 1.0 } else { n * 40.0 },
        ];
        for (k, took) in took.into_iter().enumerate() {
            let body = |i: usize| format!(r#"{{"took":{},"hits":0}}"#, took(noise(i)) as u32);
            let rows: Vec<Answer> = (0..5000)
                .map(|i| answer(format!("user{i}"), 200, body(i)))
                .collect();
            let flagged = outliers(&rank(&rows).0).len();
            assert!(flagged <= 25, "durations {k}: {flagged} rows");
        }
    }

    #[test]
    fn a_number_deep_in_a_long_table_stands_out() {
        // More numbers than have places of their own, a few of them counters.
        let page = |i: usize, odd: usize| {
            let cell = |k: usize| match k {
                20 | 150 => i * 31,
                _ if k == odd => 7,
                _ => k % 9,
            };
            let cells = (0..200).map(|k| format!("<td>{}</td>", cell(k)));
            cells.collect::<String>()
        };
        let mut rows: Vec<Answer> = (0..500)
            .map(|i| answer(format!("user{i}"), 200, page(i, 999)))
            .collect();
        assert_eq!(outliers(&rank(&rows).0), Vec::<usize>::new());
        rows[321].body = page(321, 10);
        assert_eq!(outliers(&rank(&rows).0), [321]);
        let ids = (0..200).map(|k| format!("<p id=r{k}x{}>", k % 9));
        let page = ids.collect::<String>();
        let mut rows: Vec<Answer> = (0..500)
            .map(|i| answer(format!("user{i}"), 200, page.as_str()))
            .collect();
        rows[321].body = page.replace("r190x1>", "r190x2>");
        assert_ne!(rows[321].body, page);
        assert_eq!(outliers(&rank(&rows).0), [321]);
    }

    #[test]
    fn payloads_in_json_share_a_cluster() {
        // The last three are keys or brackets every body has.
        let payloads = [
            ":x", "a\"b", "c\\", "data", "null", "12", "a:1,b", "{", "]}", "code",
        ];
        let words = (0..60).map(|i| format!("w{i}rd"));
        let payloads: Vec<String> = words.chain(payloads.map(str::to_owned)).collect();
        let check = |payloads: &[String], body: fn(&str) -> Value| {
            let rows: Vec<Answer> = payloads
                .iter()
                .map(|p| answer(p.clone(), 200, body(p).to_string()))
                .collect();
            let (scores, clusters) = rank(&rows);
            let odd: Vec<&String> = outliers(&scores).iter().map(|&i| &payloads[i]).collect();
            assert_eq!((distinct(&clusters), odd), (1, Vec::new()), "{}", body("p"));
        };
        check(&payloads, |_| json!({"code": 12, "data": null}));
        check(&payloads, |p| json!({"code": 12, "data": null, "input": p}));
        // A key that comes back is not told from the same key elsewhere.
        let others = &payloads[..payloads.len() - 3];
        check(others, |p| json!({"code": 12, "errors": {p: ["bad", 3]}}));
    }

    #[test]
    fn swapped_json_values_stand_out_and_key_order_does_not() {
        let body = |i: usize| match i {
            321 => r#"{"disabled":false,"is_admin":true,"tags":["a"],"roles":[]}"#,
            _ if i.is_multiple_of(2) => {
                r#"{"disabled":true,"is_admin":false,"tags":["a"],"roles":[]}"#
            }
            _ => r#"{"roles":[],"is_admin":false,"tags":["a"],"disabled":true}"#,
        };
        let mut rows: Vec<Answer> = (0..500)
            .map(|i| answer(format!("user{i}"), 200, body(i)))
            .collect();
        let (scores, clusters) = rank(&rows);
        assert_eq!(outliers(&scores), [321]);
        assert_eq!(reasons(&scores[321]), ["shape"]);
        assert_eq!(distinct(&clusters), 2);

        rows[321].body = r#"{"roles":["a"],"is_admin":false,"tags":[],"disabled":true}"#.to_owned();
        assert_eq!(outliers(&rank(&rows).0), [321], "values of arrays");
    }

    #[test]
    fn reflected_payloads_share_a_cluster_whatever_they_hold() {
        let escape = |p: &str| {
            p.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&#34;")
        };
        let payloads = [
            "css",
            "contact",
            "a",
            "7",
            "../../etc/passwd",
            "<script>alert(1)</script>",
            "\"><img src=x onerror=alert(1)>",
            "a&b=c, d",
            "%3Csvg%20onload%3D1%3E",
            "été",
        ];
        // `css`, `contact` and `a` are also words of the page itself.
        let page = |shown: &str| {
            format!(
                "<head><link href=\"/css/a.css\"></head><h1>No such page: {shown}</h1>\
                 <input value=\"{shown}\"><a href=\"/contact\">contact us, a team</a>"
            )
        };
        let wire = |s: &str| latin1_decode(s.as_bytes());
        let mut rows: Vec<Answer> = payloads
            .iter()
            .map(|p| {
                let decoded = percent_decode_str(p).decode_utf8_lossy();
                answer(*p, 404, page(&wire(&escape(&decoded))))
            })
            .collect();
        rows.extend((0..40).map(|i| answer(format!("w{i}rd"), 404, page(&format!("w{i}rd")))));
        let long = "A".repeat(3000);
        rows.push(answer(long.clone(), 404, page(&long[..200])));
        let (scores, clusters) = rank(&rows);
        assert_eq!(distinct(&clusters), 1, "{clusters:?}");
        assert_eq!(outliers(&scores), Vec::<usize>::new(), "{scores:?}");

        // One payload whose markup is not escaped stands out within the cluster.
        rows.extend((0..40).map(|i| {
            let p = format!("<b{i}>");
            answer(p.clone(), 404, page(&escape(&p)))
        }));
        let raw = "\"><svg onload=alert(1)>";
        rows.push(answer(raw, 404, page(raw)));
        let (scores, clusters) = rank(&rows);
        assert_eq!(distinct(&clusters), 1, "{clusters:?}");
        assert_eq!(outliers(&scores), [rows.len() - 1]);
        assert_eq!(reasons(&scores[rows.len() - 1]), ["unescaped"]);
    }

    #[test]
    fn noisy_times_alone_flag_next_to_nothing() {
        // Exponential, log-normal-like and spiky latencies.
        let shapes: [fn(usize) -> f64; 3] = [
            |i| 20_000.0 - 100_000.0 * (1.0 - noise(i)).ln(),
            |i| 100_000.0 * (2.0 * (noise(i) + noise(i + 7919) + noise(i + 104_729) - 1.5)).exp(),
            |i| {
                60_000.0
                    + if noise(i) < 0.03 {
                        2e6 * noise(i + 1)
                    } else {
                        9e3 * noise(i + 2)
                    }
            },
        ];
        for (k, time) in shapes.into_iter().enumerate() {
            let mut rows = failures();
            for (i, r) in rows.iter_mut().enumerate() {
                r.time_us = time(i) as i64;
            }
            let (scores, _) = rank(&rows);
            let flagged = outliers(&scores).len();
            assert!(flagged <= 5, "shape {k}: {flagged} rows");
        }
        // Too few rows for a norm.
        let mut rows = failures();
        rows.truncate(10);
        rows[3].time_us = 5_000_000;
        assert_eq!(outliers(&rank(&rows).0), Vec::<usize>::new());
    }

    #[test]
    fn a_few_delayed_rows_all_stand_out() {
        let mut rows = failures();
        rows.truncate(200);
        for i in [20, 60, 61, 120, 199] {
            rows[i].time_us = 5_000_000 + i as i64 * 1000;
        }
        assert_eq!(outliers(&rank(&rows).0), [20, 60, 61, 120, 199]);
    }

    #[test]
    fn empty_and_all_error_runs_have_no_outliers() {
        let ranker = Ranker::default();
        assert_eq!(ranker.rows, 0);
        let _ = ranker.scores();

        let failed = |i: usize, error: &str| Answer {
            error: format!("{error} 10.0.0.1:{i}"),
            ..answer(format!("p{i}"), 0, "")
        };
        let mut rows: Vec<Answer> = (0..300).map(|i| failed(i, "timeout")).collect();
        let (scores, clusters) = rank(&rows);
        assert_eq!(outliers(&scores), Vec::<usize>::new());
        assert_eq!(distinct(&clusters), 1);
        // A failure unlike the others does stand out.
        rows.push(failed(300, "connection reset by peer"));
        let (scores, _) = rank(&rows);
        assert_eq!(outliers(&scores), [300]);
        assert_eq!(reasons(&scores[300]), ["error"]);
    }

    #[test]
    fn bodies_that_all_differ_are_one_cluster() {
        // Every row is another record; one has other keys, one is much longer.
        let item = |i: usize| {
            let name: String = (0..12)
                .map(|k| char::from(b'a' + (mix((i * 31 + k) as u64) % 26) as u8))
                .collect();
            format!(r#"{{"id":{i},"name":"{name}","tags":["{name}x"]}}"#)
        };
        let mut rows: Vec<Answer> = (0..200)
            .map(|i| answer(i.to_string(), 200, item(i)))
            .collect();
        rows[150].body = r#"{"id":150,"name":"root","is_admin":true}"#.to_owned();
        let (scores, clusters) = rank(&rows);
        assert_eq!(distinct(&clusters), 2);
        assert_eq!(outliers(&scores), [150]);
        assert_eq!(reasons(&scores[150]), ["shape", "reflected"]);
    }

    #[test]
    fn the_rare_grep_outcome_scores_either_way() {
        let grep = |hit: bool| {
            Some(if hit {
                vec!["ok".to_owned()]
            } else {
                Vec::new()
            })
        };
        for rare in [true, false] {
            let mut rows = failures();
            rows.truncate(500);
            for (i, r) in rows.iter_mut().enumerate() {
                r.grep = grep((i == 321) == rare);
            }
            let (scores, _) = rank(&rows);
            assert_eq!(outliers(&scores), [321]);
            assert_eq!(reasons(&scores[321]), ["grep"]);
        }
    }

    #[test]
    fn a_small_run_scores_its_minority() {
        let rows = [
            answer("1", 200, "entry 1"),
            answer("2", 200, "entry 2"),
            answer("3", 200, "entry 3"),
            answer("9", 404, "<h1>not found</h1>"),
            answer("x", 404, "<h1>not found</h1>"),
        ];
        assert_eq!(outliers(&rank(&rows).0), [3, 4]);
        assert_eq!(outliers(&rank(&rows[2..4]).0), Vec::<usize>::new());
    }

    #[test]
    fn a_stored_shape_reads_back() {
        let shape = ResponseShape::of_response(
            "HTTP/1.1 200 OK\r\n\r\n<p>a <b>x\"y</b> 12</p>",
            &["a".to_owned(), "x\"y".to_owned()],
        );
        assert_eq!((shape.masks.len(), shape.holes.len()), (2, 3));
        assert!(shape.unescaped);
        let json = serde_json::to_string(&shape).expect("json");
        assert_eq!(
            serde_json::from_str::<ResponseShape>(&json).ok(),
            Some(shape)
        );
        for bad in ["12.zz", "1.0.2.3.0", "1.0.2.3.0.123", "1.0.2.3.0.0000é00"] {
            assert!(ResponseShape::try_from(bad.to_owned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn redirect_targets_and_new_cookies_change_the_shape() {
        let shape = |head: &str| {
            ResponseShape::of_response(&format!("HTTP/1.1 302 Found\r\n{head}\r\n\r\n"), &[]).base
        };
        let failed = shape("Location: /login?error=1\r\nDate: Tue, 22 Dec 2026 10:00:00 GMT");
        assert_eq!(failed, shape("Location: /login?error=2\r\nDate: now"));
        assert_ne!(failed, shape("Location: /home"));
        assert_ne!(
            failed,
            shape("Location: /login?error=1\r\nSet-Cookie: session=abc")
        );
    }

    #[test]
    fn counters_stay_capped_when_every_row_differs() {
        let mut ranker = Ranker::default();
        for i in 0..20_000_u64 {
            let shape = ResponseShape {
                structure: i % 3000,
                literal: i % 3000,
                base: mix(i),
                masks: vec![mix(i + 1), mix(i + 2), mix(i + 3)],
                holes: (0..40).map(|k| Hole::from(k << 16 | i as u32)).collect(),
                ..ResponseShape::default()
            };
            ranker.observe(&Observation {
                status: 200,
                length: 500,
                time_us: 1000,
                error: "",
                found: &Found {
                    extract: Some(vec![i.to_string()]),
                    shape: Some(shape),
                    ..Found::default()
                },
            });
        }
        assert_eq!(ranker.group.len(), MAX_GROUPS);
        assert!(ranker.clusters <= MAX_CLUSTERS);
        assert_eq!(ranker.places, MAX_PLACES);
        let places = ranker.group.iter().flat_map(|g| g.places.iter());
        assert_eq!(places.map(Vec::len).sum::<usize>(), MAX_PLACES);
        assert_eq!(ranker.extract.slots.len(), MAX_VALUES);
        let hashes: usize = ranker.group.iter().map(|g| g.clusters.slots.len()).sum();
        assert!(hashes <= 2 * MAX_CLUSTERS + MAX_ALIASES, "{hashes}");
        let scores = ranker.scores();
        assert!(scores.extract.of(OTHER) < ANOMALY_AT);
    }
}
