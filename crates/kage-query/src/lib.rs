//! The history query language kaged (`history.ls --q`, `history.query`) and the desktop's
//! history filters share.
//!
//! A query is `key:value` terms and free words combined with `AND` (or juxtaposition), `OR`,
//! `NOT` (or a leading `-`) and parentheses; the grammar lives in `query.pest`. Metadata terms
//! are evaluated against an [`Exchange`]; header and body terms ([`Deep`] leaves) are answered
//! by the caller, so the desktop can leave them [`Tri::Unknown`] and ask kaged.
//!
//! [`filter`] turns the history filter settings into query terms; [`sitemap`] reads the site
//! map nodes kaged sends and tells which URLs a node selects. [`literal`] reads the literals a
//! regex requires, for stores that narrow a search with a substring index.

pub mod filter;
pub mod literal;
pub mod mime;
pub mod sitemap;
pub mod url;

use pest::Parser as _;
use pest::iterators::Pair;
use regex::{Regex, RegexBuilder};

use mime::{Mime, mime_class};
use url::{contains_ci, extension, host_of, path_query};

#[allow(unreachable_pub)]
mod grammar {
    #[derive(pest_derive::Parser)]
    #[grammar = "query.pest"]
    pub(crate) struct QueryParser;
}

use grammar::{QueryParser, Rule};

/// A set of the two sides of an exchange, written `""`, `req`, `resp` or `req,resp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Sides(u8);

impl Sides {
    pub const NONE: Self = Self(0);
    pub const REQ: Self = Self(1);
    pub const RESP: Self = Self(2);

    #[must_use]
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether the two share a side.
    #[must_use]
    pub fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    #[must_use]
    pub fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match (self.has(Self::REQ), self.has(Self::RESP)) {
            (false, false) => "",
            (true, false) => "req",
            (false, true) => "resp",
            (true, true) => "req,resp",
        }
    }

    /// Reads what [`Sides::as_str`] writes.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "" => Self::NONE,
            "req" => Self::REQ,
            "resp" => Self::RESP,
            "req,resp" => Self::REQ.or(Self::RESP),
            _ => return None,
        })
    }
}

impl serde::Serialize for Sides {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for Sides {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        Self::parse(&s)
            .ok_or_else(|| serde::de::Error::custom(format!("not sides of an exchange: {s:?}")))
    }
}

/// The metadata of one recorded exchange that a query reads.
pub trait Exchange {
    fn id(&self) -> &str;
    fn url(&self) -> &str;
    fn method(&self) -> &str;
    fn status(&self) -> i32;
    fn content_type(&self) -> &str;
    fn resp_len(&self) -> i64;
    fn origin(&self) -> &str;
    fn tag(&self) -> &str;
    fn parent(&self) -> &str;
    /// The highlight color, `""` when none.
    fn hl(&self) -> &str;
    fn note(&self) -> &str;
    /// The sides Intercept, a rewrite rule or a hook changed.
    fn edited(&self) -> Sides;
    /// The sides that were not passed on: a request the server never got, a response the
    /// client never got.
    fn dropped(&self) -> Sides;
    /// HTTP version of the request (`HTTP/1.1`, `HTTP/2.0`); `""` when not recorded.
    fn proto(&self) -> &str;
    /// Upstream server address; `""` when not recorded.
    fn ip(&self) -> &str;
}

/// How bare words match.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextOpts {
    /// Each bare word is a regex.
    pub regex: bool,
    /// Bare words and header/body terms match case-sensitively.
    pub case: bool,
    /// Each bare word is negated.
    pub negative: bool,
    /// Bare words also search request and response heads and bodies.
    pub deep: bool,
}

/// A three-valued verdict: header and body terms the caller cannot answer are `Unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    fn not(self) -> Self {
        match self {
            Tri::Yes => Tri::No,
            Tri::No => Tri::Yes,
            Tri::Unknown => Tri::Unknown,
        }
    }
}

impl From<bool> for Tri {
    fn from(b: bool) -> Self {
        if b { Tri::Yes } else { Tri::No }
    }
}

/// The parts of an exchange a [`Deep`] leaf searches, as a bit set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fields(pub u8);

impl Fields {
    pub const URL: Self = Self(1);
    pub const REQ_HEAD: Self = Self(2);
    pub const REQ_BODY: Self = Self(4);
    pub const RESP_HEAD: Self = Self(8);
    pub const RESP_BODY: Self = Self(16);
    pub const ALL: Self = Self(31);
    /// The URL, head and body of the request as the client sent it, before any edit.
    pub const ORIGINAL: Self = Self(32);

    /// The fields a header or body key of the query language searches (`req`, `respbody`,
    /// `any`, …); `None` for any other key.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Some(match key {
            "req" => Self::URL.or(Self::REQ_HEAD).or(Self::REQ_BODY),
            "resp" => Self::RESP_HEAD.or(Self::RESP_BODY),
            "body" => Self::REQ_BODY.or(Self::RESP_BODY),
            "header" => Self::REQ_HEAD.or(Self::RESP_HEAD),
            "reqbody" => Self::REQ_BODY,
            "respbody" => Self::RESP_BODY,
            "reqheader" => Self::REQ_HEAD,
            "respheader" => Self::RESP_HEAD,
            "any" | "body_contains" => Self::ALL,
            "original" => Self::ORIGINAL,
            _ => return None,
        })
    }

    #[must_use]
    pub fn has(self, f: Self) -> bool {
        self.0 & f.0 != 0
    }

    const ALL_BUT_HEADS: Self = Self(1 | 4 | 16 | 32);

    const fn or(self, f: Self) -> Self {
        Self(self.0 | f.0)
    }
}

/// A full-text leaf over heads and bodies, which only kaged can evaluate.
#[derive(Clone, Debug)]
pub struct Deep {
    pub fields: Fields,
    pub regex: Regex,
}

/// Positive single-value terms of the top-level AND: a store can narrow its scan with them
/// before evaluating the whole query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hints {
    /// Upper-case method.
    pub method: Option<String>,
    /// `404` or `4xx`.
    pub status: Option<String>,
    /// Lower-case origin.
    pub origin: Option<String>,
    /// The name of every matching row's host contains one of these, ignoring ASCII case; empty
    /// when the query does not limit the host. Unlike the other terms, taken from every branch
    /// of the query: `host:a x OR host:b y` gives both.
    pub hosts: Vec<String>,
    pub ids: Vec<String>,
    /// A color, or `any`.
    pub hl: Option<String>,
    /// The query needs a non-empty note.
    pub note_any: bool,
}

/// Which branches of a query a `host:` term limits. `AND` binds tighter than `OR`, so the one in
/// `host:a x OR y` leaves `y` open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostTerms {
    /// No branch: there is none, or it only excludes hosts.
    Absent,
    SomeBranches,
    EveryBranch,
}

/// A compiled query.
#[derive(Clone, Debug, Default)]
pub struct Query {
    root: Option<Node>,
    deep: Vec<Deep>,
    annotations: bool,
    doubts: Vec<String>,
    words: Vec<String>,
}

impl Query {
    /// Parses `input`; errors are sentences a filter bar can show.
    pub fn parse(input: &str, opts: TextOpts) -> Result<Query, String> {
        if nesting(input) > MAX_NESTING {
            return Err("Too many nested ( ) in the filter.".into());
        }
        let mut pairs = QueryParser::parse(Rule::query, input)
            .map_err(|e| format!("Cannot read the filter: {}.", e.variant.message()))?;
        let mut b = Builder {
            opts,
            deep: Vec::new(),
            annotations: false,
            doubts: Vec::new(),
            words: Vec::new(),
        };
        let mut root = None;
        for p in pairs.next().into_iter().flat_map(Pair::into_inner) {
            match p.as_rule() {
                Rule::expr => root = b.expr(p)?,
                Rule::close => return Err("Unexpected ) in the filter.".into()),
                _ => {}
            }
        }
        Ok(Query {
            root,
            deep: b.deep,
            annotations: b.annotations,
            doubts: b.doubts,
            words: b.words,
        })
    }

    /// Names what the query searches as plain text although it reads like syntax (`path:/a|/b`),
    /// and the bare words, which read no headers or bodies: such a query often finds nothing.
    #[must_use]
    pub fn note(&self) -> Option<String> {
        let mut out = Vec::new();
        if !self.doubts.is_empty() {
            out.push(format!("Searched as text: {}.", self.doubts.join("; ")));
        }
        if !self.words.is_empty() {
            out.push(format!(
                "Bare words ({}) are searched in the URL, method, content type, tag, origin and \
                 note only; put any: before a word to search headers and bodies.",
                self.words.join(", ")
            ));
        }
        (!out.is_empty()).then(|| out.join(" "))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// The header and body leaves; `eval`'s callback receives indexes into this.
    #[must_use]
    pub fn deep(&self) -> &[Deep] {
        &self.deep
    }

    /// Whether the verdict depends on highlights or notes (an `hl:`/`note:` term, or a bare
    /// word, which also searches notes).
    #[must_use]
    pub fn uses_annotations(&self) -> bool {
        self.annotations
    }

    /// The verdict for `x`. `deep(i)` answers `self.deep()[i]`; `None` leaves it unknown.
    /// Header and body leaves are asked last, and only when the rest does not decide.
    pub fn eval(&self, x: &dyn Exchange, deep: &mut dyn FnMut(usize) -> Option<bool>) -> Tri {
        self.root.as_ref().map_or(Tri::Yes, |n| n.eval(x, deep))
    }

    #[must_use]
    pub fn host_terms(&self) -> HostTerms {
        match &self.root {
            Some(n) if n.limits_host() => HostTerms::EveryBranch,
            Some(n) if n.limits_host_in_part() => HostTerms::SomeBranches,
            _ => HostTerms::Absent,
        }
    }

    #[must_use]
    pub fn hints(&self) -> Hints {
        let mut h = Hints::default();
        let top: &[Node] = match &self.root {
            Some(Node::And(all)) => all,
            Some(n) => std::slice::from_ref(n),
            None => &[],
        };
        for n in top {
            let Node::Leaf(leaf) = n else { continue };
            match leaf {
                Leaf::Method(v) if v.len() == 1 && h.method.is_none() => {
                    h.method = Some(v[0].to_ascii_uppercase());
                }
                Leaf::Status(v) if v.len() == 1 && h.status.is_none() => {
                    h.status = v[0].hint();
                }
                Leaf::Origin(v) if v.len() == 1 && h.origin.is_none() => {
                    h.origin = Some(v[0].to_ascii_lowercase());
                }
                Leaf::Id(v) if h.ids.is_empty() => h.ids.clone_from(v),
                Leaf::Hl(v) if h.hl.is_none() && !v.iter().any(|c| c == "none") => {
                    h.hl = Some(match v.as_slice() {
                        [one] => one.clone(),
                        _ => "any".to_owned(),
                    });
                }
                Leaf::Note(Presence::Any) => h.note_any = true,
                _ => {}
            }
        }
        h.hosts = self.root.as_ref().and_then(Node::hosts).unwrap_or_default();
        h
    }
}

#[derive(Clone, Debug)]
enum Node {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    Leaf(Leaf),
}

impl Node {
    /// [`Hints::hosts`] of the rows this node matches; `None` when some may have any host.
    fn hosts(&self) -> Option<Vec<String>> {
        match self {
            Node::Leaf(Leaf::Host(values)) => values.iter().map(|v| host_name(v)).collect(),
            Node::Leaf(_) | Node::Not(_) => None,
            // Every limit holds: the one of the fewest names narrows as well as any.
            Node::And(all) => all.iter().filter_map(Node::hosts).min_by_key(Vec::len),
            Node::Or(all) => {
                let mut names = Vec::new();
                for branch in all {
                    for name in branch.hosts()? {
                        if !names.contains(&name) {
                            names.push(name);
                        }
                    }
                }
                Some(names)
            }
        }
    }

    /// Whether a `host:` term holds for every row this node matches.
    fn limits_host(&self) -> bool {
        match self {
            Node::Leaf(l) => matches!(l, Leaf::Host(_)),
            Node::Not(_) => false,
            Node::And(all) => all.iter().any(Node::limits_host),
            Node::Or(all) => all.iter().all(Node::limits_host),
        }
    }

    /// Whether some branch of this node has a `host:` term.
    fn limits_host_in_part(&self) -> bool {
        match self {
            Node::And(all) | Node::Or(all) => all.iter().any(Node::limits_host_in_part),
            Node::Leaf(_) | Node::Not(_) => self.limits_host(),
        }
    }

    fn has_deep(&self) -> bool {
        match self {
            Node::And(v) | Node::Or(v) => v.iter().any(Node::has_deep),
            Node::Not(n) => n.has_deep(),
            Node::Leaf(l) => matches!(l, Leaf::Deep(_)),
        }
    }

    /// Children whose verdict needs no header or body go first.
    fn cheap_first(mut v: Vec<Node>) -> Vec<Node> {
        v.sort_by_key(Node::has_deep);
        v
    }

    fn eval(&self, x: &dyn Exchange, deep: &mut dyn FnMut(usize) -> Option<bool>) -> Tri {
        match self {
            Node::And(v) => {
                let mut out = Tri::Yes;
                for n in v {
                    match n.eval(x, deep) {
                        Tri::No => return Tri::No,
                        Tri::Unknown => out = Tri::Unknown,
                        Tri::Yes => {}
                    }
                }
                out
            }
            Node::Or(v) => {
                let mut out = Tri::No;
                for n in v {
                    match n.eval(x, deep) {
                        Tri::Yes => return Tri::Yes,
                        Tri::Unknown => out = Tri::Unknown,
                        Tri::No => {}
                    }
                }
                out
            }
            Node::Not(n) => n.eval(x, deep).not(),
            Node::Leaf(Leaf::Deep(i)) => deep(*i).map_or(Tri::Unknown, Tri::from),
            Node::Leaf(l) => l.matches(x).into(),
        }
    }
}

/// A `status:` value: `2xx`, `40x`, `>=400`, `400-499` or `404`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatusRange {
    lo: i32,
    hi: i32,
}

impl StatusRange {
    fn parse(v: &str) -> Option<Self> {
        let v = v.trim();
        let num = |s: &str| s.trim().parse::<i32>().ok();
        let digits = v.trim_end_matches(['x', 'X']);
        if digits.len() < v.len() {
            let unit = match v.len() - digits.len() {
                1 if digits.len() == 2 => 10,
                2 if digits.len() == 1 => 100,
                _ => return None,
            };
            let lo = num(digits)? * unit;
            return Some(Self {
                lo,
                hi: lo + unit - 1,
            });
        }
        // Status 0, no response, is below no limit.
        let (lo, hi) = if let Some(n) = v.strip_prefix(">=") {
            (num(n)?, i32::MAX)
        } else if let Some(n) = v.strip_prefix("<=") {
            (1, num(n)?)
        } else if let Some(n) = v.strip_prefix('>') {
            (num(n)?.saturating_add(1), i32::MAX)
        } else if let Some(n) = v.strip_prefix('<') {
            (1, num(n)?.saturating_sub(1))
        } else if let Some((a, b)) = v.split_once('-') {
            let (a, b) = (num(a)?, num(b)?);
            (a.min(b), a.max(b))
        } else {
            let n = num(v)?;
            (n, n)
        };
        Some(Self { lo, hi })
    }

    /// The form a store's status filter takes (`404`, `4xx`), when there is one.
    fn hint(self) -> Option<String> {
        if self.lo == self.hi {
            Some(self.lo.to_string())
        } else if self.lo % 100 == 0 && self.hi == self.lo + 99 && (100..=500).contains(&self.lo) {
            Some(format!("{}xx", self.lo / 100))
        } else {
            None
        }
    }
}

/// The inclusive ranges a status filter names: `404`, `4xx`, `>=400`, `400-403`, or several of
/// them with commas. `None` when it names nothing or anything else.
#[must_use]
pub fn status_ranges(filter: &str) -> Option<Vec<(i32, i32)>> {
    let parts = filter.split([',', '|']).filter(|s| !s.trim().is_empty());
    let ranges = parts.map(|s| StatusRange::parse(s).map(|r| (r.lo, r.hi)));
    ranges.collect::<Option<Vec<_>>>().filter(|r| !r.is_empty())
}

/// A `len:` comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Len {
    Gt(i64),
    Ge(i64),
    Lt(i64),
    Le(i64),
    Range(i64, i64),
    Eq(i64),
}

impl Len {
    fn parse(v: &str) -> Option<Self> {
        let num = |s: &str| s.trim().parse::<i64>().ok();
        if let Some(n) = v.strip_prefix(">=") {
            return num(n).map(Len::Ge);
        }
        if let Some(n) = v.strip_prefix("<=") {
            return num(n).map(Len::Le);
        }
        if let Some(n) = v.strip_prefix('>') {
            return num(n).map(Len::Gt);
        }
        if let Some(n) = v.strip_prefix('<') {
            return num(n).map(Len::Lt);
        }
        if let Some((a, b)) = v.split_once('-') {
            let (a, b) = (num(a)?, num(b)?);
            return Some(Len::Range(a.min(b), a.max(b)));
        }
        num(v).map(Len::Eq)
    }

    fn matches(self, n: i64) -> bool {
        match self {
            Len::Gt(v) => n > v,
            Len::Ge(v) => n >= v,
            Len::Lt(v) => n < v,
            Len::Le(v) => n <= v,
            Len::Range(a, b) => (a..=b).contains(&n),
            Len::Eq(v) => n == v,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Presence {
    Any,
    None,
    Contains(String),
}

#[derive(Clone, Debug)]
enum Text {
    Plain { needle: String, case: bool },
    Regex(Regex),
}

impl Text {
    fn matches(&self, x: &dyn Exchange) -> bool {
        let one = |hay: &str| match self {
            Text::Plain { needle, case: true } => hay.contains(needle.as_str()),
            Text::Plain {
                needle,
                case: false,
            } => contains_ci(hay, needle),
            Text::Regex(re) => re.is_match(hay),
        };
        one(x.url())
            || one(x.method())
            || one(x.content_type())
            || one(x.tag())
            || one(x.note())
            || one(x.origin())
    }
}

/// The part of a `host:` value that the host name of every match contains; `None` when the value
/// may match the port alone (`8080`, `:80`), the brackets of an IPv6 address, or a name that
/// history can hold in another form (non-ASCII ones, as Punycode).
fn host_name(value: &str) -> Option<String> {
    let mut parts = value.split(':');
    let name = parts.next().filter(|n| !n.is_empty() && n.is_ascii())?;
    let port = parts.next();
    let plain = parts.next().is_none() && !value.contains(['[', ']']);
    let in_port = port.is_none() && name.bytes().all(|b| b.is_ascii_digit());
    (plain && !in_port).then(|| name.to_owned())
}

fn without_userinfo(authority: &str) -> &str {
    authority.rsplit_once('@').map_or(authority, |(_, h)| h)
}

#[derive(Clone, Debug)]
enum Leaf {
    Host(Vec<String>),
    Method(Vec<String>),
    Status(Vec<StatusRange>),
    Ext(Vec<String>),
    Mime(Vec<String>),
    Class(Vec<Mime>),
    Tag(Vec<String>),
    Origin(Vec<String>),
    Path(Vec<String>),
    Url(Vec<String>),
    QueryString(Vec<String>),
    Len(Len),
    Id(Vec<String>),
    Parent(Vec<String>),
    /// Lower-case colors, `any` or `none`.
    Hl(Vec<String>),
    Note(Presence),
    Params(bool),
    /// Changed on one of the sides (`true`), or on none of them.
    Edited(Sides, bool),
    /// Not passed on on one of the sides (`true`), or on none of them.
    Dropped(Sides, bool),
    Proto(Vec<String>),
    Ip(Vec<String>),
    /// Sent over TLS (`https://` or `wss://`).
    Tls(bool),
    Text(Text),
    /// An index into [`Query::deep`].
    Deep(usize),
}

impl Leaf {
    fn matches(&self, x: &dyn Exchange) -> bool {
        let any = |vals: &[String], hay: &str| vals.iter().any(|v| contains_ci(hay, v));
        let eq = |vals: &[String], s: &str| vals.iter().any(|v| v.eq_ignore_ascii_case(s));
        match self {
            Leaf::Host(v) => any(v, without_userinfo(host_of(x.url()))),
            Leaf::Method(v) => eq(v, x.method()),
            Leaf::Status(v) => v.iter().any(|r| (r.lo..=r.hi).contains(&x.status())),
            Leaf::Ext(v) => eq(v, extension(path_query(x.url()).0)),
            Leaf::Mime(v) => any(v, x.content_type()),
            Leaf::Class(v) => v.contains(&mime_class(x.content_type(), x.url())),
            Leaf::Tag(v) => {
                let tag = x.tag();
                v.iter().any(|v| match v.strip_prefix('^') {
                    // How the tag starts; alone, that there is one.
                    Some(start) => {
                        !tag.is_empty()
                            && tag
                                .get(..start.len())
                                .is_some_and(|s| s.eq_ignore_ascii_case(start))
                    }
                    None => contains_ci(tag, v),
                })
            }
            Leaf::Origin(v) => eq(v, x.origin()),
            Leaf::Path(v) => {
                any(v, path_query(x.url()).0)
                    // `/search?q` and `https://a/search` go beyond the path.
                    || v.iter()
                        .any(|v| (v.contains('?') || v.contains("://")) && contains_ci(x.url(), v))
            }
            Leaf::Url(v) => any(v, x.url()),
            Leaf::QueryString(v) => any(v, path_query(x.url()).1),
            Leaf::Len(l) => l.matches(x.resp_len()),
            Leaf::Id(v) => v.iter().any(|i| i == x.id()),
            Leaf::Parent(v) => v.iter().any(|i| i == x.parent()),
            Leaf::Hl(v) => v.iter().any(|c| match c.as_str() {
                "any" => !x.hl().is_empty(),
                "none" => x.hl().is_empty(),
                c => c.eq_ignore_ascii_case(x.hl()),
            }),
            Leaf::Note(Presence::Any) => !x.note().is_empty(),
            Leaf::Note(Presence::None) => x.note().is_empty(),
            Leaf::Note(Presence::Contains(s)) => contains_ci(x.note(), s),
            Leaf::Params(want) => {
                let has = !path_query(x.url()).1.is_empty()
                    || ["POST", "PUT", "PATCH"]
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case(x.method()));
                has == *want
            }
            Leaf::Edited(sides, want) => x.edited().has(*sides) == *want,
            Leaf::Dropped(sides, want) => x.dropped().has(*sides) == *want,
            Leaf::Proto(v) => any(v, x.proto()),
            Leaf::Ip(v) => any(v, x.ip()),
            Leaf::Tls(want) => {
                let u = x.url();
                let tls = u
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                    || u.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("wss://"));
                tls == *want
            }
            Leaf::Text(t) => t.matches(x),
            // `Node::eval` answers these.
            Leaf::Deep(_) => false,
        }
    }
}

/// The last line of a regex error (`unclosed group`): syntax errors print the pattern with a
/// caret above it, which a one-line banner cannot show.
fn regex_reason(e: &regex::Error) -> String {
    let text = e.to_string();
    let last = text.lines().last().unwrap_or_default();
    last.strip_prefix("error: ").unwrap_or(last).to_owned()
}

/// Compiles a regex as the header and body terms of a query do, matching any case unless
/// `case`; errors are sentences a filter bar can show.
pub fn compile(pattern: &str, case: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(!case)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| format!("Invalid regex: {}.", regex_reason(&e)))
}

fn yes_no(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

/// `req` or `resp` (that side), or yes/no for either side.
fn sides(v: &str) -> Option<(Sides, bool)> {
    match v.to_ascii_lowercase().as_str() {
        "req" | "request" => Some((Sides::REQ, true)),
        "resp" | "response" => Some((Sides::RESP, true)),
        v => yes_no(v).map(|want| (Sides::REQ.or(Sides::RESP), want)),
    }
}

/// The keys of the language, as the `key` rule of the grammar lists them.
const KEYS: [&str; 35] = [
    "host",
    "method",
    "status",
    "path",
    "url",
    "contains",
    "query",
    "ext",
    "mime",
    "class",
    "tag",
    "origin",
    "tool",
    "len",
    "id",
    "parent",
    "hl",
    "note",
    "params",
    "edited",
    "dropped",
    "proto",
    "protocol",
    "ip",
    "tls",
    "req",
    "resp",
    "body",
    "header",
    "reqbody",
    "respbody",
    "reqheader",
    "respheader",
    "any",
    "original",
];

/// The name `any` has as a tool parameter.
const BODY_CONTAINS: &str = "body_contains";

fn is_key(key: &str) -> bool {
    KEYS.iter()
        .chain([&BODY_CONTAINS])
        .any(|k| k.eq_ignore_ascii_case(key))
}

/// The highlight colors of kage and of embedders, `gray` in both spellings.
const COLORS: [&str; 10] = [
    "red", "orange", "yellow", "green", "cyan", "blue", "purple", "pink", "gray", "grey",
];

/// Letters some regex dialect takes as a flag, as the `re_flag` rule of the grammar lists them.
/// Only `i`, `s` and `m` mean something here.
const FLAG_LETTERS: &str = "dgimsuvxyU";

/// Open parentheses inside each other that a query may have; the parser recurses for each.
const MAX_NESTING: usize = 100;

/// The most parentheses of `input` that are open at once.
fn nesting(input: &str) -> usize {
    let (mut depth, mut most) = (0_usize, 0);
    for b in input.bytes() {
        match b {
            b'(' => {
                depth += 1;
                most = most.max(depth);
            }
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    most
}

/// The values that `key:` takes.
fn takes(key: &str) -> &'static str {
    match key {
        "status" => "404, 4xx, >=400 or 400-403",
        "class" => "html, script, json, xml, css, image, font, text, binary or unknown",
        "len" => "1000, >1000, <=1000 or 10-20",
        "hl" => "red, orange, yellow, green, cyan, blue, purple, pink, gray, any or none",
        "edited" | "dropped" => "yes, no, req or resp",
        "params" | "tls" => "yes or no",
        _ => "a value",
    }
}

/// The key a word starts with and what follows it: `status:404`, but also `status>=400`,
/// `method!=GET` and `contains=x`, which nobody searches as text.
fn split_key(word: &str) -> Option<(&str, &str)> {
    let at = word.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))?;
    let (key, rest) = word.split_at(at);
    if !key.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    if let Some(value) = rest.strip_prefix(':') {
        // Blanks follow the colon only in `key: value`.
        return Some((key, value.trim_start()));
    }
    let is = |k: &str| key.eq_ignore_ascii_case(k);
    if let Some(value) = rest.strip_prefix('=') {
        return (is("contains") || is(BODY_CONTAINS)).then_some((key, value));
    }
    let compares = rest.starts_with(['<', '>']) && (is("status") || is("len"));
    (compares || (rest.starts_with("!=") && is_key(key))).then_some((key, rest))
}

/// Whether `key:value` with an unknown key is a URL (`https://a`), an address (`a.test:8080/x`,
/// `fe80::1`) and no mistyped term.
fn is_address(value: &str) -> bool {
    let digits = value.trim_start_matches(|c: char| c.is_ascii_digit());
    value.starts_with("//")
        || value.starts_with(':')
        || (digits.len() < value.len()
            && (digits.is_empty() || digits.starts_with(['/', '?', '#', ':'])))
}

/// The pattern and the flags of `/re/` and `/re/is`; `None` for a path such as `/etc/passwd`.
fn regex_term(value: &str) -> Option<(&str, &str)> {
    let (re, flags) = value.strip_prefix('/')?.rsplit_once('/')?;
    let flag = |(i, c): (usize, char)| FLAG_LETTERS.contains(c) && !flags[..i].contains(c);
    (!re.is_empty() && flags.char_indices().all(flag)).then_some((re, flags))
}

/// Whether a value of a key that takes plain text reads like a regex.
fn looks_like_regex(v: &str) -> bool {
    v.starts_with('^')
        || v.starts_with("/^")
        || [".*", ".+", r"\/", r"\d"].iter().any(|s| v.contains(s))
}

/// The part of `name[:port]` a `host:` value looks for: of a URL its host, of `*.a.test` the
/// `.a.test`. The error says what to write instead.
pub fn host_value(v: &str) -> Result<String, String> {
    let rest = v.split_once("://").map_or(v, |(_, rest)| rest);
    let name = rest.strip_suffix('/').unwrap_or(rest).trim_matches('*');
    if name.contains(['/', '?', '#', '*', '^', '$', '\\', '(', '+']) {
        return Err(format!(
            "host takes part of a host name, not {v}: write host:a.test, and path:/x for the path."
        ));
    }
    Ok(name.to_owned())
}

/// `req:/a|req:/b` is one word: refuses a literal that holds another term.
fn joined_terms(key: &str, value: &str) -> Result<(), String> {
    let joined = value
        .split('|')
        .skip(1)
        .any(|part| part.split_once(':').is_some_and(|(k, _)| is_key(k)));
    if joined {
        return Err(format!(
            "Write OR with blanks around it between terms ({key}:a OR {key}:b), or quote the value \
             of {key}."
        ));
    }
    Ok(())
}

struct Builder {
    opts: TextOpts,
    deep: Vec<Deep>,
    annotations: bool,
    /// Terms read as plain text that look like syntax, each with what to write instead.
    doubts: Vec<String>,
    /// Bare words that say nothing about the URL.
    words: Vec<String>,
}

impl Builder {
    fn expr(&mut self, p: Pair<'_, Rule>) -> Result<Option<Node>, String> {
        let mut terms = Vec::new();
        let mut after_op = false;
        for c in p.into_inner() {
            match c.as_rule() {
                Rule::or_op if terms.is_empty() => return Err("Nothing before OR.".into()),
                Rule::or_op if after_op => return Err("Nothing after OR.".into()),
                Rule::or_op => after_op = true,
                _ => {
                    terms.push(self.term(c)?);
                    after_op = false;
                }
            }
        }
        if after_op {
            return Err("Nothing after OR.".into());
        }
        Ok(match terms.len() {
            0 => None,
            1 => terms.pop(),
            _ => Some(Node::Or(Node::cheap_first(terms))),
        })
    }

    fn term(&mut self, p: Pair<'_, Rule>) -> Result<Node, String> {
        let mut factors = Vec::new();
        let mut after_op = false;
        let mut word: Option<pest::Span<'_>> = None;
        for c in p.into_inner() {
            let span = c.as_span();
            if let Some(w) = &word
                && w.end() == span.start()
                && span.as_str().starts_with('(')
            {
                return Err(format!(
                    "The ( right after {} starts a group: quote a value with parentheses or \
                     blanks in them, as respbody:\"f(a, b)\".",
                    w.as_str()
                ));
            }
            word = (c.as_rule() == Rule::factor && !span.as_str().ends_with(')')).then_some(span);
            match c.as_rule() {
                Rule::and_op if factors.is_empty() => return Err("Nothing before AND.".into()),
                Rule::and_op if after_op => return Err("Nothing after AND.".into()),
                Rule::and_op => after_op = true,
                _ => {
                    factors.push(self.factor(c)?);
                    after_op = false;
                }
            }
        }
        if after_op {
            return Err("Nothing after AND.".into());
        }
        Ok(if factors.len() == 1 {
            factors.remove(0)
        } else {
            Node::And(Node::cheap_first(factors))
        })
    }

    fn factor(&mut self, p: Pair<'_, Rule>) -> Result<Node, String> {
        let mut nots = 0;
        let mut node = None;
        for c in p.into_inner() {
            match c.as_rule() {
                Rule::not_op => nots += 1,
                _ => node = Some(self.primary(c)?),
            }
        }
        let node = node.ok_or("Nothing after NOT.")?;
        Ok(if nots % 2 == 1 {
            Node::Not(Box::new(node))
        } else {
            node
        })
    }

    fn primary(&mut self, p: Pair<'_, Rule>) -> Result<Node, String> {
        let inner = p.into_inner().next().ok_or("Cannot read the filter.")?;
        match inner.as_rule() {
            Rule::group => {
                let mut expr = None;
                let mut closed = false;
                for c in inner.into_inner() {
                    match c.as_rule() {
                        Rule::expr => expr = self.expr(c)?,
                        Rule::close => closed = true,
                        _ => {}
                    }
                }
                if !closed {
                    return Err("Missing ) in the filter.".into());
                }
                expr.ok_or_else(|| "Empty ( ) in the filter.".into())
            }
            _ => self.atom(inner),
        }
    }

    fn atom(&mut self, p: Pair<'_, Rule>) -> Result<Node, String> {
        // The runs of the word without their quotes; `first` ends where the first quote opens.
        let mut word = String::new();
        let mut first = None;
        let mut quoted = false;
        for c in p.into_inner() {
            if c.as_rule() != Rule::quoted {
                word.push_str(c.as_str());
                continue;
            }
            first.get_or_insert(word.len());
            quoted = true;
            let whole = c.as_str().len();
            let inner = c.into_inner().next().map_or("", |i| i.as_str());
            if whole < inner.len() + 2 {
                return Err(
                    r#"Missing closing " in the filter. Inside quotes write \" for the character; any:/"/ finds it."#
                        .into(),
                );
            }
            word.push_str(&inner.replace(r#"\""#, "\""));
        }
        let Some((key, _)) = split_key(&word[..first.unwrap_or(word.len())]) else {
            return self.text(word, quoted);
        };
        // The same split, now with the quoted runs in the value.
        let value = split_key(&word).map_or("", |(_, value)| value);
        if is_key(key) {
            return self.keyed(&key.to_ascii_lowercase(), value, quoted);
        }
        // Text of any form is searched in bodies too, and a regex may hold a colon.
        if self.opts.regex || self.opts.deep || is_address(value) {
            return self.text(word, quoted);
        }
        let text = if word.contains('"') { "…" } else { &word };
        Err(format!(
            "Unknown key {key} in the filter. The keys are {}. To search for the text itself, \
             quote it: any:\"{text}\" for headers and bodies, url:\"{text}\" for the URL.",
            KEYS.join(", ")
        ))
    }

    /// A `key:value` term of a known key; errors say which values the key takes.
    fn keyed(&mut self, key: &str, value: &str, quoted: bool) -> Result<Node, String> {
        let deep = Fields::from_key(key);
        // `status:!404`, `method!=GET`; a body may well hold the `!`.
        let (negated, value) = match value.strip_prefix("!=") {
            Some(v) => (true, v),
            None if deep.is_none() && !quoted => match value.strip_prefix('!') {
                Some(v) => (true, v),
                None => (false, value),
            },
            None => (false, value),
        };
        if value.is_empty() {
            return Err(format!(
                "Nothing after {key}: in the filter. It takes {}; quote a value with blanks or \
                 parentheses, and separate alternatives with commas.",
                takes(key)
            ));
        }
        let leaf = match deep {
            Some(fields) => self.deep_term(key, fields, value, quoted)?,
            None => self
                .meta_term(key, value, quoted)?
                .ok_or_else(|| format!("{key} takes {}, not {value}.", takes(key)))?,
        };
        let node = Node::Leaf(leaf);
        Ok(if negated {
            Node::Not(Box::new(node))
        } else {
            node
        })
    }

    /// `None` when `key` does not take `value`.
    fn meta_term(&mut self, key: &str, value: &str, quoted: bool) -> Result<Option<Leaf>, String> {
        // Only these can hold a `|` themselves.
        let url_part = matches!(key, "path" | "url" | "contains" | "query");
        let list = || -> Vec<String> {
            if quoted {
                return vec![value.to_owned()];
            }
            value
                .split(|c| c == ',' || (c == '|' && !url_part))
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect()
        };
        // Matched as substrings, so a wildcard at an end says nothing more.
        let parts = || -> Vec<String> {
            let mut v = list();
            if !quoted {
                for v in &mut v {
                    if !looks_like_regex(v) {
                        *v = v.trim_matches('*').to_owned();
                    }
                }
            }
            v
        };
        if !quoted {
            joined_terms(key, value)?;
            if value.ends_with(',') {
                return Err(format!(
                    "Nothing after the last comma of {key}:{value} in the filter: write \
                     alternatives without blanks, as method:GET,POST."
                ));
            }
            if matches!(
                key,
                "path"
                    | "url"
                    | "contains"
                    | "query"
                    | "mime"
                    | "tag"
                    | "proto"
                    | "protocol"
                    | "ip"
            ) {
                // `tag:^x` is the start of a tag.
                let plain = match key {
                    "tag" => value.trim_start_matches('^'),
                    _ => value,
                };
                if looks_like_regex(plain) {
                    self.doubts.push(format!(
                        "{key}:{value} ({key} takes no regex; req:/regex/ reads the URL and the \
                         request)"
                    ));
                } else if url_part && value.contains('|') {
                    self.doubts.push(format!(
                        "{key}:{value} (separate alternatives with commas: {key}:{})",
                        value.replace('|', ",")
                    ));
                }
            }
        }
        Ok(Some(match key {
            "host" => Leaf::Host(
                list()
                    .iter()
                    .map(|v| host_value(v))
                    .collect::<Result<_, _>>()?,
            ),
            "method" => Leaf::Method(list()),
            "status" => {
                let Some(v) = list().iter().map(|s| StatusRange::parse(s)).collect() else {
                    return Ok(None);
                };
                Leaf::Status(v)
            }
            "ext" => Leaf::Ext(
                list()
                    .iter()
                    .map(|e| e.trim_start_matches(['*', '.']).to_owned())
                    .collect(),
            ),
            "mime" => Leaf::Mime(parts()),
            "class" => {
                let Some(v) = list().iter().map(|s| Mime::from_name(s)).collect() else {
                    return Ok(None);
                };
                Leaf::Class(v)
            }
            "tag" => Leaf::Tag(parts()),
            "origin" | "tool" => Leaf::Origin(list()),
            "path" => Leaf::Path(parts()),
            // The names the same filters have as tool parameters.
            "url" | "contains" => Leaf::Url(parts()),
            "query" => Leaf::QueryString(
                parts()
                    .iter()
                    .map(|v| v.strip_prefix('?').unwrap_or(v).to_owned())
                    .collect(),
            ),
            "len" => return Ok(Len::parse(value).map(Leaf::Len)),
            "id" => Leaf::Id(list()),
            "parent" => Leaf::Parent(list()),
            "hl" => {
                self.annotations = true;
                let mut colors = Vec::new();
                for c in list() {
                    match c.to_ascii_lowercase().as_str() {
                        "gray" | "grey" => colors.extend(["gray".to_owned(), "grey".to_owned()]),
                        c if matches!(c, "any" | "none") || COLORS.contains(&c) => {
                            colors.push(c.to_owned());
                        }
                        _ => return Ok(None),
                    }
                }
                Leaf::Hl(colors)
            }
            "note" => {
                self.annotations = true;
                Leaf::Note(match value {
                    "any" if !quoted => Presence::Any,
                    "none" if !quoted => Presence::None,
                    _ => Presence::Contains(value.to_owned()),
                })
            }
            "params" => return Ok(yes_no(value).map(Leaf::Params)),
            "edited" => return Ok(sides(value).map(|(s, want)| Leaf::Edited(s, want))),
            "dropped" => return Ok(sides(value).map(|(s, want)| Leaf::Dropped(s, want))),
            "proto" | "protocol" => Leaf::Proto(parts()),
            "ip" => Leaf::Ip(parts()),
            "tls" => return Ok(yes_no(value).map(Leaf::Tls)),
            _ => return Ok(None),
        }))
    }

    /// A header or body term: a literal, `/re/` or `/re/` with flags.
    fn deep_term(
        &mut self,
        key: &str,
        fields: Fields,
        value: &str,
        quoted: bool,
    ) -> Result<Leaf, String> {
        let Some((re, flags)) = regex_term(value) else {
            if !quoted {
                joined_terms(key, value)?;
                if value.contains('|') {
                    self.doubts.push(format!(
                        "{key}:{value} (a regex takes slashes: {key}:/a|b/)"
                    ));
                } else if value.len() > 1 && value.starts_with('\'') {
                    self.doubts.push(format!(
                        "{key}:{value} (only double quotes quote: {key}:\"a b\")"
                    ));
                }
            }
            return self.deep(fields, &regex::escape(value));
        };
        if let Some(c) = flags.chars().find(|c| !matches!(c, 'i' | 's' | 'm')) {
            return Err(format!(
                "Unknown regex flag {c} in {key}:{value}. The flags are i (any case), s (. matches \
                 line breaks) and m (^ and $ match at every line); for a path, leave out its \
                 first /."
            ));
        }
        // In the pattern, not in the builder: whoever reads the regex's text sees them. Lines end
        // in CR LF in heads and often in bodies (`R`), and a head is a list of lines.
        let lines = flags.contains('m') || !fields.has(Fields::ALL_BUT_HEADS);
        let mut set = String::new();
        set.extend(flags.chars().filter(|c| *c != 'm'));
        if lines {
            set.push_str("mR");
        }
        if set.is_empty() {
            self.deep(fields, re)
        } else {
            self.deep(fields, &format!("(?{set}){re}"))
        }
    }

    fn deep(&mut self, fields: Fields, pattern: &str) -> Result<Leaf, String> {
        let regex = compile(pattern, self.opts.case)?;
        self.deep.push(Deep { fields, regex });
        Ok(Leaf::Deep(self.deep.len() - 1))
    }

    /// Notes a bare word that was probably meant for a key, or for bodies: one that is no part of
    /// a URL and no method.
    fn doubt_text(&mut self, text: &str, quoted: bool) {
        const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
        if let Some((key, value)) = text.split_once('=') {
            if !quoted && !value.is_empty() && is_key(key) {
                self.doubts
                    .push(format!("{text} (the key is written {key}:{value})"));
            }
        } else if !text.is_empty()
            && !text.contains('/')
            && !METHODS.iter().any(|m| m.eq_ignore_ascii_case(text))
        {
            self.words.push(text.to_owned());
        }
    }

    fn text(&mut self, text: String, quoted: bool) -> Result<Node, String> {
        self.annotations = true;
        if !self.opts.regex && !self.opts.deep {
            self.doubt_text(&text, quoted);
        }
        let TextOpts {
            regex,
            case,
            negative,
            deep,
        } = self.opts;
        let deep_leaf = if deep {
            let pattern = if regex {
                text.clone()
            } else {
                regex::escape(&text)
            };
            Some(self.deep(Fields::ALL, &pattern)?)
        } else {
            None
        };
        let meta = if regex {
            Text::Regex(compile(&text, case)?)
        } else {
            Text::Plain { needle: text, case }
        };
        let mut node = Node::Leaf(Leaf::Text(meta));
        if let Some(d) = deep_leaf {
            node = Node::Or(vec![node, Node::Leaf(d)]);
        }
        Ok(if negative {
            Node::Not(Box::new(node))
        } else {
            node
        })
    }
}

#[cfg(test)]
mod tests;
