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
    pub ids: Vec<String>,
    /// A color, or `any`.
    pub hl: Option<String>,
    /// The query needs a non-empty note.
    pub note_any: bool,
}

/// A compiled query.
#[derive(Clone, Debug, Default)]
pub struct Query {
    root: Option<Node>,
    deep: Vec<Deep>,
    annotations: bool,
    misread: Vec<String>,
}

impl Query {
    /// Parses `input`; errors are sentences a filter bar can show.
    pub fn parse(input: &str, opts: TextOpts) -> Result<Query, String> {
        let mut pairs = QueryParser::parse(Rule::query, input)
            .map_err(|e| format!("Cannot read the filter: {}.", e.variant.message()))?;
        let mut b = Builder {
            opts,
            deep: Vec::new(),
            annotations: false,
            misread: Vec::new(),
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
            misread: b.misread,
        })
    }

    /// Names the words that were searched as text although they look like a term, because their
    /// key does not take their value (`tls:1.3`): such a query usually finds nothing.
    #[must_use]
    pub fn note(&self) -> Option<String> {
        (!self.misread.is_empty())
            .then(|| format!("Searched as text: {}.", self.misread.join("; ")))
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
                Leaf::Hl(v) if v.len() == 1 && v[0] != "none" && h.hl.is_none() => {
                    h.hl = Some(v[0].clone());
                }
                Leaf::Note(Presence::Any) => h.note_any = true,
                _ => {}
            }
        }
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

/// A `status:` value: `2xx`, `400-499` or `404`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatusRange {
    lo: i32,
    hi: i32,
}

impl StatusRange {
    fn parse(v: &str) -> Option<Self> {
        let v = v.trim();
        if let Some(d) = v
            .strip_suffix("xx")
            .or_else(|| v.strip_suffix("XX"))
            .filter(|d| d.len() == 1)
            .and_then(|d| d.parse::<i32>().ok())
        {
            return Some(Self {
                lo: d * 100,
                hi: d * 100 + 99,
            });
        }
        if let Some((a, b)) = v.split_once('-') {
            return Some(Self {
                lo: a.trim().parse().ok()?,
                hi: b.trim().parse().ok()?,
            });
        }
        let n = v.parse().ok()?;
        Some(Self { lo: n, hi: n })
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
            return Some(Len::Range(num(a)?, num(b)?));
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
            Leaf::Host(v) => any(v, host_of(x.url())),
            Leaf::Method(v) => eq(v, x.method()),
            Leaf::Status(v) => v.iter().any(|r| (r.lo..=r.hi).contains(&x.status())),
            Leaf::Ext(v) => eq(v, extension(path_query(x.url()).0)),
            Leaf::Mime(v) => any(v, x.content_type()),
            Leaf::Class(v) => v.contains(&mime_class(x.content_type(), x.url())),
            Leaf::Tag(v) => any(v, x.tag()),
            Leaf::Origin(v) => eq(v, x.origin()),
            Leaf::Path(v) => any(v, path_query(x.url()).0),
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

/// The values that `key:` takes.
fn takes(key: &str) -> &'static str {
    match key {
        "status" => "404, 4xx or 400-403",
        "class" => "html, script, json, xml, css, image, font, text, binary or unknown",
        "len" => "1000, >1000, <=1000 or 10-20",
        "edited" | "dropped" => "yes, no, req or resp",
        "params" | "tls" => "yes or no",
        _ => "a value",
    }
}

struct Builder {
    opts: TextOpts,
    deep: Vec<Deep>,
    annotations: bool,
    misread: Vec<String>,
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
        for c in p.into_inner() {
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
        // (quoted, text) runs of the word.
        let pieces: Vec<(bool, &str)> = p
            .into_inner()
            .map(|c| match c.as_rule() {
                Rule::quoted => (true, c.into_inner().next().map_or("", |i| i.as_str())),
                _ => (false, c.as_str()),
            })
            .collect();
        if let Some(&(false, first)) = pieces.first()
            && let Some((key, rest)) = first.split_once(':')
            && !key.is_empty()
        {
            let mut value = rest.to_owned();
            let mut quoted = false;
            for &(q, s) in &pieces[1..] {
                value.push_str(s);
                quoted |= q;
            }
            if !value.is_empty()
                && let Some(node) = self.keyed(&key.to_ascii_lowercase(), &value, quoted)?
            {
                return Ok(node);
            }
        }
        let text: String = pieces.iter().map(|(_, s)| *s).collect();
        self.text(text)
    }

    /// A `key:value` term; `None` when the key is unknown or the value does not parse, so the
    /// word is free text.
    fn keyed(&mut self, key: &str, value: &str, quoted: bool) -> Result<Option<Node>, String> {
        let list = || -> Vec<String> {
            if quoted {
                vec![value.to_owned()]
            } else {
                value
                    .split(',')
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .collect()
            }
        };
        let nonempty = |v: Vec<String>| (!v.is_empty()).then_some(v);
        let leaf = match key {
            "host" => nonempty(list()).map(Leaf::Host),
            "method" => nonempty(list()).map(Leaf::Method),
            "status" => nonempty(list())
                .and_then(|v| v.iter().map(|s| StatusRange::parse(s)).collect())
                .map(Leaf::Status),
            "ext" => nonempty(list()).map(|v| {
                Leaf::Ext(
                    v.iter()
                        .map(|e| e.trim_start_matches('.').to_owned())
                        .collect(),
                )
            }),
            "mime" => nonempty(list()).map(Leaf::Mime),
            "class" => nonempty(list())
                .and_then(|v| v.iter().map(|s| Mime::from_name(s)).collect())
                .map(Leaf::Class),
            "tag" => nonempty(list()).map(Leaf::Tag),
            "origin" | "tool" => nonempty(list()).map(Leaf::Origin),
            "path" => nonempty(list()).map(Leaf::Path),
            // The names the same filters have as tool parameters.
            "url" | "contains" => nonempty(list()).map(Leaf::Url),
            "query" => nonempty(list()).map(Leaf::QueryString),
            "len" => Len::parse(value).map(Leaf::Len),
            "id" => nonempty(list()).map(Leaf::Id),
            "parent" => nonempty(list()).map(Leaf::Parent),
            "hl" => nonempty(list()).map(|v| {
                self.annotations = true;
                Leaf::Hl(v.iter().map(|c| c.to_ascii_lowercase()).collect())
            }),
            "note" => {
                self.annotations = true;
                Some(Leaf::Note(match value {
                    "any" if !quoted => Presence::Any,
                    "none" if !quoted => Presence::None,
                    _ => Presence::Contains(value.to_owned()),
                }))
            }
            "params" => yes_no(value).map(Leaf::Params),
            "edited" => sides(value).map(|(s, want)| Leaf::Edited(s, want)),
            "dropped" => sides(value).map(|(s, want)| Leaf::Dropped(s, want)),
            "proto" | "protocol" => nonempty(list()).map(Leaf::Proto),
            "ip" => nonempty(list()).map(Leaf::Ip),
            "tls" => yes_no(value).map(Leaf::Tls),
            _ => match Fields::from_key(key) {
                Some(fields) => {
                    let pattern = match value.strip_prefix('/').and_then(|v| v.strip_suffix('/')) {
                        Some(re) if value.len() >= 2 => re.to_owned(),
                        _ => regex::escape(value),
                    };
                    Some(self.deep(fields, &pattern)?)
                }
                None => return Ok(None),
            },
        };
        if leaf.is_none() {
            self.misread
                .push(format!("{key}:{value} ({key} takes {})", takes(key)));
        }
        Ok(leaf.map(Node::Leaf))
    }

    fn deep(&mut self, fields: Fields, pattern: &str) -> Result<Leaf, String> {
        let regex = compile(pattern, self.opts.case)?;
        self.deep.push(Deep { fields, regex });
        Ok(Leaf::Deep(self.deep.len() - 1))
    }

    fn text(&mut self, text: String) -> Result<Node, String> {
        self.annotations = true;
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
