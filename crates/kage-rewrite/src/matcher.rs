//! Compiling and evaluating a rule's matchers, shared by the rule engine and tampering hooks.

use std::net::SocketAddr;

use http::uri::PathAndQuery;
use kage_http::canonical_key;
use regex::bytes::Regex;

use crate::engine::hostname;
use crate::error::PatternError;
use crate::rule::{
    CompiledRule, MAX_PATTERN_SIZE, PHASE_REQUEST, PHASE_RESPONSE, PHASE_WS_MESSAGE, is_valid_token,
};
use crate::{
    Error, Header, HeaderMatcher, Matchers, Request, Response, Result, header_values, request_uri,
};

/// A header matcher with its name canonicalized and its pattern compiled.
#[derive(Debug)]
pub(crate) struct CompiledHeaderMatcher {
    /// Canonical.
    pub(crate) name: String,
    pub(crate) re: Option<Regex>,
}

/// A status matcher: `lo <= status < hi`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StatusRange {
    pub(crate) lo: i64,
    pub(crate) hi: i64,
}

impl CompiledRule {
    pub(crate) fn compile_matchers(&mut self, m: &Matchers) -> Result<()> {
        if self.phase == PHASE_REQUEST
            && (!m.status.is_empty() || !m.resp_headers.is_empty() || !m.resp_body_regex.is_empty())
        {
            return Err(Error::ResponseMatcherInRequestPhase);
        }
        for method in &m.methods {
            if !is_valid_token(method) {
                return Err(Error::InvalidMethodMatcher);
            }
            let up = method.to_ascii_uppercase();
            if !self.methods.contains(&up) {
                self.methods.push(up);
            }
        }
        if !m.host.is_empty() {
            (self.host, self.host_glob) = compile_host(&m.host)?;
        }
        self.url_re = compile_pattern("url_regex", &m.url_regex)?;
        self.headers = compile_header_matchers("headers", &m.headers)?;
        self.body_re = compile_pattern("body_regex", &m.body_regex)?;
        for s in &m.status {
            let Some(sr) = parse_status(s) else {
                return Err(Error::InvalidStatusMatcher(s.clone()));
            };
            self.status.push(sr);
        }
        self.resp_headers = compile_header_matchers("resp_headers", &m.resp_headers)?;
        self.resp_body_re = compile_pattern("resp_body_regex", &m.resp_body_regex)?;
        Ok(())
    }

    /// The matchers that need no body, cheapest first.
    pub(crate) fn match_head(&self, req: &Request, resp: &Response) -> bool {
        if !self.methods.is_empty()
            && !self
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&req.method))
        {
            return false;
        }
        if !self.host.is_empty() {
            let h = hostname(&req.url).as_bytes();
            let want = self.host.as_bytes();
            let matched = if self.host_glob {
                h.len() > want.len() && h[h.len() - want.len()..].eq_ignore_ascii_case(want)
            } else {
                h.eq_ignore_ascii_case(want)
            };
            if !matched {
                return false;
            }
        }
        if !self.status.is_empty()
            && !self
                .status
                .iter()
                .any(|s| resp.status >= s.lo && resp.status < s.hi)
        {
            return false;
        }
        if !match_headers(&self.headers, &req.header)
            || !match_headers(&self.resp_headers, &resp.header)
        {
            return false;
        }
        self.url_re
            .as_ref()
            .is_none_or(|re| re.is_match(request_uri(&req.url).as_bytes()))
    }

    /// The body regex matchers.
    pub(crate) fn match_body(&self, req: &Request, resp: &Response) -> bool {
        self.body_re
            .as_ref()
            .is_none_or(|re| re.is_match(&req.body))
            && self
                .resp_body_re
                .as_ref()
                .is_none_or(|re| re.is_match(&resp.body))
    }
}

fn match_headers(ms: &[CompiledHeaderMatcher], h: &Header) -> bool {
    ms.iter().all(|m| {
        let values = header_values(h, &m.name);
        !values.is_empty()
            && m.re
                .as_ref()
                .is_none_or(|re| values.iter().any(|v| re.is_match(v)))
    })
}

/// An exact host name or a suffix glob `*.example.com`, which does not match example.com
/// itself. No other wildcard, no port. Returns the lowered host (the suffix with its leading dot
/// for a glob) and whether it is a glob.
fn compile_host(h: &str) -> Result<(String, bool)> {
    let lowered = h.trim().to_lowercase();
    let (h, glob) = match lowered.strip_prefix('*') {
        Some(rest) if rest.starts_with('.') => (rest, true), // keep the leading dot
        _ => (lowered.as_str(), false),
    };
    let bare = h.strip_prefix('.').unwrap_or(h);
    if bare.is_empty() || h.bytes().any(|c| matches!(c, b'*' | b'/' | b' ' | b'\t')) {
        return Err(Error::InvalidHostMatcher);
    }
    if has_port(h) {
        return Err(Error::HostMatcherWithPort);
    }
    let normalized = h
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(h);
    Ok((normalized.to_owned(), glob))
}

/// Whether `h` names a port: `ip:port`, `[ipv6]:port` or `name:port` (one colon, no brackets).
/// A bare IPv6 address has colons but no port.
pub(crate) fn has_port(h: &str) -> bool {
    h.parse::<SocketAddr>().is_ok()
        || h.rsplit_once(':')
            .is_some_and(|(name, _)| !name.contains([':', '[', ']']))
}

pub(crate) fn compile_pattern(
    field: &'static str,
    expr: &str,
) -> Result<Option<Regex>, PatternError> {
    if expr.is_empty() {
        return Ok(None);
    }
    if expr.len() > MAX_PATTERN_SIZE {
        return Err(PatternError::TooLong {
            field,
            max: MAX_PATTERN_SIZE,
        });
    }
    Regex::new(expr)
        .map(Some)
        .map_err(|source| PatternError::InvalidRegex { field, source })
}

fn compile_header_matchers(
    field: &'static str,
    input: &[HeaderMatcher],
) -> Result<Vec<CompiledHeaderMatcher>> {
    let mut out = Vec::with_capacity(input.len());
    for h in input {
        if !is_valid_token(&h.name) {
            return Err(Error::InvalidHeaderMatcher { field });
        }
        let re = compile_pattern(field, &h.value_regex)?;
        out.push(CompiledHeaderMatcher {
            name: canonical_key(&h.name),
            re,
        });
    }
    Ok(out)
}

/// A code (`"404"`) or a class (`"4xx"`), the syntax of the traffic list's status filter.
pub(crate) fn parse_status(s: &str) -> Option<StatusRange> {
    let s = s.trim().to_ascii_lowercase();
    let b = s.as_bytes();
    if b.len() != 3 || !(b'1'..=b'5').contains(&b[0]) {
        return None;
    }
    if &b[1..] == b"xx" {
        let lo = i64::from(b[0] - b'0') * 100;
        return Some(StatusRange { lo, hi: lo + 100 });
    }
    let n = s.parse::<i64>().ok()?;
    Some(StatusRange { lo: n, hi: n + 1 })
}

/// A path and query starting with `/`, kept byte for byte (`http` request-target syntax; a
/// `#fragment` is dropped). Only those two parts of a URL are ever rewritten, so a rule cannot
/// change the scheme, the host or the port.
pub fn parse_path_query(s: &str) -> Option<PathAndQuery> {
    if !s.starts_with('/') {
        return None;
    }
    s.parse().ok()
}

/// Whether a response with `status` may carry a body: 1xx, 204 and 304 responses carry none.
pub fn body_allowed(status: i64) -> bool {
    !(100..=199).contains(&status) && status != 204 && status != 304
}

/// The compiled matchers of a rewrite rule, so tampering hooks reuse the exact same matcher
/// validation and evaluation.
#[derive(Debug)]
pub struct CompiledMatchers {
    r: CompiledRule,
}

/// Validates and compiles `m` for `phase` ([`PHASE_REQUEST`], [`PHASE_RESPONSE`] or
/// [`PHASE_WS_MESSAGE`], which matches like [`PHASE_REQUEST`]).
pub fn compile_matchers(phase: &str, m: &Matchers) -> Result<CompiledMatchers> {
    let phase = match phase {
        PHASE_REQUEST | PHASE_WS_MESSAGE => PHASE_REQUEST,
        PHASE_RESPONSE => PHASE_RESPONSE,
        _ => return Err(Error::InvalidPhase),
    };
    let mut r = CompiledRule {
        phase: phase.to_owned(),
        ..CompiledRule::default()
    };
    r.compile_matchers(m)?;
    Ok(CompiledMatchers { r })
}

impl CompiledMatchers {
    /// The matchers that need no body: method, host, URL, headers and status.
    pub fn match_head(&self, req: &Request, resp: &Response) -> bool {
        self.r.match_head(req, resp)
    }

    /// The body regex matchers.
    pub fn match_body(&self, req: &Request, resp: &Response) -> bool {
        self.r.match_body(req, resp)
    }
}
