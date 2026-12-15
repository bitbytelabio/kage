//! Authorization probes: a request recorded as its owner is replayed as other identities
//! (personas, accounts, nobody) and each answer is judged against the owner's.

use std::collections::HashSet;
use std::sync::LazyLock;

use kage_query::mime::{Mime, mime_class};
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Headers that carry an identity's credentials (lowercase).
pub const CRED_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "proxy-authorization",
    "x-authorization",
    "dpop",
    "token",
    "session",
    "session-id",
    "x-auth-key",
    "x-rapidapi-key",
    "x-csrftoken",
    "api-key",
    "apikey",
    "x-api-key",
    "x-apikey",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-session-id",
    "x-csrf-token",
    "x-xsrf-token",
    "csrf-token",
    "xsrf-token",
    "x-amz-security-token",
    "x-hasura-admin-secret",
    "ocp-apim-subscription-key",
    "x-functions-key",
    "private-token",
];

/// Suffixes that mark a credential header (lowercase).
pub const CRED_SUFFIXES: &[&str] = &[
    "-token",
    "-api-key",
    "-apikey",
    "-auth",
    "-jwt",
    "-session",
    "-session-id",
    "-sessionid",
    "-secret",
    "-subscription-key",
    "-access-key",
];

/// Prefixes never credential headers (`Sec-WebSocket-Key`, `Accept-*`, CORS headers).
const NOT_CRED_PREFIXES: &[&str] = &["sec-", "accept-", "access-control-"];

/// Below this similarity to the owner's answer, the identity got something else.
pub const ENFORCED_BELOW: f64 = 0.5;
/// At least this similarity with a 2xx: the identity got the owner's data.
pub const BYPASS_FROM: f64 = 0.85;

static LOGIN_LOCATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)login|signin|auth").expect("valid literal regex"));

/// Whether header `name` carries credentials (any case): in [`CRED_HEADERS`], in `extra`
/// (`authz.cred_headers`), or ending in a [`CRED_SUFFIXES`] suffix without a
/// `sec-`/`accept-`/`access-control-` prefix. `extra` wins over those exclusions.
#[must_use]
pub fn is_cred_header(name: &str, extra: &[String]) -> bool {
    let has_suffix = |s: &&str| {
        name.len() > s.len()
            && name.as_bytes()[name.len() - s.len()..].eq_ignore_ascii_case(s.as_bytes())
    };
    let has_prefix = |p: &&str| {
        name.len() >= p.len() && name.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
    };
    CRED_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(name))
        || extra.iter().any(|h| h.eq_ignore_ascii_case(name))
        || (CRED_SUFFIXES.iter().any(has_suffix) && !NOT_CRED_PREFIXES.iter().any(has_prefix))
}

/// Whether the request headers `h` carry credentials ([`is_cred_header`]).
#[must_use]
pub fn had_creds(h: &[(String, String)], extra: &[String]) -> bool {
    h.iter().any(|(k, _)| is_cred_header(k, extra))
}

/// Removes the credential headers ([`is_cred_header`]) from `h`, so the recorded identity's
/// credentials never leak into another identity's probe.
pub fn strip_creds(h: &mut Vec<(String, String)>, extra: &[String]) {
    h.retain(|(k, _)| !is_cred_header(k, extra));
}

/// Whether an answer redirects to a login page: a 3xx whose `Location` mentions login,
/// signin or auth.
#[must_use]
pub fn login_redirect(status: u16, location: Option<&str>) -> bool {
    (300..400).contains(&status) && location.is_some_and(|l| LOGIN_LOCATION.is_match(l))
}

/// What one probe's answer says about the check on the owner's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// 401 or 403.
    Denied,
    /// A redirect to a login page.
    LoginRedirect,
    /// The probe was not answered.
    Error,
    /// The owner's data is public: nobody gets it.
    Public,
    /// The unauthenticated probe got the owner's credentialed data.
    UnauthSame,
    /// This identity got the owner's data.
    Same,
    /// An answer unlike the owner's.
    Differs,
    Inconclusive,
}

impl Verdict {
    /// The kebab-case name (as serialized).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::LoginRedirect => "login-redirect",
            Self::Error => "error",
            Self::Public => "public",
            Self::UnauthSame => "unauth-same",
            Self::Same => "same",
            Self::Differs => "differs",
            Self::Inconclusive => "inconclusive",
        }
    }

    /// Whether this verdict is a likely bypass: another identity (or nobody) got the data of
    /// an owner whose request carried credentials.
    #[must_use]
    pub fn is_finding(self, had_creds: bool) -> bool {
        had_creds && matches!(self, Self::Same | Self::UnauthSame)
    }
}

/// One probe's answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Probe<'a> {
    /// HTTP status; 0 when the probe was not answered.
    pub status: u16,
    /// The `Location` header of the answer.
    pub location: Option<&'a str>,
    /// Body similarity to the owner's answer, 0 to 1.
    pub similarity: f64,
    /// Sent without any identity.
    pub unauthenticated: bool,
}

/// Judges probe `p` of an owner request that `had_creds`. `none_same` carries across the
/// probes of one owner request: the unauthenticated probe getting the owner's data sets it,
/// and then any identity getting it is [`Verdict::Public`]. Probe nobody first.
pub fn verdict(p: &Probe<'_>, had_creds: bool, none_same: &mut bool) -> Verdict {
    match p.status {
        401 | 403 => return Verdict::Denied,
        0 => return Verdict::Error,
        _ => {}
    }
    if login_redirect(p.status, p.location) {
        return Verdict::LoginRedirect;
    }
    if p.similarity < ENFORCED_BELOW {
        return Verdict::Differs;
    }
    if !(200..300).contains(&p.status) || p.similarity < BYPASS_FROM {
        return Verdict::Inconclusive;
    }
    if p.unauthenticated {
        *none_same = true;
        if had_creds {
            Verdict::UnauthSame
        } else {
            Verdict::Public
        }
    } else if *none_same {
        Verdict::Public
    } else {
        Verdict::Same
    }
}

/// Methods a live authorization job replays by default.
pub const LIVE_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];

/// The `origin` of an exchange the browser sent through the proxy.
const PROXY_ORIGIN: &str = "proxy";

/// The parts of a recorded exchange [`live_wanted`] judges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveExchange<'a> {
    /// What sent it: `proxy` for traffic through the proxy, else a tool (`authz`, …).
    pub origin: &'a str,
    pub status: i32,
    pub host: &'a str,
    pub method: &'a str,
    pub url: &'a str,
    pub url_template: &'a str,
    pub content_type: &'a str,
}

/// Which new exchanges a live authorization job replays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveFilter {
    /// Exact hosts, lowercase; empty: any.
    pub hosts: Vec<String>,
    /// Uppercase methods.
    pub methods: Vec<String>,
    pub include_static: bool,
}

/// The dedupe key (`METHOD host url_template`, host lowercase) of an exchange a live
/// authorization job replays: a proxied 2xx answer, in scope, of a wanted host and method, not
/// static (unless asked), not seen yet.
#[must_use]
pub fn live_wanted(
    ev: &LiveExchange<'_>,
    f: &LiveFilter,
    in_scope: bool,
    seen: &HashSet<String>,
) -> Option<String> {
    if ev.origin != PROXY_ORIGIN || !(200..300).contains(&ev.status) || !in_scope {
        return None;
    }
    if !f.hosts.is_empty() && !f.hosts.iter().any(|h| h.eq_ignore_ascii_case(ev.host)) {
        return None;
    }
    if !f.methods.iter().any(|m| m.eq_ignore_ascii_case(ev.method)) {
        return None;
    }
    if !f.include_static
        && matches!(
            mime_class(ev.content_type, ev.url),
            Mime::Css | Mime::Images | Mime::Fonts | Mime::Script
        )
    {
        return None;
    }
    let key = format!(
        "{} {} {}",
        ev.method.to_ascii_uppercase(),
        ev.host.to_ascii_lowercase(),
        ev.url_template
    );
    (!seen.contains(&key)).then_some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(status: u16, location: Option<&str>, similarity: f64) -> Probe<'_> {
        Probe {
            status,
            location,
            similarity,
            unauthenticated: false,
        }
    }

    fn judge(p: Probe<'_>) -> Verdict {
        verdict(&p, true, &mut false)
    }

    #[test]
    fn verdicts() {
        assert_eq!(judge(probe(403, None, 0.99)), Verdict::Denied);
        assert_eq!(judge(probe(401, None, 1.0)), Verdict::Denied);
        assert_eq!(judge(probe(0, None, 0.0)), Verdict::Error);
        assert_eq!(
            judge(probe(302, Some("/account/login?next=/x"), 0.9)),
            Verdict::LoginRedirect
        );
        assert_eq!(
            judge(probe(302, Some("/elsewhere"), 0.9)),
            Verdict::Inconclusive
        );
        assert_eq!(judge(probe(200, None, 0.3)), Verdict::Differs);
        assert_eq!(judge(probe(200, None, 0.9)), Verdict::Same);
        assert_eq!(judge(probe(200, None, 0.85)), Verdict::Same);
        assert_eq!(judge(probe(200, None, 0.7)), Verdict::Inconclusive);
        assert_eq!(judge(probe(500, None, 0.95)), Verdict::Inconclusive);
    }

    #[test]
    fn a_public_endpoint_is_not_a_bypass() {
        let none = Probe {
            unauthenticated: true,
            ..probe(200, None, 0.95)
        };
        // The owner sent no credentials: nobody getting the data is public.
        let mut none_same = false;
        assert_eq!(verdict(&none, false, &mut none_same), Verdict::Public);
        assert!(none_same);
        // The owner sent credentials and nobody gets the data anyway.
        let mut none_same = false;
        let v = verdict(&none, true, &mut none_same);
        assert_eq!(v, Verdict::UnauthSame);
        assert!(v.is_finding(true));
        // Once nobody gets it, another identity getting it is public, not a bypass.
        let v = verdict(&probe(200, None, 0.95), true, &mut none_same);
        assert_eq!(v, Verdict::Public);
        assert!(!v.is_finding(true));
        // Without the unauthenticated baseline matching, it is a bypass.
        let v = verdict(&probe(200, None, 0.95), true, &mut false);
        assert!(v.is_finding(true));
        assert!(!v.is_finding(false), "an owner without credentials");
        // An unauthenticated probe that is refused leaves the baseline unset.
        let mut none_same = false;
        let refused = Probe {
            unauthenticated: true,
            ..probe(401, None, 0.0)
        };
        assert_eq!(verdict(&refused, true, &mut none_same), Verdict::Denied);
        assert!(!none_same);
    }

    #[test]
    fn labels_are_the_serialized_names() {
        for v in [
            Verdict::Denied,
            Verdict::LoginRedirect,
            Verdict::Error,
            Verdict::Public,
            Verdict::UnauthSame,
            Verdict::Same,
            Verdict::Differs,
            Verdict::Inconclusive,
        ] {
            assert_eq!(serde_json::to_value(v).unwrap(), v.label());
            assert_eq!(
                serde_json::from_value::<Verdict>(v.label().into()).unwrap(),
                v
            );
        }
    }

    #[test]
    fn credential_headers_are_found_and_stripped_in_any_case() {
        let mut h = vec![
            ("Cookie".to_owned(), "s=1".to_owned()),
            ("X-CSRF-Token".to_owned(), "t".to_owned()),
            ("Accept".to_owned(), "*/*".to_owned()),
        ];
        assert!(is_cred_header("AUTHORIZATION", &[]));
        assert!(!is_cred_header("accept", &[]));
        assert!(had_creds(&h, &[]));
        strip_creds(&mut h, &[]);
        assert_eq!(h, [("Accept".to_owned(), "*/*".to_owned())]);
        assert!(!had_creds(&h, &[]));
    }

    #[test]
    fn credential_headers_by_name_suffix_and_config() {
        for name in [
            "X-Access-Token",
            "api-key",
            "DPoP",
            "X-Corp-JWT",
            "x-amz-security-token",
            "X-Supabase-Auth",
            "X-Authorization",
            "X-Auth-Key",
            "X-RapidAPI-Key",
            "X-CSRFToken",
            "Token",
        ] {
            assert!(is_cred_header(name, &[]), "{name}");
        }
        for name in [
            "sec-websocket-key",
            "accept-encoding",
            "x-request-id",
            "x-idempotency-key",
            "x-custom",
        ] {
            assert!(!is_cred_header(name, &[]), "{name}");
        }
        assert!(is_cred_header("x-custom", &["X-Custom".into()]));

        let pair = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        let mut h = vec![
            pair("cookie", "s=1"),
            pair("x-access-token", "t"),
            pair("x-trace", "1"),
        ];
        strip_creds(&mut h, &[]);
        assert_eq!(h, [pair("x-trace", "1")]);
        assert!(had_creds(&[pair("api-key", "k")], &[]));
    }

    #[test]
    fn login_redirects_need_a_3xx_and_a_login_location() {
        assert!(login_redirect(302, Some("https://sso.example/SignIn")));
        assert!(login_redirect(303, Some("/oauth/authorize")));
        assert!(!login_redirect(302, None));
        assert!(!login_redirect(200, Some("/login")));
        assert!(!login_redirect(301, Some("/home")));
    }

    #[test]
    fn live_authz_replays_new_proxied_endpoints_once() {
        let ev = |origin, method, status, content_type, url| LiveExchange {
            origin,
            method,
            status,
            content_type,
            url,
            url_template: "/api/items/{id}",
            host: "a.test",
        };
        let f = LiveFilter {
            methods: LIVE_METHODS.iter().map(|m| (*m).to_owned()).collect(),
            ..LiveFilter::default()
        };
        let none = HashSet::new();
        let api = ev(
            "proxy",
            "get",
            200,
            "application/json",
            "https://a.test/api/items/1",
        );
        assert_eq!(
            live_wanted(&api, &f, true, &none).as_deref(),
            Some("GET a.test /api/items/{id}")
        );
        assert_eq!(live_wanted(&api, &f, false, &none), None, "out of scope");
        assert_eq!(
            live_wanted(
                &ev("authz", "GET", 200, "", "https://a.test/x"),
                &f,
                true,
                &none
            ),
            None,
            "own probes"
        );
        assert_eq!(
            live_wanted(
                &ev("proxy", "GET", 302, "", "https://a.test/x"),
                &f,
                true,
                &none
            ),
            None,
            "non-2xx"
        );
        assert_eq!(
            live_wanted(
                &ev("proxy", "GET", 200, "text/css", "https://a.test/s.css"),
                &f,
                true,
                &none
            ),
            None,
            "static"
        );
        let with_static = LiveFilter {
            include_static: true,
            ..LiveFilter {
                methods: f.methods.clone(),
                ..LiveFilter::default()
            }
        };
        assert!(
            live_wanted(
                &ev("proxy", "GET", 200, "image/png", "https://a.test/i.png"),
                &with_static,
                true,
                &none
            )
            .is_some()
        );
        assert_eq!(
            live_wanted(
                &ev("proxy", "OPTIONS", 200, "", "https://a.test/x"),
                &f,
                true,
                &none
            ),
            None,
            "method filter"
        );
        let seen: HashSet<String> = ["GET a.test /api/items/{id}".to_owned()].into();
        let other_id = ev(
            "proxy",
            "GET",
            200,
            "application/json",
            "https://a.test/api/items/2",
        );
        assert_eq!(
            live_wanted(&other_id, &f, true, &seen),
            None,
            "same host, method and template"
        );
        let other_host = LiveExchange {
            host: "b.test",
            url: "https://b.test/api/items/2",
            ..other_id
        };
        assert_eq!(
            live_wanted(&other_host, &f, true, &seen).as_deref(),
            Some("GET b.test /api/items/{id}"),
            "distinct host with same method and template is not suppressed"
        );
        let upper_host = LiveExchange {
            host: "A.TEST",
            ..other_id
        };
        assert_eq!(
            live_wanted(&upper_host, &f, true, &seen),
            None,
            "host matching is case-insensitive"
        );
        let hosts = LiveFilter {
            hosts: vec!["b.test".into()],
            methods: f.methods.clone(),
            ..LiveFilter::default()
        };
        assert_eq!(live_wanted(&api, &hosts, true, &none), None, "other host");
    }
}
