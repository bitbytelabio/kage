//! Request normalization for stealth proxy mode: replace missing or scanner User-Agents with the
//! shared browser profile and add coherent browser headers when they are absent.

use crate::flow::FlowRequest;
use crate::stealth;

/// Rewrites `req`'s User-Agent when it is missing or identifies a scanner/script client, and
/// fills in browser headers the request does not set. Operator assessment identities,
/// `SATO_TARGET_USER_AGENT` overrides and explicit header-probing values are left alone.
///
/// Missing `Accept` defaults to the navigation value on `GET`/`HEAD` and `*/*` on other methods.
/// `Sec-CH-UA*` client hints are added only on `https` URLs.
pub(crate) fn apply(req: &mut FlowRequest) {
    let override_ua = std::env::var("SATO_TARGET_USER_AGENT").ok();
    apply_with_override(req, override_ua.as_deref());
}

fn apply_with_override(req: &mut FlowRequest, override_ua: Option<&str>) {
    let current = req.header.values("User-Agent");
    let rewrite = match current {
        [] => true,
        [v] => std::str::from_utf8(v).is_ok_and(|ua| {
            if override_ua
                .map(str::trim)
                .is_some_and(|ov| !ov.is_empty() && ov == ua.trim())
            {
                return false;
            }
            stealth::is_scanner_user_agent(ua)
        }),
        _ => false,
    };
    if !rewrite {
        return;
    }
    req.header.set("User-Agent", stealth::USER_AGENT);
    let accept =
        if req.method.eq_ignore_ascii_case("GET") || req.method.eq_ignore_ascii_case("HEAD") {
            stealth::ACCEPT
        } else {
            "*/*"
        };
    if !req.header.has("Accept") {
        req.header.set("Accept", accept);
    }
    if !req.header.has("Accept-Language") {
        req.header.set("Accept-Language", stealth::ACCEPT_LANGUAGE);
    }
    if req
        .url
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        for (name, value) in [
            ("Sec-CH-UA", stealth::SEC_CH_UA),
            ("Sec-CH-UA-Mobile", stealth::SEC_CH_UA_MOBILE),
            ("Sec-CH-UA-Platform", stealth::SEC_CH_UA_PLATFORM),
        ] {
            if !req.header.has(name) {
                req.header.set(name, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, url: &str, ua: Option<&str>) -> FlowRequest {
        let mut header = crate::flow::Headers::new();
        header.set("Host", b"app.example".to_vec());
        if let Some(ua) = ua {
            header.set("User-Agent", ua.as_bytes().to_vec());
        }
        FlowRequest::new(
            method.to_owned(),
            url.parse().expect("url"),
            "HTTP/1.1".to_owned(),
            header,
            "app.example".to_owned(),
        )
    }

    #[test]
    fn rewrites_scanner_and_missing_user_agents() {
        for ua in [
            None,
            Some("sato-i1-test/1.0"),
            Some("curl/8.5.0"),
            Some(""),
            Some("python-httpx/0.27"),
            Some("Python/3.12 aiohttp/3.10.5"),
            Some("sqlmap/1.8"),
        ] {
            let mut req = request("GET", "https://app.example/x", ua);
            apply_with_override(&mut req, None);
            assert_eq!(req.header.get("User-Agent"), stealth::USER_AGENT, "{ua:?}");
            assert_eq!(req.header.get("Accept"), stealth::ACCEPT);
            assert_eq!(req.header.get("Accept-Language"), stealth::ACCEPT_LANGUAGE);
            assert_eq!(req.header.get("Sec-CH-UA"), stealth::SEC_CH_UA);
            assert_eq!(
                req.header.get("Sec-CH-UA-Mobile"),
                stealth::SEC_CH_UA_MOBILE
            );
            assert_eq!(
                req.header.get("Sec-CH-UA-Platform"),
                stealth::SEC_CH_UA_PLATFORM
            );
        }
    }

    #[test]
    fn leaves_browser_operator_and_probe_user_agents_alone() {
        for ua in [
            stealth::USER_AGENT,
            "SATO-Assessment/1.0 (engagement=ENG-1)",
            "sato-company/1.0",
            "custom') OR 1=1 --",
            "curl/8.5.0 ${7*7}",
            "curl/8.5.0 {{7*7}}",
        ] {
            let mut req = request("GET", "https://app.example/x", Some(ua));
            apply_with_override(&mut req, None);
            assert_eq!(req.header.get("User-Agent"), ua);
            assert!(!req.header.has("Sec-CH-UA"));
        }

        let mut overridden = request("GET", "https://app.example/x", Some("curl/8.5.0"));
        apply_with_override(&mut overridden, Some("curl/8.5.0"));
        assert_eq!(overridden.header.get("User-Agent"), "curl/8.5.0");
        assert!(!overridden.header.has("Sec-CH-UA"));

        let mut blank_override = request("GET", "https://app.example/x", Some(""));
        apply_with_override(&mut blank_override, Some("   "));
        assert_eq!(blank_override.header.get("User-Agent"), stealth::USER_AGENT);

        let mut mismatched_override = request("GET", "https://app.example/x", Some("curl/8.5.0"));
        apply_with_override(&mut mismatched_override, Some("other/1.0"));
        assert_eq!(
            mismatched_override.header.get("User-Agent"),
            stealth::USER_AGENT
        );
    }

    #[test]
    fn uses_coherent_headers_for_method_and_scheme() {
        let mut post = request("POST", "https://app.example/x", Some("curl/8.5.0"));
        apply_with_override(&mut post, None);
        assert_eq!(post.header.get("Accept"), "*/*");
        assert_eq!(post.header.get("Accept-Language"), stealth::ACCEPT_LANGUAGE);
        assert_eq!(post.header.get("Sec-CH-UA"), stealth::SEC_CH_UA);

        let mut head = request("HEAD", "https://app.example/x", Some("curl/8.5.0"));
        apply_with_override(&mut head, None);
        assert_eq!(head.header.get("Accept"), stealth::ACCEPT);
        assert_eq!(head.header.get("Sec-CH-UA"), stealth::SEC_CH_UA);

        let mut http_get = request("GET", "http://app.example/x", Some("curl/8.5.0"));
        apply_with_override(&mut http_get, None);
        assert_eq!(http_get.header.get("User-Agent"), stealth::USER_AGENT);
        assert_eq!(http_get.header.get("Accept"), stealth::ACCEPT);
        assert_eq!(
            http_get.header.get("Accept-Language"),
            stealth::ACCEPT_LANGUAGE
        );
        assert!(!http_get.header.has("Sec-CH-UA"));
        assert!(!http_get.header.has("Sec-CH-UA-Mobile"));
        assert!(!http_get.header.has("Sec-CH-UA-Platform"));

        let mut preset = request("POST", "https://app.example/x", Some("curl/8.5.0"));
        preset.header.set("Accept", "application/json");
        preset.header.set("Accept-Language", "vi");
        preset.header.set("Sec-CH-UA", "\"custom\"");
        apply_with_override(&mut preset, None);
        assert_eq!(preset.header.get("Accept"), "application/json");
        assert_eq!(preset.header.get("Accept-Language"), "vi");
        assert_eq!(preset.header.get("Sec-CH-UA"), "\"custom\"");
        assert_eq!(
            preset.header.get("Sec-CH-UA-Mobile"),
            stealth::SEC_CH_UA_MOBILE
        );
        assert_eq!(
            preset.header.get("Sec-CH-UA-Platform"),
            stealth::SEC_CH_UA_PLATFORM
        );
    }
}
