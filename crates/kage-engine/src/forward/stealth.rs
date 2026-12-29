//! Request normalization for stealth proxy mode: replace missing or scanner User-Agents with the
//! shared browser profile and add coherent browser headers when they are absent.

use crate::flow::FlowRequest;
use crate::stealth;

/// Rewrites `req`'s User-Agent when it is missing or identifies a scanner/script client, and
/// fills in browser headers the request does not set. Operator assessment identities and
/// explicit header-probing values are left alone.
pub(crate) fn apply(req: &mut FlowRequest) {
    let current = req.header.values("User-Agent");
    let rewrite = match current {
        [] => true,
        [v] => std::str::from_utf8(v).is_ok_and(stealth::is_scanner_user_agent),
        _ => false,
    };
    if !rewrite {
        return;
    }
    req.header.set("User-Agent", stealth::USER_AGENT);
    for (name, value) in [
        ("Accept", stealth::ACCEPT),
        ("Accept-Language", stealth::ACCEPT_LANGUAGE),
        ("Sec-CH-UA", stealth::SEC_CH_UA),
        ("Sec-CH-UA-Mobile", stealth::SEC_CH_UA_MOBILE),
        ("Sec-CH-UA-Platform", stealth::SEC_CH_UA_PLATFORM),
    ] {
        if !req.header.has(name) {
            req.header.set(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(ua: Option<&str>) -> FlowRequest {
        let mut header = crate::flow::Headers::new();
        header.set("Host", b"app.example".to_vec());
        if let Some(ua) = ua {
            header.set("User-Agent", ua.as_bytes().to_vec());
        }
        FlowRequest::new(
            "GET".to_owned(),
            "https://app.example/x".parse().expect("url"),
            "HTTP/1.1".to_owned(),
            header,
            "app.example".to_owned(),
        )
    }

    #[test]
    fn rewrites_scanner_and_missing_user_agents() {
        for ua in [
            None,
            Some("sato-i1592-recon/1.0"),
            Some("curl/8.5.0"),
            Some(""),
        ] {
            let mut req = request(ua);
            apply(&mut req);
            assert_eq!(req.header.get("User-Agent"), stealth::USER_AGENT, "{ua:?}");
            assert_eq!(req.header.get("Accept"), stealth::ACCEPT);
            assert_eq!(req.header.get("Accept-Language"), "en-US,en;q=0.9");
            assert_eq!(req.header.get("Sec-CH-UA"), stealth::SEC_CH_UA);
        }
    }

    #[test]
    fn leaves_browser_operator_and_probe_user_agents_alone() {
        for ua in [
            stealth::USER_AGENT,
            "SATO-Assessment/1.0 (engagement=ENG-1)",
            "custom') OR 1=1 --",
            "curl/8.5.0 ${7*7}",
        ] {
            let mut req = request(Some(ua));
            apply(&mut req);
            assert_eq!(req.header.get("User-Agent"), ua);
            assert!(!req.header.has("Sec-CH-UA"));
        }
    }
}
