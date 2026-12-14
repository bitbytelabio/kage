//! Request text and redirect policy shared by Repeater (`http.send`) and Intruder jobs.

use std::sync::Arc;

use kage_script::{Args, CallError};

use super::http::Draft;
use crate::daemon::Cx;

/// The raw HTTP/1.1 request and `scheme://host:port` endpoint of a draft.
pub(crate) fn raw_request(d: &Draft) -> Result<(String, String), CallError> {
    if let Some(raw) = &d.raw {
        let u =
            url::Url::parse(&d.url).map_err(|e| CallError::usage(format!("endpoint url: {e}")))?;
        return Ok((raw.clone(), endpoint_of(&u)));
    }
    let u = url::Url::parse(&d.url).map_err(|e| CallError::usage(format!("url: {e}")))?;
    let mut target = u.path().to_owned();
    if let Some(q) = u.query() {
        target.push('?');
        target.push_str(q);
    }
    let host = match u.port() {
        Some(p) => format!("{}:{p}", u.host_str().unwrap_or_default()),
        None => u.host_str().unwrap_or_default().to_owned(),
    };
    let body = std::str::from_utf8(&d.body).map_err(|_| {
        CallError::usage(
            "request body is not UTF-8 text: this job templates a text request (pass body or raw)",
        )
    })?;
    // One Host (the draft's own, which may hold a payload marker, else the URL's) and the
    // length of the body actually sent: duplicates or a stale length desync the server.
    let host_line = d
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map_or(host.as_str(), |(_, v)| v.as_str());
    let mut s = format!("{} {target} HTTP/1.1\r\nHost: {host_line}\r\n", d.method);
    for (k, v) in &d.headers {
        if ["host", "content-length", "connection", "transfer-encoding"]
            .iter()
            .any(|h| k.eq_ignore_ascii_case(h))
        {
            continue;
        }
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty()
        || d.method.eq_ignore_ascii_case("POST")
        || d.method.eq_ignore_ascii_case("PUT")
        || d.method.eq_ignore_ascii_case("PATCH")
    {
        s.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    s.push_str("\r\n");
    s.push_str(body);
    Ok((s, endpoint_of(&u)))
}

pub(crate) fn endpoint_of(u: &url::Url) -> String {
    format!(
        "{}://{}:{}",
        u.scheme(),
        u.host_str().unwrap_or_default(),
        u.port_or_known_default().unwrap_or(443)
    )
}

/// `follow_redirects` (never, on_site, in_scope, always) and `max_redirects`.
pub(crate) fn redirects_of(
    cx: &Cx,
    a: &Args<'_>,
    endpoint: &str,
) -> Result<Option<kage_intruder::Redirects>, CallError> {
    let mode = a.str_or("follow_redirects", "never");
    let max = u32::try_from(a.i64_or("max_redirects", 10)?.clamp(1, 10)).unwrap_or(10);
    let allow: Arc<dyn Fn(&str) -> bool + Send + Sync> = match mode.as_str() {
        "never" => return Ok(None),
        "on_site" => {
            let endpoint = endpoint.to_owned();
            Arc::new(move |u: &str| url::Url::parse(u).is_ok_and(|u| endpoint_of(&u) == endpoint))
        }
        "in_scope" => {
            let rules = cx.d.scope.rules();
            Arc::new(move |u: &str| rules.has_includes() && rules.url_in(u))
        }
        "always" => Arc::new(|_: &str| true),
        other => {
            return Err(CallError::usage(format!(
                "follow_redirects must be never, on_site, in_scope or always, got {other:?}"
            )));
        }
    };
    Ok(Some(kage_intruder::Redirects { max, allow }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_request_one_host_canonical_length() {
        let d = Draft {
            method: "POST".into(),
            url: "https://10.0.0.1/p".into(),
            headers: vec![
                ("Host".into(), "FUZZ".into()),
                ("content-length".into(), "3".into()),
            ],
            body: b"abcdef".to_vec(),
            ..Draft::default()
        };
        let (raw, endpoint) = raw_request(&d).expect("text body");
        assert_eq!(
            raw,
            "POST /p HTTP/1.1\r\nHost: FUZZ\r\nContent-Length: 6\r\n\r\nabcdef"
        );
        assert_eq!(endpoint, "https://10.0.0.1:443");
    }

    #[test]
    fn raw_request_refuses_binary_body() {
        let d = Draft {
            method: "POST".into(),
            url: "https://a.test/".into(),
            body: vec![0xff],
            ..Draft::default()
        };
        assert_eq!(raw_request(&d).expect_err("binary").code, "usage");
    }

    #[test]
    fn raw_request_emits_zero_length_on_empty_post_put_patch() {
        for method in ["POST", "put", "Patch"] {
            let d = Draft {
                method: method.into(),
                url: "https://a.test/submit".into(),
                ..Draft::default()
            };
            let (raw, _) = raw_request(&d).expect("empty body");
            assert!(
                raw.contains("Content-Length: 0\r\n"),
                "{method} must emit Content-Length: 0: {raw}"
            );
        }
        for method in ["GET", "HEAD", "DELETE"] {
            let d = Draft {
                method: method.into(),
                url: "https://a.test/submit".into(),
                ..Draft::default()
            };
            let (raw, _) = raw_request(&d).expect("empty body");
            assert!(
                !raw.contains("Content-Length:"),
                "{method} with empty body should omit Content-Length: {raw}"
            );
        }
    }
}
