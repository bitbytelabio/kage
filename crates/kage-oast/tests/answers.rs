//! Dynamic HTTP answers: URL encoding, refused paths, and the mock's `-dynamic-resp`.

use kage_oast::mock::{MockConfig, MockServer};
use kage_oast::{Answer, Error, Probe};

fn probe() -> Probe {
    Probe {
        nonce: "ybndrfg8ejkmc".into(),
        domain: "a23456789abcdefghijkybndrfg8ejkmc.oast-a.test".into(),
    }
}

#[test]
fn answer_url_percent_encodes_every_value() {
    let answer = Answer {
        status: Some(302),
        headers: vec![
            ("X-Test".into(), "a:b".into()),
            ("Set-Cookie".into(), "sid=1; path=/".into()),
        ],
        body: vec![0xfb, 0xff],
        delay_secs: 2,
        path: String::new(),
    };
    let url = answer.url("http", &probe()).expect("url");
    let parsed = url::Url::parse(&url).expect("parse");
    assert_eq!(parsed.path(), "/");
    let query: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert!(
        query.contains(&("status".into(), "302".into())),
        "{query:?}"
    );
    assert!(
        query.contains(&("header".into(), "X-Test:a:b".into())),
        "{query:?}"
    );
    assert!(
        query.contains(&("header".into(), "Set-Cookie:sid=1; path=/".into())),
        "{query:?}"
    );
    assert!(query.contains(&("delay".into(), "2".into())), "{query:?}");
    let encoded = query
        .iter()
        .find(|(k, _)| k == "b64_body")
        .map(|(_, v)| v.as_str())
        .expect("b64_body");
    assert_eq!(encoded, "+/8=");
    // `+`, `/` and `=` of base64 must be percent-encoded in the raw query.
    let raw = url.split('?').nth(1).expect("query");
    let raw_b64 = raw
        .split('&')
        .find_map(|p| p.strip_prefix("b64_body="))
        .expect("raw b64_body");
    assert!(raw_b64.contains("%2F"), "{raw_b64}");
    assert!(raw_b64.contains("%2B"), "{raw_b64}");
    assert!(raw_b64.contains("%3D"), "{raw_b64}");
    assert!(!raw_b64.contains('+'), "{raw_b64}");
    assert!(!raw_b64.contains('/'), "{raw_b64}");
}

#[test]
fn answer_path_defaults_to_root_and_refuses_server_paths() {
    let answer = Answer::default();
    let url = answer.url("https", &probe()).expect("default url");
    assert_eq!(url, format!("https://{}/", probe().domain));

    let custom = Answer {
        path: "/hello/world".into(),
        ..Default::default()
    };
    let url = custom.url("http", &probe()).expect("custom path");
    assert!(url.starts_with(&format!("http://{}/hello/world", probe().domain)));

    for refused in [
        "/robots.txt",
        "/ROBOTS.TXT",
        "/x.json",
        "/x.XML",
        "/s/file",
        "/f/file",
        "/register",
        "/deregister",
        "/poll",
        "/upload",
        "/metrics",
        "/metric",
    ] {
        let answer = Answer {
            path: refused.into(),
            ..Default::default()
        };
        let result = answer.url("http", &probe());
        if refused == "/metric" {
            assert!(result.is_ok(), "/metric is not an API endpoint");
        } else {
            let err = result.expect_err("refused path");
            assert!(matches!(err, Error::Decode(_)), "{err}");
            let msg = err.to_string();
            assert!(msg.contains("server answers"), "{msg}");
            assert!(msg.contains(refused), "{msg}");
        }
    }

    for bad in ["no-slash", "/path?q=1", "/path#frag"] {
        let answer = Answer {
            path: bad.into(),
            ..Default::default()
        };
        assert!(answer.url("http", &probe()).is_err(), "{bad}");
    }
}

#[test]
fn answer_status_must_be_a_valid_http_code() {
    for bad in [99, 1000] {
        let answer = Answer {
            status: Some(bad),
            ..Default::default()
        };
        assert!(answer.url("http", &probe()).is_err(), "{bad}");
    }
    for good in [100, 999] {
        let answer = Answer {
            status: Some(good),
            ..Default::default()
        };
        assert!(answer.url("http", &probe()).is_ok(), "{good}");
    }
}

#[tokio::test]
async fn mock_dynamic_response_honours_the_answer_url() {
    let server = MockServer::start_with(MockConfig {
        dynamic_response: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let host = probe().domain;
    let answer = Answer {
        status: Some(201),
        headers: vec![("X-Made".into(), "yes".into())],
        body: b"body +/%".to_vec(),
        delay_secs: 0,
        path: "/answer".into(),
    };
    let url = answer.url("http", &probe()).expect("url");
    let parsed = url::Url::parse(&url).expect("parse");
    let target = format!(
        "{}{}?{}",
        server.url(),
        parsed.path(),
        parsed.query().unwrap_or_default()
    );
    let client = reqwest::Client::new();
    let resp = client
        .get(target)
        .header(reqwest::header::HOST, host.clone())
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status().as_u16(), 201);
    assert_eq!(
        resp.headers().get("x-made").and_then(|v| v.to_str().ok()),
        Some("yes")
    );
    assert_eq!(resp.bytes().await.expect("body").as_ref(), b"body +/%");

    // Without dynamic responses the same query gets the plain reflected page.
    let plain = MockServer::start(None).await.expect("start mock");
    let target = format!(
        "{}{}?{}",
        plain.url(),
        parsed.path(),
        parsed.query().unwrap_or_default()
    );
    let resp = client
        .get(target)
        .header(reqwest::header::HOST, host)
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status().as_u16(), 200);
}
