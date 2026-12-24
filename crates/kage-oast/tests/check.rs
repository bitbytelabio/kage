//! Length measurement and end-to-end server check against the mock server.

use std::assert_matches;

use kage_oast::mock::{MockConfig, MockServer};
use kage_oast::{Capabilities, Config, Error, IdLengths, check_server, detect_lengths};

fn cfg(server: &MockServer) -> Config {
    Config::new(server.url())
}

fn lengths(correlation: usize, nonce: usize) -> IdLengths {
    IdLengths::new(correlation, nonce).expect("valid lengths")
}

#[tokio::test]
async fn measures_the_default_lengths_and_deregisters_its_probes() {
    let server = MockServer::start(None).await.expect("start mock");
    let got = detect_lengths(&cfg(&server)).await.expect("measure");
    assert_eq!(got, IdLengths::default());
    assert!(
        server.registered().is_empty(),
        "measurement leaves no registration behind"
    );
    assert!(
        !server.deregistered().is_empty(),
        "prefixes were deregistered"
    );
}

#[tokio::test]
async fn measures_custom_lengths_10_8() {
    let server = MockServer::start_with(MockConfig {
        lengths: lengths(10, 8),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let got = detect_lengths(&cfg(&server)).await.expect("measure");
    assert_eq!(got, lengths(10, 8));
    assert!(server.registered().is_empty());
}

#[tokio::test]
async fn measures_the_minimum_lengths_3_3() {
    let server = MockServer::start_with(MockConfig {
        lengths: lengths(3, 3),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let got = detect_lengths(&cfg(&server)).await.expect("measure");
    assert_eq!(got, lengths(3, 3));
    assert!(server.registered().is_empty());
}

#[tokio::test]
async fn measurement_fails_clearly_when_the_server_reflects_nothing() {
    let server = MockServer::start_with(MockConfig {
        default_http_response: Some("<html>same answer for everything</html>".into()),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let err = detect_lengths(&cfg(&server))
        .await
        .expect_err("no reflection");
    assert_matches!(err, Error::Lengths(_));
    let msg = err.to_string();
    assert!(msg.contains("-default-http-response"), "{msg}");
    assert!(server.registered().is_empty());
}

#[tokio::test]
async fn check_reports_defaults_capabilities_domains_and_flags() {
    let server = MockServer::start(Some("tok")).await.expect("start mock");
    let mut cfg = cfg(&server);
    cfg.token = Some("tok".into());
    cfg.domains = vec!["oast-a.test".into(), "oast-b.test".into()];
    let check = check_server(&cfg).await.expect("check");
    assert_eq!(check.lengths, IdLengths::default());
    assert_eq!(check.capabilities, Some(Capabilities::default()));
    assert!(!check.dynamic_response);
    assert!(!check.wildcard);
    let domains: Vec<&str> = check.domains.iter().map(|d| d.domain.as_str()).collect();
    assert_eq!(domains, ["127.0.0.1", "oast-a.test", "oast-b.test"]);
    assert!(check.domains.iter().all(|d| d.http), "{:?}", check.domains);
    assert!(
        check.domains.iter().all(|d| d.dns == Some(false)),
        "{:?}",
        check.domains
    );
    let listeners = check.listeners.expect("listeners checked without proxy");
    assert_eq!(listeners.len(), 7);
    assert_eq!(
        listeners
            .iter()
            .map(|l| (l.name, l.port))
            .collect::<Vec<_>>(),
        [
            ("smtp", 25),
            ("smtps", 465),
            ("submission", 587),
            ("ldap", 389),
            ("ftp", 21),
            ("ftps", 990),
            ("smb", 445),
        ]
    );
    assert!(
        server.registered().is_empty(),
        "check deregisters its session"
    );
}

#[tokio::test]
async fn check_reports_dynamic_response_wildcard_and_upload_capabilities() {
    let capabilities = Capabilities {
        upload: true,
        upload_max_file_size: 4096,
        upload_max_files: 3,
        ftp: true,
    };
    let server = MockServer::start_with(MockConfig {
        capabilities: Some(capabilities),
        dynamic_response: true,
        wildcard: true,
        upload: true,
        ftp: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let check = check_server(&cfg(&server)).await.expect("check");
    assert_eq!(check.capabilities, Some(capabilities));
    assert!(check.dynamic_response);
    assert!(check.wildcard);
}

#[tokio::test]
async fn check_falls_back_to_config_lengths_when_measurement_fails() {
    let server = MockServer::start_with(MockConfig {
        default_http_response: Some("fixed".into()),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let mut cfg = cfg(&server);
    cfg.lengths = lengths(20, 13);
    let check = check_server(&cfg)
        .await
        .expect("hit arrives with config lengths");
    assert_eq!(check.lengths, cfg.lengths);
    assert!(check.domains.iter().all(|d| d.http));
    assert!(!check.dynamic_response, "fixed response is not status=418");
    assert!(server.registered().is_empty());
}

#[tokio::test]
async fn check_fails_and_names_lengths_when_no_http_hit_comes_back() {
    let server = MockServer::start_with(MockConfig {
        lengths: lengths(10, 8),
        default_http_response: Some("fixed".into()),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let mut cfg = cfg(&server);
    cfg.lengths = lengths(20, 13);
    let err = check_server(&cfg)
        .await
        .expect_err("wrong lengths give no hit");
    assert_matches!(err, Error::Check(_));
    let msg = err.to_string();
    assert!(msg.contains("lengths"), "{msg}");
    assert!(msg.contains("token"), "{msg}");
    assert!(
        server.registered().is_empty(),
        "session deregistered on failure"
    );
}

#[tokio::test]
async fn check_reports_unauthorized_token() {
    let server = MockServer::start(Some("right")).await.expect("start mock");
    let mut cfg = cfg(&server);
    cfg.token = Some("wrong".into());
    let err = check_server(&cfg).await.expect_err("wrong token");
    assert_matches!(err, Error::Unauthorized);
}

#[tokio::test]
async fn lengths_are_measured_on_a_server_with_a_long_backlog() {
    let lengths = IdLengths::new(10, 8).expect("lengths");
    let server = MockServer::start_with(MockConfig {
        lengths,
        wildcard: true,
        dynamic_response: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    // Each prefix that is tried is a new client and first gets all of this.
    let entry = serde_json::json!({
        "protocol": "http",
        "full-id": "www.oast-a.test",
        "raw-request": "x".repeat(100 << 10),
    });
    for _ in 0..30 {
        assert!(server.push_wildcard_entry(entry.to_string().as_bytes()));
    }
    let measured = detect_lengths(&Config::new(server.url())).await;
    assert_eq!(measured.expect("measured"), lengths);
}
