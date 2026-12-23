//! Register/poll/deregister against the in-process mock server.

use std::assert_matches;
use std::time::Duration;

use kage_oast::mock::MockServer;
use kage_oast::{
    CORRELATION_ID_LEN, Config, Deployment, Endpoint, Error, IdLengths, NONCE_LEN, Session, Source,
    is_known_public_server,
};

fn cfg(server: &MockServer, token: Option<&str>) -> Config {
    let mut cfg = Config::new(server.url());
    cfg.token = token.map(str::to_owned);
    cfg
}

#[tokio::test]
async fn register_poll_deregister_roundtrip() {
    let server = MockServer::start(Some("s3cret")).await.expect("start mock");
    let session = Session::register(&cfg(&server, Some("s3cret")))
        .await
        .expect("register");
    let cid = session.correlation_id().to_owned();
    assert_eq!(server.registered(), vec![cid.clone()]);
    assert_eq!(session.lengths(), IdLengths::default());
    assert_eq!(session.domains(), &["127.0.0.1".to_owned()]);
    assert_eq!(
        session.capabilities(),
        Some(kage_oast::Capabilities::default())
    );

    let probe = session.next_probe().expect("probe");
    assert_eq!(probe.nonce.len(), NONCE_LEN);
    assert_eq!(probe.domain, format!("{cid}{}.127.0.0.1", probe.nonce));
    assert_eq!(probe.id(), format!("{cid}{}", probe.nonce));
    assert_ne!(session.next_probe().expect("probe").nonce, probe.nonce);
    let payloads = probe.payloads();
    assert_eq!(payloads.http, format!("http://{}/", probe.domain));
    assert_eq!(payloads.https, format!("https://{}/", probe.domain));
    assert_eq!(payloads.mail, format!("probe@{}", probe.domain));
    assert_eq!(
        payloads.ldap,
        format!("ldap://{}/{}", probe.domain, probe.id())
    );
    assert_eq!(
        payloads.ftp,
        format!("ftp://{}:x@{}/", probe.id(), probe.domain)
    );
    assert_eq!(payloads.smb, format!("\\\\{}\\share", probe.domain));

    assert!(
        session
            .poll()
            .await
            .expect("empty poll")
            .interactions
            .is_empty()
    );
    let unique = format!("{cid}{}", probe.nonce);
    assert!(server.push_interaction(&unique, "http", "GET / HTTP/1.1\r\n\r\n"));
    assert!(server.push_interaction(&unique, "dns", "dns query"));

    let got = session.poll().await.expect("poll").interactions;
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].protocol, "http");
    assert_eq!(got[0].raw_request, "GET / HTTP/1.1\r\n\r\n");
    assert_eq!(got[0].remote_address, "203.0.113.7");
    assert_eq!(got[0].source, Source::Session);
    assert_eq!(got[0].nonce.as_deref(), Some(probe.nonce.as_str()));
    assert_eq!(got[1].q_type, "A");
    assert!(got[1].timestamp.is_some());
    assert!(
        session
            .poll()
            .await
            .expect("drained poll")
            .interactions
            .is_empty()
    );

    session.deregister().await.expect("deregister");
    assert_eq!(server.deregistered(), vec![cid]);
    assert!(server.registered().is_empty());
}

#[tokio::test]
async fn restored_session_polls_with_the_persisted_key() {
    let server = MockServer::start(None).await.expect("start mock");
    let cfg = cfg(&server, None);
    let session = Session::register(&cfg).await.expect("register");
    let probe = session.next_probe().expect("probe");
    let state = session.state().expect("state");
    let cid = state.correlation_id.clone();
    assert_eq!(state.nonce_len, NONCE_LEN);
    drop(session);

    let restored = Session::restore(&cfg, state.clone()).expect("restore");
    assert_eq!(restored.correlation_id(), cid);
    assert_eq!(restored.lengths(), IdLengths::default());
    assert_eq!(
        restored.capabilities(),
        None,
        "restored has not asked the server"
    );
    assert!(server.push_interaction(
        &format!("{cid}{}", probe.nonce),
        "smtp",
        "Subject: hi\r\n\r\nbody"
    ));
    let got = restored.poll().await.expect("poll").interactions;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].protocol, "smtp");
    assert_eq!(got[0].raw_request, "Subject: hi\r\n\r\nbody");

    assert_matches!(
        restored.register_again().await,
        Err(Error::AlreadyRegistered)
    );
    assert!(server.forget(&cid));
    restored.register_again().await.expect("register again");
    assert_eq!(server.registered(), vec![cid]);

    let mut bad = state.clone();
    bad.correlation_id = "UPPER".into();
    assert_matches!(Session::restore(&cfg, bad), Err(Error::Decode(_)));
    let mut bad = state.clone();
    bad.private_key_der = vec![1, 2, 3];
    assert_matches!(Session::restore(&cfg, bad), Err(Error::Crypto(_)));
    let mut bad = state;
    bad.nonce_len = 1;
    assert_matches!(Session::restore(&cfg, bad), Err(Error::Decode(_)));
}

#[tokio::test]
async fn restored_session_keeps_state_lengths_not_config_lengths() {
    let server = MockServer::start_with(kage_oast::mock::MockConfig {
        lengths: IdLengths::new(10, 8).expect("lengths"),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let mut cfg = cfg(&server, None);
    cfg.lengths = IdLengths::new(10, 8).expect("lengths");
    let session = Session::register(&cfg).await.expect("register");
    let state = session.state().expect("state");
    assert_eq!(state.nonce_len, 8);
    drop(session);
    cfg.lengths = IdLengths::default();
    let restored = Session::restore(&cfg, state).expect("restore offline");
    assert_eq!(restored.lengths(), IdLengths::new(10, 8).expect("lengths"));
    let probe = restored.next_probe().expect("probe");
    assert_eq!(probe.nonce.len(), 8);
    assert_eq!(probe.domain.split('.').next().expect("label").len(), 18);
}

#[tokio::test]
async fn bad_entries_are_skipped_not_fatal() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server, None))
        .await
        .expect("register");
    let cid = session.correlation_id().to_owned();
    assert!(server.push_interaction(&format!("{cid}aaaaaaaaaaaaa"), "dns", ""));
    assert!(server.push_raw_entry(&cid, b"not json"));
    assert!(server.push_interaction(&format!("{cid}bbbbbbbbbbbbb"), "http", ""));
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.skipped, 1);
    assert_eq!(batch.interactions.len(), 2);
    session.deregister().await.expect("deregister");
}

#[tokio::test]
async fn wrong_or_missing_token_is_unauthorized() {
    let server = MockServer::start(Some("right")).await.expect("start mock");
    let err = Session::register(&cfg(&server, Some("wrong")))
        .await
        .expect_err("wrong token");
    assert_matches!(err, Error::Unauthorized);
    let err = Session::register(&cfg(&server, None))
        .await
        .expect_err("no token");
    assert_matches!(err, Error::Unauthorized);
    assert!(server.registered().is_empty());
}

#[tokio::test]
async fn lost_registration_is_status_error_until_registered_again() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server, None))
        .await
        .expect("register");
    let cid = session.correlation_id().to_owned();
    assert!(server.forget(&cid), "session was registered");
    assert_matches!(session.poll().await, Err(Error::Status { status: 400, .. }));
    session.register_again().await.expect("register again");
    assert!(server.push_interaction(&format!("{cid}aaaaaaaaaaaaa"), "dns", ""));
    assert_eq!(session.poll().await.expect("poll").interactions.len(), 1);
    session.deregister().await.expect("deregister");
}

#[tokio::test]
async fn register_picks_a_new_id_when_the_server_rejects_a_taken_one() {
    let server = MockServer::start_with(kage_oast::mock::MockConfig {
        register_conflicts: 2,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&server, None))
        .await
        .expect("register after two conflicts");
    assert_eq!(server.registered().len(), 1);
    assert!(
        server
            .registered()
            .contains(&session.correlation_id().to_owned())
    );
    session.deregister().await.expect("deregister");
}

#[tokio::test]
async fn register_gives_up_after_five_taken_ids() {
    let server = MockServer::start_with(kage_oast::mock::MockConfig {
        register_conflicts: 10,
        ..Default::default()
    })
    .await
    .expect("start mock");
    assert_matches!(
        Session::register(&cfg(&server, None)).await,
        Err(Error::AlreadyRegistered)
    );
}

#[tokio::test]
async fn unreachable_server_is_http_error() {
    let server = MockServer::start(None).await.expect("start mock");
    let url = server.url();
    drop(server);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut cfg = Config::new(url);
    cfg.timeout = Duration::from_secs(2);
    let err = Session::register(&cfg).await.expect_err("closed port");
    assert_matches!(err, Error::Http(_));
    // The connect cause must reach the message, not only "error sending request".
    let msg = err.to_string().to_lowercase();
    assert!(msg.contains("refused"), "{msg}");
}

#[tokio::test]
async fn resolve_override_pins_the_connection() {
    let server = MockServer::start(None).await.expect("start mock");
    let mut cfg = Config::new(format!("http://oast.pinned.test:{}", server.addr().port()));
    cfg.resolve.push(kage_oast::ResolveOverride {
        host: "oast.pinned.test".into(),
        addrs: vec![server.addr()],
    });
    let session = Session::register(&cfg)
        .await
        .expect("register through the pinned address");
    assert!(
        session
            .next_probe()
            .expect("probe")
            .domain
            .ends_with(".oast.pinned.test")
    );
    session.deregister().await.expect("deregister");
}

#[test]
fn endpoint_parsing() {
    let ep = Endpoint::parse("Interactsh.Example.COM").expect("bare host");
    assert_eq!(ep.base.as_str(), "https://interactsh.example.com/");
    assert_eq!(ep.host, "interactsh.example.com");
    let ep = Endpoint::parse("http://127.0.0.1:8080/").expect("url");
    assert_eq!(ep.host, "127.0.0.1");
    assert_eq!(ep.port(), 8080);
    assert_eq!(Endpoint::parse("x.test").expect("host").port(), 443);
    for bad in [
        "",
        "ftp://x",
        "https://u:p@x",
        "https://x/path",
        "https://x?q=1",
    ] {
        assert_matches!(Endpoint::parse(bad), Err(Error::InvalidServer(_)), "{bad}");
    }
}

#[test]
fn deployment_and_known_public_servers() {
    assert_eq!("self-hosted".parse(), Ok(Deployment::SelfHosted));
    assert_eq!("PUBLIC".parse(), Ok(Deployment::Public));
    assert!("auto".parse::<Deployment>().is_err());
    assert!(is_known_public_server("oast.pro"));
    assert!(is_known_public_server("abc.OAST.fun."));
    assert!(!is_known_public_server("notoast.pro"));
    assert!(!is_known_public_server("interactsh.bitbytelab.dev"));
    assert_eq!(CORRELATION_ID_LEN, 20);
}
