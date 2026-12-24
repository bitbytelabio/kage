//! Against a real Interactsh server named by environment variables:
//! KAGE_OAST_LIVE_SERVER, KAGE_OAST_LIVE_TOKEN and optional KAGE_OAST_LIVE_DOMAINS.

use std::assert_matches;
use std::time::{Duration, Instant};

use kage_oast::{Config, Endpoint, Error, Session, UploadFile, check_server, detect_lengths};

#[tokio::test]
#[ignore = "needs KAGE_OAST_LIVE_SERVER and KAGE_OAST_LIVE_TOKEN"]
async fn live_server_measures_checks_and_receives_hits() {
    let server = std::env::var("KAGE_OAST_LIVE_SERVER").expect("KAGE_OAST_LIVE_SERVER");
    let token = std::env::var("KAGE_OAST_LIVE_TOKEN").expect("KAGE_OAST_LIVE_TOKEN");
    let domains: Vec<String> = std::env::var("KAGE_OAST_LIVE_DOMAINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_owned)
        .collect();
    let mut cfg = Config::new(server);
    cfg.token = Some(token);
    cfg.domains = domains.clone();

    let lengths = detect_lengths(&cfg).await.expect("measure lengths");
    assert!(lengths.correlation >= 3 && lengths.nonce >= 3);
    assert!(lengths.total() <= 63);
    cfg.lengths = lengths;

    let check = check_server(&cfg).await.expect("check server");
    assert_eq!(check.lengths, lengths);
    let host = Endpoint::parse(&cfg.server).expect("endpoint").host;
    let mut expected_domains = vec![host];
    for domain in &domains {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if !expected_domains.contains(&domain) {
            expected_domains.push(domain);
        }
    }
    let got_domains: Vec<String> = check.domains.iter().map(|d| d.domain.clone()).collect();
    assert_eq!(got_domains, expected_domains);
    assert!(
        check.domains.iter().all(|d| d.http),
        "HTTP hit missing: {:?}",
        check.domains
    );
    assert!(
        check.domains.iter().all(|d| d.dns.is_some()),
        "DNS not checked: {:?}",
        check.domains
    );
    let caps = check.capabilities.expect("v1.4 advertises capabilities");
    assert!(check.listeners.is_some());
    println!(
        "server {} lengths {}/{} capabilities {:?} dynamic={} wildcard={}",
        cfg.server,
        lengths.correlation,
        lengths.nonce,
        caps,
        check.dynamic_response,
        check.wildcard
    );

    let session = Session::register(&cfg).await.expect("register");
    assert_eq!(session.capabilities(), Some(caps));
    let probe = session.next_probe().expect("probe");
    // Over HTTP/2 the server would see its own name instead of the `Host` header.
    let client = reqwest::Client::builder()
        .http1_only()
        .build()
        .expect("client");
    let target = format!("{}/?status=418", cfg.server.trim_end_matches('/'));
    let resp = client
        .get(target)
        .header(reqwest::header::HOST, probe.domain.as_str())
        .send()
        .await
        .expect("HTTP probe");
    let status = resp.status().as_u16();
    let expected_status = if check.dynamic_response { 418 } else { 200 };
    assert_eq!(status, expected_status, "answer to ?status=418");

    let hit = wait_http_hit(&session, &probe.nonce).await;
    assert!(hit.protocol.starts_with("http"), "{}", hit.protocol);
    assert!(
        hit.raw_request.contains("GET /?status=418") || hit.raw_request.contains("GET /"),
        "{:?}",
        hit.raw_request
    );

    if caps.upload {
        let file = UploadFile {
            name: "live.txt",
            data: b"live payload",
        };
        let uploaded = session.host_file(&probe, &file).await.expect("upload");
        assert_eq!(uploaded.size, 12);
        let url = uploaded.url("http", &probe);
        assert!(url.starts_with(&format!("http://{}/f/", probe.domain)));
        let fetch = client
            .get(format!(
                "{}{}",
                cfg.server.trim_end_matches('/'),
                uploaded.http_path
            ))
            .header(reqwest::header::HOST, probe.domain.as_str())
            .send()
            .await
            .expect("fetch hosted file");
        assert_eq!(fetch.status().as_u16(), 200);
        assert_eq!(fetch.bytes().await.expect("body").as_ref(), b"live payload");
        let hit = wait_http_hit(&session, &probe.nonce).await;
        assert!(
            hit.raw_request
                .contains(&format!("GET {}", uploaded.http_path)),
            "{:?}",
            hit.raw_request
        );
        if (1..=20).contains(&caps.upload_max_files) {
            for _ in 1..caps.upload_max_files {
                let probe = session.next_probe().expect("probe");
                session.host_file(&probe, &file).await.expect("upload");
            }
            let probe = session.next_probe().expect("probe");
            assert_matches!(
                session.host_file(&probe, &file).await,
                Err(Error::SessionFull(_))
            );
        }
    }
    session.deregister().await.expect("deregister");
}

async fn wait_http_hit(session: &Session, nonce: &str) -> kage_oast::Interaction {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let batch = session.poll().await.expect("poll");
        if let Some(hit) = batch
            .interactions
            .into_iter()
            .find(|i| i.nonce.as_deref() == Some(nonce) && i.protocol.starts_with("http"))
        {
            return hit;
        }
        assert!(Instant::now() < deadline, "no HTTP hit for nonce {nonce}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
