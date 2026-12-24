//! Poll rules 1 to 5 from the contract, using the raw interaction texts of a real server.

use kage_oast::mock::{MockConfig, MockServer};
use kage_oast::{Config, Session, Source};
use serde_json::{Value, json};

fn cfg(server: &MockServer) -> Config {
    Config::new(server.url())
}

fn entry(protocol: &str, unique_id: &str, full_id: &str, raw: &str, remote: &str) -> Value {
    json!({
        "protocol": protocol,
        "unique-id": unique_id,
        "full-id": full_id,
        "raw-request": raw,
        "remote-address": remote,
        "timestamp": jiff::Timestamp::now(),
    })
}

fn push_shared(server: &MockServer, value: &Value) {
    assert!(
        server.push_shared_entry(&serde_json::to_vec(value).expect("json")),
        "shared entry accepted"
    );
}

fn push_wildcard(server: &MockServer, value: &Value) {
    assert!(
        server.push_wildcard_entry(&serde_json::to_vec(value).expect("json")),
        "wildcard entry accepted"
    );
}

#[tokio::test]
async fn rule_1_data_nonce_is_lower_case_tail_of_unique_id() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let cid = session.correlation_id().to_owned();
    let unique = format!("{cid}YBNDRFG8EJKMC");
    assert!(
        server.push_raw_entry(
            &cid,
            &serde_json::to_vec(&entry(
                "http",
                &unique,
                &unique,
                "GET / HTTP/1.1",
                "203.0.113.7"
            ))
            .expect("json")
        )
    );
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.interactions.len(), 1);
    assert_eq!(batch.interactions[0].source, Source::Session);
    assert_eq!(
        batch.interactions[0].nonce.as_deref(),
        Some("ybndrfg8ejkmc")
    );
}

#[tokio::test]
async fn rule_2_ldap_connection_entries_become_one_interaction() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let remote = "203.0.113.7:38901";
    let texts = [
        "Connection client [1] from 203.0.113.7:38901 accepted",
        "<<< 1 - SearchRequest - hex=3005020102630400",
        "Type=Bind\nAuthenticationChoice=simple\nUser=cn=x\nPass=y\n",
        "<<< 2 - SearchRequest - hex=3005020102630400",
        "Type=Search\nBaseDn=dc=oast,dc=x\nFilter=(&)\n",
        "client 1 close()",
        "Type=Compare\nAttribute name to compare=cn\n",
        "Type=Add\nEntity=cn=interactsh\n",
        "Type=Delete\nEntity=cn=interactsh\n",
        "Type=Modify\nEntity=cn=interactsh\n",
        "Type=ModifyDN\nEntity=cn=interactsh\n",
        "Type=Abandon\n",
        "Type=ExtendedRequest\n",
        "Type=UnbindRequest\n",
        "<<< 3 - BindRequest - hex=300c020101600702010304008000",
    ];
    for text in texts {
        push_shared(&server, &entry("ldap", "", "", text, remote));
    }
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.interactions.len(), 1, "{:?}", batch.interactions);
    let it = &batch.interactions[0];
    assert_eq!(it.source, Source::Shared);
    assert_eq!(it.protocol, "ldap");
    assert_eq!(it.remote_address, remote);
    let expected = texts
        .iter()
        .filter(|t| t.starts_with("Type="))
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(it.raw_request, expected);
    assert!(it.timestamp.is_some());
}

#[tokio::test]
async fn rule_2_ftp_login_and_hosted_fetch_share_the_connection_nonce() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let cid = session.correlation_id().to_owned();
    let probe = session.next_probe().expect("probe");
    let id = probe.id().to_owned();
    let nonce = probe.nonce.clone();
    let remote = "203.0.113.7:40123";
    for text in [
        format!("USER {id}\n{id} logging in"),
        "PASS x\nuser id logged in with password x".to_owned(),
        "CWD /downloading".to_owned(),
    ] {
        push_shared(&server, &entry("ftp", "", "", &text, remote));
    }
    // Hosted file fetch: recorded in data under the correlation id alone, no nonce.
    assert!(
        server.push_raw_entry(
            &cid,
            &serde_json::to_vec(&entry(
                "ftp",
                &cid,
                &cid,
                "RETR /downloading/file\n",
                remote
            ))
            .expect("json")
        )
    );
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.interactions.len(), 2, "{:?}", batch.interactions);
    let shared = batch
        .interactions
        .iter()
        .find(|i| i.source == Source::Shared)
        .expect("shared ftp login");
    assert_eq!(shared.protocol, "ftp");
    assert!(shared.raw_request.contains(&format!("USER {id}")));
    assert_eq!(shared.nonce.as_deref(), Some(nonce.as_str()));
    let fetched = batch
        .interactions
        .iter()
        .find(|i| i.source == Source::Session)
        .expect("data ftp fetch");
    assert_eq!(fetched.raw_request, "RETR /downloading/file\n");
    assert_eq!(
        fetched.nonce.as_deref(),
        Some(nonce.as_str()),
        "nonce comes from the sibling entry of the same connection"
    );
}

#[tokio::test]
async fn rule_3_wildcard_drops_own_and_foreign_counts_foreign() {
    let server = MockServer::start_with(MockConfig {
        wildcard: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let probe = session.next_probe().expect("probe");
    let own = format!("{}.oast-a.test", probe.id());
    let stranger = "b23456789abcdefghijkybndrfg8ejkmc.oast-a.test";
    for (full, raw) in [
        (own.as_str(), "GET / HTTP/1.1"),
        (stranger, "GET / HTTP/1.1"),
    ] {
        push_wildcard(&server, &entry("http", full, full, raw, "203.0.113.7"));
    }
    let batch = session.poll().await.expect("poll");
    assert!(batch.interactions.is_empty(), "{:?}", batch.interactions);
    assert_eq!(batch.foreign, 1);
}

#[tokio::test]
async fn rule_3_short_probe_wildcard_stays_and_short_names_match() {
    let server = MockServer::start_with(MockConfig {
        wildcard: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let domains = vec!["oast-a.test".to_owned()];
    let short = session.short_probe(Some("127.0.0.1")).expect("short probe");
    assert_eq!(short.nonce.len(), 4);
    assert_eq!(short.domain, format!("{}.127.0.0.1", short.nonce));
    let short_here = session.short_probe(None).expect("short probe");
    assert_eq!(short_here.nonce.len(), 4);
    assert!(short_here.payloads().http.ends_with("/"));

    // Use the configured domain oast-a.test for the wildcard names.
    let mut cfg = cfg(&server);
    cfg.domains = domains.clone();
    let session = Session::register(&cfg).await.expect("register");
    for (full, raw) in [
        (
            "abcd.oast-a.test",
            "GET / HTTP/1.1\r\nHost: abcd.oast-a.test\r\n\r\n",
        ),
        (
            "x.wxyz.oast-a.test",
            "GET / HTTP/1.1\r\nHost: x.wxyz.oast-a.test\r\n\r\n",
        ),
        (
            "oast-a.test",
            "GET /pqrs?x=1 HTTP/1.1\r\nHost: oast-a.test\r\n\r\n",
        ),
    ] {
        push_wildcard(&server, &entry("http", full, full, raw, "203.0.113.7"));
    }
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.interactions.len(), 3, "{:?}", batch.interactions);
    let abc = &batch.interactions[0];
    assert_eq!(abc.source, Source::Wildcard);
    assert_eq!(abc.nonce, None);
    let names: Vec<_> = batch
        .interactions
        .iter()
        .map(|it| it.short_name(&domains))
        .collect();
    assert_eq!(names, ["abcd", "wxyz", "pqrs"].map(|n| Some(n.to_owned())));
}

#[tokio::test]
async fn rule_4_hex_netntlmv2_blob_carries_the_nonce() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let cid = session.correlation_id().to_owned();
    let nonce = "ybndrfg8ejkmc";
    let host = format!("cifs/{cid}{nonce}.oast.test");
    let utf16: Vec<u8> = host.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let blob: String = utf16.iter().map(|b| format!("{b:02x}")).collect();
    let line = format!("user::domain:1122334455667788:00112233445566778899aabbccddeeff:{blob}");
    push_shared(&server, &entry("smb", "", "", &line, "198.51.100.9:445"));
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.interactions.len(), 1);
    assert_eq!(
        batch.interactions[0].nonce.as_deref(),
        Some(nonce),
        "UTF-16LE blob holds cifs/<id>"
    );
}

#[tokio::test]
async fn rule_4_text_fields_full_id_smtp_from_and_raw_request_carry_the_nonce() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let cid = session.correlation_id().to_owned();
    let nonce = "ybndrfg8ejkmc";
    let id = format!("{cid}{nonce}");
    let cases = [
        (
            "smtp",
            String::new(),
            format!("@{id}.oast.test"),
            String::new(),
            "198.51.100.1",
        ),
        (
            "smtp",
            String::new(),
            String::new(),
            format!("from probe@{id}.oast.test"),
            "198.51.100.2",
        ),
        (
            "smtp",
            String::new(),
            String::new(),
            format!("probe@{id}.oast.test"),
            "198.51.100.3",
        ),
    ];
    let mut payloads = Vec::new();
    for (protocol, unique, full, raw, remote) in cases {
        let mut v = entry(protocol, &unique, &full, &raw, remote);
        if protocol == "smtp" && !raw.is_empty() {
            v["smtp-from"] = json!(raw);
            v["raw-request"] = json!("DATA");
        }
        payloads.push(v);
    }
    for v in &payloads {
        push_shared(&server, v);
    }
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.interactions.len(), 3, "{:?}", batch.interactions);
    for it in &batch.interactions {
        assert_eq!(it.nonce.as_deref(), Some(nonce), "{it:?}");
    }
}

#[tokio::test]
async fn entries_from_before_the_registration_are_left_out() {
    let server = MockServer::start_with(MockConfig {
        wildcard: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let old = |mut v: Value| {
        v["timestamp"] = json!("2026-01-02T03:04:05Z");
        v
    };
    let session = Session::register(&cfg(&server)).await.expect("register");
    let ntlm = "attacker::WORKGROUP:1122334455667788:aa:bb";
    push_shared(
        &server,
        &old(entry("smb", "", "", ntlm, "203.0.113.7:4450")),
    );
    push_shared(&server, &entry("smb", "", "", ntlm, "203.0.113.7:4451"));
    let name = "old.oast-a.test";
    push_wildcard(&server, &old(entry("dns", name, name, "", "203.0.113.7")));
    // A payload hit is this session's, whatever the clocks say.
    let cid = session.correlation_id().to_owned();
    let id = session.next_probe().expect("probe").id().to_owned();
    assert!(server.push_raw_entry(
        &cid,
        &serde_json::to_vec(&old(entry("dns", &id, &id, "", "203.0.113.7"))).expect("json")
    ));

    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.backlog, 2);
    let seen: Vec<_> = batch
        .interactions
        .iter()
        .map(|it| (it.source, it.remote_address.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            (Source::Session, "203.0.113.7"),
            (Source::Shared, "203.0.113.7:4451"),
        ]
    );
}

#[tokio::test]
async fn hits_from_before_registering_again_are_kept() {
    let server = MockServer::start_with(MockConfig {
        wildcard: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let probe = session.next_probe().expect("probe");
    let at = |mut v: Value, ago_secs: i64| {
        v["timestamp"] = json!(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(ago_secs));
        v
    };
    // The server restarted and got these before the client noticed. The buckets every client
    // reads have them; what a session is handed as its own starts with its registration.
    let host = format!("{}.oast-a.test", probe.id());
    push_wildcard(
        &server,
        &at(
            entry("http", &host, &host, "GET / HTTP/1.1", "203.0.113.7"),
            600,
        ),
    );
    let login = format!("USER {}", probe.id());
    push_shared(
        &server,
        &at(entry("ftp", "", "", &login, "203.0.113.7:4001"), 600),
    );
    push_wildcard(
        &server,
        &at(entry("dns", "x", "x.oast-a.test", "", "203.0.113.7"), 600),
    );
    assert!(server.forget(session.correlation_id()));
    assert!(session.poll().await.is_err());
    session.register_again().await.expect("register again");
    // From now on such an entry repeats one of the session's own.
    push_wildcard(
        &server,
        &at(
            entry("http", &host, &host, "GET /later HTTP/1.1", "203.0.113.7"),
            -5,
        ),
    );

    let batch = session.poll().await.expect("poll");
    let seen: Vec<_> = batch
        .interactions
        .iter()
        .map(|it| (it.source, it.raw_request.as_str(), it.nonce.as_deref()))
        .collect();
    let nonce = Some(probe.nonce.as_str());
    assert_eq!(
        seen,
        [
            (Source::Shared, login.as_str(), nonce),
            (Source::Wildcard, "GET / HTTP/1.1", nonce),
        ]
    );
    assert_eq!(batch.backlog, 1);
}

#[tokio::test]
async fn names_that_strangers_choose_do_no_harm() {
    let server = MockServer::start_with(MockConfig {
        wildcard: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let mut cfg = cfg(&server);
    cfg.domains = vec!["oast-a.test".to_owned()];
    let session = Session::register(&cfg).await.expect("register");
    // The server accepts any domain in RCPT TO.
    let accents = format!("@{}.oast-a.test", "é".repeat(20));
    push_wildcard(&server, &entry("smtp", "", &accents, "RCPT", "203.0.113.7"));
    let huge = "A".repeat(5 << 20);
    push_wildcard(
        &server,
        &entry("http", "", "a.oast-a.test", &huge, "203.0.113.7"),
    );
    // Data sent out in front of a short probe looks like an id of another client.
    let hex = "0123456789abcdef0123456789abcdef0123456789abcdef";
    let data = format!("{hex}.wxyz.oast-a.test");
    push_wildcard(&server, &entry("dns", "", &data, "", "203.0.113.7"));

    let batch = session.poll().await.expect("poll");
    assert_eq!((batch.skipped, batch.foreign), (1, 0));
    let names: Vec<_> = batch
        .interactions
        .iter()
        .map(|it| it.short_name(&session.domains()))
        .collect();
    assert_eq!(names, [Some("é".repeat(20)), Some("wxyz".to_owned())]);
}

#[tokio::test]
async fn an_interaction_names_the_session_it_mentions() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let other = "c23456789abcdefghijk";
    let ids = ["d234567890", other].map(str::to_owned).into();
    let hex: String = format!("cifs/{other}ybndrfg8ejkmc.oast.test")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .map(|b| format!("{b:02x}"))
        .collect();
    let ntlm = format!("user::HOST:1122334455667788:aa:{hex}");
    push_shared(&server, &entry("smb", "", "", &ntlm, "203.0.113.7:4450"));
    push_shared(
        &server,
        &entry("ftp", "", "", "USER anonymous", "203.0.113.7:4451"),
    );
    let batch = session.poll().await.expect("poll");
    let named: Vec<_> = batch
        .interactions
        .iter()
        .map(|it| (it.names_session(&ids), it.nonce.is_some()))
        .collect();
    assert_eq!(named, [(true, false), (false, false)]);
    let mut login = batch.interactions[1].clone();
    login.raw_request = "USER éD234567890ybndrfg8e".to_owned();
    assert!(login.names_session(&ids));
    login.raw_request = "USER d23456789".to_owned();
    assert!(!login.names_session(&ids));

    // What cannot be stored yet waits in limited memory, the oldest first.
    login.raw_request = "x".repeat(1000);
    let mut waiting = vec![login; 5];
    waiting[0].raw_request = "first".to_owned();
    let entry = size_of::<kage_oast::Interaction>() + 1000;
    assert_eq!(kage_oast::keep_within(&mut waiting, 3 * entry), 2);
    assert_eq!(
        (waiting.len(), waiting[0].raw_request.as_str()),
        (3, "first")
    );
    // One that fits nowhere does not cost the others.
    waiting[0].raw_request = "x".repeat(4 * entry);
    assert_eq!(kage_oast::keep_within(&mut waiting, 3 * entry), 1);
}

#[tokio::test]
async fn rule_5_ldap_search_repeating_data_is_dropped_bind_stays() {
    let server = MockServer::start(None).await.expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let cid = session.correlation_id().to_owned();
    let probe = session.next_probe().expect("probe");
    let id = probe.id().to_owned();
    let search = format!("Type=Search\nBaseDn=dc={id},dc=x\nFilter=(&)\n");
    assert!(server.push_raw_entry(
        &cid,
        &serde_json::to_vec(&entry("ldap", &id, &id, &search, "203.0.113.7:38901")).expect("json")
    ));
    // The shared logger repeats the search next to what every client sends around it: dropped.
    for text in [
        "Connection client [1] from 203.0.113.7:38901 accepted",
        "Type=Bind\nAuthenticationChoice=simple\nUser=\nPass=\n",
        &search,
        "Type=UnbindRequest\n",
    ] {
        push_shared(&server, &entry("ldap", "", "", text, "203.0.113.7:38901"));
    }
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.interactions.len(), 1, "{:?}", batch.interactions);
    assert_eq!(batch.interactions[0].source, Source::Session);

    // A bind with a password adds something: stays.
    let bind = "Type=Bind\nAuthenticationChoice=simple\nUser=cn=x\nPass=y\n";
    push_shared(
        &server,
        &entry(
            "ldap",
            "",
            "",
            &format!("{bind}{search}"),
            "203.0.113.7:38902",
        ),
    );
    let batch = session.poll().await.expect("poll");
    assert_eq!(batch.interactions.len(), 1, "{:?}", batch.interactions);
    let it = &batch.interactions[0];
    assert_eq!(it.source, Source::Shared);
    assert!(it.raw_request.contains("Pass=y"), "{:?}", it.raw_request);
}
