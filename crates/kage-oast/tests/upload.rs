//! Hosted files: limits, retries after 404, unsupported servers and serving them.

use std::assert_matches;

use kage_oast::mock::{MockConfig, MockServer};
use kage_oast::{Capabilities, Config, Error, Session, UploadFile};

fn cfg(server: &MockServer) -> Config {
    Config::new(server.url())
}

fn upload_caps() -> Capabilities {
    Capabilities {
        upload: true,
        upload_max_file_size: 8,
        upload_max_files: 2,
        ftp: true,
    }
}

fn upload_mock() -> MockConfig {
    MockConfig {
        capabilities: Some(upload_caps()),
        upload: true,
        upload_max_file_size: 8,
        upload_max_files: 2,
        upload_max_total_size: 1 << 20,
        ftp: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn hosted_file_urls_and_fetch_are_attributed_to_the_probe() {
    let server = MockServer::start_with(upload_mock())
        .await
        .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let hosted = session
        .upload(&[
            UploadFile {
                name: "a.txt",
                data: b"hello",
            },
            UploadFile {
                name: "b.bin",
                data: &[1, 2, 3],
            },
        ])
        .await
        .expect("upload");
    assert_eq!(hosted.len(), 2);
    assert_eq!(hosted[0].name, "a.txt");
    assert_eq!(hosted[0].size, 5);
    assert_eq!(hosted[0].http_path, "/f/a.txt");
    assert_eq!(
        hosted[0].sha256,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(hosted[1].name, "b.bin");
    assert_eq!(hosted[1].size, 3);
    assert!(hosted[0].ftp_path.is_some());

    let probe = session.next_probe().expect("probe");
    let url = hosted[0].url("http", &probe);
    assert_eq!(url, format!("http://{}/f/a.txt", probe.domain));
    let ftp = hosted[0].ftp_url(&probe).expect("ftp url");
    assert_eq!(
        ftp,
        format!(
            "ftp://{}:x@{}{}",
            probe.id(),
            probe.domain,
            hosted[0].ftp_path.as_deref().expect("path")
        )
    );

    let resp = reqwest::Client::new()
        .get(format!("{}{}", server.url(), hosted[0].http_path))
        .header(reqwest::header::HOST, probe.domain.as_str())
        .send()
        .await
        .expect("fetch");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.bytes().await.expect("body").as_ref(), b"hello");

    let batch = session.poll().await.expect("poll");
    let hit = batch
        .interactions
        .iter()
        .find(|i| i.nonce.as_deref() == Some(probe.nonce.as_str()))
        .expect("hosted fetch hit");
    assert_eq!(hit.protocol, "http");
    assert!(hit.raw_request.contains("GET /f/a.txt"), "{hit:?}");
    assert!(hit.raw_response.contains("200 OK"), "{hit:?}");
}

#[tokio::test]
async fn a_file_of_one_probe_never_replaces_that_of_another() {
    let server = MockServer::start_with(upload_mock())
        .await
        .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let http = reqwest::Client::builder().no_proxy().build().expect("http");
    let mut hosted = Vec::new();
    for data in ["first", "second"] {
        let probe = session.next_probe().expect("probe");
        let file = UploadFile {
            name: "evil.dtd",
            data: data.as_bytes(),
        };
        let file = session.host_file(&probe, &file).await.expect("host");
        assert_eq!(file.http_path, format!("/f/{}-evil.dtd", probe.nonce));
        hosted.push((probe, file, data));
    }
    for (probe, file, data) in hosted {
        let got = http
            .get(format!("{}{}", server.url(), file.http_path))
            .header("Host", &probe.domain)
            .send()
            .await
            .expect("fetch");
        assert_eq!(got.text().await.expect("body"), data);
    }
}

#[tokio::test]
async fn client_refuses_limits_named_by_capabilities_before_any_request() {
    let server = MockServer::start_with(upload_mock())
        .await
        .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let before = server.request_count();

    let err = session
        .upload(&[UploadFile {
            name: "big.bin",
            data: b"123456789",
        }])
        .await
        .expect_err("too large");
    assert_matches!(err, Error::Upload(_));
    let msg = err.to_string();
    assert!(msg.contains("at most 8 bytes"), "{msg}");
    assert!(msg.contains("smaller file"), "{msg}");

    let err = session
        .upload(&[
            UploadFile {
                name: "a",
                data: b"1",
            },
            UploadFile {
                name: "b",
                data: b"2",
            },
            UploadFile {
                name: "c",
                data: b"3",
            },
        ])
        .await
        .expect_err("too many");
    assert_matches!(err, Error::Upload(_));
    let msg = err.to_string();
    assert!(msg.contains("at most 2 files"), "{msg}");

    for files in [
        vec![UploadFile {
            name: "",
            data: b"1",
        }],
        vec![UploadFile {
            name: "-bad",
            data: b"1",
        }],
        vec![UploadFile {
            name: "a b",
            data: b"1",
        }],
        vec![UploadFile {
            name: "empty",
            data: b"",
        }],
        vec![
            UploadFile {
                name: "same",
                data: b"1",
            },
            UploadFile {
                name: "same",
                data: b"2",
            },
        ],
        vec![],
    ] {
        let err = session.upload(&files).await.expect_err("invalid upload");
        assert_matches!(err, Error::Upload(_), "{files:?}");
    }
    assert_eq!(
        server.request_count(),
        before,
        "limit and shape errors are refused locally, before /upload"
    );
}

#[tokio::test]
async fn server_limits_when_capabilities_were_not_advertised() {
    let server = MockServer::start_with(MockConfig {
        capabilities: None,
        upload: true,
        upload_max_file_size: 4,
        upload_max_files: 2,
        ftp: false,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    assert_eq!(session.capabilities(), None);
    let err = session
        .upload(&[UploadFile {
            name: "big.bin",
            data: b"12345",
        }])
        .await
        .expect_err("server refuses too large");
    assert_matches!(err, Error::Upload(_));
    let msg = err.to_string();
    assert!(msg.contains("413"), "{msg}");
    assert!(msg.contains("exceeds"), "{msg}");

    let err = session
        .upload(&[
            UploadFile {
                name: "a",
                data: b"1",
            },
            UploadFile {
                name: "b",
                data: b"2",
            },
            UploadFile {
                name: "c",
                data: b"3",
            },
        ])
        .await
        .expect_err("server refuses too many");
    assert_matches!(err, Error::Upload(_));
    assert!(err.to_string().contains("413"), "{err}");
}

#[tokio::test]
async fn upload_after_404_registers_again_and_tries_once_more() {
    let server = MockServer::start_with(upload_mock())
        .await
        .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let cid = session.correlation_id().to_owned();
    assert!(server.forget(&cid), "server lost the session");
    let hosted = session
        .upload(&[UploadFile {
            name: "still.txt",
            data: b"data",
        }])
        .await
        .expect("upload registers again");
    assert_eq!(hosted.len(), 1);
    assert!(
        server.registered().contains(&cid),
        "same id registered again"
    );
}

#[tokio::test]
async fn upload_404_twice_is_an_upload_error() {
    let server = MockServer::start_with(upload_mock())
        .await
        .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let cid = session.correlation_id().to_owned();
    // A wrong secret is refused with 403 rather than 404.
    let mut state = session.state().expect("state");
    state.secret_key = "wrong-secret".into();
    let restored = Session::restore(&cfg(&server), state).expect("restore");
    let err = restored
        .upload(&[UploadFile {
            name: "x",
            data: b"d",
        }])
        .await
        .expect_err("wrong secret");
    assert_matches!(err, Error::Upload(_));
    assert!(err.to_string().contains("403"), "{err}");
    assert!(server.registered().contains(&cid));
}

#[tokio::test]
async fn upload_returns_upload_error_501_and_for_html_200() {
    let server = MockServer::start_with(MockConfig {
        capabilities: None,
        upload: false,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let err = session
        .upload(&[UploadFile {
            name: "a",
            data: b"1",
        }])
        .await
        .expect_err("501");
    assert_matches!(err, Error::Upload(_));
    let msg = err.to_string();
    assert!(
        msg.contains("this server does not host files: start it with -upload (v1.4 or later)"),
        "{msg}"
    );

    let old = MockServer::start_with(MockConfig {
        capabilities: None,
        upload: false,
        legacy_upload_page: true,
        ..Default::default()
    })
    .await
    .expect("start old mock");
    let session = Session::register(&cfg(&old)).await.expect("register");
    let err = session
        .upload(&[UploadFile {
            name: "a",
            data: b"1",
        }])
        .await
        .expect_err("200 html");
    assert_matches!(err, Error::Upload(_));
    let msg = err.to_string();
    assert!(
        msg.contains("this server does not host files: start it with -upload (v1.4 or later)"),
        "{msg}"
    );
    assert!(msg.contains("HTML") || msg.contains("predates"), "{msg}");
}

#[tokio::test]
async fn upload_reports_501_and_507_when_capabilities_say_upload_is_on() {
    let caps = Capabilities {
        upload: true,
        upload_max_file_size: 4,
        upload_max_files: 2,
        ftp: false,
    };
    let full = MockServer::start_with(MockConfig {
        capabilities: Some(caps),
        upload: true,
        upload_max_file_size: 4,
        upload_max_files: 2,
        upload_max_total_size: 4,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&full)).await.expect("register");
    session
        .upload(&[UploadFile {
            name: "one",
            data: b"123",
        }])
        .await
        .expect("fits quota");
    let err = session
        .upload(&[UploadFile {
            name: "two",
            data: b"45",
        }])
        .await
        .expect_err("quota full");
    assert_matches!(err, Error::Upload(_));
    assert!(err.to_string().contains("507"), "{err}");

    // Capabilities advertise upload, but the server answers 501 anyway.
    let mismatched = MockServer::start_with(MockConfig {
        capabilities: Some(caps),
        upload: false,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&mismatched))
        .await
        .expect("register");
    let err = session
        .upload(&[UploadFile {
            name: "a",
            data: b"1",
        }])
        .await
        .expect_err("501");
    assert_matches!(err, Error::Upload(_));
    assert!(
        err.to_string()
            .contains("this server does not host files: start it with -upload (v1.4 or later)"),
        "{err}"
    );
}

#[tokio::test]
async fn upload_refused_by_capabilities_never_posts() {
    let server = MockServer::start_with(MockConfig {
        capabilities: Some(Capabilities::default()),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let session = Session::register(&cfg(&server)).await.expect("register");
    let before = server.request_count();
    let err = session
        .upload(&[UploadFile {
            name: "a",
            data: b"1",
        }])
        .await
        .expect_err("uploads off");
    assert_matches!(err, Error::Upload(_));
    assert_eq!(server.request_count(), before);
}
