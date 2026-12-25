//! The failure hook: a tagged request to a closed port calls it once.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kage_proxy::{FailedRequest, FailureHook, Traffic, TrafficOptions};
use tokio::net::TcpListener;

fn temp_dir(prefix: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "kage-failure-hook-{prefix}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[tokio::test]
async fn tagged_request_to_closed_port_calls_hook_once() {
    let dir = temp_dir("closed");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = listener.local_addr().expect("proxy addr");
    let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
    let seen: Arc<Mutex<Vec<(String, String, String)>>> = Arc::default();
    let s = Arc::clone(&seen);
    let hook: FailureHook = Arc::new(move |r: &FailedRequest<'_>| {
        s.lock()
            .expect("lock")
            .push((r.tag.to_owned(), r.method.to_owned(), r.url.clone()));
    });
    tr.set_failure_hook(Some(hook));
    let bg = Arc::clone(&tr);
    let proxy_task = tokio::spawn(async move {
        bg.serve_tagged(listener, "tag").await;
    });
    let proxy = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .proxy(reqwest::Proxy::all(&proxy).expect("proxy url"))
        .build()
        .expect("client");

    // A port with no listener: the upstream dial fails.
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind closed");
    let closed_port = closed.local_addr().expect("closed addr").port();
    drop(closed);
    let url = format!("http://127.0.0.1:{closed_port}/gone");
    let _ = client.get(&url).send().await;

    let got = seen.lock().expect("lock").clone();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, "tag");
    assert_eq!(got[0].1, "GET");
    assert_eq!(got[0].2, url);

    proxy_task.abort();
    drop(client);
    tr.close().expect("close");
    let _ = std::fs::remove_dir_all(&dir);
}
