//! Shared harness of the kage end-to-end tests: one isolated project per test (data dir,
//! runtime and state dirs, a free proxy port) driving the real `kage` and `kaged` binaries.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use serde_json::Value;

/// Builds `kaged` once and returns its path.
pub(crate) fn kaged() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let status = Command::new(env!("CARGO"))
            .args(["build", "-q", "-p", "kage-daemon", "--bin", "kaged"])
            .status()
            .expect("cargo build kaged");
        assert!(status.success());
        let bin = PathBuf::from(env!("CARGO_BIN_EXE_kage"));
        let p = bin.with_file_name("kaged");
        assert!(p.is_file(), "{}", p.display());
        p
    })
    .clone()
}

/// One isolated project: its data dir, runtime and state dirs, and a free proxy port.
pub(crate) struct Project {
    pub(crate) root: PathBuf,
    pub(crate) data: PathBuf,
}

impl Project {
    pub(crate) fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("kage-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("proj/kage-data");
        std::fs::create_dir_all(data.join("_kaged")).unwrap();
        std::fs::create_dir_all(root.join("run")).unwrap();
        std::fs::create_dir_all(root.join("proj/sub/deeper")).unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        std::fs::write(data.join("_kaged/proxy.addr"), format!("127.0.0.1:{port}")).unwrap();
        let data = std::fs::canonicalize(&data).unwrap();
        Self { root, data }
    }

    pub(crate) fn cmd(&self, session: &str, cwd: Option<&Path>) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kage"));
        c.env("KAGED", kaged())
            .env("XDG_RUNTIME_DIR", self.root.join("run"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("KAGE_CONFIG_DIR", self.root.join("config"))
            .env_remove("KAGE_DATA")
            .env_remove("KAGE_SESSION")
            .env("PI_SESSION_ID", session)
            .current_dir(cwd.unwrap_or(&self.root.join("proj")));
        c
    }

    pub(crate) fn kage(&self, session: &str, args: &[&str]) -> Output {
        self.cmd(session, None)
            .args(args)
            .output()
            .expect("run kage")
    }

    pub(crate) fn ok(&self, session: &str, args: &[&str]) -> String {
        let out = self.kage(session, args);
        assert!(
            out.status.success(),
            "kage {args:?} → {:?}\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    pub(crate) fn json(&self, session: &str, args: &[&str]) -> Value {
        serde_json::from_str(self.ok(session, args).trim()).expect("JSON")
    }

    pub(crate) fn pid(&self) -> u64 {
        self.json("probe", &["daemon", "status"])["pid"]
            .as_u64()
            .unwrap()
    }

    pub(crate) fn proxy(&self) -> String {
        self.json("probe", &["daemon", "status"])["proxy"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    pub(crate) fn stop(&self) {
        let _ = self.kage("probe", &["daemon", "stop", "--force"]);
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub(crate) fn lines(s: &str) -> Vec<Value> {
    s.lines()
        .map(|l| serde_json::from_str(l).expect("NDJSON line"))
        .collect()
}

/// A tiny HTTP/1.1 server answering every request with `body`.
pub(crate) fn http_server(body: Vec<u8>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let body = body.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body);
            });
        }
    });
    port
}

pub(crate) fn curl(proxy: &str, tag: &str, url: &str) {
    let proxy = proxy.replace("http://", &format!("http://k:{tag}@"));
    let out = Command::new("curl")
        .args([
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-x",
            &proxy,
            url,
        ])
        .output()
        .expect("curl");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "200",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// One request a [`Target`] received.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) line: String,
    pub(crate) headers: Vec<(String, String)>,
    /// The body, lossily decoded.
    pub(crate) body: String,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A target web app: `route(request)` returns `(status, content type, body)`; every request is
/// recorded.
pub(crate) struct Target {
    pub(crate) port: u16,
    pub(crate) seen: std::sync::Arc<std::sync::Mutex<Vec<Seen>>>,
}

impl Target {
    pub(crate) fn start(
        route: impl Fn(&Seen) -> (u16, &'static str, String) + Send + Sync + 'static,
    ) -> Self {
        Self::start_full(move |r| {
            let (status, ct, body) = route(r);
            (status, ct, Vec::new(), body)
        })
    }

    /// [`Self::start`] whose route also returns extra response headers.
    pub(crate) fn start_full(
        route: impl Fn(&Seen) -> (u16, &'static str, Vec<(String, String)>, String)
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (s2, route) = (std::sync::Arc::clone(&seen), std::sync::Arc::new(route));
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let (seen, route) = (std::sync::Arc::clone(&s2), std::sync::Arc::clone(&route));
                std::thread::spawn(move || {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut headers = Vec::new();
                    let mut len = 0usize;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = h.trim_end().split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                len = v.trim().parse().unwrap_or(0);
                            }
                            headers.push((k.trim().to_owned(), v.trim().to_owned()));
                        }
                    }
                    let mut body = vec![0u8; len];
                    let _ = r.read_exact(&mut body);
                    let req = Seen {
                        line: line.trim_end().to_owned(),
                        headers,
                        body: String::from_utf8_lossy(&body).into_owned(),
                    };
                    let (status, ct, extra, body) = route(&req);
                    seen.lock().unwrap().push(req);
                    let extra: String =
                        extra.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
                    let head = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nServer: TestApp/1.2.3\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes());
                    let _ = s.write_all(body.as_bytes());
                });
            }
        });
        Self { port, seen }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    pub(crate) fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}
