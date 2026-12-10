//! A loopback forwarder in front of Kage's capture proxy that adds the profile's
//! `Proxy-Authorization` to the first request of every connection.
//!
//! Chromium does not send credentials from `--proxy-server` up front (it waits for a 407), and
//! Kage's proxy never challenges: it tags a client connection by the credentials of its first
//! request (`CONNECT` or plain HTTP). The forwarder gives each browser connection that request
//! header, so the whole connection carries the profile's source tag.

use base64::Engine as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::{Error, Result};

/// Request heads larger than this are passed through untouched.
const MAX_HEAD: usize = 64 * 1024;

/// A running forwarder; stops when dropped.
pub struct TagForwarder {
    pub addr: std::net::SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for TagForwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Inserts `auth` after the request line unless the head already has a Proxy-Authorization.
fn inject(buf: &[u8], auth: &str) -> Option<Vec<u8>> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = &buf[..end];
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let has = String::from_utf8_lossy(head)
        .lines()
        .skip(1)
        .any(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:"));
    let mut out = Vec::with_capacity(buf.len() + auth.len() + 32);
    out.extend_from_slice(&buf[..line_end]);
    if !has {
        out.extend_from_slice(format!("\r\nProxy-Authorization: {auth}").as_bytes());
    }
    out.extend_from_slice(&buf[line_end..]);
    Some(out)
}

async fn serve(mut client: TcpStream, upstream: std::net::SocketAddr, auth: String) {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let first = loop {
        match client.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if let Some(b) = inject(&buf, &auth) {
            break b;
        }
        if buf.len() > MAX_HEAD {
            break std::mem::take(&mut buf);
        }
    };
    let Ok(mut up) = TcpStream::connect(upstream).await else {
        return;
    };
    let _ = up.set_nodelay(true);
    if up.write_all(&first).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
}

impl TagForwarder {
    /// Forwards `127.0.0.1:<port>` to `upstream`, adding `Basic base64(user:password)`.
    pub async fn start(upstream: std::net::SocketAddr, user: &str, password: &str) -> Result<Self> {
        let l = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| Error::Engine(format!("forwarder bind: {e}")))?;
        let addr = l.local_addr().map_err(|e| Error::Engine(e.to_string()))?;
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
        );
        let task = tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                let _ = c.set_nodelay(true);
                tokio::spawn(serve(c, upstream, auth.clone()));
            }
        });
        Ok(Self { addr, task })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_once_after_the_request_line() {
        let got = inject(
            b"CONNECT a.t:443 HTTP/1.1\r\nHost: a.t:443\r\n\r\n",
            "Basic x",
        )
        .unwrap();
        assert_eq!(
            got,
            b"CONNECT a.t:443 HTTP/1.1\r\nProxy-Authorization: Basic x\r\nHost: a.t:443\r\n\r\n"
        );
        let kept = b"GET http://a.t/ HTTP/1.1\r\nproxy-authorization: Basic y\r\n\r\nbody";
        assert_eq!(inject(kept, "Basic x").unwrap(), kept.to_vec());
        assert!(inject(b"GET / HTTP/1.1\r\nHost: a", "Basic x").is_none());
    }

    #[tokio::test]
    async fn forwards_with_the_header_then_pipes() {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut s, _) = up.accept().await.unwrap();
            let mut b = vec![0u8; 1024];
            let n = s.read(&mut b).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\npong").await.unwrap();
            String::from_utf8_lossy(&b[..n]).into_owned()
        });
        let f = TagForwarder::start(up_addr, "k", "profile-alice")
            .await
            .unwrap();
        let mut c = TcpStream::connect(f.addr).await.unwrap();
        c.write_all(b"GET http://a.t/ HTTP/1.1\r\nHost: a.t\r\n\r\n")
            .await
            .unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), c.read_to_end(&mut reply))
            .await;
        let head = seen.await.unwrap();
        assert!(
            head.contains("Proxy-Authorization: Basic azpwcm9maWxlLWFsaWNl\r\n"),
            "{head}"
        );
        assert!(String::from_utf8_lossy(&reply).ends_with("pong"));
    }
}
