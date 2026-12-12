//! `http://<service address>/` of a userspace network (WireGuard tunnel, `kage run`): a page
//! that hands the device kage's CA certificate.

use std::path::PathBuf;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use netstack_smoltcp::TcpStream;

/// A device gets this long to fetch the page and the certificate on one connection.
const CONN_TIMEOUT: Duration = Duration::from_secs(60);

const PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>kage — install the CA certificate</title>
</head>
<body style="font-family: system-ui, sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.5">
<h1>kage — install the CA certificate</h1>
<p>This device's traffic goes through kage. Install and trust its CA certificate so HTTPS
can be recorded.</p>
<p><a href="/ca.pem" style="font-size: 1.25rem">Download the CA certificate</a></p>
<h2>iOS / iPadOS</h2>
<ol>
<li>Open this page in Safari and tap the link above, then allow the profile download.</li>
<li>Settings → General → VPN &amp; Device Management → install the downloaded profile.</li>
<li>Settings → General → About → Certificate Trust Settings → enable full trust for the
certificate.</li>
</ol>
<h2>Android</h2>
<ol>
<li>Tap the link above to download the certificate.</li>
<li>Settings → Security → Encryption &amp; credentials → Install a certificate → CA
certificate, then pick the downloaded file.</li>
</ol>
</body>
</html>
"#;

fn respond(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body.into()));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

async fn route(req: Request<Incoming>, ca_path: PathBuf) -> Response<Full<Bytes>> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return respond(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            "method not allowed",
        );
    }
    match req.uri().path() {
        "/" => respond(StatusCode::OK, "text/html; charset=utf-8", PAGE),
        "/ca.pem" | "/ca.crt" => match tokio::fs::read(&ca_path).await {
            Ok(pem) => {
                let mut resp = respond(StatusCode::OK, "application/x-x509-ca-cert", pem);
                resp.headers_mut().insert(
                    CONTENT_DISPOSITION,
                    HeaderValue::from_static(r#"attachment; filename="kage-ca-cert.pem""#),
                );
                resp
            }
            Err(_) => respond(
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain; charset=utf-8",
                "CA certificate unavailable",
            ),
        },
        _ => respond(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "not found",
        ),
    }
}

/// Serves the onboarding page on one tunnel TCP connection to port 80.
pub(super) async fn serve(stream: TcpStream, ca_path: PathBuf) {
    let svc = service_fn(move |req| {
        let ca_path = ca_path.clone();
        async move { Ok::<_, !>(route(req, ca_path).await) }
    });
    let conn = http1::Builder::new().serve_connection(TokioIo::new(stream), svc);
    if let Ok(Err(err)) = tokio::time::timeout(CONN_TIMEOUT, conn).await {
        tracing::debug!("[traffic/netstack] onboarding page: {err}");
    }
}
