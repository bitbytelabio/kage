//! Builds the flow request and the outgoing upstream request, and sends it on the chosen transport.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderName, HeaderValue, Method, Request, Response, Uri, Version};
use hyper::body::Body as HyperBody;
use hyper_util::rt::TokioIo;
use tokio_rustls::TlsConnector;

use super::body::{HttpBody, RecvBody, declare_trailers, full_body_with_trailers, unsized_body};
use super::response::is_upstream_close;
use super::{H2Upstream, HyperH2Sender, ProxyCore, UpstreamTransport};
use crate::connection::{ConnContext, ServerConn};
use crate::detect::{
    hyper_h2_unprocessed, map_hyper_error, proto_string, uri_addr, uri_host_port, uri_hostname,
};
use crate::error::ProxyError;
use crate::flow::{FlowRequest, Headers, UpstreamHead};
use crate::upstream::{
    BoxUpstreamIo, HANDSHAKE_TIMEOUT, UpstreamRequestInfo, server_name_for_upstream,
};
use kage_http::canonical_key;

pub(super) fn build_flow_request<B>(
    req: &Request<B>,
    default_scheme: &str,
    fallback_host: &str,
) -> FlowRequest {
    let method = req.method().as_str().to_owned();
    let proto = proto_string(req.version()).to_owned();
    let header = Headers::from_http_headers(req.headers());

    let host_header = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // A target without authority takes req.Host (the Host header, else
    // the CONNECT authority).
    let uri = req.uri();
    let url = if uri.scheme().is_some() && uri.authority().is_some() {
        uri.clone()
    } else {
        absolute_uri(uri, default_scheme, [host_header, fallback_host])
    };

    let raw_host = if !host_header.is_empty() {
        host_header
    } else {
        uri.authority().map_or(fallback_host, Authority::as_str)
    };

    let mut flow_req = FlowRequest::new(method, url, proto, header, raw_host.to_owned());
    flow_req.header_order = header_order(req.headers());
    flow_req
}

/// Canonical header names of `headers` in insertion (= wire) order, without duplicates.
fn header_order(headers: &http::HeaderMap) -> Vec<String> {
    let mut order: Vec<String> = Vec::with_capacity(headers.keys_len());
    for name in headers.keys() {
        let key = canonical_key(name.as_str());
        if !order.contains(&key) {
            order.push(key);
        }
    }
    order
}

/// `uri` in absolute form: a missing scheme becomes `scheme`, a missing authority the first of
/// `hosts` that is a valid authority. Path and query keep their bytes; without a valid host the
/// target stays as received.
fn absolute_uri(uri: &Uri, scheme: &str, hosts: [&str; 2]) -> Uri {
    let mut parts = uri.clone().into_parts();
    if parts.authority.is_none() {
        let Some(authority) = hosts.iter().find_map(|h| h.parse::<Authority>().ok()) else {
            return uri.clone();
        };
        parts.authority = Some(authority);
    }
    if parts.scheme.is_none() {
        parts.scheme = Some(scheme.parse().unwrap_or(Scheme::HTTP));
    }
    if parts.path_and_query.is_none() {
        parts.path_and_query = Some(PathAndQuery::from_static("/"));
    }
    Uri::from_parts(parts).unwrap_or_else(|_| uri.clone())
}

/// `version` is the upstream version: HTTP/2 and HTTP/3 get an absolute URI and no
/// connection-specific headers; anything else is built as HTTP/1.1.
pub(super) fn build_outgoing_request(
    req: &FlowRequest,
    body: HttpBody,
    version: Version,
) -> Result<Request<HttpBody>, ProxyError> {
    let use_h2 = matches!(version, Version::HTTP_2 | Version::HTTP_3);
    let method = Method::from_bytes(req.method.as_bytes())
        .map_err(|e| ProxyError::Other(format!("invalid method: {e}")))?;

    let host_from_header = req.header.get("Host");
    let host_str = if !host_from_header.is_empty() {
        host_from_header.as_str()
    } else {
        let u = uri_host_port(&req.url);
        if !u.is_empty() {
            u
        } else {
            req.raw.host.as_str()
        }
    };
    // An edited Host (Intercept, rewrite rule, hook) on HTTP/2 and HTTP/3: a valid authority
    // becomes :authority; anything else goes out as a literal `host` field beside it.
    let url_authority = req.url.authority().map_or("", Authority::as_str);
    let host_edit = (use_h2
        && !host_from_header.is_empty()
        && !host_from_header.eq_ignore_ascii_case(url_authority))
    .then_some(host_from_header.as_str());
    let edit_authority = host_edit.and_then(|h| h.parse::<Authority>().ok());
    let raw_host_field = host_edit.is_some() && edit_authority.is_none();
    let uri = if use_h2 {
        if req.url.scheme().is_some() {
            match edit_authority {
                Some(auth) => {
                    let mut parts = req.url.clone().into_parts();
                    parts.authority = Some(auth);
                    Uri::from_parts(parts).map_err(|e| {
                        ProxyError::Other(format!(
                            "invalid target uri {:?}: {e}",
                            req.url.to_string()
                        ))
                    })?
                }
                None => req.url.clone(),
            }
        } else {
            let mut parts = req.url.clone().into_parts();
            parts.scheme = Some(Scheme::HTTPS);
            if parts.authority.is_none() {
                let auth = (!host_str.is_empty())
                    .then(|| host_str.parse::<Authority>().ok())
                    .flatten()
                    .or_else(|| {
                        (!req.raw.host.is_empty())
                            .then(|| req.raw.host.parse::<Authority>().ok())
                            .flatten()
                    });
                if let Some(auth) = auth {
                    parts.authority = Some(auth);
                }
            }
            if parts.path_and_query.is_none() {
                parts.path_and_query = Some(PathAndQuery::from_static("/"));
            }
            Uri::from_parts(parts).map_err(|e| {
                ProxyError::Other(format!("invalid target uri {:?}: {e}", req.url.to_string()))
            })?
        }
    } else {
        Uri::from(
            req.url
                .path_and_query()
                .cloned()
                .unwrap_or_else(|| PathAndQuery::from_static("/")),
        )
    };

    let mut builder = Request::builder().method(method).uri(uri);
    builder = builder.version(if use_h2 { version } else { Version::HTTP_11 });

    // HTTP/1.1 trailers ride on chunked coding: a sized body would be framed by its length.
    let has_req_trailers = req.trailers.as_ref().is_some_and(|t| !t.is_empty());
    let body = if has_req_trailers && !use_h2 {
        unsized_body(body)
    } else {
        body
    };
    let mut out_req = builder
        .body(body)
        .map_err(|e| ProxyError::Other(format!("build upstream request: {e}")))?;

    let exact_len = out_req.body().size_hint().exact();
    let is_asterisk_uri = out_req
        .uri()
        .path_and_query()
        .is_some_and(|p| p.as_str() == "*");
    let uri_has_authority = out_req.uri().authority().is_some();
    let headers = out_req.headers_mut();
    if (!use_h2 || (is_asterisk_uri && !uri_has_authority))
        && !host_str.is_empty()
        && let Ok(hv) = HeaderValue::from_str(host_str)
    {
        headers.insert(http::header::HOST, hv);
    } else if raw_host_field
        && let Some(v) = req.header.values("Host").first()
        && let Ok(hv) = HeaderValue::from_bytes(v)
    {
        headers.insert(http::header::HOST, hv);
    }

    // Collect hop-by-hop headers nominated in `Connection: ...` per RFC 9110 §7.6.1.
    let nominated_hop =
        kage_http::connection_nominated(req.header.values("Connection").iter().map(Vec::as_slice));

    // For buffered bodies on POST/PUT/PATCH, ensure Content-Length is set (even if 0); it keeps
    // the client's position when the client sent one. Skip Content-Length on HTTP/1.1 when
    // request trailers are present so hyper uses chunked encoding (taking precedence over
    // keep_length).
    // An Intercept edit may keep the Content-Length it typed.
    let h1_req_trailers = has_req_trailers && !use_h2;
    let typed_length = match req.header.values("Content-Length").first() {
        Some(v) if req.keep_length && !h1_req_trailers => {
            let text = String::from_utf8_lossy(v);
            let n: u64 = text.trim().parse().map_err(|_| {
                ProxyError::Other(format!("Content-Length {text:?} is not a number"))
            })?;
            Some(HeaderValue::from(n))
        }
        _ => None,
    };
    let content_length = typed_length.or_else(|| {
        exact_len
            .filter(|&exact| {
                !h1_req_trailers
                    && (exact > 0 || matches!(req.method.as_str(), "POST" | "PUT" | "PATCH"))
            })
            .and_then(|exact| HeaderValue::from_str(&exact.to_string()).ok())
    });
    let mut content_length_pending = content_length.is_some();
    // Client wire order first, then names an addon added (sorted).
    let extra = req
        .header
        .iter()
        .map(|(k, _)| k)
        .filter(|k| !req.header_order.iter().any(|o| o == k));
    let names = req.header_order.iter().map(String::as_str).chain(extra);
    for k in names {
        if k.eq_ignore_ascii_case("Content-Length") {
            if let Some(cl) = content_length.clone().filter(|_| content_length_pending) {
                headers.insert(http::header::CONTENT_LENGTH, cl);
                content_length_pending = false;
            }
            continue;
        }
        let vs = req.header.values(k);
        if vs.is_empty()
            || k.eq_ignore_ascii_case("Host")
            || k.eq_ignore_ascii_case("Transfer-Encoding")
            || k.eq_ignore_ascii_case("Connection")
            || k.eq_ignore_ascii_case("Keep-Alive")
            || k.eq_ignore_ascii_case("Proxy-Connection")
            || k.eq_ignore_ascii_case("Upgrade")
            || nominated_hop.iter().any(|h| k.eq_ignore_ascii_case(h))
        {
            continue;
        }
        // An explicit empty `User-Agent: ""` omits the header entirely.
        if k.eq_ignore_ascii_case("User-Agent") && vs.len() == 1 && vs[0].is_empty() {
            continue;
        }
        if let Ok(name) = HeaderName::from_bytes(k.as_bytes()) {
            for v in vs {
                if let Ok(val) = HeaderValue::from_bytes(v) {
                    headers.append(name.clone(), val);
                }
            }
        }
    }

    if let Some(cl) = content_length.filter(|_| content_length_pending) {
        headers.insert(http::header::CONTENT_LENGTH, cl);
    }
    if h1_req_trailers {
        headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        declare_trailers(
            headers,
            req.trailers.iter().flat_map(|t| t.iter().map(|(k, _)| k)),
        );
    }
    if use_h2 {
        // HTTP/2 and HTTP/3 forbid connection-specific headers and require lowercase "trailers"
        // for TE (RFC 9113 §8.2.2, RFC 9114 §4.2).
        let has_te = headers.contains_key(http::header::TE);
        let te_trailers = headers
            .get_all(http::header::TE)
            .iter()
            .all(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
        if !te_trailers {
            headers.remove(http::header::TE);
        } else if has_te {
            headers.insert(http::header::TE, HeaderValue::from_static("trailers"));
        }
    }

    Ok(out_req)
}

/// The head of `req` as the transport sends it. Header names and values share the storage of
/// `req`.
pub(super) fn upstream_head(req: &Request<HttpBody>) -> UpstreamHead {
    let mut headers = req.headers().clone();
    let version = req.version();
    // hyper frames an HTTP/1.1 body of unknown length with chunked coding, except on the
    // methods it sends without a body then.
    if version == Version::HTTP_11
        && !headers.contains_key(http::header::CONTENT_LENGTH)
        && !headers.contains_key(http::header::TRANSFER_ENCODING)
        && req.body().size_hint().exact().is_none()
        && !matches!(*req.method(), Method::GET | Method::HEAD | Method::CONNECT)
    {
        headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    UpstreamHead {
        version,
        authority: match version {
            Version::HTTP_2 | Version::HTTP_3 => req.uri().authority().cloned(),
            _ => None,
        },
        headers,
    }
}

/// A failed upstream send: the error, whether the server cannot have processed the
/// request (RFC 9113 §8.7), and optionally the unsent request itself (for non-buffered streams).
pub(crate) struct SendFailure {
    pub(crate) err: ProxyError,
    pub(crate) unprocessed: bool,
    pub(crate) unsent_req: Option<Box<Request<HttpBody>>>,
}

/// Sends on the live HTTP/2 upstream; a request the server did not process is resent once on
/// a redialed connection when either the unsent request was returned or its body is replayable.
async fn send_h2<S, F, Fut>(
    up: &H2Upstream<S>,
    flow_req: &FlowRequest,
    req: Request<HttpBody>,
    replay: Option<Bytes>,
    send: F,
) -> Result<Response<RecvBody>, ProxyError>
where
    S: Clone,
    F: Fn(S, Request<HttpBody>) -> Fut,
    Fut: Future<Output = Result<Response<RecvBody>, SendFailure>>,
{
    let (generation, sender) = up.current().await;
    let failure = match send(sender, req).await {
        Ok(resp) => return Ok(resp),
        Err(f) => f,
    };
    if !failure.unprocessed {
        return Err(failure.err);
    }
    let retry_req = match failure.unsent_req {
        Some(unsent) => *unsent,
        None => {
            let Some(body) = replay else {
                return Err(failure.err);
            };
            let trailers = flow_req
                .trailers
                .as_ref()
                .filter(|t| !t.is_empty())
                .map(Headers::to_http_headers);
            build_outgoing_request(
                flow_req,
                full_body_with_trailers(body, trailers),
                Version::HTTP_2,
            )?
        }
    };
    tracing::debug!(err = %failure.err, "upstream h2 did not process the request, redialing");
    let sender = up.redial(generation).await?;
    send(sender, retry_req).await.map_err(|f| f.err)
}

/// `replay` is the request body when it was fully buffered, so a request the server did not
/// process can be resent on a redialed HTTP/2 connection.
pub(super) async fn send_on_transport(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    transport: &UpstreamTransport,
    flow_req: &FlowRequest,
    outgoing_req: Request<HttpBody>,
    replay: Option<Bytes>,
) -> Result<Response<RecvBody>, ProxyError> {
    let is_head = flow_req.method.eq_ignore_ascii_case("HEAD");
    let resp = match transport {
        UpstreamTransport::H3(up) => {
            let sender = up.sender().await?;
            return sender
                .send(outgoing_req)
                .await
                .map(|r| r.map(RecvBody::H3))
                .map_err(|e| ProxyError::UpstreamDial(format!("http/3 upstream: {e}")));
        }
        #[cfg(feature = "browser-fingerprint")]
        UpstreamTransport::MitmH2Mirror(up) => {
            return send_h2(
                up,
                flow_req,
                outgoing_req,
                replay,
                crate::fingerprint::h2client::send_request,
            )
            .await;
        }
        UpstreamTransport::MitmH2(up) => {
            return send_h2(
                up,
                flow_req,
                outgoing_req,
                replay,
                |mut s: HyperH2Sender, req| async move {
                    if let Err(e) = s.ready().await {
                        return Err(SendFailure {
                            unprocessed: true,
                            err: map_hyper_error(&e, is_head),
                            unsent_req: Some(Box::new(req)),
                        });
                    }
                    s.try_send_request(req)
                        .await
                        .map(|r| r.map(RecvBody::Hyper))
                        .map_err(|mut e| {
                            // hyper hands the request back only when it never sent it.
                            let unsent_req = e.take_message().map(Box::new);
                            let returned = unsent_req.is_some();
                            let e = e.into_error();
                            SendFailure {
                                unprocessed: returned || hyper_h2_unprocessed(&e),
                                err: map_hyper_error(&e, is_head),
                                unsent_req,
                            }
                        })
                },
            )
            .await;
        }
        UpstreamTransport::MitmH1(up) => {
            let mut guard = up.sender.lock().await;
            let need_dial = match guard.as_mut() {
                Some(s) if !s.is_closed() => s.ready().await.is_err(),
                _ => true,
            };
            if need_dial {
                *guard = None;
                let Some(dial) = &up.dial else {
                    return Err(ProxyError::UpstreamDial(
                        "upstream MITM connection closed".to_owned(),
                    ));
                };
                let mut fresh = dial().await?;
                fresh
                    .ready()
                    .await
                    .map_err(|e| map_hyper_error(&e, is_head))?;
                *guard = Some(fresh);
            }
            guard
                .as_mut()
                .expect("sender populated above")
                .send_request(outgoing_req)
                .await
                .map_err(|e| map_hyper_error(&e, is_head))
        }
        UpstreamTransport::PooledH1(up) => up.send(outgoing_req, is_head).await,
        UpstreamTransport::PlainHttp(pool) => {
            // Resolve the dynamic upstream proxy first and key connections by `(scheme,
            // host:port, upstream_proxy_url)`, so a changed upstream proxy or host dials anew.
            let target_addr = uri_addr(&flow_req.url);
            let scheme = flow_req.url.scheme_str().unwrap_or("").to_ascii_lowercase();
            let info = UpstreamRequestInfo {
                method: flow_req.method.clone(),
                host: uri_host_port(&flow_req.url).to_owned(),
                url: flow_req.url.clone(),
            };
            let proxy_url = core.resolve_upstream_proxy(&info)?;
            let is_https = scheme == "https";
            let key = (
                scheme,
                target_addr.clone(),
                proxy_url.as_ref().map(ToString::to_string),
            );
            let mut sender = loop {
                match pool.take(&key) {
                    Some((mut s, conn)) => {
                        if s.ready().await.is_ok() {
                            // The client's last request may have gone to another server.
                            if let Some(conn) = conn {
                                conn_ctx.set_server_conn(conn);
                            }
                            break s;
                        }
                    }
                    None => {
                        break dial_plain_h1(
                            core,
                            conn_ctx,
                            flow_req,
                            proxy_url.as_ref(),
                            &target_addr,
                            is_https,
                            is_head,
                        )
                        .await?;
                    }
                }
            };
            sender
                .ready()
                .await
                .map_err(|e| map_hyper_error(&e, is_head))?;
            let resp = sender
                .send_request(outgoing_req)
                .await
                .map_err(|e| map_hyper_error(&e, is_head))?;
            if !is_upstream_close(&resp) {
                pool.put(key, (sender, conn_ctx.server_conn()));
            }
            Ok(resp)
        }
    };
    resp.map(|r| r.map(RecvBody::Hyper))
}

/// A fresh plain-HTTP/1.1 upstream (TLS for https) to `target_addr`, with the server hooks.
async fn dial_plain_h1(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    flow_req: &FlowRequest,
    proxy_url: Option<&url::Url>,
    target_addr: &str,
    is_https: bool,
    is_head: bool,
) -> Result<hyper::client::conn::http1::SendRequest<HttpBody>, ProxyError> {
    let conn = core.dial(proxy_url, target_addr).await?;

    let server_conn = Arc::new(ServerConn::new(
        target_addr.to_owned(),
        conn.local_addr_opt(),
        conn.peer_addr_opt(),
    ));
    conn_ctx.set_server_conn(server_conn);
    for addon in core.addons_snapshot() {
        addon.server_connected(conn_ctx);
    }

    let io: BoxUpstreamIo = if is_https {
        let cfg = core.upstream_tls_config(target_addr, vec![b"http/1.1".to_vec()])?;
        let host = uri_hostname(&flow_req.url);
        let server_name = server_name_for_upstream(host, host)?;
        let tls = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TlsConnector::from(Arc::new(cfg)).connect(server_name, conn),
        )
        .await
        .map_err(|_| ProxyError::Tls("upstream tls handshake: timed out".to_owned()))?
        .map_err(|e| ProxyError::Tls(format!("upstream tls handshake: {e}")))?;
        Box::new(tls)
    } else {
        conn
    };

    let (sender, h1_conn) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .preserve_header_case(true)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|e| map_hyper_error(&e, is_head))?;

    let ctx_close = Arc::clone(conn_ctx);
    let core_close = Arc::clone(core);
    tokio::spawn(async move {
        let _ = h1_conn.await;
        for addon in core_close.addons_snapshot() {
            addon.server_disconnected(&ctx_close);
        }
    });
    Ok(sender)
}

/// Sends the request on a connection of its own; returns the response and the address that
/// connection reached.
pub(super) async fn send_separate_upstream(
    core: &Arc<ProxyCore>,
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))] conn_ctx: &Arc<
        ConnContext,
    >,
    flow_req: &FlowRequest,
    outgoing_req: Request<HttpBody>,
) -> Result<(Response<RecvBody>, Option<SocketAddr>), ProxyError> {
    let is_head = flow_req.method.eq_ignore_ascii_case("HEAD");
    let target_addr = uri_addr(&flow_req.url);
    let info = UpstreamRequestInfo {
        method: flow_req.method.clone(),
        host: uri_host_port(&flow_req.url).to_owned(),
        url: flow_req.url.clone(),
    };
    let proxy_url = core.resolve_upstream_proxy(&info)?;
    let plain = core.dial(proxy_url.as_ref(), &target_addr).await?;

    let is_https = flow_req
        .url
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    let io: BoxUpstreamIo = if is_https {
        let host = uri_hostname(&flow_req.url);
        #[cfg(feature = "browser-fingerprint")]
        let plain = match conn_ctx.client_hello() {
            Some(spec) if core.mirror_ok(&target_addr) => {
                let alpn = [b"http/1.1".to_vec()];
                let mirrored = tokio::time::timeout(
                    HANDSHAKE_TIMEOUT,
                    crate::fingerprint::tls::connect(plain, spec, host, &alpn, &core.tls_policy()),
                )
                .await
                .unwrap_or_else(|_| {
                    Err(ProxyError::Tls(
                        "upstream tls handshake: timed out".to_owned(),
                    ))
                });
                match mirrored {
                    Ok(tls) => return send_h1(Box::new(tls), outgoing_req, is_head).await,
                    Err(err) => {
                        tracing::debug!(
                            "mirrored separate upstream TLS failed, using rustls: {err}"
                        );
                        core.dial(proxy_url.as_ref(), &target_addr).await?
                    }
                }
            }
            _ => plain,
        };
        let cfg = core.upstream_tls_config(&target_addr, vec![b"http/1.1".to_vec()])?;
        let connector = TlsConnector::from(Arc::new(cfg));
        let server_name = server_name_for_upstream(host, host)?;
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, plain))
            .await
            .map_err(|_| ProxyError::Tls("upstream tls handshake: timed out".to_owned()))?
            .map_err(|e| ProxyError::Tls(format!("separate upstream tls handshake: {e}")))?;
        Box::new(tls)
    } else {
        plain
    };
    send_h1(io, outgoing_req, is_head).await
}

/// Sends one request over a fresh HTTP/1.1 connection on `io`.
async fn send_h1(
    io: BoxUpstreamIo,
    outgoing_req: Request<HttpBody>,
    is_head: bool,
) -> Result<(Response<RecvBody>, Option<SocketAddr>), ProxyError> {
    let peer = io.peer_addr_opt();
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .preserve_header_case(true)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|e| map_hyper_error(&e, is_head))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .ready()
        .await
        .map_err(|e| map_hyper_error(&e, is_head))?;
    sender
        .send_request(outgoing_req)
        .await
        .map(|r| (r.map(RecvBody::Hyper), peer))
        .map_err(|e| map_hyper_error(&e, is_head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::body::full_body;

    fn flow(url: &str, host: &str) -> FlowRequest {
        let mut header = Headers::new();
        header.set("Host", host.as_bytes().to_vec());
        FlowRequest::new(
            "GET".to_owned(),
            url.parse().expect("url"),
            "HTTP/2.0".to_owned(),
            header,
            host.to_owned(),
        )
    }

    fn build(req: &FlowRequest, version: Version) -> Request<HttpBody> {
        build_outgoing_request(req, full_body(Vec::new()), version).expect("request")
    }

    #[test]
    fn h2_edited_host_becomes_authority() {
        let out = build(
            &flow("https://a.example/x", "b.example:8443"),
            Version::HTTP_2,
        );
        assert_eq!(out.uri().to_string(), "https://b.example:8443/x");
        assert!(out.headers().get(http::header::HOST).is_none());
    }

    #[test]
    fn h3_edited_host_becomes_authority() {
        let out = build(
            &flow("https://a.example/x", "b.example:8443"),
            Version::HTTP_3,
        );
        assert_eq!(out.uri().to_string(), "https://b.example:8443/x");
        assert!(out.headers().get(http::header::HOST).is_none());
    }

    #[test]
    fn h2_invalid_host_payload_sent_as_host_field() {
        let out = build(
            &flow("https://a.example/x", "evil.example/x"),
            Version::HTTP_2,
        );
        assert_eq!(out.uri().to_string(), "https://a.example/x");
        assert_eq!(out.headers()[http::header::HOST], "evil.example/x");
    }

    #[test]
    fn h2_unedited_host_sends_no_host_field() {
        let out = build(&flow("https://a.example/x", "A.example"), Version::HTTP_2);
        assert_eq!(out.uri().to_string(), "https://a.example/x");
        assert!(out.headers().get(http::header::HOST).is_none());
    }

    #[test]
    fn http1_request_trailers_are_chunked_and_declared() {
        let mut req = flow("https://a.example/x", "a.example");
        req.method = "POST".to_owned();
        let mut trailers = Headers::new();
        trailers.set("x-checksum", b"1".to_vec());
        let body = full_body_with_trailers(b"hello".to_vec(), Some(trailers.to_http_headers()));
        req.trailers = Some(trailers);
        let out = build_outgoing_request(&req, body, Version::HTTP_11).expect("request");
        assert!(out.headers().get(http::header::CONTENT_LENGTH).is_none());
        assert_eq!(out.headers()[http::header::TRAILER], "x-checksum");
        assert_eq!(out.body().size_hint().exact(), None);
    }

    #[test]
    fn h2_request_trailers_keep_content_length() {
        let mut req = flow("https://a.example/x", "a.example");
        req.method = "POST".to_owned();
        let mut trailers = Headers::new();
        trailers.set("x-checksum", b"1".to_vec());
        let body = full_body_with_trailers(b"hello".to_vec(), Some(trailers.to_http_headers()));
        req.trailers = Some(trailers);
        let out = build_outgoing_request(&req, body, Version::HTTP_2).expect("request");
        assert_eq!(out.headers()[http::header::CONTENT_LENGTH], "5");
        assert!(out.headers().get(http::header::TRAILER).is_none());
    }

    #[test]
    fn http1_get_head_and_keep_length_trailers_send_chunked_on_wire() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            for (method, keep_length, payload) in [
                ("GET", false, b"hello".as_slice()),
                ("HEAD", false, b"".as_slice()),
                ("POST", true, b"hello".as_slice()),
            ] {
                let mut req = flow("http://a.example/x", "a.example");
                req.method = method.to_owned();
                if keep_length {
                    req.header.set("Content-Length", b"5".to_vec());
                    req.keep_length = true;
                }
                let mut trailers = Headers::new();
                trailers.set("x-checksum", b"1".to_vec());
                let body =
                    full_body_with_trailers(payload.to_vec(), Some(trailers.to_http_headers()));
                req.trailers = Some(trailers);
                let out = build_outgoing_request(&req, body, Version::HTTP_11).expect("request");
                assert!(
                    out.headers().get(http::header::CONTENT_LENGTH).is_none(),
                    "{method}: unexpected Content-Length"
                );
                assert_eq!(
                    out.headers()[http::header::TRANSFER_ENCODING],
                    "chunked",
                    "{method}: missing Transfer-Encoding: chunked"
                );
                assert_eq!(out.headers()[http::header::TRAILER], "x-checksum");

                let (client_io, mut server_io) = tokio::io::duplex(1 << 16);
                let server = tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = server_io.read(&mut buf).await.expect("read wire");
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if raw.ends_with(b"0\r\nx-checksum: 1\r\n\r\n") {
                            server_io
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                .await
                                .expect("write resp");
                            break;
                        }
                    }
                    String::from_utf8(raw).expect("utf-8")
                });

                let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                    .handshake(TokioIo::new(client_io))
                    .await
                    .expect("h1 handshake");
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let resp = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    sender.send_request(out),
                )
                .await
                .expect("send in time")
                .expect("send ok");
                assert_eq!(resp.status(), 200);
                let wire = tokio::time::timeout(std::time::Duration::from_secs(2), server)
                    .await
                    .expect("server in time")
                    .expect("server join");
                conn_task.abort();

                let low = wire.to_ascii_lowercase();
                assert_eq!(
                    low.matches("transfer-encoding: chunked\r\n").count(),
                    1,
                    "{method}: {wire}"
                );
                assert!(!low.contains("content-length:"), "{method}: {wire}");
                assert!(low.contains("trailer: x-checksum\r\n"), "{method}: {wire}");
                assert!(
                    low.ends_with("0\r\nx-checksum: 1\r\n\r\n"),
                    "{method}: {wire}"
                );
                if !payload.is_empty() {
                    assert!(wire.contains("5\r\nhello\r\n"), "{method}: {wire}");
                }
            }
        });
    }

    #[test]
    fn options_asterisk_populates_h2_scheme_and_authority_without_duplicate_host() {
        let mut req = flow("*", "a.example");
        req.method = "OPTIONS".to_owned();
        for ver in [Version::HTTP_2, Version::HTTP_3] {
            let out = build(&req, ver);
            assert_eq!(out.uri().scheme_str(), Some("https"));
            assert_eq!(
                out.uri().authority().map(Authority::as_str),
                Some("a.example")
            );
            assert_eq!(
                out.uri().path_and_query().map(PathAndQuery::as_str),
                Some("*")
            );
            assert!(out.headers().get(http::header::HOST).is_none());
        }

        // Invalid pentest Host edit on scheme-less `*`: falls back to raw.host for :authority
        // and emits literal Host header.
        let mut edited = flow("*", "a.example");
        edited.method = "OPTIONS".to_owned();
        edited.header.set("Host", b"evil.example/x".to_vec());
        let out = build(&edited, Version::HTTP_2);
        assert_eq!(out.uri().scheme_str(), Some("https"));
        assert_eq!(
            out.uri().authority().map(Authority::as_str),
            Some("a.example")
        );
        assert_eq!(
            out.uri().path_and_query().map(PathAndQuery::as_str),
            Some("*")
        );
        assert_eq!(out.headers()[http::header::HOST], "evil.example/x");

        // Verify hyper HTTP/2 client + server accept the built `OPTIONS *` request end-to-end.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            use hyper::service::service_fn;
            use hyper_util::rt::TokioExecutor;
            use std::convert::Infallible;

            let (client_io, server_io) = tokio::io::duplex(1 << 16);
            let server = tokio::spawn(async move {
                let svc = service_fn(|r: Request<hyper::body::Incoming>| async move {
                    assert_eq!(r.method(), Method::OPTIONS);
                    assert_eq!(r.uri().scheme_str(), Some("https"));
                    assert_eq!(
                        r.uri().authority().map(Authority::as_str),
                        Some("a.example")
                    );
                    assert_eq!(
                        r.uri().path_and_query().map(PathAndQuery::as_str),
                        Some("*")
                    );
                    Ok::<_, Infallible>(Response::new(crate::forward::empty_body()))
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(server_io), svc)
                    .await;
            });
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(client_io))
                .await
                .expect("h2 handshake");
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let out = build(&req, Version::HTTP_2);
            let resp = sender.send_request(out).await.expect("h2 OPTIONS * ok");
            assert_eq!(resp.status(), 200);
            drop(sender);
            conn_task.abort();
            server.abort();
        });
    }
}
