//! Measuring the server's id lengths and checking everything a payload needs end to end.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use reqwest::header::{HOST, HeaderValue};
use serde::Serialize;
use serde_json::json;
use tokio::task::JoinSet;

use crate::id::{self, IdLengths};
use crate::{Config, Error, Session, Source, connect_parts, http_raw, status_error};

/// What the server offers, as reported by a server check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServerCheck {
    /// The lengths the server uses: measured, else `cfg.lengths` when it cannot be measured and a hit arrived with them.
    pub lengths: IdLengths,
    pub capabilities: Option<crate::Capabilities>,
    /// `-dynamic-resp`: a payload URL can choose the HTTP answer.
    pub dynamic_response: bool,
    /// `-wildcard`: names without an id are recorded.
    pub wildcard: bool,
    /// One per domain, the server's host first.
    pub domains: Vec<DomainCheck>,
    /// The TCP listeners, `None` when a proxy is configured (they are not reachable through it).
    pub listeners: Option<Vec<Listener>>,
}

/// One checked domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainCheck {
    pub domain: String,
    /// An HTTP request to a payload host of this domain, sent to the server's URL, came back from a poll.
    pub http: bool,
    /// Looking a payload host up with this machine's resolver came back from a poll: the domain is delegated to the server.
    /// `None` with a proxy.
    pub dns: Option<bool>,
}

/// One TCP listener check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listener {
    pub name: &'static str,
    pub port: u16,
    pub reachable: bool,
}

const LISTENERS: [(&str, u16); 7] = [
    ("smtp", 25),
    ("smtps", 465),
    ("submission", 587),
    ("ldap", 389),
    ("ftp", 21),
    ("ftps", 990),
    ("smb", 445),
];

/// Measures the server's id lengths (interactsh-facts.md, "Ids"). Uses `cfg.server`, `token`,
/// `proxy`, `resolve`; ignores `cfg.lengths`. Every request goes to the server's own URL,
/// payload hosts only appear in the `Host` header.
pub async fn detect_lengths(cfg: &Config) -> Result<IdLengths, Error> {
    let (client, endpoint, token) = connect_parts(cfg)?;
    let domain = endpoint.host.clone();

    // Reflection answers with the reversed label when it holds an id: a binary search over the
    // label length finds the total length.
    let mut lo = 6usize;
    let mut hi = 63usize;
    if !reflects(&client, &endpoint, token.as_ref(), &domain, 63).await? {
        return Err(Error::Lengths(
            "the server reflects nothing on /x.json (is it started with -default-http-response?): id lengths cannot be measured; pass --correlation-id-length and --correlation-id-nonce-length".into(),
        ));
    }
    while lo < hi {
        let mid = (lo + hi) / 2;
        if reflects(&client, &endpoint, token.as_ref(), &domain, mid).await? {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    let total = lo;

    let key = crate::crypto::generate_key()?;
    let public_key = crate::crypto::public_key_field(&key)?;
    let secret = uuid::Uuid::new_v4().to_string();
    let register_url = endpoint.url("/register");
    let deregister_url = endpoint.url("/deregister");
    let poll_url = endpoint.url("/poll");

    let mut registered = Vec::new();
    let outcome = measure_split(
        &client,
        &endpoint,
        token.as_ref(),
        &register_url,
        &poll_url,
        &domain,
        total,
        &public_key,
        &secret,
        &mut registered,
    )
    .await;
    let cleanup = deregister_prefixes(
        &client,
        &deregister_url,
        token.as_ref(),
        &secret,
        &registered,
    )
    .await;
    match outcome {
        Ok(correlation) => {
            cleanup?;
            IdLengths::new(correlation, total - correlation)
        }
        Err(e) => {
            let _ = cleanup;
            Err(e)
        }
    }
}

async fn reflects(
    client: &reqwest::Client,
    endpoint: &crate::Endpoint,
    token: Option<&HeaderValue>,
    domain: &str,
    label_len: usize,
) -> Result<bool, Error> {
    let label = id::shared_label(label_len)?;
    let host = format!("{label}.{domain}");
    let req = client.get(endpoint.url("/x.json")).header(HOST, host);
    let (status, body) = http_raw(token, req).await?;
    if !status.is_success() {
        return Ok(false);
    }
    Ok(serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["data"].as_str().map(|d| !d.is_empty()))
        .unwrap_or(false))
}

#[allow(clippy::too_many_arguments)]
async fn measure_split(
    client: &reqwest::Client,
    endpoint: &crate::Endpoint,
    token: Option<&HeaderValue>,
    register_url: &url::Url,
    poll_url: &url::Url,
    domain: &str,
    total: usize,
    public_key: &str,
    secret: &str,
    registered: &mut Vec<String>,
) -> Result<usize, Error> {
    let x = id::shared_label(total)?;
    let host = format!("{x}.{domain}");
    let mut registered_lens: HashSet<usize> = HashSet::new();

    // Default total (33) means the default correlation length (20): try it first to save
    // registering every prefix.
    if total == 33 {
        let cid = x[..20].to_owned();
        let ok = register_prefix(client, register_url, token, public_key, secret, &cid).await?;
        if ok {
            registered.push(cid);
            registered_lens.insert(20);
        }
        request_probe(client, endpoint, token, &host).await?;
        if let Some(cid) = poll_prefixes(
            client,
            poll_url,
            token,
            secret,
            registered,
            Duration::from_secs(2),
        )
        .await?
        {
            return Ok(cid.len());
        }
    }

    let remaining: Vec<usize> = (3..=total - 3)
        .filter(|len| !registered_lens.contains(len))
        .collect();
    let mut first_error: Option<Error> = None;
    for chunk in remaining.chunks(8) {
        let mut tasks = JoinSet::new();
        for &len in chunk {
            let client = client.clone();
            let url = register_url.clone();
            let token = token.cloned();
            let public_key = public_key.to_owned();
            let secret = secret.to_owned();
            let cid = x[..len].to_owned();
            tasks.spawn(async move {
                let result =
                    register_prefix(&client, &url, token.as_ref(), &public_key, &secret, &cid)
                        .await;
                (len, cid, result)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let (len, cid, result) =
                joined.map_err(|e| Error::Decode(format!("prefix registration task: {e}")))?;
            match result {
                Ok(true) => {
                    if registered_lens.insert(len) {
                        registered.push(cid);
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }
        if first_error.is_some() {
            break;
        }
    }
    if let Some(err) = first_error {
        return Err(err);
    }

    request_probe(client, endpoint, token, &host).await?;
    let Some(cid) = poll_prefixes(
        client,
        poll_url,
        token,
        secret,
        registered,
        Duration::from_secs(2),
    )
    .await?
    else {
        return Err(Error::Lengths(format!(
            "the split probe produced no hit on any registered prefix of a {total}-character id; the server may not be v1.4"
        )));
    };
    Ok(cid.len())
}

async fn register_prefix(
    client: &reqwest::Client,
    register_url: &url::Url,
    token: Option<&HeaderValue>,
    public_key: &str,
    secret: &str,
    cid: &str,
) -> Result<bool, Error> {
    let body = json!({
        "public-key": public_key,
        "secret-key": secret,
        "correlation-id": cid,
    });
    let req = client.post(register_url.clone()).json(&body);
    let (status, body) = http_raw(token, req).await?;
    if status.is_success() {
        return Ok(true);
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err(Error::Unauthorized);
    }
    if status == StatusCode::BAD_REQUEST
        && String::from_utf8_lossy(&body)
            .to_ascii_lowercase()
            .contains("already exists")
    {
        return Ok(false);
    }
    Err(status_error(status, &body))
}

async fn request_probe(
    client: &reqwest::Client,
    endpoint: &crate::Endpoint,
    token: Option<&HeaderValue>,
    host: &str,
) -> Result<(), Error> {
    let req = client.get(endpoint.url("/x.json")).header(HOST, host);
    let (status, body) = http_raw(token, req).await?;
    if !status.is_success() {
        return Err(status_error(status, &body));
    }
    Ok(())
}

async fn poll_prefixes(
    client: &reqwest::Client,
    poll_url: &url::Url,
    token: Option<&HeaderValue>,
    secret: &str,
    registered: &[String],
    wait: Duration,
) -> Result<Option<String>, Error> {
    if registered.is_empty() {
        return Ok(None);
    }
    let deadline = Instant::now() + wait;
    loop {
        for cid in registered {
            let mut url = poll_url.clone();
            url.query_pairs_mut()
                .append_pair("id", cid)
                .append_pair("secret", secret);
            let req = client.get(url);
            let (status, body) = http_raw(token, req).await?;
            if status == StatusCode::UNAUTHORIZED {
                return Err(Error::Unauthorized);
            }
            if !status.is_success() {
                continue;
            }
            let has_data = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["data"].as_array().map(|a| !a.is_empty()))
                .unwrap_or(false);
            if has_data {
                return Ok(Some(cid.clone()));
            }
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn deregister_prefixes(
    client: &reqwest::Client,
    deregister_url: &url::Url,
    token: Option<&HeaderValue>,
    secret: &str,
    registered: &[String],
) -> Result<(), Error> {
    let mut first_error = None;
    for chunk in registered.chunks(8) {
        let mut tasks = JoinSet::new();
        for cid in chunk {
            let client = client.clone();
            let url = deregister_url.clone();
            let token = token.cloned();
            let secret = secret.to_owned();
            let cid = cid.clone();
            tasks.spawn(async move {
                let body = json!({"correlation-id": cid, "secret-key": secret});
                let req = client.post(url).json(&body);
                let (status, body) = http_raw(token.as_ref(), req).await?;
                if status == StatusCode::UNAUTHORIZED {
                    return Err(Error::Unauthorized);
                }
                if !status.is_success() {
                    return Err(status_error(status, &body));
                }
                Ok(())
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let result =
                joined.map_err(|e| Error::Decode(format!("prefix deregistration task: {e}")))?;
            if let Err(e) = result
                && first_error.is_none()
            {
                first_error = Some(e);
            }
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Tests everything a payload needs, end to end.
pub async fn check_server(cfg: &Config) -> Result<ServerCheck, Error> {
    let detected = detect_lengths(cfg).await;
    let (lengths, detect_error) = match detected {
        Ok(lengths) => (lengths, None),
        Err(e) => (cfg.lengths, Some(e.to_string())),
    };
    let mut effective = cfg.clone();
    effective.lengths = lengths;

    let session = match Session::register(&effective).await {
        Ok(session) => session,
        Err(Error::Unauthorized) => return Err(Error::Unauthorized),
        Err(e) => {
            return Err(Error::Check(format!(
                "could not register on {}: {e}; check the token, the configured domains and the id lengths {}/{}",
                effective.server, lengths.correlation, lengths.nonce
            )));
        }
    };
    let outcome = check_registered(&session, &effective, lengths, detect_error).await;
    let dereg = session.deregister().await;
    match outcome {
        Err(e) => {
            let _ = dereg;
            Err(e)
        }
        Ok(check) => {
            dereg?;
            Ok(check)
        }
    }
}

async fn check_registered(
    session: &Session,
    cfg: &Config,
    lengths: IdLengths,
    detect_error: Option<String>,
) -> Result<ServerCheck, Error> {
    let domains = session.domains().to_vec();
    let probes = domains
        .iter()
        .map(|domain| session.next_probe_on(domain))
        .collect::<Result<Vec<_>, _>>()?;
    let endpoint = session.endpoint().clone();
    let proxy_active = cfg
        .proxy
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .is_some();

    let mut dynamic_response = false;
    for probe in &probes {
        let mut url = endpoint.url("/");
        url.query_pairs_mut().append_pair("status", "418");
        let resp = session
            .client()
            .get(url)
            .header(HOST, probe.domain.as_str())
            .send()
            .await
            .map_err(|e| {
                Error::Check(format!(
                    "HTTP probe on {} failed: {}; check the server address and the domains",
                    probe.domain,
                    crate::error_chain(&e)
                ))
            })?;
        let status = resp.status();
        let _ = resp.bytes().await;
        if status.as_u16() == 418 {
            dynamic_response = true;
        }
    }

    let mut dns_state: Vec<DnsState> = vec![DnsState::Pending; probes.len()];
    let mut dns_tasks = JoinSet::new();
    if !proxy_active {
        for (i, probe) in probes.iter().enumerate() {
            let host = probe.domain.clone();
            dns_tasks.spawn(async move {
                let resolved = tokio::time::timeout(
                    Duration::from_secs(4),
                    tokio::net::lookup_host((host.as_str(), 80)),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_some_and(|mut addrs| addrs.next().is_some());
                (i, resolved)
            });
        }
    }

    let mut listener_tasks = JoinSet::new();
    let mut listener_results = vec![false; LISTENERS.len()];
    if !proxy_active {
        let targets = listener_targets(cfg, &endpoint).await;
        for (idx, (_, port)) in LISTENERS.iter().enumerate() {
            let targets = targets.clone();
            listener_tasks.spawn(async move {
                let reachable = tokio::time::timeout(Duration::from_secs(3), async move {
                    for target in targets {
                        let addr = SocketAddr::new(target.ip(), *port);
                        if tokio::net::TcpStream::connect(addr).await.is_ok() {
                            return true;
                        }
                    }
                    false
                })
                .await
                .unwrap_or(false);
                (idx, reachable)
            });
        }
    }

    let mut http_hit = vec![false; probes.len()];
    let mut dns_hit = vec![false; probes.len()];
    let mut wildcard = false;
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let inner = session.poll_inner().await.map_err(|e| {
            Error::Check(format!(
                "polling {cfg_server} failed: {e}; check the token, the domains and the id lengths {}/{}",
                lengths.correlation,
                lengths.nonce,
                cfg_server = cfg.server
            ))
        })?;
        wildcard |= inner.wildcard_seen;
        for it in &inner.batch.interactions {
            let Some(nonce) = it.nonce.as_deref() else {
                continue;
            };
            let Some(i) = probes.iter().position(|p| p.nonce == nonce) else {
                continue;
            };
            if it.source == Source::Session {
                if it.protocol.eq_ignore_ascii_case("dns") {
                    dns_hit[i] = true;
                } else if it.protocol.starts_with("http") {
                    http_hit[i] = true;
                }
            }
        }
        while let Some(joined) = dns_tasks.try_join_next() {
            if let Ok((i, resolved)) = joined {
                dns_state[i] = DnsState::Done(resolved);
            }
        }
        let http_done = http_hit.iter().all(|v| *v);
        let dns_settled = proxy_active
            || probes.iter().enumerate().all(|(i, _)| match dns_state[i] {
                DnsState::Done(false) => true,
                DnsState::Done(true) => dns_hit[i],
                DnsState::Pending => false,
            });
        if http_done && dns_settled {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    dns_tasks.abort_all();
    while let Some(joined) = listener_tasks.join_next().await {
        if let Ok((idx, reachable)) = joined {
            listener_results[idx] = reachable;
        }
    }

    if http_hit.iter().all(|v| !*v) {
        let hint = detect_error
            .map(|e| format!(" (measuring the lengths failed: {e})"))
            .unwrap_or_default();
        return Err(Error::Check(format!(
            "no HTTP interaction came back for any domain ({}); check the token, that the domains belong to the server, and the id lengths {}/{}{hint}",
            domains.join(", "),
            lengths.correlation,
            lengths.nonce
        )));
    }

    let domains_check = domains
        .iter()
        .enumerate()
        .map(|(i, domain)| DomainCheck {
            domain: domain.clone(),
            http: http_hit[i],
            dns: (!proxy_active).then_some(dns_hit[i]),
        })
        .collect();
    let listeners = (!proxy_active).then(|| {
        LISTENERS
            .iter()
            .enumerate()
            .map(|(i, (name, port))| Listener {
                name,
                port: *port,
                reachable: listener_results[i],
            })
            .collect()
    });
    Ok(ServerCheck {
        lengths,
        capabilities: session.capabilities(),
        dynamic_response,
        wildcard,
        domains: domains_check,
        listeners,
    })
}

#[derive(Clone, Copy)]
enum DnsState {
    Pending,
    Done(bool),
}

async fn listener_targets(cfg: &Config, endpoint: &crate::Endpoint) -> Vec<SocketAddr> {
    if let Some(pin) = cfg
        .resolve
        .iter()
        .find(|p| p.host.eq_ignore_ascii_case(&endpoint.host))
    {
        return pin.addrs.clone();
    }
    if let Ok(ip) = endpoint.host.parse::<std::net::IpAddr>() {
        return vec![SocketAddr::new(ip, endpoint.port())];
    }
    tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port())),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
    .map(|addrs| addrs.collect())
    .unwrap_or_default()
}
