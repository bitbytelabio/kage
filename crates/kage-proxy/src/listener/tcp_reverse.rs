//! TCP reverse listener: every connection to `listen` goes to one fixed `host:port` through
//! the MITM proxy (TLS and HTTP/1 recorded as exchanges, anything else as a raw stream), the
//! way a transparent connection goes to its original destination.

use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_engine::{Headers, RouteHint};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tracing::error;

use crate::error::{Result, TcpReverseError};
use crate::listener::raw_tcp::RawTcpCapture;
use crate::listener::socks5::{
    DEFAULT_SOCKS5_DIAL_TIMEOUT, DEFAULT_SOCKS5_IDLE_TIMEOUT, DEFAULT_SOCKS5_MAX_BYTES_PER_DIR,
    DEFAULT_SOCKS5_MAX_CONCURRENT, DEFAULT_SOCKS5_PACE_TIMEOUT, DEFAULT_SOCKS5_PREVIEW_BYTES,
    Relay, Tunnel, mitm_proxy, normalize_bind_addr, tunnel_or_relay, wait_stop,
};
use crate::listener::transparent::{awaits_tunnel_name, dial_governed, hinted_dialer};
use crate::net::{BoxConn, ConnIo, DialFn, HintDialFn, LAZY_DIAL_GRACE, LazyConn};
use crate::pace::Pacer;
use crate::store::{Traffic, split_host_port_strict};

/// The source tag of what passes a TCP reverse listener.
const TAG: &str = "tcp-reverse";

/// Where a TCP reverse listener listens and the one target it forwards to.
#[derive(Clone, Default)]
pub struct TcpReverseConfig {
    pub listen: String,
    /// `host:port`.
    pub target: String,
    /// Dials the target; `None` goes through `--upstream`/`net.routes`.
    pub dial_context: Option<DialFn>,
    /// Dials a tunnel to an address whose TLS name has an upstream route of its own, when
    /// `dial_context` is set. `None`: such a tunnel fails if the route is a WireGuard one, else
    /// it is dialed by its address.
    pub dial_hinted: Option<HintDialFn>,
}

pub(crate) struct TcpReverseServer {
    t: Weak<Traffic>,
    pacer: Arc<dyn Pacer>,
    cfg: TcpReverseConfig,
    sem: Arc<Semaphore>,
    stop_tx: watch::Sender<bool>,
    dial: DialFn,
    /// `dial` goes through kage's routes (no `dial_context` was given): see `Socks5Server`.
    own_routes: bool,
    pub(crate) bound_addr: String,
    tasks: super::Tasks,
}

impl TcpReverseServer {
    pub(crate) fn close(&self) {
        self.stop_tx.send_replace(true);
    }

    /// Dials the target, by the route of its TLS name with a `hint`.
    async fn dial(&self, hint: Option<RouteHint>) -> Option<BoxConn> {
        let mut dial_fn = Arc::clone(&self.dial);
        if let Some(hint) = hint {
            let hinted = self.cfg.dial_hinted.as_ref();
            dial_fn = hinted_dialer(&self.t, self.own_routes, hinted, dial_fn, hint)?;
        }
        dial_governed(
            self.pacer.as_ref(),
            &dial_fn,
            DEFAULT_SOCKS5_PACE_TIMEOUT,
            DEFAULT_SOCKS5_DIAL_TIMEOUT,
            self.stop_tx.subscribe(),
            &self.cfg.target,
        )
        .await
    }
}

/// A `host:port` target a TCP reverse listener may forward to: a host without whitespace,
/// control characters, `/` or `@`, and a port 1..=65535.
fn valid_target(target: &str) -> bool {
    let Some((host, port)) = split_host_port_strict(target) else {
        return false;
    };
    let host = host.trim_matches(['[', ']']);
    !host.is_empty()
        && !host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/' || b == b'@')
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

impl Traffic {
    /// Binds a TCP reverse listener on `cfg.listen` forwarding to `cfg.target`; returns the
    /// bound address.
    pub async fn start_tcp_reverse(self: &Arc<Self>, cfg: TcpReverseConfig) -> Result<String> {
        if !valid_target(&cfg.target) {
            return Err(TcpReverseError::InvalidTarget { target: cfg.target }.into());
        }
        let listener = TcpListener::bind(normalize_bind_addr(&cfg.listen))
            .await
            .map_err(|source| TcpReverseError::Listen {
                addr: cfg.listen.clone(),
                source,
            })?;
        let bound_addr = listener.local_addr()?;
        let (stop_tx, _) = watch::channel(false);
        let own_routes = cfg.dial_context.is_none();
        let dial = cfg
            .dial_context
            .clone()
            .unwrap_or_else(|| self.routed_dialer(self.direct_dialer()));
        let srv = Arc::new(TcpReverseServer {
            t: Arc::downgrade(self),
            pacer: Arc::clone(&self.pacer),
            cfg,
            sem: Arc::new(Semaphore::new(DEFAULT_SOCKS5_MAX_CONCURRENT)),
            stop_tx,
            dial,
            own_routes,
            bound_addr: bound_addr.to_string(),
            tasks: super::Tasks::default(),
        });
        self.tcp_reverse
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::clone(&srv));
        srv.tasks
            .push(tokio::spawn(serve(Arc::clone(&srv), listener)));
        Ok(bound_addr.to_string())
    }

    /// Stops the TCP reverse listener bound to `bound` and waits until the address is free;
    /// `false` when none is.
    pub async fn stop_tcp_reverse(&self, bound: &str) -> bool {
        let srv = {
            let mut all = self.tcp_reverse.lock().unwrap_or_else(|e| e.into_inner());
            let Some(i) = all.iter().position(|s| s.bound_addr == bound) else {
                return false;
            };
            all.remove(i)
        };
        srv.close();
        srv.tasks.join().await;
        true
    }
}

async fn serve(srv: Arc<TcpReverseServer>, listener: TcpListener) {
    let mut stop_rx = srv.stop_tx.subscribe();
    loop {
        tokio::select! {
            biased;
            _ = wait_stop(&mut stop_rx) => return,
            res = listener.accept() => match res {
                Ok((stream, _)) => {
                    let srv = Arc::clone(&srv);
                    tokio::spawn(async move { handle(srv, stream).await });
                }
                Err(err) => {
                    if *stop_rx.borrow() {
                        return;
                    }
                    error!(err = %err, "[traffic/tcp-reverse] accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

async fn handle(srv: Arc<TcpReverseServer>, client: TcpStream) {
    let Ok(_permit) = Arc::clone(&srv.sem).try_acquire_owned() else {
        return;
    };
    let Ok(remote) = client.peer_addr() else {
        return;
    };
    let target = srv.cfg.target.clone();
    let Some((host, port)) = split_host_port_strict(&target) else {
        return;
    };
    let host = host.trim_matches(['[', ']']).to_owned();
    let by_name = srv.own_routes || srv.cfg.dial_hinted.is_some();
    let upstream: BoxConn = if by_name && awaits_tunnel_name(&srv.t, &host) {
        let s2 = Arc::clone(&srv);
        Box::new(LazyConn::new(
            Box::pin(async move { s2.dial(None).await }),
            LAZY_DIAL_GRACE,
        ))
    } else {
        let Some(u) = srv.dial(None).await else {
            return;
        };
        u
    };
    let started_at = SystemTime::now();
    let relay = Relay {
        max_bytes: DEFAULT_SOCKS5_MAX_BYTES_PER_DIR,
        idle: DEFAULT_SOCKS5_IDLE_TIMEOUT,
        stops: [srv.stop_tx.subscribe(), srv.stop_tx.subscribe()],
    };
    let redial: kage_engine::TunnelDialFn = {
        let srv = Arc::clone(&srv);
        Arc::new(move |hint: Option<RouteHint>| {
            let srv = Arc::clone(&srv);
            Box::pin(async move {
                srv.dial(hint)
                    .await
                    .map(|c| Box::new(ConnIo(c)) as kage_engine::BoxUpstreamIo)
                    .ok_or_else(|| {
                        kage_engine::ProxyError::UpstreamDial(format!(
                            "tunnel re-dial to {} failed",
                            srv.cfg.target
                        ))
                    })
            })
        })
    };
    // Exchanges and raw streams of this listener carry its tag.
    let mut connect_headers = Headers::new();
    connect_headers.set(
        "Proxy-Authorization",
        format!("Basic {}", STANDARD.encode(format!("{TAG}:{TAG}"))),
    );
    let tunnel = Tunnel {
        client,
        remote,
        traffic: srv.t.clone(),
        authority: target.clone(),
        connect_headers,
        upstream,
        redial,
    };
    let Some((c2s, s2c)) = tunnel_or_relay(mitm_proxy(&srv.t, true), tunnel, relay).await else {
        return;
    };
    let Some(t) = srv.t.upgrade() else {
        return;
    };
    let cap = RawTcpCapture {
        tag: TAG.to_owned(),
        host,
        port: port.parse().unwrap_or(0),
        started_at: Some(started_at),
        ended_at: Some(SystemTime::now()),
        c2s_bytes: c2s.total,
        s2c_bytes: s2c.total,
        c2s_data: c2s.buf,
        s2c_data: s2c.buf,
        truncated: c2s.truncated || s2c.truncated,
        paced: false,
    };
    let res = tokio::task::spawn_blocking(move || {
        t.record_raw_tcp_stream(cap, DEFAULT_SOCKS5_PREVIEW_BYTES)
    })
    .await;
    if let Ok(Err(err)) = res {
        error!(target = %target, err = %err, "[traffic/tcp-reverse] failed to record raw TCP stream");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stopped_listener_frees_its_address() {
        let dir = std::env::temp_dir().join(format!("kage-tcp-rev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("127.0.0.1:0")).expect("open");
        let cfg = |listen: &str| TcpReverseConfig {
            listen: listen.to_owned(),
            target: "127.0.0.1:9".to_owned(),
            ..TcpReverseConfig::default()
        };
        let bound = tr
            .start_tcp_reverse(cfg("127.0.0.1:0"))
            .await
            .expect("start");
        assert!(!tr.stop_tcp_reverse("127.0.0.1:1").await, "unknown address");
        assert!(tr.stop_tcp_reverse(&bound).await);
        let again = tr
            .start_tcp_reverse(cfg(&bound))
            .await
            .expect("the stopped listener's address is free again");
        assert_eq!(again, bound);
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_targets_are_refused() {
        assert!(valid_target("example.com:80"));
        assert!(valid_target("[::1]:443"));
        for bad in ["a b:80", "host:0", "host", "a/b:80", "u@h:80", ":80"] {
            assert!(!valid_target(bad), "{bad}");
        }
    }
}
