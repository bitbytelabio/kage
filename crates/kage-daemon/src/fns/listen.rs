//! `listen.*`: listeners beside the capture proxy (reverse, TCP/QUIC reverse, transparent,
//! DNS, SOCKS5) started and stopped at run time (DR-18).

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde::Serialize;
use serde_json::{Value, json};
use tracing::warn;

use crate::config::ListenerConfig;
use crate::daemon::{Cx, Daemon, Started, start_one};

/// Listener kinds `listen.add` starts.
pub(crate) const KINDS: &[&str] = &[
    "reverse",
    "tcp_reverse",
    "quic_reverse",
    "transparent",
    "transparent_udp",
    "dns",
    "socks5",
];

/// Kinds of which one runs at a time.
const SINGLE: &[&str] = &[
    "quic_reverse",
    "transparent",
    "transparent_udp",
    "dns",
    "socks5",
];

/// A running listener.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Listener {
    pub id: String,
    pub kind: String,
    pub listen: String,
    pub bound: String,
    pub target: String,
    pub upstream: String,
    pub udp: bool,
    pub public: bool,
    /// `cli` (a kaged flag), `config` (saved in kage.toml) or `rpc` (this run only).
    pub source: &'static str,
    pub hint: Option<String>,
}

impl Listener {
    pub(crate) fn new(id: String, c: &ListenerConfig, s: Started, source: &'static str) -> Self {
        Self {
            id,
            kind: c.kind.clone(),
            listen: c.listen.clone(),
            bound: s.bound,
            target: c.target.clone(),
            upstream: c.upstream.clone(),
            udp: c.udp,
            public: c.public,
            source,
            hint: s.hint,
        }
    }

    /// The config entry this listener was saved as.
    fn config(&self) -> ListenerConfig {
        ListenerConfig {
            kind: self.kind.clone(),
            listen: self.listen.clone(),
            target: self.target.clone(),
            upstream: self.upstream.clone(),
            udp: self.udp,
            public: self.public,
        }
    }
}

fn next_id(d: &Daemon) -> String {
    format!("l{}", d.next_listener.fetch_add(1, Ordering::Relaxed))
}

/// Starts the listeners saved in `[[proxy.listeners]]`; one that fails is reported as a
/// `net-warning` and skipped.
pub(crate) async fn start_configured(d: &Daemon) {
    for c in d.config.get().proxy.listeners {
        // A hand-edited entry gets the same checks as listen.add (loopback unless public).
        let started = match check_add(&c.kind, &c.listen, &c.target, c.public) {
            Ok(_) => start_one(&d.traffic, &c).await,
            Err(e) => Err(e.message),
        };
        match started {
            Ok(s) => {
                let l = Listener::new(next_id(d), &c, s, "config");
                eprintln!("{} listening on {} (kage.toml)", l.kind, l.bound);
                d.listeners.lock().await.push(l);
            }
            Err(e) => {
                let text = format!("listener {} {}: {e}", c.kind, c.listen);
                warn!("[kaged] {text}");
                d.events
                    .emit("net-warning", "", &text, json!({"key": "proxy.listeners"}));
            }
        }
    }
}

/// Validates a `listen.add`: the address, loopback unless `public`, the target its kind needs.
pub(crate) fn check_add(
    kind: &str,
    listen: &str,
    target: &str,
    public: bool,
) -> Result<SocketAddr, CallError> {
    let addr: SocketAddr = listen
        .trim()
        .parse()
        .map_err(|_| CallError::usage("listen must be ip:port, e.g. 127.0.0.1:8081"))?;
    if !addr.ip().is_loopback() && !public {
        return Err(CallError::usage(format!(
            "listen {addr} is not a loopback address: pass public=true (asks for approval)"
        )));
    }
    let target = target.trim();
    match kind {
        "reverse" | "tcp_reverse" | "quic_reverse" if target.is_empty() => {
            return Err(CallError::usage(format!("{kind} needs target")));
        }
        "reverse" | "quic_reverse" => {
            let https_only = kind == "quic_reverse";
            let ok = url::Url::parse(target).is_ok_and(|u| {
                u.host_str().is_some_and(|h| !h.is_empty())
                    && (u.scheme() == "https" || (!https_only && u.scheme() == "http"))
            });
            if !ok {
                let want = if https_only { "https" } else { "http(s)" };
                return Err(CallError::usage(format!(
                    "{kind} target must be {want}://host[:port], got {target:?}"
                )));
            }
        }
        "tcp_reverse" => {
            let ok = target
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0));
            if !ok {
                return Err(CallError::usage(format!(
                    "tcp_reverse target must be host:port, got {target:?}"
                )));
            }
        }
        _ => {}
    }
    if kind == "transparent_udp" && !cfg!(target_os = "linux") {
        return Err(CallError::usage("transparent_udp needs Linux (TPROXY)"));
    }
    if kind == "transparent" && !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(CallError::usage("transparent needs Linux or macOS"));
    }
    Ok(addr)
}

/// Stops `l`; `false` when it was no longer running.
async fn stop(d: &Daemon, l: &Listener) -> bool {
    let t = &d.traffic;
    match l.kind.as_str() {
        "socks5" => t.stop_socks5().await,
        "transparent" => t.stop_transparent().await,
        #[cfg(target_os = "linux")]
        "transparent_udp" => t.stop_transparent_udp().await,
        "quic_reverse" => t.stop_quic_reverse().await,
        "dns" => t.stop_dns().await,
        "reverse" => t.stop_reverse(&l.bound).await,
        "tcp_reverse" => t.stop_tcp_reverse(&l.bound).await,
        _ => false,
    }
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("listen.ls", Effect::Reads)
            .doc("Listeners running beside the capture proxy: id, kind, listen and bound address, target or upstream, and source (cli: a kaged flag; config: saved in kage.toml [[proxy.listeners]]; rpc: this run only). hint holds what is left to do (pf rules for transparent on macOS).")
            .returns("map"),
        |cx: Cx, _v| async move {
            let items = cx.d.listeners.lock().await.clone();
            Ok(json!({"items": items, "meta": {"total": items.len()}}))
        },
    );
    r.register(
        FnDesc::new("listen.add", Effect::Mutates)
            .escalates("public", Effect::Sends)
            .doc("Starts a listener beside the capture proxy and, unless persist=false, saves it in kage.toml so kaged starts it again. Kinds: reverse (target http(s)://host[:port]), tcp_reverse (target host:port), quic_reverse (target https://host[:port]), transparent (TCP; root/pf on macOS), transparent_udp (Linux TPROXY), dns (upstream ip:port, default the system resolver; net.dns_overrides apply) and socks5 (udp=true for UDP ASSOCIATE). Adding a saved listener that is not running (it failed to start with kaged) starts it again. A non-loopback address needs public=true, which asks for approval. One of each kind except reverse and tcp_reverse runs at a time.")
            .example("listen.add(\"reverse\", \"127.0.0.1:8081\", #{target: \"http://127.0.0.1:9000\"})")
            .arg("kind", "string", "listener kind")
            .enum_values("kind", KINDS)
            .arg("listen", "string", "ip:port to bind (port 0: any free port)")
            .opts(&[
                ("target", "string", "reverse kinds: where clients go"),
                ("upstream", "string", "dns: resolver ip:port (default: the system's)"),
                ("udp", "bool", "socks5: accept UDP ASSOCIATE"),
                ("public", "bool", "bind a non-loopback address (asks for approval)"),
                ("persist", "bool", "save in kage.toml (default true)"),
            ])
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("listen.add", &v);
            let kind = a.req_str("kind")?;
            let listen = a.req_str("listen")?;
            let target = a.str_or("target", "");
            let public = a.bool("public")?;
            let persist = a.get("persist").is_none() || a.bool("persist")?;
            check_add(&kind, &listen, &target, public)?;
            if kind == "dns"
                && let Some(u) = a.str("upstream").filter(|u| !u.trim().is_empty())
                && u.trim().parse::<SocketAddr>().is_err()
            {
                return Err(CallError::usage(format!(
                    "upstream must be ip:port, got {u:?}"
                )));
            }
            let c = ListenerConfig {
                kind: kind.clone(),
                listen: listen.trim().to_owned(),
                target: target.trim().to_owned(),
                upstream: a.str_or("upstream", "").trim().to_owned(),
                udp: a.bool("udp")?,
                public,
            };
            let mut all = cx.d.listeners.lock().await;
            if SINGLE.contains(&kind.as_str()) && all.iter().any(|l| l.kind == kind) {
                return Err(CallError::usage(format!(
                    "a {kind} listener is already running (listen.rm it first)"
                )));
            }
            // Saved but not running (it failed to start with kaged): start it again.
            let saved = persist && cx.d.config.get().proxy.listeners.contains(&c);
            if saved && all.iter().any(|l| l.config() == c) {
                return Err(CallError::usage(format!(
                    "{kind} {} is already running",
                    c.listen
                )));
            }
            let s = start_one(&cx.d.traffic, &c)
                .await
                .map_err(CallError::runtime)?;
            let l = Listener::new(next_id(&cx.d), &c, s, if persist { "config" } else { "rpc" });
            if persist && !saved {
                let written = cx.d.config.update(|cfg| {
                    cfg.proxy.listeners.push(c.clone());
                    Ok(())
                });
                if let Err(e) = written {
                    stop(&cx.d, &l).await;
                    return Err(e);
                }
            }
            let out = serde_json::to_value(&l).unwrap_or(Value::Null);
            cx.d.events.emit(
                "listener-started",
                &cx.s.id,
                &format!("{} {} on {}", l.id, l.kind, l.bound),
                out.clone(),
            );
            all.push(l);
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("listen.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Stops a listener (listen.ls id) and removes it from kage.toml when it was saved there. Listeners from kaged flags stay until kaged restarts without the flag.")
            .arg("id", "string", "listener id (listen.ls)")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("listen.rm", &v);
            let id = a.req_str("id")?;
            let mut all = cx.d.listeners.lock().await;
            let i = all
                .iter()
                .position(|l| l.id == id)
                .ok_or_else(|| CallError::not_found(format!("no listener {id}")))?;
            if all[i].source == "cli" {
                return Err(CallError::usage(format!(
                    "listener {id} was started by a kaged flag; restart kaged without it"
                )));
            }
            // kage.toml first: when it cannot be written the listener keeps running, listed.
            if all[i].source == "config" {
                let c = all[i].config();
                cx.d.config.update(|cfg| {
                    if let Some(j) = cfg.proxy.listeners.iter().position(|x| *x == c) {
                        cfg.proxy.listeners.remove(j);
                    }
                    Ok(())
                })?;
            }
            let l = all.remove(i);
            let stopped = stop(&cx.d, &l).await;
            let out = json!({"id": l.id, "kind": l.kind, "bound": l.bound, "stopped": stopped});
            cx.d.events.emit(
                "listener-stopped",
                &cx.s.id,
                &format!("{} {} on {}", l.id, l.kind, l.bound),
                out.clone(),
            );
            Ok(out)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_validates_address_scope_and_target() {
        let msg = |r: Result<SocketAddr, CallError>| r.unwrap_err().message;
        assert_eq!(
            msg(check_add("socks5", "nope", "", false)),
            "listen must be ip:port, e.g. 127.0.0.1:8081"
        );
        assert_eq!(
            msg(check_add("socks5", "0.0.0.0:1080", "", false)),
            "listen 0.0.0.0:1080 is not a loopback address: pass public=true (asks for approval)"
        );
        assert!(check_add("socks5", "0.0.0.0:1080", "", true).is_ok());
        assert!(check_add("socks5", "[::1]:0", "", false).is_ok());
        assert_eq!(
            msg(check_add("reverse", "127.0.0.1:0", "", false)),
            "reverse needs target"
        );
        assert!(check_add("reverse", "127.0.0.1:0", "http://127.0.0.1:9000", false).is_ok());
        assert!(check_add("reverse", "127.0.0.1:0", "ftp://x", false).is_err());
        assert!(check_add("quic_reverse", "127.0.0.1:0", "http://x", false).is_err());
        assert!(check_add("quic_reverse", "127.0.0.1:0", "https://x", false).is_ok());
        assert!(check_add("tcp_reverse", "127.0.0.1:0", "db.internal:5432", false).is_ok());
        assert!(check_add("tcp_reverse", "127.0.0.1:0", "db.internal", false).is_err());
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            msg(check_add("transparent_udp", "127.0.0.1:0", "", false)),
            "transparent_udp needs Linux (TPROXY)"
        );
    }

    #[test]
    fn public_listeners_send() {
        let r = super::super::build();
        let d = r.get("listen.add").expect("registered");
        assert_eq!(d.effect_of(&json!({"kind": "dns"})), Effect::Mutates);
        assert_eq!(d.effect_of(&json!({"public": true})), Effect::Sends);
    }
}
