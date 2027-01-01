//! `listen.*`: listeners beside the capture proxy (reverse, TCP/QUIC reverse, transparent,
//! DNS, SOCKS5, WireGuard) started and stopped at run time (DR-18).

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde::Serialize;
use serde_json::{Value, json};
use tracing::warn;

use crate::config::ListenerConfig;
use crate::daemon::{Cx, Daemon, Started, start_one, wireguard_endpoint};

/// Listener kinds `listen.add` starts.
pub(crate) const KINDS: &[&str] = &[
    "reverse",
    "tcp_reverse",
    "quic_reverse",
    "transparent",
    "transparent_udp",
    "dns",
    "socks5",
    "wireguard",
];

/// Kinds of which one runs at a time.
const SINGLE: &[&str] = &[
    "quic_reverse",
    "transparent",
    "transparent_udp",
    "dns",
    "socks5",
    "wireguard",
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
    let addr: SocketAddr = listen.trim().parse().map_err(|_| {
        CallError::usage("listen must be ip:port, e.g. 127.0.0.1:8081")
            .with_hint("pass ip:port (port 0 picks a free port)")
    })?;
    if !addr.ip().is_loopback() && !public {
        return Err(CallError::usage(format!(
            "listen {addr} is not a loopback address: pass public=true (asks for approval)"
        ))
        .with_hint("bind 127.0.0.1:PORT or pass public=true"));
    }
    let target = target.trim();
    match kind {
        "reverse" | "tcp_reverse" | "quic_reverse" if target.is_empty() => {
            return Err(CallError::usage(format!("{kind} needs target")).with_hint(
                if kind == "tcp_reverse" {
                    "pass target: \"host:port\", e.g. \"db.internal:5432\""
                } else {
                    "pass target: \"http://127.0.0.1:9000\""
                },
            ));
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
                ))
                .with_hint(format!("pass target: \"{want}://host[:port]\"")));
            }
        }
        "tcp_reverse" => {
            let ok = target
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0));
            if !ok {
                return Err(CallError::usage(format!(
                    "tcp_reverse target must be host:port, got {target:?}"
                ))
                .with_hint("pass target: \"host:port\", e.g. \"db.internal:5432\""));
            }
        }
        // Written into the devices' configs, one setting a line.
        "wireguard"
            if target.contains(|c: char| c.is_whitespace() || c.is_control() || c == '/') =>
        {
            return Err(CallError::usage(format!(
                "wireguard target must be the host[:port] devices dial, got {target:?}"
            ))
            .with_hint("pass target: \"192.168.1.5\", or leave it out"));
        }
        _ => {}
    }
    if kind == "transparent_udp" && !cfg!(target_os = "linux") {
        return Err(CallError::usage("transparent_udp needs Linux (TPROXY)")
            .with_hint("use reverse or transparent on non-Linux hosts"));
    }
    if kind == "transparent" && !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(
            CallError::usage("transparent needs Linux or macOS").with_hint("use reverse or socks5")
        );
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
        "wireguard" => t.stop_wireguard().await,
        _ => false,
    }
}

/// The address this computer has on its network; nothing is sent.
fn own_ip() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    // A documentation address: routed like any other on the internet.
    socket.connect("192.0.2.1:9").ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// The `Endpoint` of the devices' configs: `target` with the bound port added when it names
/// none, else the bound address, for which this computer's own stands in when it is the
/// unspecified one (`0.0.0.0`).
fn device_endpoint(target: &str, bound: &str) -> String {
    let endpoint = wireguard_endpoint(Some(target), bound);
    match endpoint.parse::<SocketAddr>() {
        Ok(a) if a.ip().is_unspecified() => {
            own_ip().map_or(endpoint, |ip| SocketAddr::new(ip, a.port()).to_string())
        }
        _ => endpoint,
    }
}

/// The devices of the `wireguard` listener `l`; `reveal` adds their configs.
fn devices(d: &Daemon, l: &Listener, reveal: bool) -> Result<Value, CallError> {
    let failed = |e: kage_proxy::Error| CallError::runtime(format!("wireguard: {e}"));
    let endpoint = device_endpoint(&l.target, &l.bound);
    let mut items = Vec::new();
    for peer in d.traffic.wireguard_status().map_err(failed)?.peers {
        let mut item = serde_json::to_value(&peer).unwrap_or_default();
        if reveal {
            let conf = d
                .traffic
                .wireguard_client_config(&peer.peer.name, &endpoint)
                .map_err(failed)?;
            item["conf"] = json!(conf);
        }
        items.push(item);
    }
    Ok(json!({"items": items, "meta": {"total": items.len(), "endpoint": endpoint}}))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("listen.ls", Effect::Reads)
            .doc("Lists listeners running beside the capture proxy. Returns {items: [{id, kind, listen, bound, target, upstream, udp, public, source (cli|config|rpc), hint}], meta: {total}}.")
            .example(r#"listen.ls().items"#)
            .returns("map"),
        |cx: Cx, _v| async move {
            let items = cx.d.listeners.lock().await.clone();
            Ok(json!({"items": items, "meta": {"total": items.len()}}))
        },
    );
    r.register(
        FnDesc::new("listen.add", Effect::Mutates)
            .escalates("public", Effect::Sends)
            .doc("Starts a listener beside the capture proxy and saves it in kage.toml unless persist=false. Kinds: reverse (target http(s)://host[:port]), tcp_reverse (target host:port), quic_reverse (target https://host[:port]), transparent (TCP; root/pf on macOS), transparent_udp (Linux TPROXY), dns (upstream ip:port; net.dns_overrides apply), socks5 (udp=true for UDP ASSOCIATE), wireguard (phones and other devices: listen.devices has the config to import; target is the host[:port] they dial, default this computer's address). Non-loopback bind requires public=true (asks for approval). Only one instance runs at a time except reverse and tcp_reverse; re-adding a saved stopped listener starts it again. Returns the started listener map.")
            .example("listen.add(\"reverse\", \"127.0.0.1:8081\", #{target: \"http://127.0.0.1:9000\"})")
            .arg("kind", "string", "listener kind")
            .enum_values("kind", KINDS)
            .arg("listen", "string", "ip:port to bind (port 0: any free port)")
            .opts(&[
                ("target", "string", "reverse kinds: upstream URL or host:port; wireguard: host[:port] devices dial"),
                ("upstream", "string", "dns: resolver ip:port (default: system resolver)"),
                ("udp", "bool", "socks5: accept UDP ASSOCIATE (default false)"),
                ("public", "bool", "bind a non-loopback address; asks for approval (default false)"),
                ("persist", "bool", "save in kage.toml [[proxy.listeners]] (default true)"),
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
                ))
                .with_hint("pass resolver ip:port, e.g. 1.1.1.1:53"));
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
                ))
                .with_hint("kage listen ls, then kage listen rm ID"));
            }
            // Saved but not running (it failed to start with kaged): start it again.
            let saved = persist && cx.d.config.get().proxy.listeners.contains(&c);
            if saved && all.iter().any(|l| l.config() == c) {
                return Err(CallError::usage(format!(
                    "{kind} {} is already running",
                    c.listen
                ))
                .with_hint("kage listen ls"));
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
        FnDesc::new("listen.devices", Effect::Reads)
            .escalates("reveal", Effect::Mutates)
            .doc("Lists the devices that can connect to the running wireguard listener. reveal=true adds conf, the wg-quick config the device imports; it holds the device's private key (audited). A device's rows carry its name as source tag. Returns {items: [{name, address, public_key, created_at, endpoint (the device's, \"\" before it connects), last_handshake_secs, rx_bytes, tx_bytes, conf?}], meta: {total, endpoint (what devices dial)}}.")
            .example("listen.devices(#{reveal: true}).items[0].conf")
            .opts(&[("reveal", "bool", "include each device's config (audited)")])
            .returns("map"),
        |cx: Cx, v| async move {
            let reveal = Args::new("listen.devices", &v).bool("reveal")? || cx.s.reveal_always();
            let all = cx.d.listeners.lock().await.clone();
            let l = all.into_iter().find(|l| l.kind == "wireguard").ok_or_else(|| {
                CallError::not_found("no wireguard listener is running")
                    .with_hint("kage listen add wireguard 0.0.0.0:51820 --public")
            })?;
            super::blocking(cx, move |cx| {
                let out = devices(&cx.d, &l, reveal)?;
                if reveal {
                    super::vault::audit_reveal(&cx, "listen.devices");
                }
                Ok(out)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("listen.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Stops a listener by id and removes it from kage.toml if saved there. CLI-flag listeners stay until kaged restarts without the flag. Returns {id, kind, bound, stopped}.")
            .example(r#"listen.rm("l1")"#)
            .arg("id", "string", "listener id (listen.ls)")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("listen.rm", &v);
            let id = a.req_str("id")?;
            let mut all = cx.d.listeners.lock().await;
            let i = all
                .iter()
                .position(|l| l.id == id)
                .ok_or_else(|| {
                    CallError::not_found(format!("no listener {id}")).with_hint("kage listen ls")
                })?;
            if all[i].source == "cli" {
                return Err(CallError::usage(format!(
                    "listener {id} was started by a kaged flag; restart kaged without it"
                ))
                .with_hint("restart kaged without that listener flag"));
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
    use super::super::http::test_support::TestDaemon;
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
        for target in ["", "192.168.1.5", "vpn.t.com:51820", "[fd00::1]:51820"] {
            assert!(check_add("wireguard", "127.0.0.1:0", target, false).is_ok());
        }
        for target in ["vpn.t.com\nDNS = 6.6.6.6", "wg://vpn.t.com", "a b"] {
            assert!(check_add("wireguard", "127.0.0.1:0", target, false).is_err());
        }
    }

    #[test]
    fn devices_dial_an_address_they_can_reach() {
        for (target, bound, want) in [
            ("", "192.168.1.5:51820", "192.168.1.5:51820"),
            ("192.168.1.9", "0.0.0.0:51820", "192.168.1.9:51820"),
            ("vpn.t.com:4000", "0.0.0.0:51820", "vpn.t.com:4000"),
        ] {
            assert_eq!(device_endpoint(target, bound), want);
        }
        // Offline there is no address to put in its place.
        if let Some(ip) = own_ip() {
            let want = SocketAddr::new(ip, 51820).to_string();
            assert_eq!(device_endpoint("", "0.0.0.0:51820"), want);
        }
    }

    #[tokio::test]
    async fn a_wireguard_listener_shows_its_devices_and_hides_their_keys() {
        let td = TestDaemon::new("listen-wg");
        let none = td.call("listen.devices", json!({})).await;
        assert_eq!(none.expect_err("none runs").code, "not_found");
        let add = json!({"kind": "wireguard", "listen": "127.0.0.1:0", "target": "10.1.2.3"});
        let l = td.call("listen.add", add.clone()).await.expect("add");
        let port = l["bound"].as_str().and_then(|b| b.rsplit(':').next());
        let endpoint = format!("10.1.2.3:{}", port.expect("bound"));

        let masked = td.call("listen.devices", json!({})).await.expect("ls");
        assert_eq!(masked["meta"]["endpoint"], endpoint);
        assert_eq!(masked["items"][0]["name"], "device-1");
        assert!(masked["items"][0].get("conf").is_none(), "{masked}");
        let shown = td.call("listen.devices", json!({"reveal": true})).await;
        let shown = shown.expect("reveal");
        let conf = shown["items"][0]["conf"].as_str().expect("conf");
        assert!(conf.contains(&format!("Endpoint = {endpoint}\n")), "{conf}");
        // The config works as an upstream tunnel, so a device can import it.
        kage_proxy::WireGuardClientConfig::parse(conf).expect("a valid config");
        let key = conf.lines().find_map(|l| l.strip_prefix("PrivateKey = "));
        let listed = td.call("listen.ls", json!({})).await.expect("ls");
        assert!(!listed.to_string().contains(key.expect("key")), "{listed}");

        let second = td.call("listen.add", add.clone()).await;
        assert!(
            second
                .expect_err("one at a time")
                .message
                .contains("already running")
        );
        td.call("listen.rm", json!({"id": l["id"]}))
            .await
            .expect("rm");
        td.call("listen.add", add)
            .await
            .expect("the port and the slot are free again");
        let again = td.call("listen.devices", json!({"reveal": true})).await;
        let again = again.expect("reveal");
        assert!(
            again["items"][0]["conf"]
                .as_str()
                .is_some_and(|c| c.contains(key.expect("key"))),
            "a device keeps its key over restarts of the listener"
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
