//! `net.*`: the capture proxy's network settings, kept in `[net]` of `<data>/kage.toml` and
//! applied live: upstream certificate verification and extra CAs, client certificates per
//! host (mTLS), hosts never MITMed (passthrough) or the only ones MITMed, per-host upstream
//! proxies, and invisible proxying. Reverse listeners start with `kaged --reverse`.

use std::path::PathBuf;
use std::sync::Arc;

use kage_proxy::{
    ClientCertRule, UpstreamRoute, UpstreamTlsPolicy, load_ca_bundle, load_client_cert,
};
use kage_scope::{ScopeFile, ScopeRules};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::config::{ClientCertConfig, NetConfig, RouteConfig};
use crate::daemon::{Cx, Daemon};

fn path_of(d: &Daemon, p: &str) -> PathBuf {
    let p = PathBuf::from(p);
    if p.is_absolute() {
        p
    } else {
        d.paths.data.join(p)
    }
}

fn read(d: &Daemon, p: &str, what: &str) -> Result<Vec<u8>, CallError> {
    std::fs::read(path_of(d, p)).map_err(|e| CallError::usage(format!("{what} {p}: {e}")))
}

/// Decides whether a `host:port` target matches a rule.
type HostMatcher = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// A matcher for one host rule (scope syntax) over `host:port` targets.
fn host_matcher(rule: &str) -> Result<HostMatcher, CallError> {
    let rules = ScopeRules::parse(&ScopeFile {
        include: vec![rule.to_owned()],
        exclude: Vec::new(),
        locked: false,
        enforce: false,
    })
    .map_err(|errs| {
        CallError::usage(
            errs.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "),
        )
    })?;
    Ok(Arc::new(move |target: &str| rules.target_in(target)))
}

/// Builds the upstream TLS policy of `n` (reading every file).
fn tls_policy(d: &Daemon, n: &NetConfig) -> Result<UpstreamTlsPolicy, CallError> {
    let mut roots = Vec::new();
    for p in &n.ca_certs {
        roots.extend(
            load_ca_bundle(&read(d, p, "CA bundle")?)
                .map_err(|e| CallError::usage(format!("CA bundle {p}: {e}")))?,
        );
    }
    let mut certs = Vec::new();
    for c in &n.client_certs {
        let cert = read(d, &c.cert, "client certificate")?;
        let key = if c.key.is_empty() {
            None
        } else {
            Some(read(d, &c.key, "client key")?)
        };
        let key = load_client_cert(&cert, key.as_deref())
            .map_err(|e| CallError::usage(format!("client certificate for {}: {e}", c.host)))?;
        certs.push(ClientCertRule {
            rule: c.host.clone(),
            matches: host_matcher(&c.host)?,
            key,
        });
    }
    Ok(UpstreamTlsPolicy::new(n.verify_upstream, roots, certs))
}

fn routes(n: &NetConfig) -> Vec<UpstreamRoute> {
    n.routes
        .iter()
        .map(|r| UpstreamRoute {
            hosts: r.host.clone(),
            proxy: r.proxy.clone(),
        })
        .collect()
}

/// Applies `n` to the proxy; nothing changes when any part is invalid.
fn apply_net(d: &Daemon, n: &NetConfig) -> Result<(), CallError> {
    let policy = tls_policy(d, n)?;
    let usage = |e: kage_proxy::Error| CallError::usage(e.to_string());
    // Validate both lists before touching the proxy.
    d.traffic.set_upstream_routes(&routes(n)).map_err(usage)?;
    d.traffic
        .set_tls_passthrough(&n.passthrough, &n.intercept_only)
        .map_err(usage)?;
    d.traffic.set_upstream_tls(policy);
    d.traffic.set_invisible(n.invisible);
    Ok(())
}

/// Applies the project's `[net]` settings (at start and after `config.set net.*`).
pub(crate) fn apply(d: &Daemon) -> Result<(), CallError> {
    apply_net(d, &d.config.raw().net)
}

/// Validates and applies an edit of `[net]`, then saves it.
fn edit(
    cx: &Cx,
    f: impl FnOnce(&mut NetConfig) -> Result<(), CallError>,
) -> Result<Value, CallError> {
    let mut next = cx.d.config.raw().net;
    f(&mut next)?;
    apply_net(&cx.d, &next)?;
    let saved = cx.d.config.update(|c| {
        c.net = next;
        Ok(())
    })?;
    Ok(show(&cx.d, &saved.net))
}

fn show(d: &Daemon, n: &NetConfig) -> Value {
    json!({
        "verify_upstream": n.verify_upstream,
        "invisible": n.invisible,
        "ca_certs": n.ca_certs,
        "client_certs": n.client_certs.iter().map(|c| json!({"host": c.host, "cert": c.cert, "key": c.key})).collect::<Vec<_>>(),
        "passthrough": n.passthrough,
        "intercept_only": n.intercept_only,
        "routes": n.routes.iter().map(|r| json!({"host": r.host, "proxy": r.proxy})).collect::<Vec<_>>(),
        "proxy": d.traffic.proxy_addr(),
        "file": d.paths.data.join("kage.toml"),
    })
}

fn add_unique(list: &mut Vec<String>, v: String) {
    if !list.contains(&v) {
        list.push(v);
    }
}

fn remove(list: &mut Vec<String>, v: &str, what: &str) -> Result<(), CallError> {
    let before = list.len();
    list.retain(|x| x != v);
    if list.len() == before {
        return Err(CallError::not_found(format!("no {what} {v:?}")));
    }
    Ok(())
}

fn validate_rule(rule: &str) -> Result<(), CallError> {
    ScopeRules::validate(rule).map_err(|e| CallError::usage(e.to_string()))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("net.show", Effect::Reads)
            .doc("The capture proxy's network settings: upstream verification and extra CAs, client certificates (mTLS) per host, passthrough and intercept-only host lists, per-host upstream proxies, invisible mode.")
            .returns("map"),
        |cx: Cx, _v| async move { Ok(show(&cx.d, &cx.d.config.raw().net)) },
    );
    r.register(
        FnDesc::new("net.verify", Effect::Mutates)
            .doc("Turns upstream certificate verification on or off (system roots plus net.ca_add bundles). Off by default: kage MITMs test targets with any certificate.")
            .arg("on", "bool", "verify upstream certificates")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("net.verify", &v);
            let on = a.bool("on")?;
            edit(&cx, |n| {
                n.verify_upstream = on;
                Ok(())
            })
        },
    );
    r.register(
        FnDesc::new("net.invisible", Effect::Mutates)
            .doc("Turns invisible proxying on the main proxy port on or off: clients that are not proxy-aware (redirected by DNS, a hosts file or a firewall) send origin-form HTTP, routed by its Host, or TLS, intercepted for its SNI (port 443).")
            .arg("on", "bool", "invisible mode")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("net.invisible", &v);
            let on = a.bool("on")?;
            edit(&cx, |n| {
                n.invisible = on;
                Ok(())
            })
        },
    );
    r.register(
        FnDesc::new("net.ca_add", Effect::Mutates)
            .doc("Trusts an extra CA bundle (PEM file) when verifying upstream certificates.")
            .arg(
                "path",
                "string",
                "PEM file (relative to the data directory)",
            )
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("net.ca_add", &v);
            let p = a.req_str("path")?;
            edit(&cx, |n| {
                add_unique(&mut n.ca_certs, p);
                Ok(())
            })
        },
    );
    r.register(
        FnDesc::new("net.ca_rm", Effect::Mutates)
            .doc("Stops trusting an extra CA bundle.")
            .arg("path", "string", "as added")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("net.ca_rm", &v);
            let p = a.req_str("path")?;
            edit(&cx, |n| remove(&mut n.ca_certs, &p, "CA bundle"))
        },
    );
    r.register(
        FnDesc::new("net.cert_add", Effect::Mutates)
            .doc("Presents a client certificate (mTLS) to upstream hosts matching a rule (exact host, *.suffix, CIDR, with optional :port). PEM chain plus key (PKCS#8, PKCS#1 or SEC1), in one file or two; convert PKCS#12 with `openssl pkcs12 -in c.p12 -nodes -out c.pem`. Such hosts use rustls instead of the mirrored browser TLS fingerprint. A later rule for the same host replaces it.")
            .arg("host", "string", "host rule")
            .arg("cert", "string", "PEM certificate chain file")
            .returns("map")
            .opts(&[("key", "string", "PEM key file when not in cert")]),
        |cx: Cx, v| async move {
            let a = Args::new("net.cert_add", &v);
            let host = a.req_str("host")?;
            validate_rule(&host)?;
            let c = ClientCertConfig {
                host: host.clone(),
                cert: a.req_str("cert")?,
                key: a.str_or("key", ""),
            };
            edit(&cx, |n| {
                n.client_certs.retain(|x| x.host != host);
                n.client_certs.push(c);
                Ok(())
            })
        },
    );
    r.register(
        FnDesc::new("net.cert_rm", Effect::Mutates)
            .doc("Removes the client certificate of a host rule.")
            .arg("host", "string", "host rule as added")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("net.cert_rm", &v);
            let host = a.req_str("host")?;
            edit(&cx, |n| {
                let before = n.client_certs.len();
                n.client_certs.retain(|x| x.host != host);
                if n.client_certs.len() == before {
                    return Err(CallError::not_found(format!(
                        "no client certificate for {host:?}"
                    )));
                }
                Ok(())
            })
        },
    );
    r.register(
        FnDesc::new("net.pass_add", Effect::Mutates)
            .doc("Never MITMs hosts matching a rule: their CONNECT/SOCKS tunnels are relayed as is and not recorded (pinned or noisy hosts). With only=true the rule joins the intercept-only list instead: once that list is set, every other host is passed through.")
            .arg("rule", "string", "host rule (exact, *.suffix, CIDR, optional :port)")
            .returns("map")
            .opts(&[("only", "bool", "add to the intercept-only list")]),
        |cx: Cx, v| async move {
            let a = Args::new("net.pass_add", &v);
            let rule = a.req_str("rule")?;
            validate_rule(&rule)?;
            let only = a.bool("only")?;
            edit(&cx, |n| {
                add_unique(if only { &mut n.intercept_only } else { &mut n.passthrough }, rule);
                Ok(())
            })
        },
    );
    r.register(
        FnDesc::new("net.pass_rm", Effect::Mutates)
            .doc("Removes a passthrough (or, with only=true, intercept-only) rule.")
            .arg("rule", "string", "rule as added")
            .returns("map")
            .opts(&[("only", "bool", "remove from the intercept-only list")]),
        |cx: Cx, v| async move {
            let a = Args::new("net.pass_rm", &v);
            let rule = a.req_str("rule")?;
            let only = a.bool("only")?;
            edit(&cx, |n| {
                if only {
                    remove(&mut n.intercept_only, &rule, "intercept-only rule")
                } else {
                    remove(&mut n.passthrough, &rule, "passthrough rule")
                }
            })
        },
    );
    r.register(
        FnDesc::new("net.route_add", Effect::Mutates)
            .doc("Sends hosts matching a rule through an upstream proxy (http, https, socks5, socks5h, socks4, socks4a URL with optional user:pass) or `direct`, overriding the global --upstream. Rules are tried in order; a rule for the same host is replaced.")
            .arg("host", "string", "host rule")
            .arg("proxy", "string", "proxy URL or direct")
            .returns("map")
            .opts(&[("first", "bool", "insert before the other rules")]),
        |cx: Cx, v| async move {
            let a = Args::new("net.route_add", &v);
            let host = a.req_str("host")?;
            validate_rule(&host)?;
            let proxy = a.req_str("proxy")?;
            let first = a.bool("first")?;
            edit(&cx, |n| {
                n.routes.retain(|r| r.host != host);
                let r = RouteConfig { host, proxy };
                if first {
                    n.routes.insert(0, r);
                } else {
                    n.routes.push(r);
                }
                Ok(())
            })
        },
    );
    r.register(
        FnDesc::new("net.route_rm", Effect::Mutates)
            .doc("Removes the upstream route of a host rule.")
            .arg("host", "string", "host rule as added")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("net.route_rm", &v);
            let host = a.req_str("host")?;
            edit(&cx, |n| {
                let before = n.routes.len();
                n.routes.retain(|r| r.host != host);
                if n.routes.len() == before {
                    return Err(CallError::not_found(format!("no route for {host:?}")));
                }
                Ok(())
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::host_matcher;

    #[test]
    fn ipv6_host_port_rules_match_their_targets() {
        let m = host_matcher("[2001:db8::1]:8443").expect("rule");
        assert!(m("[2001:db8::1]:8443"));
        assert!(!m("[2001:db8::1]:443"));
        let any_port = host_matcher("2001:db8::1").expect("rule");
        assert!(any_port("[2001:db8::1]:443"));
    }
}
