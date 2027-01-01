//! `net.*`: the capture proxy's network settings, kept in `[net]` of `<data>/kage.toml` and
//! applied live: upstream certificate verification and extra CAs, client certificates per
//! host (mTLS), hosts never MITMed (passthrough) or the only ones MITMed, per-host upstream
//! proxies, and invisible proxying. Reverse listeners start with `kaged --reverse`; the
//! WireGuard tunnels upstreams can name are in [`super::wireguard`].

use std::path::PathBuf;
use std::sync::Arc;

use kage_proxy::{
    ClientCertRule, CompiledNet, Pkcs11Spec, UpstreamRoute, UpstreamTlsPolicy, load_ca_bundle,
    load_client_cert, load_pkcs11_key, p12_to_pem,
};
use kage_scope::{ScopeFile, ScopeRules};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::config::{ClientCertConfig, NetConfig, Pkcs11Config, RouteConfig};
use crate::daemon::{Cx, Daemon};

/// Resolves an internal data-directory path (exclusively `_kaged/certs/*`) against `d.paths.data`.
fn data_path(d: &Daemon, p: &str) -> PathBuf {
    let p = PathBuf::from(p);
    if p.is_absolute() {
        p
    } else {
        d.paths.data.join(p)
    }
}

/// Largest certificate, key or CA file read.
const MAX_PEM: u64 = 1 << 20;

/// A certificate, key or CA file, resolved relative to the project root and confined to the
/// project (DR-3). For legacy data-dir-relative paths in `kage-data/` layouts, falls back to
/// `d.paths.data.join(p)` (still confined) when the project-root path is not found.
fn read_confined(d: &Daemon, p: &str, what: &str) -> Result<Vec<u8>, CallError> {
    let res = match crate::confine::read_confined(d, p, MAX_PEM, what) {
        Ok((_, b)) => Ok(b),
        Err(e)
            if e.code == "not_found"
                && !std::path::Path::new(p).is_absolute()
                && d.paths.data != crate::confine::project_root(d) =>
        {
            let fallback = d.paths.data.join(p);
            match crate::confine::read_confined(d, &fallback.to_string_lossy(), MAX_PEM, what) {
                Ok((_, b)) => Ok(b),
                Err(fe) if fe.code == "not_found" => Err(e),
                Err(fe) => Err(fe),
            }
        }
        Err(e) => Err(e),
    };
    res.map_err(|e| {
        if e.code == "not_found" {
            CallError::usage(e.message)
        } else {
            e
        }
    })
}

/// A saved client certificate file: confined to the project (DR-3), or a PEM kaged itself
/// converted from PKCS#12 into `_kaged/certs/`.
fn read(d: &Daemon, p: &str, what: &str) -> Result<Vec<u8>, CallError> {
    if imported(p) {
        let full = data_path(d, p);
        return crate::confine::read_owned(&full, MAX_PEM, what).map_err(|e| {
            if e.code == "not_found" {
                CallError::usage(e.message)
            } else {
                e
            }
        });
    }
    read_confined(d, p, what)
}

/// Rejects caller-supplied `_kaged/certs/*` paths so rules cannot rebind or delete another
/// rule's converted PKCS#12 PEM.
fn reject_imported(p: &str, what: &str) -> Result<(), CallError> {
    if imported(p) {
        return Err(
            CallError::usage(format!("{what} {p}: kage internal files are off limits"))
                .with_hint("pass a file in the project root, not _kaged/certs/"),
        );
    }
    Ok(())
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
        .with_hint("use exact host, *.suffix, CIDR, or host:port")
    })?;
    Ok(Arc::new(move |target: &str| rules.target_in(target)))
}

/// The label inside a `{{secret:LABEL}}` placeholder.
fn secret_label(v: &str) -> Option<&str> {
    v.trim()
        .strip_prefix("{{secret:")
        .and_then(|r| r.strip_suffix("}}"))
        .filter(|l| !l.is_empty())
}

/// `v`, or the vault secret its `{{secret:LABEL}}` placeholder names.
fn expand_secret(d: &Daemon, v: &str) -> Result<String, CallError> {
    let Some(label) = secret_label(v) else {
        return Ok(v.to_owned());
    };
    match d.vault.resolve("secret", label) {
        Some(Ok(r)) => Ok(r.value),
        Some(Err(e)) => Err(CallError::usage(format!("secret {label}: {e}"))
            .with_hint("unlock the vault or check: kage secret ls")),
        None => Err(
            CallError::usage(format!("secret {label} cannot be resolved"))
                .with_hint("store it first: kage secret set NAME VALUE"),
        ),
    }
}

/// Validates a `config.set("net.client_certs", ...)` edit against `prev`: rejects newly
/// introduced `_kaged/certs/*` paths (DR-3 confinement / PKCS#12 ownership) and any plaintext
/// PKCS#11 PIN.
pub(super) fn validate_config_client_certs(
    next: &NetConfig,
    prev: &NetConfig,
) -> Result<(), CallError> {
    for c in &next.client_certs {
        if !c.key.is_empty() {
            reject_imported(&c.key, "client key")?;
        }
        if c.pkcs11.is_some() {
            if !c.cert.is_empty() {
                reject_imported(&c.cert, "client certificate")?;
            }
        } else if imported(&c.cert) {
            let kept = prev
                .client_certs
                .iter()
                .any(|p| p.pkcs11.is_none() && p.host == c.host && p.cert == c.cert);
            if !kept {
                reject_imported(&c.cert, "client certificate")?;
            }
        }
        if let Some(p) = &c.pkcs11
            && !p.pin.is_empty()
            && secret_label(&p.pin).is_none()
        {
            return Err(
                CallError::usage("pkcs11.pin must be a {{secret:NAME}} placeholder")
                    .with_hint("store the PIN first: kage secret set NAME PIN"),
            );
        }
    }
    Ok(())
}

/// Removes any `_kaged/certs/` PEM that `prev` referenced and `saved` no longer references.
pub(super) fn cleanup_orphaned_imported(d: &Daemon, prev: &NetConfig, saved: &NetConfig) {
    for x in &prev.client_certs {
        if imported(&x.cert) && !saved.client_certs.iter().any(|y| y.cert == x.cert) {
            let _ = std::fs::remove_file(data_path(d, &x.cert));
        }
    }
}

/// The PKCS#11 key of rule `c` (PIN from the vault, optional PEM chain in `cert`).
fn pkcs11_key(
    d: &Daemon,
    c: &ClientCertConfig,
    p: &Pkcs11Config,
) -> Result<Arc<rustls::sign::CertifiedKey>, CallError> {
    if !p.pin.is_empty() && secret_label(&p.pin).is_none() {
        return Err(
            CallError::usage("pkcs11.pin must be a {{secret:NAME}} placeholder")
                .with_hint("store the PIN first: kage secret set NAME PIN"),
        );
    }
    let pin = if p.pin.is_empty() {
        None
    } else {
        Some(expand_secret(d, &p.pin)?)
    };
    let chain = if c.cert.is_empty() {
        None
    } else {
        Some(read_confined(d, &c.cert, "client certificate")?)
    };
    let spec = Pkcs11Spec {
        module: allowed_module(&d.pkcs11_modules, &p.module)?,
        token: p.token.clone(),
        key: p.key.clone(),
        pin,
    };
    load_pkcs11_key(&spec, chain.as_deref()).map_err(|e| {
        CallError::usage(format!("client certificate for {}: {e}", c.host))
            .with_hint("check pkcs11_token, pkcs11_key and pkcs11_pin")
    })
}

/// Whether a failing CA bundle `p` fails the edit: only one this edit adds (`prev` is the
/// config before it; `None` at start and on reload, where nothing is fatal).
fn fatal_ca(prev: Option<&NetConfig>, p: &str) -> bool {
    prev.is_some_and(|n| !n.ca_certs.iter().any(|c| c == p))
}

/// Like [`fatal_ca`] for a client certificate rule.
fn fatal_cert(prev: Option<&NetConfig>, c: &ClientCertConfig) -> bool {
    prev.is_some_and(|n| !n.client_certs.contains(c))
}

/// A deferred `net-warning` event produced during [`prepare_net`] and emitted on [`commit_net`].
struct NetWarning {
    text: String,
    data: Value,
}

/// Validated, precompiled `[net]` settings ready to be installed infallibly via [`commit_net`].
pub(crate) struct PreparedNet {
    compiled: CompiledNet,
    warnings: Vec<NetWarning>,
}

/// Builds the upstream TLS policy of `n` (reading every file) without emitting side effects. An
/// entry that cannot load (file gone, bad host rule, token absent, vault sealed, module not
/// allowed) is skipped with a deferred `net-warning`, unless it is new in this edit (`prev`, the
/// config before it): then the edit fails.
fn tls_policy(
    d: &Daemon,
    n: &NetConfig,
    prev: Option<&NetConfig>,
) -> Result<(UpstreamTlsPolicy, Vec<NetWarning>), CallError> {
    let mut roots = Vec::new();
    let mut warnings = Vec::new();
    for p in &n.ca_certs {
        let loaded = read_confined(d, p, "CA bundle").and_then(|b| {
            load_ca_bundle(&b).map_err(|e| {
                CallError::usage(format!("CA bundle {p}: {e}"))
                    .with_hint("pass a PEM file containing CA certificates")
            })
        });
        match loaded {
            Ok(r) => roots.extend(r),
            Err(e) if fatal_ca(prev, p) => return Err(e),
            Err(e) => warnings.push(NetWarning {
                text: format!("CA bundle {p} skipped: {}", e.message),
                data: json!({"ca": p, "error": e.message}),
            }),
        }
    }
    let mut certs = Vec::new();
    for c in &n.client_certs {
        let loaded = host_matcher(&c.host).and_then(|matches| {
            let key = if let Some(p) = &c.pkcs11 {
                pkcs11_key(d, c, p)
            } else {
                client_key(d, c)
            }?;
            Ok((matches, key))
        });
        let (matches, key) = match loaded {
            Ok(pair) => pair,
            Err(e) if fatal_cert(prev, c) => return Err(e),
            Err(e) => {
                warnings.push(NetWarning {
                    text: format!("client certificate for {} skipped: {}", c.host, e.message),
                    data: json!({"host": c.host, "error": e.message}),
                });
                continue;
            }
        };
        certs.push(ClientCertRule {
            rule: c.host.clone(),
            matches,
            key,
        });
    }
    Ok((
        UpstreamTlsPolicy::new(n.verify_upstream, roots, certs),
        warnings,
    ))
}

/// The key of a PEM client certificate rule.
fn client_key(
    d: &Daemon,
    c: &ClientCertConfig,
) -> Result<Arc<rustls::sign::CertifiedKey>, CallError> {
    let cert = read(d, &c.cert, "client certificate")?;
    let key = if c.key.is_empty() {
        None
    } else {
        Some(read_confined(d, &c.key, "client key")?)
    };
    load_client_cert(&cert, key.as_deref()).map_err(|e| {
        CallError::usage(format!("client certificate for {}: {e}", c.host))
            .with_hint("pass a PEM chain+key (or cert and key) matching the host")
    })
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

/// The upstream of hosts without a route (`""`: none) and the setting it comes from.
pub(super) fn upstream<'a>(d: &'a Daemon, n: &'a NetConfig) -> (&'static str, &'a str) {
    if n.upstream.is_empty() {
        (
            "kaged's --upstream",
            d.cli_upstream.as_deref().unwrap_or(""),
        )
    } else {
        ("net.upstream", &n.upstream)
    }
}

/// Checks that the WireGuard tunnels the upstreams of `n` name are stored (their URLs are valid
/// already). One this edit adds fails it (`prev` as in [`tls_policy`]); any other stays in
/// force with a warning, and its traffic fails instead of going out directly.
fn check_tunnels(
    d: &Daemon,
    n: &NetConfig,
    prev: Option<&NetConfig>,
    warnings: &mut Vec<NetWarning>,
) -> Result<(), CallError> {
    let (setting, up) = upstream(d, n);
    let new = prev.is_some_and(|p| !n.upstream.is_empty() && p.upstream != n.upstream);
    let global = (!up.trim().is_empty()).then_some((setting, up, new));
    let routes = n
        .routes
        .iter()
        .filter(|r| !r.proxy.trim().eq_ignore_ascii_case("direct"))
        .map(|r| {
            let new = prev.is_some_and(|p| !p.routes.contains(r));
            ("net.routes", r.proxy.as_str(), new)
        });
    for (setting, proxy, new) in global.into_iter().chain(routes) {
        let Err(e) = d.traffic.check_upstream(proxy) else {
            continue;
        };
        if new {
            return Err(CallError::usage(format!("{setting}: {e}"))
                .with_hint("add the tunnel first: kage net wg add NAME @wg0.conf"));
        }
        warnings.push(NetWarning {
            text: format!("{setting}: {e}; traffic that needs it fails"),
            data: json!({"key": setting, "error": e.to_string()}),
        });
    }
    Ok(())
}

/// Validates and compiles `n` without changing the settings in force or emitting warnings (see
/// [`tls_policy`] for `prev`). Only the WireGuard tunnels are loaded again, so one added from
/// another project is seen. Call [`commit_net`] after persisting config.
pub(crate) fn prepare_net(
    d: &Daemon,
    n: &NetConfig,
    prev: Option<&NetConfig>,
) -> Result<PreparedNet, CallError> {
    let tunnels = super::wireguard::load(&d.traffic, super::wireguard::dir(&d.config).as_deref());
    let (policy, mut warnings) = tls_policy(d, n, prev)?;
    warnings.extend(tunnels.into_iter().map(|text| NetWarning {
        text,
        data: json!({"key": "net.wg"}),
    }));
    let usage = |e: kage_proxy::Error| CallError::usage(e.to_string());
    let (_, up) = upstream(d, n);
    let overrides: Vec<(String, String)> = n
        .dns_overrides
        .iter()
        .map(|o| (o.name.clone(), o.ip.clone()))
        .collect();
    let compiled = d
        .traffic
        .prepare_net(
            up,
            &overrides,
            n.dns_strip_ech,
            &routes(n),
            &n.passthrough,
            &n.intercept_only,
            policy,
            n.invisible,
        )
        .map_err(usage)?;
    check_tunnels(d, n, prev, &mut warnings)?;
    Ok(PreparedNet { compiled, warnings })
}

/// Infallibly installs precompiled `[net]` settings into the live proxy and emits any skip
/// warnings.
pub(crate) fn commit_net(d: &Daemon, prepared: PreparedNet) {
    d.traffic.apply_compiled_net(prepared.compiled);
    for w in prepared.warnings {
        tracing::warn!("[kaged] {}", w.text);
        d.events.emit("net-warning", "", &w.text, w.data);
    }
}

/// Applies the project's `[net]` settings (at start and after `vault.unseal`); an entry that
/// cannot load is skipped with a warning. On an error the settings in force stay, the block of
/// [`apply_at_start`] included.
pub(crate) fn apply(d: &Daemon) -> Result<(), CallError> {
    let _g = d.net_lock.lock().unwrap_or_else(|e| e.into_inner());
    d.config.check_complete()?;
    let prepared = prepare_net(d, &d.config.raw().net, None)?;
    commit_net(d, prepared);
    Ok(())
}

/// [`apply`] before any listener runs. Settings that cannot be applied leave the proxy without
/// their upstreams; when they may name a WireGuard tunnel, all traffic then fails, since some of
/// it must not go out directly. A settings file that could not be read or parsed keeps the block
/// until kaged restarts ([`crate::config::ConfigFile::check_complete`]); a wrong value in a valid
/// file, until an edit corrects it.
pub(crate) fn apply_at_start(d: &Daemon) {
    let Err(e) = apply(d) else {
        return;
    };
    let mut text = format!("network settings not applied: {}", e.message);
    if d.config.may_name_tunnel() {
        // An unknown tunnel: neither TCP nor UDP gets out.
        d.traffic
            .set_upstream_proxy("wireguard://settings-not-applied")
            .expect("a valid upstream URL");
        d.traffic
            .set_upstream_routes(&[])
            .expect("no route to refuse");
        text.push_str("; ");
        text.push_str(if e.hint.is_empty() {
            "they name a WireGuard tunnel, so all traffic fails until they are fixed"
        } else {
            &e.hint
        });
    }
    tracing::warn!("[kaged] {text}");
    d.events
        .emit("net-warning", "", &text, json!({"key": "net"}));
}

/// Validates and saves an edit of `[net]`, then installs it live; edits run one at a time.
fn edit(
    cx: &Cx,
    f: impl FnOnce(&mut NetConfig) -> Result<(), CallError>,
) -> Result<Value, CallError> {
    edit_then(cx, f, |_, _| {})
}

/// [`edit`], then `after(previous, saved)` while edits are still held off (file cleanups a
/// concurrent edit must not race).
fn edit_then(
    cx: &Cx,
    f: impl FnOnce(&mut NetConfig) -> Result<(), CallError>,
    after: impl FnOnce(&NetConfig, &NetConfig),
) -> Result<Value, CallError> {
    let _g = cx.d.net_lock.lock().unwrap_or_else(|e| e.into_inner());
    let prev = cx.d.config.raw().net;
    let mut next = prev.clone();
    f(&mut next)?;
    let prepared = prepare_net(&cx.d, &next, Some(&prev))?;
    let saved = cx.d.config.update(|c| {
        c.net = next;
        Ok(())
    })?;
    commit_net(&cx.d, prepared);
    after(&prev, &saved.net);
    Ok(show(&cx.d, &saved.net))
}

fn show(d: &Daemon, n: &NetConfig) -> Value {
    json!({
        "verify_upstream": n.verify_upstream,
        "invisible": n.invisible,
        "ca_certs": n.ca_certs,
        "client_certs": n.client_certs.iter().map(|c| {
            let mut v = json!({"host": c.host, "cert": c.cert, "key": c.key});
            // Never the PIN.
            if let Some(p) = &c.pkcs11 {
                v["pkcs11"] = json!({"module": p.module, "token": p.token, "key": p.key});
            }
            v
        }).collect::<Vec<_>>(),
        "passthrough": n.passthrough,
        "intercept_only": n.intercept_only,
        "routes": n.routes.iter().map(|r| json!({"host": r.host, "proxy": r.proxy})).collect::<Vec<_>>(),
        "upstream": n.upstream,
        "upstream_cli": d.cli_upstream,
        "dns_overrides": n.dns_overrides,
        "dns_strip_ech": n.dns_strip_ech,
        "pkcs11_modules": d.pkcs11_modules,
        "local_rpc": local_rpc(),
        "proxy": d.traffic.proxy_addr(),
        "file": d.paths.data.join("kage.toml"),
    })
}

/// The `--hook-rpc` bridge (DR-5: read-only), or null when off.
pub(crate) fn local_rpc() -> Value {
    kage_hook::local_rpc_config().map_or(
        Value::Null,
        |c| json!({"socket": c.socket, "timeout_s": c.timeout.as_secs()}),
    )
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
        return Err(CallError::not_found(format!("no {what} {v:?}"))
            .with_hint("kage net show lists current rules"));
    }
    Ok(())
}

/// Where PEMs converted from PKCS#12 live (relative to the data directory).
const IMPORTED: &str = "_kaged/certs/";

/// Whether `cert` is a PEM `net.cert_add` converted (a file directly in [`IMPORTED`]), which
/// its rule owns.
fn imported(cert: &str) -> bool {
    cert.strip_prefix(IMPORTED)
        .is_some_and(|f| !f.is_empty() && !f.contains(['/', '\\']) && f != "." && f != "..")
}

/// Canonical `--pkcs11-module` paths; each must be an absolute path to a regular file (DR-6).
pub(crate) fn pkcs11_allowlist(given: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in given {
        if !p.is_absolute() {
            return Err(format!("{}: must be an absolute path", p.display()));
        }
        let c = std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let meta = std::fs::symlink_metadata(&c).map_err(|e| format!("{}: {e}", p.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("{}: is not a regular file", p.display()));
        }
        if !out.contains(&c) {
            out.push(c);
        }
    }
    Ok(out)
}

/// The canonical path of `module` when `kaged --pkcs11-module` allowed it: a PKCS#11 module
/// runs inside kaged, so only the operator names one (DR-6).
fn allowed_module(allowed: &[PathBuf], module: &str) -> Result<PathBuf, CallError> {
    let bad = |why: &str| {
        CallError::usage(format!("pkcs11_module {module}: {why}")).with_hint(
            "kaged loads only PKCS#11 modules named at start: kaged --pkcs11-module /path/to/module.so (kage proxy passes it on)",
        )
    };
    let path = std::path::Path::new(module);
    if !path.is_absolute() {
        return Err(bad("must be an absolute path"));
    }
    let canon = std::fs::canonicalize(path).map_err(|e| bad(&e.to_string()))?;
    if !allowed.contains(&canon) {
        return Err(bad("not allowed by --pkcs11-module"));
    }
    let meta = std::fs::symlink_metadata(&canon).map_err(|e| bad(&e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(bad("is not a regular file"));
    }
    Ok(canon)
}

type PendingPem = (String, Vec<u8>);

/// The rule `net.cert_add` stores plus any converted PKCS#12 PEM bytes waiting to be written
/// inside `net_lock`: PKCS#11 when `pkcs11_module` is set; PKCS#12 for a .p12/.pfx file, a
/// `password`, or a file without PEM blocks (converted once into `_kaged/certs/`); else PEM.
fn client_cert(
    cx: &Cx,
    a: &Args<'_>,
    host: &str,
) -> Result<(ClientCertConfig, Option<PendingPem>), CallError> {
    if let Some(module) = a.str("pkcs11_module") {
        let module = allowed_module(&cx.d.pkcs11_modules, &module)?
            .to_string_lossy()
            .into_owned();
        let key = a.str("pkcs11_key").ok_or_else(|| {
            CallError::usage(
                "pkcs11_key (the key's label on the token) is required with pkcs11_module",
            )
            .with_hint("pass pkcs11_key with the key label on the token")
        })?;
        let pin = a.str_or("pkcs11_pin", "");
        if !pin.is_empty() && secret_label(&pin).is_none() {
            return Err(
                CallError::usage("pkcs11_pin must be a {{secret:NAME}} placeholder")
                    .with_hint("store the PIN first: kage secret set NAME PIN"),
            );
        }
        let cert = a.str_or("cert", "");
        if !cert.is_empty() {
            reject_imported(&cert, "client certificate")?;
        }
        return Ok((
            ClientCertConfig {
                host: host.to_owned(),
                cert,
                key: String::new(),
                pkcs11: Some(Pkcs11Config {
                    module,
                    token: a.str_or("pkcs11_token", ""),
                    key,
                    pin,
                }),
            },
            None,
        ));
    }
    let cert = a
        .req_str("cert")
        .map_err(|e| e.with_hint("a PEM or PKCS#12 file, or pkcs11_module + pkcs11_key"))?;
    reject_imported(&cert, "client certificate")?;
    let key_arg = a.str_or("key", "");
    if !key_arg.is_empty() {
        reject_imported(&key_arg, "client key")?;
    }
    let lower = cert.to_ascii_lowercase();
    let password = a.str("password");
    let p12 = lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || password.is_some()
        || read_confined(&cx.d, &cert, "certificate")
            .is_ok_and(|b| !b.windows(10).any(|w| w == b"-----BEGIN"));
    if !p12 {
        return Ok((
            ClientCertConfig {
                host: host.to_owned(),
                cert,
                key: key_arg,
                pkcs11: None,
            },
            None,
        ));
    }
    let bytes = read_confined(&cx.d, &cert, "PKCS#12 file")?;
    let password = expand_secret(&cx.d, &password.unwrap_or_default())?;
    let pem = p12_to_pem(&bytes, &password).map_err(|e| {
        let msg = match e {
            kage_engine::ProxyError::Tls(m) => m,
            e => e.to_string(),
        };
        CallError::usage(msg).with_hint(
            "a wrong password, or a legacy RC2-40 file: re-export with: openssl pkcs12 -export -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256",
        )
    })?;
    let digest = {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(&bytes))
    };
    let safe: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let rel = format!("{IMPORTED}{safe}-{}.pem", &digest[..8]);
    Ok((
        ClientCertConfig {
            host: host.to_owned(),
            cert: rel.clone(),
            key: String::new(),
            pkcs11: None,
        },
        Some((rel, pem)),
    ))
}

fn validate_rule(rule: &str) -> Result<(), CallError> {
    ScopeRules::validate(rule).map_err(|e| {
        CallError::usage(e.to_string()).with_hint("use exact host, *.suffix, CIDR, or host:port")
    })
}

/// Why `kage run` cannot capture here.
#[cfg(not(target_os = "linux"))]
const LOCAL_UNSUPPORTED: &str = "local-process capture needs Linux (user + network namespaces); on macOS use kaged --tun or --transparent";

/// Opens a `kage run` capture: a Unix socket the command's namespace relays its packets to.
#[cfg(target_os = "linux")]
async fn local_open(cx: &Cx, a: &Args<'_>) -> Result<Value, CallError> {
    let mut nonce = [0u8; 4];
    getrandom::fill(&mut nonce).map_err(|e| CallError::runtime(e.to_string()))?;
    let socket = PathBuf::from(format!(
        "{}.local-{}",
        cx.d.paths.socket.display(),
        hex::encode(nonce)
    ));
    if socket.as_os_str().len() >= 108 {
        return Err(CallError::usage(format!(
            "socket path {} exceeds the 107-byte Unix socket limit; use a shorter --data dir",
            socket.display()
        ))
        .with_hint("restart kaged with a shorter --data dir"));
    }
    let tag = a.str("tag").unwrap_or_else(|| cx.s.tag.clone());
    if !valid_local_tag(&tag) {
        return Err(
            CallError::usage("tag must be 1-64 chars of [A-Za-z0-9._:-]")
                .with_hint("use ASCII letters, digits, ., _, : or -"),
        );
    }
    let id =
        cx.d.traffic
            .start_local(kage_proxy::LocalConfig {
                socket: socket.clone(),
                tag,
                dns_upstream: kage_proxy::system_dns_upstream(),
            })
            .await
            .map_err(|e| CallError::runtime(e.to_string()))?;
    Ok(json!({
        "id": id,
        "socket": socket,
        "address": kage_proxy::LOCAL_ADDRESS,
        "gateway": kage_proxy::LOCAL_GATEWAY.to_string(),
        "ca": cx.d.traffic.ca_cert_path(),
    }))
}

/// A `kage run` exchange tag: 1-64 chars of `[A-Za-z0-9._:-]`.
#[cfg(target_os = "linux")]
fn valid_local_tag(tag: &str) -> bool {
    (1..=64).contains(&tag.len())
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

#[cfg(not(target_os = "linux"))]
async fn local_open(_cx: &Cx, _a: &Args<'_>) -> Result<Value, CallError> {
    Err(CallError::usage(LOCAL_UNSUPPORTED).with_hint("on macOS use kaged --tun or --transparent"))
}

#[cfg(target_os = "linux")]
async fn local_close(cx: &Cx, id: u64) -> bool {
    cx.d.traffic.stop_local_drain(id).await
}

#[cfg(not(target_os = "linux"))]
async fn local_close(_cx: &Cx, _id: u64) -> bool {
    false
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("net.local_open", Effect::Mutates)
            .doc("Opens a local-process capture socket for `kage run` (Linux user + network namespaces). Returns {id, socket, address, gateway, ca}.")
            .example(r#"net.local_open(#{tag: "app-run"})"#)
            .returns("map")
            .opts(&[("tag", "string", "exchange tag (default: session tag)")]),
        |cx: Cx, v| async move {
            let a = Args::new("net.local_open", &v);
            local_open(&cx, &a).await
        },
    );
    r.register(
        FnDesc::new("net.local_close", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Ends a local-process capture opened by net.local_open (`kage run` calls it on exit). Returns {id, closed}.")
            .example(r#"net.local_close(1)"#)
            .arg("id", "int", "capture id from net.local_open")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("net.local_close", &v);
            let id = a
                .i64("id")?
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| {
                    CallError::usage("id must be a non-negative integer capture id")
                        .with_hint("pass an id from net.local_open")
                })?;
            Ok(json!({"id": id, "closed": local_close(&cx, id).await}))
        },
    );
    r.register(
        FnDesc::new("net.show", Effect::Reads)
            .doc("Returns the capture proxy's [net] settings and read-only daemon status. Includes verify_upstream, invisible, ca_certs, client_certs (no PINs), passthrough, intercept_only, routes, upstream, upstream_cli, dns_overrides, dns_strip_ech, pkcs11_modules (DR-6), local_rpc (DR-5), proxy, and file.")
            .example(r#"net.show().routes"#)
            .returns("map"),
        |cx: Cx, _v| async move { Ok(show(&cx.d, &cx.d.config.raw().net)) },
    );
    r.register(
        FnDesc::new("net.verify", Effect::Mutates)
            .idempotent()
            .doc("Turns upstream TLS certificate verification on or off (system roots plus net.ca_add bundles). Off by default so kage can MITM test targets with any certificate. Returns net.show().")
            .example(r#"net.verify(true)"#)
            .arg("on", "bool", "verify upstream certificates")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.verify", &v);
                let on = a.bool("on")?;
                edit(&cx, |n| {
                    n.verify_upstream = on;
                    Ok(())
                })
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.invisible", Effect::Mutates)
            .idempotent()
            .doc("Turns invisible proxying on the main proxy port on or off. Accepts origin-form HTTP (routed by Host) or TLS (routed by SNI, port 443) from non-proxy-aware clients. Returns net.show().")
            .example(r#"net.invisible(true)"#)
            .arg("on", "bool", "invisible mode")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.invisible", &v);
                let on = a.bool("on")?;
                edit(&cx, |n| {
                    n.invisible = on;
                    Ok(())
                })
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.ca_add", Effect::Mutates)
            .idempotent()
            .doc("Trusts an extra PEM CA bundle (≤ 1 MiB, confined to the project) when verifying upstream TLS certificates. Returns net.show().")
            .example(r#"net.ca_add("certs/corp-ca.pem")"#)
            .arg("path", "string", "PEM file path (relative to project root)")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.ca_add", &v);
                let p = a.req_str("path")?;
                reject_imported(&p, "CA bundle")?;
                edit(&cx, |n| {
                    add_unique(&mut n.ca_certs, p);
                    Ok(())
                })
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.ca_rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Stops trusting an extra CA bundle. Returns net.show().")
            .example(r#"net.ca_rm("certs/corp-ca.pem")"#)
            .arg("path", "string", "bundle path as added")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.ca_rm", &v);
                let p = a.req_str("path")?;
                edit(&cx, |n| remove(&mut n.ca_certs, &p, "CA bundle"))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.cert_add", Effect::Mutates)
            .idempotent()
            .doc("Presents a client certificate (mTLS) to upstream hosts matching a rule (exact host, *.suffix, CIDR, optional :port). Supports PEM chain+key (≤ 1 MiB), PKCS#12 (converted once; password not kept), or PKCS#11 (pkcs11_module, pkcs11_key, pkcs11_pin as {{secret:NAME}}). Matching hosts use rustls instead of the mirrored browser TLS fingerprint; replaces any existing rule for the same host. Returns net.show().")
            .example(r#"net.cert_add("api.t.com", "certs/alice.p12", #{password: "{{secret:p12_pw}}"})"#)
            .arg("host", "string", "host rule")
            .opt_arg("cert", "string", "PEM chain, PKCS#12 (.p12/.pfx) file, or optional PEM chain with pkcs11_*")
            .returns("map")
            .opts(&[
                ("key", "string", "PEM key file when not in cert"),
                ("password", "string", "PKCS#12 password, or {{secret:NAME}}"),
                ("pkcs11_module", "string", "absolute .so/.dylib path; requires kaged --pkcs11-module"),
                ("pkcs11_token", "string", "PKCS#11 token label (default: first holding the key)"),
                ("pkcs11_key", "string", "private key label on the token"),
                ("pkcs11_pin", "string", "token user PIN as {{secret:NAME}}"),
            ]),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.cert_add", &v);
                let host = a.req_str("host")?;
                validate_rule(&host)?;
                let (c, pending_pem) = client_cert(&cx, &a, &host)?;
                let _g = cx.d.net_lock.lock().unwrap_or_else(|e| e.into_inner());
                let prev = cx.d.config.raw().net;
                let mut wrote_new = None;
                if let Some((rel, pem)) = pending_pem {
                    let already_referenced = prev.client_certs.iter().any(|x| x.cert == rel);
                    kage_rpc::paths::create_dir_0700(&data_path(&cx.d, IMPORTED))
                        .map_err(|e| CallError::runtime(format!("create {IMPORTED}: {e}")))?;
                    kage_rpc::paths::write_atomic_0600(&data_path(&cx.d, &rel), &pem)
                        .map_err(|e| CallError::runtime(format!("write {rel}: {e}")))?;
                    if !already_referenced {
                        wrote_new = Some(rel);
                    }
                }
                let mut next = prev.clone();
                next.client_certs.retain(|x| x.host != host);
                next.client_certs.push(c);
                let prepare_and_save =
                    prepare_net(&cx.d, &next, Some(&prev)).and_then(|prepared| {
                        let saved = cx.d.config.update(|cfg| {
                            cfg.net = next.clone();
                            Ok(())
                        })?;
                        Ok((prepared, saved))
                    });
                let (prepared, saved) = match prepare_and_save {
                    Ok(pair) => pair,
                    Err(err) => {
                        if let Some(rel) = wrote_new {
                            let _ = std::fs::remove_file(data_path(&cx.d, &rel));
                        }
                        return Err(err);
                    }
                };
                commit_net(&cx.d, prepared);
                cleanup_orphaned_imported(&cx.d, &prev, &saved.net);
                Ok(show(&cx.d, &saved.net))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.cert_rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Removes the client certificate rule for a host rule. Returns net.show().")
            .example(r#"net.cert_rm("api.t.com")"#)
            .arg("host", "string", "host rule as added")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.cert_rm", &v);
                let host = a.req_str("host")?;
                edit_then(
                    &cx,
                    |n| {
                        let before = n.client_certs.len();
                        n.client_certs.retain(|x| x.host != host);
                        if n.client_certs.len() == before {
                            return Err(CallError::not_found(format!(
                                "no client certificate for {host:?}"
                            ))
                            .with_hint("kage net show lists client_certs"));
                        }
                        Ok(())
                    },
                    // A PEM converted from PKCS#12 is removed once no rule references it,
                    // before another edit can add a rule using it again.
                    |prev, saved| cleanup_orphaned_imported(&cx.d, prev, saved),
                )
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.pass_add", Effect::Mutates)
            .idempotent()
            .doc("Adds a host rule to never MITM: its CONNECT/SOCKS tunnels relay unchanged and are not recorded. With only=true, adds to intercept_only instead (once non-empty, every other host passes through). Returns net.show().")
            .example(r#"net.pass_add("*.pin.t.com")"#)
            .arg("rule", "string", "host rule (exact, *.suffix, CIDR, optional :port)")
            .returns("map")
            .opts(&[("only", "bool", "add to intercept_only instead (default false)")]),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.pass_add", &v);
                let rule = a.req_str("rule")?;
                validate_rule(&rule)?;
                let only = a.bool("only")?;
                edit(&cx, |n| {
                    add_unique(if only { &mut n.intercept_only } else { &mut n.passthrough }, rule);
                    Ok(())
                })
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.pass_rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Removes a passthrough rule, or an intercept-only rule when only=true. Returns net.show().")
            .example(r#"net.pass_rm("*.pin.t.com")"#)
            .arg("rule", "string", "rule as added")
            .returns("map")
            .opts(&[("only", "bool", "remove from intercept_only instead (default false)")]),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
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
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.route_add", Effect::Mutates)
            .idempotent()
            .doc("Routes hosts matching a rule through an upstream proxy, WireGuard tunnel, or direct, overriding --upstream. Proxy schemes: http, https, socks5, socks5h, socks4, socks4a (optional user:pass), wireguard://NAME[,NAME…][?mode=rotate] (net.wg_add), or direct. Multiple tunnels fail over (or rotate per host); traffic fails if no tunnel works. Rules match in order; an existing rule for the same host is replaced. Returns net.show().")
            .example(r#"net.route_add("*.corp.t.com", "socks5h://127.0.0.1:1080", #{first: true})"#)
            .arg("host", "string", "host rule (exact, *.suffix, CIDR, optional :port)")
            .arg("proxy", "string", "proxy URL, wireguard://NAME, or direct")
            .returns("map")
            .opts(&[("first", "bool", "insert before existing rules (default false)")]),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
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
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.route_rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Removes the upstream route for a host rule. Returns net.show().")
            .example(r#"net.route_rm("*.corp.t.com")"#)
            .arg("host", "string", "host rule as added")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.route_rm", &v);
                let host = a.req_str("host")?;
                edit(&cx, |n| {
                    let before = n.routes.len();
                    n.routes.retain(|r| r.host != host);
                    if n.routes.len() == before {
                        return Err(CallError::not_found(format!("no route for {host:?}"))
                            .with_hint("kage net show lists routes"));
                    }
                    Ok(())
                })
            })
            .await
        },
    );
}

#[cfg(test)]
mod tests {

    #[cfg(target_os = "linux")]
    #[test]
    fn local_tags_are_checked() {
        assert!(super::valid_local_tag("a:b"));
        assert!(super::valid_local_tag("user.run-1_x"));
        assert!(!super::valid_local_tag(""));
        assert!(!super::valid_local_tag("a b"));
        assert!(!super::valid_local_tag(&"a".repeat(65)));
    }
    use super::{
        allowed_module, fatal_ca, fatal_cert, host_matcher, imported, pkcs11_allowlist,
        secret_label,
    };
    use crate::config::{ClientCertConfig, NetConfig};

    #[test]
    fn pkcs11_modules_need_the_allowlist() {
        let dir = std::env::temp_dir().join(format!("kage-p11-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("lib.so"), b"x").expect("lib");
        std::os::unix::fs::symlink(dir.join("lib.so"), dir.join("link.so")).expect("link");
        std::fs::write(dir.join("other.so"), b"x").expect("other");
        let lib = std::fs::canonicalize(dir.join("lib.so")).expect("canon");
        let allowed = pkcs11_allowlist(&[dir.join("link.so")]).expect("allowlist");
        assert_eq!(allowed, vec![lib.clone()]);
        assert_eq!(
            allowed_module(&allowed, &dir.join("link.so").to_string_lossy()).expect("allowed"),
            lib
        );
        let e = allowed_module(&allowed, &dir.join("other.so").to_string_lossy())
            .expect_err("not listed");
        assert_eq!(e.code, "usage");
        assert!(
            e.message.ends_with("not allowed by --pkcs11-module"),
            "{}",
            e.message
        );
        let e = allowed_module(&allowed, "rel.so").expect_err("relative");
        assert!(
            e.message.contains("must be an absolute path"),
            "{}",
            e.message
        );
        let e = pkcs11_allowlist(std::slice::from_ref(&dir)).expect_err("a directory");
        assert!(e.contains("is not a regular file"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_new_net_entries_are_fatal() {
        let cert = |host: &str| ClientCertConfig {
            host: host.to_owned(),
            cert: String::new(),
            key: String::new(),
            pkcs11: None,
        };
        let prev = NetConfig {
            client_certs: vec![cert("a")],
            ca_certs: vec!["x.pem".to_owned()],
            ..NetConfig::default()
        };
        assert!(!fatal_cert(Some(&prev), &cert("a")));
        assert!(fatal_cert(Some(&prev), &cert("b")));
        assert!(!fatal_cert(None, &cert("b")));
        assert!(!fatal_ca(Some(&prev), "x.pem"));
        assert!(fatal_ca(Some(&prev), "y.pem"));
    }

    #[test]
    fn imported_names_only_in_certs_dir() {
        assert!(imported("_kaged/certs/a.pem"));
        assert!(!imported("_kaged/certs/../vault.key"));
        assert!(!imported("_kaged/certs/"));
    }

    #[test]
    fn pin_placeholders_name_their_secret() {
        assert_eq!(secret_label("{{secret:pin}}"), Some("pin"));
        assert_eq!(secret_label("1234"), None);
    }

    #[test]
    fn ipv6_host_port_rules_match_their_targets() {
        let m = host_matcher("[2001:db8::1]:8443").expect("rule");
        assert!(m("[2001:db8::1]:8443"));
        assert!(!m("[2001:db8::1]:443"));
        let any_port = host_matcher("2001:db8::1").expect("rule");
        assert!(any_port("[2001:db8::1]:443"));
    }

    #[tokio::test]
    async fn read_confined_resolves_project_root_and_legacy_data_dir() {
        let td = super::super::http::test_support::TestDaemon::new("net-confine-root");
        std::fs::write(td.root.join("root-cert.pem"), b"ROOT").expect("root cert");
        std::fs::write(td.data.join("data-cert.pem"), b"DATA").expect("data cert");
        std::fs::write(td.data.join("kage.toml"), b"").expect("toml");

        assert_eq!(
            super::read_confined(&td.cx.d, "root-cert.pem", "cert").expect("root relative"),
            b"ROOT"
        );
        assert_eq!(
            super::read_confined(&td.cx.d, "kage-data/data-cert.pem", "cert")
                .expect("project-relative inside kage-data"),
            b"DATA"
        );
        assert_eq!(
            super::read_confined(&td.cx.d, "data-cert.pem", "cert")
                .expect("legacy data-dir fallback"),
            b"DATA"
        );
        // Internal kage files remain confined/refused even via fallback!
        let err = super::read_confined(&td.cx.d, "kage.toml", "cert").expect_err("internal");
        assert!(err.message.contains("internal"), "{}", err.message);
        let err = super::read_confined(&td.cx.d, "_kaged/state.sqlite", "cert")
            .expect_err("internal _kaged");
        assert!(err.message.contains("internal"), "{}", err.message);
    }

    #[tokio::test]
    async fn bad_existing_client_cert_host_skips_with_warning_and_prepare_net_is_atomic() {
        let td = super::super::http::test_support::TestDaemon::new("net-atomic-skip");
        let ck = rcgen::generate_simple_self_signed(vec!["good.test".to_owned()]).expect("cert");
        let pem = format!("{}\n{}", ck.cert.pem(), ck.signing_key.serialize_pem());
        std::fs::write(td.root.join("good.pem"), pem.as_bytes()).expect("write pem");

        let bad_entry = ClientCertConfig {
            host: "a.*.bad.test".into(),
            cert: "good.pem".into(),
            key: String::new(),
            pkcs11: None,
        };
        let good_entry = ClientCertConfig {
            host: "good.test".into(),
            cert: "good.pem".into(),
            key: String::new(),
            pkcs11: None,
        };
        let cfg = NetConfig {
            client_certs: vec![bad_entry.clone(), good_entry.clone()],
            ..NetConfig::default()
        };

        // On startup/reload (`prev = None`), the bad existing rule is skipped with a deferred
        // warning while valid entries still load.
        let prepared = super::prepare_net(&td.cx.d, &cfg, None).expect("reload skips bad entry");
        assert_eq!(prepared.warnings.len(), 1);
        assert!(
            prepared.warnings[0].text.contains("skipped"),
            "{}",
            prepared.warnings[0].text
        );
        super::commit_net(&td.cx.d, prepared);

        // When added as a NEW rule (`prev = Some(&empty)`), the bad host rule fails the edit.
        let err = super::prepare_net(&td.cx.d, &cfg, Some(&NetConfig::default()))
            .err()
            .expect("new bad host must fail");
        assert_eq!(err.code, "usage");

        // Invalid later field (`passthrough`) aborts `prepare_net` without mutating `upstream`
        // or other live proxy state.
        let bad_later = NetConfig {
            invisible: true,
            upstream: "http://127.0.0.1:8080".into(),
            passthrough: vec!["a.*.bad.test".into()],
            ..NetConfig::default()
        };
        assert!(super::prepare_net(&td.cx.d, &bad_later, Some(&NetConfig::default())).is_err());
        assert!(
            td.cx.d.traffic.upstream_for("a.test:443").is_none(),
            "failed prepare_net must not mutate live proxy state"
        );
    }

    #[tokio::test]
    async fn pkcs11_key_rejects_plaintext_pin_at_load_time() {
        let td = super::super::http::test_support::TestDaemon::new("net-pkcs11-pin");
        let p = crate::config::Pkcs11Config {
            module: "/nonexistent.so".into(),
            token: String::new(),
            key: "k1".into(),
            pin: "plaintext-1234".into(),
        };
        let c = ClientCertConfig {
            host: "hsm.test".into(),
            cert: String::new(),
            key: String::new(),
            pkcs11: Some(p.clone()),
        };
        let err = super::pkcs11_key(&td.cx.d, &c, &p).expect_err("plaintext PIN must fail");
        assert_eq!(err.code, "usage");
        assert!(err.message.contains("{{secret:NAME}}"), "{}", err.message);

        // validate_config_client_certs also rejects pkcs11 rules with `_kaged/certs/*` cert chain.
        let mut c_imp = c;
        c_imp.cert = "_kaged/certs/a.pem".into();
        c_imp.pkcs11.as_mut().unwrap().pin = "{{secret:pin}}".into();
        let next = NetConfig {
            client_certs: vec![c_imp],
            ..NetConfig::default()
        };
        let err = super::validate_config_client_certs(&next, &NetConfig::default())
            .expect_err("pkcs11 with imported cert must fail");
        assert!(err.message.contains("internal files"), "{}", err.message);
    }
}
