//! `net.*`: the capture proxy's network settings, kept in `[net]` of `<data>/kage.toml` and
//! applied live: upstream certificate verification and extra CAs, client certificates per
//! host (mTLS), hosts never MITMed (passthrough) or the only ones MITMed, per-host upstream
//! proxies, and invisible proxying. Reverse listeners start with `kaged --reverse`.

use std::path::PathBuf;
use std::sync::Arc;

use kage_proxy::{
    ClientCertRule, Pkcs11Spec, UpstreamRoute, UpstreamTlsPolicy, load_ca_bundle, load_client_cert,
    load_pkcs11_key,
};
use kage_scope::{ScopeFile, ScopeRules};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::config::{ClientCertConfig, NetConfig, Pkcs11Config, RouteConfig};
use crate::daemon::{Cx, Daemon};

fn path_of(d: &Daemon, p: &str) -> PathBuf {
    let p = PathBuf::from(p);
    if p.is_absolute() {
        p
    } else {
        d.paths.data.join(p)
    }
}

/// Largest certificate, key or CA file read.
const MAX_PEM: u64 = 1 << 20;

/// A certificate, key or CA file, relative to the data directory, confined to the project (DR-3).
fn read_confined(d: &Daemon, p: &str, what: &str) -> Result<Vec<u8>, CallError> {
    let full = path_of(d, p);
    crate::confine::read_confined(d, &full.to_string_lossy(), MAX_PEM, what)
        .map(|(_, b)| b)
        .map_err(|e| {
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
        let full = path_of(d, p);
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
        return Err(CallError::usage(format!(
            "{what} {p}: kage internal files are off limits"
        )));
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
        Some(Err(e)) => Err(CallError::usage(format!("secret {label}: {e}"))),
        None => Err(CallError::usage(format!(
            "secret {label} cannot be resolved"
        ))),
    }
}

/// The PKCS#11 key of rule `c` (PIN from the vault, optional PEM chain in `cert`).
fn pkcs11_key(
    d: &Daemon,
    c: &ClientCertConfig,
    p: &Pkcs11Config,
) -> Result<Arc<rustls::sign::CertifiedKey>, CallError> {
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
    load_pkcs11_key(&spec, chain.as_deref())
        .map_err(|e| CallError::usage(format!("client certificate for {}: {e}", c.host)))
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

/// Builds the upstream TLS policy of `n` (reading every file). An entry that cannot load (file
/// gone, token absent, vault sealed, module not allowed) is skipped with a `net-warning`
/// event, unless it is new in this edit (`prev`, the config before it): then the edit fails.
fn tls_policy(
    d: &Daemon,
    n: &NetConfig,
    prev: Option<&NetConfig>,
) -> Result<UpstreamTlsPolicy, CallError> {
    let mut roots = Vec::new();
    for p in &n.ca_certs {
        let loaded = read_confined(d, p, "CA bundle").and_then(|b| {
            load_ca_bundle(&b).map_err(|e| CallError::usage(format!("CA bundle {p}: {e}")))
        });
        match loaded {
            Ok(r) => roots.extend(r),
            Err(e) if fatal_ca(prev, p) => return Err(e),
            Err(e) => {
                d.events.emit(
                    "net-warning",
                    "",
                    &format!("CA bundle {p} skipped: {}", e.message),
                    json!({"ca": p, "error": e.message}),
                );
            }
        }
    }
    let mut certs = Vec::new();
    for c in &n.client_certs {
        let key = if let Some(p) = &c.pkcs11 {
            pkcs11_key(d, c, p)
        } else {
            client_key(d, c)
        };
        let key = match key {
            Ok(k) => k,
            Err(e) if fatal_cert(prev, c) => return Err(e),
            Err(e) => {
                d.events.emit(
                    "net-warning",
                    "",
                    &format!("client certificate for {} skipped: {}", c.host, e.message),
                    json!({"host": c.host, "error": e.message}),
                );
                continue;
            }
        };
        certs.push(ClientCertRule {
            rule: c.host.clone(),
            matches: host_matcher(&c.host)?,
            key,
        });
    }
    Ok(UpstreamTlsPolicy::new(n.verify_upstream, roots, certs))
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
    load_client_cert(&cert, key.as_deref())
        .map_err(|e| CallError::usage(format!("client certificate for {}: {e}", c.host)))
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

/// Applies `n` to the proxy; nothing changes when any part is invalid (see [`tls_policy`] for
/// `prev`).
pub(crate) fn apply_net(
    d: &Daemon,
    n: &NetConfig,
    prev: Option<&NetConfig>,
) -> Result<(), CallError> {
    let policy = tls_policy(d, n, prev)?;
    let usage = |e: kage_proxy::Error| CallError::usage(e.to_string());
    let up = if n.upstream.is_empty() {
        d.cli_upstream.as_deref().unwrap_or("")
    } else {
        &n.upstream
    };
    d.traffic.set_upstream_proxy(up).map_err(usage)?;
    let overrides: Vec<(String, String)> = n
        .dns_overrides
        .iter()
        .map(|o| (o.name.clone(), o.ip.clone()))
        .collect();
    d.traffic
        .set_dns_rules(&overrides, n.dns_strip_ech)
        .map_err(usage)?;
    // Validate both lists before touching the proxy.
    d.traffic.set_upstream_routes(&routes(n)).map_err(usage)?;
    d.traffic
        .set_tls_passthrough(&n.passthrough, &n.intercept_only)
        .map_err(usage)?;
    d.traffic.set_upstream_tls(policy);
    d.traffic.set_invisible(n.invisible);
    Ok(())
}

/// Applies the project's `[net]` settings (at start and after `vault.unseal`); an entry that
/// cannot load is skipped with a warning.
pub(crate) fn apply(d: &Daemon) -> Result<(), CallError> {
    let _g = d.net_lock.lock().unwrap_or_else(|e| e.into_inner());
    apply_net(d, &d.config.raw().net, None)
}

/// Validates and applies an edit of `[net]`, then saves it; edits run one at a time.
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
    apply_net(&cx.d, &next, Some(&prev))?;
    let saved = cx.d.config.update(|c| {
        c.net = next;
        Ok(())
    })?;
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
        return Err(CallError::not_found(format!("no {what} {v:?}")));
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

/// The PEM chain (leaf first) and PKCS#8 key of a PKCS#12 file.
fn p12_to_pem(bytes: &[u8], password: &str) -> Result<Vec<u8>, CallError> {
    use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
    let ks = KeyStore::from_pkcs12(bytes, password, Pkcs12ImportPolicy::Strict).map_err(|e| {
        CallError::usage(format!("PKCS#12 file: {e}")).with_hint(
            "a wrong password, or a legacy RC2-40 file: re-export with: openssl pkcs12 -export -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256",
        )
    })?;
    let (_, chain) = ks.private_key_chain().ok_or_else(|| {
        CallError::usage("no private key with its certificate in the PKCS#12 file")
    })?;
    if chain.certs().is_empty() {
        return Err(CallError::usage(
            "no private key with its certificate in the PKCS#12 file",
        ));
    }
    let mut blocks: Vec<pem::Pem> = chain
        .certs()
        .iter()
        .map(|c| pem::Pem::new("CERTIFICATE", c.as_der().to_vec()))
        .collect();
    blocks.push(pem::Pem::new("PRIVATE KEY", chain.key().as_der().to_vec()));
    Ok(pem::encode_many(&blocks).into_bytes())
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
    let pem = p12_to_pem(&bytes, &password)?;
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
    ScopeRules::validate(rule).map_err(|e| CallError::usage(e.to_string()))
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
        )));
    }
    let tag = a.str("tag").unwrap_or_else(|| cx.s.tag.clone());
    if !valid_local_tag(&tag) {
        return Err(CallError::usage(
            "tag must be 1-64 chars of [A-Za-z0-9._:-]",
        ));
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
    Err(CallError::usage(LOCAL_UNSUPPORTED))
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
            .doc("Opens a local-process capture for `kage run` (Linux): a Unix socket that the command's own user + network namespace relays its IP packets to; its traffic is recorded with the session tag. Returns the socket, the namespace address and gateway, and the CA certificate to trust.")
            .returns("map")
            .opts(&[("tag", "string", "exchange tag (default: the session's)")]),
        |cx: Cx, v| async move {
            let a = Args::new("net.local_open", &v);
            local_open(&cx, &a).await
        },
    );
    r.register(
        FnDesc::new("net.local_close", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Ends a local-process capture (kage run does it when the command exits).")
            .arg("id", "int", "capture id from net.local_open")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("net.local_close", &v);
            let id = a
                .i64("id")?
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| CallError::usage("id is a capture id"))?;
            Ok(json!({"id": id, "closed": local_close(&cx, id).await}))
        },
    );
    r.register(
        FnDesc::new("net.show", Effect::Reads)
            .doc("The capture proxy's network settings: upstream verification and extra CAs, client certificates (mTLS) per host, passthrough and intercept-only host lists, per-host upstream proxies, the default upstream proxy (net.upstream; upstream_cli is kaged's --upstream, used while it is empty), DNS-mode overrides and ECH stripping, invisible mode; read-only: the --pkcs11-module allowlist (DR-6) and the --hook-rpc bridge (local_rpc, DR-5).")
            .returns("map"),
        |cx: Cx, _v| async move { Ok(show(&cx.d, &cx.d.config.raw().net)) },
    );
    r.register(
        FnDesc::new("net.verify", Effect::Mutates)
            .idempotent()
            .doc("Turns upstream certificate verification on or off (system roots plus net.ca_add bundles). Off by default: kage MITMs test targets with any certificate.")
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
            .doc("Turns invisible proxying on the main proxy port on or off: clients that are not proxy-aware (redirected by DNS, a hosts file or a firewall) send origin-form HTTP, routed by its Host, or TLS, intercepted for its SNI (port 443).")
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
            .doc("Trusts an extra CA bundle (PEM file) when verifying upstream certificates.")
            .arg(
                "path",
                "string",
                "PEM file (relative to the data directory)",
            )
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
            .doc("Stops trusting an extra CA bundle.")
            .arg("path", "string", "as added")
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
            .doc("Presents a client certificate (mTLS) to upstream hosts matching a rule (exact host, *.suffix, CIDR, with optional :port). PEM chain plus key (PKCS#8, PKCS#1 or SEC1), in one file or two; PKCS#12 files are converted once (password not kept); PKCS#11 keys sign on the token (pkcs11_module, pkcs11_key, pkcs11_pin as {{secret:NAME}}). Such hosts use rustls instead of the mirrored browser TLS fingerprint. A later rule for the same host replaces it.")
            .arg("host", "string", "host rule")
            .opt_arg("cert", "string", "PEM chain, PKCS#12 (.p12/.pfx) file, or with pkcs11_*: an optional PEM chain")
            .returns("map")
            .opts(&[
                ("key", "string", "PEM key file when not in cert"),
                ("password", "string", "PKCS#12 password, or {{secret:NAME}}"),
                ("pkcs11_module", "string", "PKCS#11 module (.so/.dylib) holding the key; kaged must be started with --pkcs11-module naming it"),
                ("pkcs11_token", "string", "PKCS#11 token label (default: the first holding the key)"),
                ("pkcs11_key", "string", "label of the private key (and its certificate) on the token"),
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
                    kage_rpc::paths::create_dir_0700(&path_of(&cx.d, IMPORTED))
                        .map_err(|e| CallError::runtime(format!("create {IMPORTED}: {e}")))?;
                    kage_rpc::paths::write_atomic_0600(&path_of(&cx.d, &rel), &pem)
                        .map_err(|e| CallError::runtime(format!("write {rel}: {e}")))?;
                    if !already_referenced {
                        wrote_new = Some(rel);
                    }
                }
                let mut next = prev.clone();
                let replaced: Vec<String> = next
                    .client_certs
                    .iter()
                    .filter(|x| x.host == host)
                    .map(|x| x.cert.clone())
                    .collect();
                next.client_certs.retain(|x| x.host != host);
                next.client_certs.push(c);
                let apply_and_save = apply_net(&cx.d, &next, Some(&prev)).and_then(|()| {
                    cx.d.config.update(|cfg| {
                        cfg.net = next.clone();
                        Ok(())
                    })
                });
                let saved = match apply_and_save {
                    Ok(saved) => saved,
                    Err(err) => {
                        if let Some(rel) = wrote_new {
                            let _ = std::fs::remove_file(path_of(&cx.d, &rel));
                        }
                        return Err(err);
                    }
                };
                for cert in replaced {
                    if imported(&cert) && !saved.net.client_certs.iter().any(|x| x.cert == cert) {
                        let _ = std::fs::remove_file(path_of(&cx.d, &cert));
                    }
                }
                Ok(show(&cx.d, &saved.net))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.cert_rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Removes the client certificate of a host rule.")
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
                            )));
                        }
                        Ok(())
                    },
                    // A PEM converted from PKCS#12 is removed once no rule references it,
                    // before another edit can add a rule using it again.
                    |prev, saved| {
                        for x in &prev.client_certs {
                            if imported(&x.cert)
                                && !saved.client_certs.iter().any(|y| y.cert == x.cert)
                            {
                                let _ = std::fs::remove_file(path_of(&cx.d, &x.cert));
                            }
                        }
                    },
                )
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.pass_add", Effect::Mutates)
            .idempotent()
            .doc("Never MITMs hosts matching a rule: their CONNECT/SOCKS tunnels are relayed as is and not recorded (pinned or noisy hosts). With only=true the rule joins the intercept-only list instead: once that list is set, every other host is passed through.")
            .arg("rule", "string", "host rule (exact, *.suffix, CIDR, optional :port)")
            .returns("map")
            .opts(&[("only", "bool", "add to the intercept-only list")]),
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
            .doc("Removes a passthrough (or, with only=true, intercept-only) rule.")
            .arg("rule", "string", "rule as added")
            .returns("map")
            .opts(&[("only", "bool", "remove from the intercept-only list")]),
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
            .doc("Sends hosts matching a rule through an upstream proxy (http, https, socks5, socks5h, socks4, socks4a URL with optional user:pass) or `direct`, overriding the global --upstream. Rules are tried in order; a rule for the same host is replaced.")
            .arg("host", "string", "host rule")
            .arg("proxy", "string", "proxy URL or direct")
            .returns("map")
            .opts(&[("first", "bool", "insert before the other rules")]),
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
            .doc("Removes the upstream route of a host rule.")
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
                        return Err(CallError::not_found(format!("no route for {host:?}")));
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
        allowed_module, fatal_ca, fatal_cert, host_matcher, imported, p12_to_pem, pkcs11_allowlist,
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
    fn p12_imports_to_pem_and_matches() {
        use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
        let ck = rcgen::generate_simple_self_signed(vec!["mtls.test".to_owned()]).expect("cert");
        let chain = PrivateKeyChain::new(
            "k1",
            PrivateKey::from_der(&ck.signing_key.serialize_der()).expect("PKCS#8"),
            [Certificate::from_der(ck.cert.der()).expect("DER")],
        );
        let mut ks = KeyStore::new();
        ks.add_entry("client", KeyStoreEntry::PrivateKeyChain(chain));
        let p12 = ks.writer("pw").write().expect("PKCS#12");
        let pem = p12_to_pem(&p12, "pw").expect("import");
        let text = String::from_utf8_lossy(&pem);
        assert!(
            text.starts_with("-----BEGIN CERTIFICATE-----"),
            "leaf first: {text}"
        );
        assert!(text.contains("-----BEGIN PRIVATE KEY-----"));
        kage_proxy::load_client_cert(&pem, None).expect("the PEM loads and its key matches");
        let wrong = p12_to_pem(&p12, "nope").expect_err("a wrong password");
        assert_eq!(wrong.code, "usage", "{}", wrong.message);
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
}
