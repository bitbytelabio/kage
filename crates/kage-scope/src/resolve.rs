//! DNS for target scopes: the resolver seam, the system resolver, the 10s single-flight cache,
//! and [`resolve_route`].

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
    ServerOrderingStrategy,
};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use jiff::Timestamp;
use tokio::sync::watch;

use crate::gate::Route;
use crate::target::{format_netip_addr, parse_netip_addr, unmap_ip};

/// A failed DNS lookup (`lookup <host>: <reason>`).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DnsError {
    #[error("lookup {host}: i/o timeout")]
    Timeout { host: String },
    #[error("lookup {host}: no such host")]
    NotFound { host: String },
    #[error("lookup {host}: server misbehaving")]
    ServerMisbehaving { host: String },
    /// The system resolver of the operating system failed.
    #[error("lookup {host}: {source}")]
    System {
        host: String,
        #[source]
        source: std::io::Error,
    },
    /// The resolver could not be built from the system configuration.
    #[error("{0}")]
    Unavailable(#[source] NetError),
    /// The resolver could not be built from an explicit configuration.
    #[error("build resolver: {0}")]
    Build(#[source] NetError),
}

/// Why [`ResolveCache::lookup`] could not resolve a host; the text is the concise reason
/// shown in gate decisions.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum LookupError {
    #[error("lookup timed out after {}s", RESOLVE_TIMEOUT.as_secs())]
    TimedOut,
    #[error("no such host")]
    NotFound,
    #[error("server misbehaving")]
    ServerMisbehaving,
    #[error("the lookup returned no address")]
    NoAddress,
    /// The resolver failed some other way.
    #[error("{0}")]
    Failed(#[source] Arc<DnsError>),
    /// The shared lookup ended without an answer.
    #[error("lookup cancelled")]
    Abandoned,
    /// The caller stopped waiting; the text is the caller's reason.
    #[error("{0}")]
    Cancelled(String),
}

/// Async host resolver.
pub trait Resolver: Send + Sync {
    /// Identifies the resolver in pins and audit rows.
    fn name(&self) -> &str;

    /// Returns the A and AAAA addresses for `host`. Dropping the future cancels the lookup.
    fn lookup_ips(&self, host: String) -> BoxFuture<'static, Result<Vec<IpAddr>, DnsError>>;
}

/// System DNS resolver backed by `hickory-resolver`.
///
/// Configured with `cache_size = 0` ([`ResolveCache`] owns the 10s cache with an explicit
/// `fresh` bypass), `use_hosts_file = Always`, `ip_strategy = Ipv4AndIpv6` (dual-stack), and
/// `UserProvidedOrder`.
pub struct SystemResolver {
    name: &'static str,
    resolver: Result<TokioResolver, NetError>,
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemResolver {
    /// Builds a `SystemResolver` reading `/etc/resolv.conf` (falling back to
    /// `127.0.0.1:53` + `[::1]:53` if the system config cannot be read).
    pub fn new() -> Self {
        Self::build_system()
    }

    fn build_system() -> Self {
        let mut builder = match TokioResolver::builder_tokio() {
            Ok(b) => b,
            Err(_) => {
                let fallback = ResolverConfig::from_name_servers(vec![
                    NameServerConfig::udp(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    NameServerConfig::udp(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                ]);
                TokioResolver::builder_with_config(fallback, TokioRuntimeProvider::default())
            }
        };
        configure_opts(builder.options_mut());
        Self {
            name: "system",
            resolver: builder.build(),
        }
    }

    /// Builds a `SystemResolver` pointed at an explicit [`ResolverConfig`] and
    /// [`ResolverOpts`] (used by loopback DNS oracle tests).
    pub fn with_config(config: ResolverConfig, mut opts: ResolverOpts) -> Result<Self, DnsError> {
        opts.cache_size = 0;
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        *builder.options_mut() = opts;
        let resolver = builder.build().map_err(DnsError::Build)?;
        Ok(Self {
            name: "system",
            resolver: Ok(resolver),
        })
    }
}

fn configure_opts(opts: &mut ResolverOpts) {
    opts.cache_size = 0;
    opts.use_hosts_file = ResolveHosts::Always;
    opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    opts.server_ordering_strategy = ServerOrderingStrategy::UserProvidedOrder;
    // Stay well below RESOLVE_TIMEOUT (3s) so hickory can fail over across nameservers.
    opts.timeout = Duration::from_millis(1_200);
    opts.attempts = 1;
}

/// Maps a `hickory_resolver::net::NetError` into a classified [`DnsError`]
/// (not found, timeout, temporary).
fn map_hickory_error(host: String, err: &NetError) -> DnsError {
    if matches!(err, NetError::Timeout) {
        DnsError::Timeout { host }
    } else if err.is_no_records_found() {
        DnsError::NotFound { host }
    } else {
        DnsError::ServerMisbehaving { host }
    }
}

impl Resolver for SystemResolver {
    fn name(&self) -> &str {
        self.name
    }

    fn lookup_ips(&self, host: String) -> BoxFuture<'static, Result<Vec<IpAddr>, DnsError>> {
        // Short-circuit IP literals without touching DNS (matches net.DefaultResolver).
        if let Some(ip) = parse_netip_addr(&host) {
            return Box::pin(async move { Ok(vec![unmap_ip(ip)]) });
        }
        let resolver = self.resolver.clone();
        Box::pin(async move {
            let resolver = resolver.map_err(DnsError::Unavailable)?;
            match resolver.lookup_ip(host.as_str()).await {
                Ok(lookup) => Ok(lookup.iter().collect()),
                Err(e) => Err(map_hickory_error(host, &e)),
            }
        })
    }
}

/// Bounds one DNS lookup of [`ResolveCache`].
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// Positive cache TTL of [`ResolveCache`].
pub const RESOLVE_CACHE_TTL: Duration = Duration::from_secs(10);

/// A successful lookup: canonical, sorted, deduplicated IPs and when they were resolved.
#[derive(Debug, Clone)]
pub struct Resolution {
    pub ips: Vec<String>,
    pub at: Timestamp,
}

type FlightResult = Result<Resolution, LookupError>;

/// Maximum positive entries kept in [`ResolveCache`].
const MAX_CACHE_ENTRIES: usize = 4_096;

struct CacheState {
    resolver: Arc<dyn Resolver>,
    entries: HashMap<String, (Resolution, Instant)>,
    flights: HashMap<String, watch::Receiver<Option<FlightResult>>>,
}

/// Single-flight positive-only DNS cache.
pub struct ResolveCache {
    now: Arc<dyn Fn() -> Timestamp + Send + Sync>,
    state: Mutex<CacheState>,
}

impl ResolveCache {
    pub fn new(resolver: Arc<dyn Resolver>) -> Self {
        Self {
            now: Arc::new(Timestamp::now),
            state: Mutex::new(CacheState {
                resolver,
                entries: HashMap::new(),
                flights: HashMap::new(),
            }),
        }
    }

    /// The [`Resolver::name`] of the backing resolver.
    pub fn name(&self) -> String {
        self.state
            .lock()
            .expect("resolve cache lock: no code panics while holding it")
            .resolver
            .name()
            .to_string()
    }

    /// Resolves `host`; `fresh = true` skips any cached positive answer. Dropping the future
    /// stops waiting; the shared lookup still completes for the other waiters.
    pub async fn lookup(
        self: &Arc<Self>,
        host: &str,
        fresh: bool,
    ) -> Result<Resolution, LookupError> {
        let mut rx = {
            let mut st = self
                .state
                .lock()
                .expect("resolve cache lock: no code panics while holding it");
            if !fresh
                && let Some((e, inserted_at)) = st.entries.get(host)
                && inserted_at.elapsed() < RESOLVE_CACHE_TTL
            {
                return Ok(e.clone());
            }
            if let Some(existing) = st.flights.get(host) {
                existing.clone()
            } else {
                let (tx, rx) = watch::channel::<Option<FlightResult>>(None);
                st.flights.insert(host.to_string(), rx.clone());
                let resolver = Arc::clone(&st.resolver);
                let this = Arc::clone(self);
                let host_owned = host.to_string();
                tokio::spawn(async move {
                    this.fly(resolver, host_owned, tx).await;
                });
                rx
            }
        };

        loop {
            if let Some(res) = rx.borrow().clone() {
                return res;
            }
            if rx.changed().await.is_err() {
                return Err(LookupError::Abandoned);
            }
        }
    }

    async fn fly(
        self: Arc<Self>,
        resolver: Arc<dyn Resolver>,
        host: String,
        tx: watch::Sender<Option<FlightResult>>,
    ) {
        /// Ensures a panicking custom `Resolver` cannot leave a stale entry
        /// wedged in `st.flights` permanently.
        struct FlightCleanup {
            cache: Arc<ResolveCache>,
            host: String,
            armed: bool,
        }
        impl Drop for FlightCleanup {
            fn drop(&mut self) {
                if self.armed {
                    let mut st = self.cache.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.flights.remove(&self.host);
                }
            }
        }
        let mut cleanup = FlightCleanup {
            cache: Arc::clone(&self),
            host: host.clone(),
            armed: true,
        };

        let outcome =
            tokio::time::timeout(RESOLVE_TIMEOUT, resolver.lookup_ips(host.clone())).await;

        let result: FlightResult = match outcome {
            Err(_) => Err(LookupError::TimedOut),
            Ok(Err(e)) => Err(lookup_error(e)),
            Ok(Ok(addrs)) if addrs.is_empty() => Err(LookupError::NoAddress),
            Ok(Ok(addrs)) => Ok(Resolution {
                ips: canonical_ips(&addrs),
                at: (self.now)(),
            }),
        };

        {
            let mut st = self
                .state
                .lock()
                .expect("resolve cache lock: no code panics while holding it");
            st.flights.remove(&host);
            cleanup.armed = false;
            if let Ok(res) = &result {
                if st.entries.len() >= MAX_CACHE_ENTRIES && !st.entries.contains_key(&host) {
                    st.entries
                        .retain(|_, (_, inserted_at)| inserted_at.elapsed() < RESOLVE_CACHE_TTL);
                    if st.entries.len() >= MAX_CACHE_ENTRIES
                        && let Some(oldest) = st
                            .entries
                            .iter()
                            .min_by_key(|(_, (_, ts))| *ts)
                            .map(|(k, _)| k.clone())
                    {
                        st.entries.remove(&oldest);
                    }
                }
                st.entries.insert(host, (res.clone(), Instant::now()));
            }
        }
        let _ = tx.send(Some(result));
    }
}

/// `lookupError`: classifies a resolver error into the concise failure the gate reports.
fn lookup_error(err: DnsError) -> LookupError {
    match err {
        DnsError::Timeout { .. } => LookupError::TimedOut,
        DnsError::NotFound { .. } => LookupError::NotFound,
        DnsError::ServerMisbehaving { .. } => LookupError::ServerMisbehaving,
        err => LookupError::Failed(Arc::new(err)),
    }
}

/// `canonicalIPs`: sorted, deduplicated canonical IP strings (IPv4-mapped
/// unmapped, zones stripped).
fn canonical_ips(addrs: &[IpAddr]) -> Vec<String> {
    let mut out: Vec<String> = addrs
        .iter()
        .map(|&a| format_netip_addr(unmap_ip(a)))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `subset`: reports whether every resolved IP is present in `pinned`.
/// An empty resolved slice is never a subset.
pub fn subset(resolved: &[String], pinned: &[String]) -> bool {
    !resolved.is_empty() && resolved.iter().all(|ip| pinned.iter().any(|p| p == ip))
}

/// The socket addresses a connection to `host:port` may use under `route`: the pinned
/// addresses in order, or the system resolver's answer (an IP literal resolves to itself).
pub async fn resolve_route(
    route: Route,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, DnsError> {
    let ips = match route {
        Route::Pinned(ips) => ips,
        Route::System => return system_lookup(host, port).await,
    };
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// Head start of the system lookup in [`lookup_host`] before [`SystemResolver`] races it.
const SYSTEM_LOOKUP_HEAD_START: Duration = Duration::from_millis(300);

/// `tokio::net::lookup_host` that survives one failing address family: when the system
/// lookup has not answered within [`SYSTEM_LOOKUP_HEAD_START`], [`SystemResolver`] races it
/// and the first success wins; when both fail, the system error is returned.
///
/// musl's `getaddrinfo` (static builds) fails the whole lookup with `EAI_AGAIN` ("Try again"),
/// after retrying for its full 5 s timeout, when either the A or the AAAA answer is SERVFAIL —
/// e.g. an Interactsh server answering AAAA with an A record, which Google Public DNS rejects
/// — while the other family resolves. hickory keeps the family that answered.
pub async fn lookup_host(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let system = tokio::net::lookup_host((host, port));
    tokio::pin!(system);
    tokio::select! {
        res = &mut system => match res {
            Ok(addrs) => return Ok(addrs.collect()),
            Err(err) => return fallback_or(host, port, err).await,
        },
        () = tokio::time::sleep(SYSTEM_LOOKUP_HEAD_START) => {}
    }
    // Built per call (no cache, cheap): its connections belong to the caller's runtime.
    let fallback = SystemResolver::new().lookup_ips(host.to_owned());
    tokio::pin!(fallback);
    tokio::select! {
        res = &mut system => match res {
            Ok(addrs) => Ok(addrs.collect()),
            Err(err) => match fallback.await {
                Ok(ips) if !ips.is_empty() => Ok(socket_addrs(ips, port)),
                _ => Err(err),
            },
        },
        res = &mut fallback => match res {
            Ok(ips) if !ips.is_empty() => Ok(socket_addrs(ips, port)),
            _ => system.await.map(Iterator::collect),
        },
    }
}

/// [`SystemResolver`]'s answer for `host`, or `err` when it has none.
async fn fallback_or(
    host: &str,
    port: u16,
    err: std::io::Error,
) -> std::io::Result<Vec<SocketAddr>> {
    match SystemResolver::new().lookup_ips(host.to_owned()).await {
        Ok(ips) if !ips.is_empty() => Ok(socket_addrs(ips, port)),
        _ => Err(err),
    }
}

fn socket_addrs(ips: Vec<IpAddr>, port: u16) -> Vec<SocketAddr> {
    ips.into_iter()
        .map(|ip| SocketAddr::new(unmap_ip(ip), port))
        .collect()
}

async fn system_lookup(host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsError> {
    if !host.contains('%')
        && let Some(ip) = parse_netip_addr(host)
    {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs = lookup_host(host, port)
        .await
        .map_err(|source| DnsError::System {
            host: host.to_string(),
            source,
        })?;
    if addrs.is_empty() {
        return Err(DnsError::NotFound {
            host: host.to_string(),
        });
    }
    Ok(addrs)
}
