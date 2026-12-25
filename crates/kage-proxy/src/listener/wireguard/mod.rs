//! Userspace WireGuard listener: phones and tablets import a peer's config and send all their
//! IPv4 traffic through kage, with no TUN device or extra privileges.
//!
//! boringtun decrypts each peer's datagrams into IP packets and a smoltcp stack turns them into
//! TCP streams and UDP flows. TCP takes the transparent MITM path, QUIC the HTTP/3 MITM path,
//! other UDP is relayed, and DNS sent to [`WIREGUARD_TUNNEL_ADDR`] is forwarded to the
//! upstream resolver. Every flow carries its peer's name as the exchange tag, or the one set with
//! [`Traffic::set_wireguard_peer_tag`].

mod keys;
mod tunnel;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::Serialize;
use tokio::net::{UdpSocket, lookup_host};

use crate::error::{Result, WireGuardError};
use crate::listener::socks5::normalize_bind_addr;
use crate::net::{DialFn, HintDialFn, Udp4ResolverFn, direct_dialer};
use crate::store::Traffic;
use keys::{KeyFile, StoredPeer};
pub(crate) use tunnel::WireGuardServer;

pub const DEFAULT_WIREGUARD_ADDR: &str = "0.0.0.0:51820";
/// The server's address inside the tunnel: clients' DNS server and CA onboarding page.
pub const WIREGUARD_TUNNEL_ADDR: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
/// MTU of the netstack and of the client configs.
pub(crate) const WIREGUARD_MTU: usize = 1420;
/// DNS upstream when `/etc/resolv.conf` names no IPv4 nameserver.
const FALLBACK_DNS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

/// Settings of [`Traffic::start_wireguard`].
#[derive(Clone)]
pub struct WireGuardConfig {
    /// UDP listen address; empty = [`DEFAULT_WIREGUARD_ADDR`].
    pub addr: String,
    /// Serves TCP and QUIC flows through the MITM proxy. Default `true`.
    pub mitm: bool,
    /// Dials (and gates) TCP destinations; `None` dials directly.
    pub dial_context: Option<DialFn>,
    /// Dials a tunnel to an address whose TLS name has an upstream route of its own, when
    /// `dial_context` is set. `None`: such a tunnel fails if the route is a WireGuard one, else
    /// it is dialed by its address.
    pub dial_hinted: Option<HintDialFn>,
    /// Resolves (and gates) UDP destinations; `None` uses the proxy's UDP resolver.
    pub dial_context_udp: Option<Udp4ResolverFn>,
    /// Where DNS queries to the tunnel address go; `None` = [`system_dns_upstream`].
    pub dns_upstream: Option<SocketAddr>,
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        Self {
            addr: String::new(),
            mitm: true,
            dial_context: None,
            dial_hinted: None,
            dial_context_udp: None,
            dns_upstream: None,
        }
    }
}

impl WireGuardConfig {
    pub fn with_defaults(mut self) -> Self {
        if self.addr.trim().is_empty() {
            self.addr = DEFAULT_WIREGUARD_ADDR.to_owned();
        }
        if self.dial_context.is_none() {
            self.dial_context = Some(direct_dialer());
        }
        if self.dns_upstream.is_none() {
            self.dns_upstream = Some(system_dns_upstream());
        }
        self
    }
}

/// The first IPv4 `nameserver` of `/etc/resolv.conf` on port 53, else `1.1.1.1:53`.
pub fn system_dns_upstream() -> SocketAddr {
    std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|conf| {
            conf.lines().find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some("nameserver"))
                    .then(|| words.next()?.parse::<Ipv4Addr>().ok())
                    .flatten()
            })
        })
        .map_or(FALLBACK_DNS, |ip| SocketAddr::from((ip, 53)))
}

/// A device allowed to connect.
#[derive(Debug, Clone, Serialize)]
pub struct WireGuardPeer {
    /// Also the tag of the device's exchanges.
    pub name: String,
    pub address: Ipv4Addr,
    pub public_key: String,
    /// Unix seconds.
    pub created_at: i64,
}

/// A peer and its live session counters (empty while the listener is stopped).
#[derive(Debug, Clone, Serialize)]
pub struct WireGuardPeerStatus {
    #[serde(flatten)]
    pub peer: WireGuardPeer,
    pub last_handshake_secs: Option<u64>,
    /// The device's current UDP address; `""` before its first packet.
    pub endpoint: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireGuardStatus {
    pub running: bool,
    /// `""` when stopped.
    pub listen_addr: String,
    pub server_public_key: String,
    pub tunnel_address: Ipv4Addr,
    pub peers: Vec<WireGuardPeerStatus>,
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().expect("WireGuard lock holders never panic")
}

fn peer_view(p: &StoredPeer) -> WireGuardPeer {
    WireGuardPeer {
        name: p.name.clone(),
        address: p.address,
        public_key: keys::secret_from_b64(&p.private_key)
            .map(|s| keys::public_b64(&s))
            .unwrap_or_default(),
        created_at: p.created_at,
    }
}

impl Traffic {
    fn wireguard_key_path(&self) -> PathBuf {
        self.dir.join("_wireguard").join("wireguard.json")
    }

    fn wireguard_server(&self) -> Option<Arc<WireGuardServer>> {
        lock(&self.wireguard).clone()
    }

    fn load_wireguard_keys(&self) -> Result<KeyFile> {
        let _keys = lock(&self.wireguard_keys);
        Ok(keys::load_or_create(&self.wireguard_key_path())?)
    }

    /// Applies `f` to the key file, saves it and hands the new peer list to a running listener.
    fn update_wireguard_keys<R>(
        &self,
        f: impl FnOnce(&mut KeyFile) -> std::result::Result<R, WireGuardError>,
    ) -> Result<R> {
        let _keys = lock(&self.wireguard_keys);
        let path = self.wireguard_key_path();
        let mut file = keys::load_or_create(&path)?;
        let out = f(&mut file)?;
        keys::save(&path, &file)?;
        if let Some(srv) = self.wireguard_server() {
            srv.set_peers(&file.peers);
        }
        Ok(out)
    }

    /// Binds and starts the WireGuard listener; returns the bound UDP address. The server key
    /// and peers live in `<traffic dir>/_wireguard/wireguard.json`.
    pub async fn start_wireguard(self: &Arc<Self>, cfg: WireGuardConfig) -> Result<String> {
        if let Some(srv) = self.wireguard_server() {
            return Err(WireGuardError::AlreadyRunning {
                addr: srv.bound_addr,
            }
            .into());
        }
        let mut cfg = cfg;
        let own_routes = cfg.dial_context.is_none();
        if own_routes {
            cfg.dial_context = Some(self.routed_dialer(self.direct_dialer()));
        }
        let cfg = cfg.with_defaults();
        let bind_err = |source| WireGuardError::Bind {
            addr: cfg.addr.clone(),
            source,
        };
        let bind = lookup_host(normalize_bind_addr(&cfg.addr))
            .await
            .map_err(bind_err)?
            .next()
            .ok_or_else(|| {
                bind_err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "address resolves to nothing",
                ))
            })?;
        let sock = UdpSocket::bind(bind).await.map_err(bind_err)?;
        let bound = sock.local_addr().map_err(bind_err)?;

        // Key lock before the slot, as in `update_wireguard_keys`: a peer added meanwhile is
        // either in `file` or handed to the stored server.
        let _keys = lock(&self.wireguard_keys);
        let path = self.wireguard_key_path();
        let file = keys::load_or_create(&path)?;
        let secret = file
            .server_secret()
            .ok_or_else(|| WireGuardError::KeyFile {
                path,
                reason: "server_key is not a base64 32-byte key".to_owned(),
            })?;
        let mut slot = lock(&self.wireguard);
        if let Some(srv) = slot.as_ref() {
            return Err(WireGuardError::AlreadyRunning {
                addr: srv.bound_addr,
            }
            .into());
        }
        let srv = WireGuardServer::spawn(self, cfg, sock, bound, secret, own_routes)?;
        srv.set_peers(&file.peers);
        *slot = Some(srv);
        Ok(bound.to_string())
    }

    /// Stops the WireGuard listener and waits until its UDP port is free; `false` when none
    /// was running.
    pub async fn stop_wireguard(&self) -> bool {
        let Some(srv) = lock(&self.wireguard).take() else {
            return false;
        };
        for task in srv.close() {
            let _ = task.await;
        }
        true
    }

    /// The bound WireGuard address, or `""` when stopped.
    pub fn wireguard_addr(&self) -> String {
        self.wireguard_server()
            .map(|s| s.bound_addr.to_string())
            .unwrap_or_default()
    }

    /// The server key, the peers and, while running, their session counters.
    pub fn wireguard_status(&self) -> Result<WireGuardStatus> {
        let file = self.load_wireguard_keys()?;
        let srv = self.wireguard_server();
        let mut stats = srv.as_ref().map(|s| s.peer_stats()).unwrap_or_default();
        let peers = file
            .peers
            .iter()
            .map(|p| {
                let st = stats.remove(&p.name).unwrap_or_default();
                WireGuardPeerStatus {
                    peer: peer_view(p),
                    last_handshake_secs: st.last_handshake_secs,
                    endpoint: st.endpoint.map(|e| e.to_string()).unwrap_or_default(),
                    rx_bytes: st.rx_bytes,
                    tx_bytes: st.tx_bytes,
                }
            })
            .collect();
        Ok(WireGuardStatus {
            running: srv.is_some(),
            listen_addr: srv.map(|s| s.bound_addr.to_string()).unwrap_or_default(),
            server_public_key: file
                .server_secret()
                .map(|s| keys::public_b64(&s))
                .unwrap_or_default(),
            tunnel_address: WIREGUARD_TUNNEL_ADDR,
            peers,
        })
    }

    /// Adds a device with a new key and the lowest free tunnel address.
    pub fn add_wireguard_peer(&self, name: &str) -> Result<WireGuardPeer> {
        if !keys::valid_peer_name(name) {
            return Err(WireGuardError::InvalidPeerName {
                name: name.to_owned(),
            }
            .into());
        }
        self.update_wireguard_keys(|file| {
            if file.peers.iter().any(|p| p.name == name) {
                return Err(WireGuardError::PeerExists {
                    name: name.to_owned(),
                });
            }
            let address = keys::next_address(&file.peers).ok_or(WireGuardError::PeerLimit)?;
            let peer = StoredPeer {
                name: name.to_owned(),
                private_key: keys::encode_secret(&keys::gen_secret()?),
                address,
                created_at: jiff::Timestamp::now().as_second(),
            };
            let view = peer_view(&peer);
            file.peers.push(peer);
            Ok(view)
        })
    }

    /// Removes a device; its live session ends.
    pub fn remove_wireguard_peer(&self, name: &str) -> Result<()> {
        self.update_wireguard_keys(|file| {
            let i = file
                .peers
                .iter()
                .position(|p| p.name == name)
                .ok_or_else(|| WireGuardError::PeerNotFound {
                    name: name.to_owned(),
                })?;
            file.peers.remove(i);
            Ok(())
        })
    }

    /// Flows of the device `name` that start from now on carry `tag` as their exchange tag
    /// instead of its name; `None` goes back to the name. `tag` takes the characters of a peer
    /// name. Kept in memory only, until the peer is removed or the listener stops.
    pub fn set_wireguard_peer_tag(&self, name: &str, tag: Option<&str>) -> Result<()> {
        if let Some(tag) = tag.filter(|t| !keys::valid_peer_name(t)) {
            return Err(WireGuardError::InvalidPeerTag {
                tag: tag.to_owned(),
            }
            .into());
        }
        let srv = self.wireguard_server().ok_or(WireGuardError::NotRunning)?;
        if !srv.set_peer_tag(name, tag.unwrap_or(name)) {
            return Err(WireGuardError::PeerNotFound {
                name: name.to_owned(),
            }
            .into());
        }
        Ok(())
    }

    /// The `wg-quick` config of peer `name`, dialing `endpoint` (`host:port`).
    pub fn wireguard_client_config(&self, name: &str, endpoint: &str) -> Result<String> {
        let file = self.load_wireguard_keys()?;
        let peer = file.peers.iter().find(|p| p.name == name).ok_or_else(|| {
            WireGuardError::PeerNotFound {
                name: name.to_owned(),
            }
        })?;
        let server_public = file
            .server_secret()
            .map(|s| keys::public_b64(&s))
            .unwrap_or_default();
        Ok(keys::render_client_config(peer, &server_public, endpoint))
    }
}

/// Live counters of one peer, keyed by name in [`WireGuardServer::peer_stats`].
#[derive(Debug, Default)]
pub(crate) struct PeerStats {
    pub(crate) last_handshake_secs: Option<u64>,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) rx_bytes: u64,
    pub(crate) tx_bytes: u64,
}

pub(crate) type PeerStatsMap = HashMap<String, PeerStats>;
