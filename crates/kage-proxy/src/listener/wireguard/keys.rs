//! The WireGuard key file: the server's static key and every peer (device) with its key and
//! tunnel address, as pretty JSON in a 0600 file.

use std::net::Ipv4Addr;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};

use super::{WIREGUARD_MTU, WIREGUARD_TUNNEL_ADDR};
use crate::error::WireGuardError;
use crate::store::perms::{create_dir_0700, write_file_0600};

/// Contents of `wireguard.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KeyFile {
    pub(crate) server_key: String,
    pub(crate) peers: Vec<StoredPeer>,
}

/// One device allowed to connect.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredPeer {
    pub(crate) name: String,
    pub(crate) private_key: String,
    pub(crate) address: Ipv4Addr,
    /// Unix seconds.
    pub(crate) created_at: i64,
}

impl KeyFile {
    /// The server's static secret; `load_or_create` checked it decodes.
    pub(crate) fn server_secret(&self) -> Option<StaticSecret> {
        secret_from_b64(&self.server_key)
    }
}

fn key_err(path: &Path, reason: impl Into<String>) -> WireGuardError {
    WireGuardError::KeyFile {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

/// Reads the key file at `path`, creating it (and its 0700 directory) with a new server key
/// when missing. An unreadable or malformed file is an error and is never overwritten.
pub(crate) fn load_or_create(path: &Path) -> Result<KeyFile, WireGuardError> {
    match std::fs::read(path) {
        Ok(raw) => {
            let file: KeyFile =
                serde_json::from_slice(&raw).map_err(|e| key_err(path, e.to_string()))?;
            if file.server_secret().is_none() {
                return Err(key_err(path, "server_key is not a base64 32-byte key"));
            }
            Ok(file)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                create_dir_0700(parent).map_err(|e| key_err(path, e.to_string()))?;
            }
            let file = KeyFile {
                server_key: encode_secret(&gen_secret()?),
                peers: Vec::new(),
            };
            save(path, &file)?;
            Ok(file)
        }
        Err(e) => Err(key_err(path, e.to_string())),
    }
}

/// Writes `file` to `path` (mode 0600) through a temporary file, so a failed write leaves the
/// previous file intact.
pub(crate) fn save(path: &Path, file: &KeyFile) -> Result<(), WireGuardError> {
    let json = serde_json::to_vec_pretty(file).map_err(|e| key_err(path, e.to_string()))?;
    let tmp = path.with_extension("json.tmp");
    write_file_0600(&tmp, &json)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| key_err(path, e.to_string()))
}

/// A new random X25519 static secret.
pub(crate) fn gen_secret() -> Result<StaticSecret, WireGuardError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(WireGuardError::KeyGen)?;
    Ok(StaticSecret::from(bytes))
}

/// Decodes a base64 32-byte key.
pub(crate) fn secret_from_b64(s: &str) -> Option<StaticSecret> {
    let raw: [u8; 32] = STANDARD.decode(s.trim()).ok()?.try_into().ok()?;
    Some(StaticSecret::from(raw))
}

pub(crate) fn encode_secret(secret: &StaticSecret) -> String {
    STANDARD.encode(secret.to_bytes())
}

/// The base64 public key of `secret`.
pub(crate) fn public_b64(secret: &StaticSecret) -> String {
    STANDARD.encode(PublicKey::from(secret).as_bytes())
}

/// A peer name is its flows' exchange tag: 1-64 characters of `[A-Za-z0-9._-]` (the
/// `Proxy-Authorization` tag rule).
pub(crate) fn valid_peer_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The lowest address of `10.66.0.2..=10.66.0.254` no peer holds.
pub(crate) fn next_address(peers: &[StoredPeer]) -> Option<Ipv4Addr> {
    let [a, b, c, _] = WIREGUARD_TUNNEL_ADDR.octets();
    (2..=254u8)
        .map(|d| Ipv4Addr::new(a, b, c, d))
        .find(|ip| peers.iter().all(|p| p.address != *ip))
}

/// The `wg-quick` config a device imports to tunnel all its IPv4 traffic to the server.
pub(crate) fn render_client_config(
    peer: &StoredPeer,
    server_public_b64: &str,
    endpoint: &str,
) -> String {
    [
        "[Interface]".to_owned(),
        format!("PrivateKey = {}", peer.private_key),
        format!("Address = {}/32", peer.address),
        format!("DNS = {WIREGUARD_TUNNEL_ADDR}"),
        format!("MTU = {WIREGUARD_MTU}"),
        String::new(),
        "[Peer]".to_owned(),
        format!("PublicKey = {server_public_b64}"),
        "AllowedIPs = 0.0.0.0/0".to_owned(),
        format!("Endpoint = {endpoint}"),
        "PersistentKeepalive = 25".to_owned(),
    ]
    .join("\n")
        + "\n"
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn peer(d: u8) -> StoredPeer {
        StoredPeer {
            name: format!("p{d}"),
            private_key: String::new(),
            address: Ipv4Addr::new(10, 66, 0, d),
            created_at: 0,
        }
    }

    /// A fresh directory under the system temp dir, removed on drop.
    struct Tmp(std::path::PathBuf);
    impl Tmp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("kage-wg-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn wireguard_peer_name_rule() {
        assert!(valid_peer_name("pixel-7.a_b"));
        assert!(!valid_peer_name(""));
        assert!(!valid_peer_name(&"a".repeat(65)));
        assert!(valid_peer_name(&"a".repeat(64)));
        assert!(!valid_peer_name("a b"));
    }

    #[test]
    fn wireguard_address_allocation_takes_lowest_free() {
        assert_eq!(next_address(&[]), Some(Ipv4Addr::new(10, 66, 0, 2)));
        assert_eq!(
            next_address(&[peer(2), peer(4)]),
            Some(Ipv4Addr::new(10, 66, 0, 3))
        );
        let full: Vec<StoredPeer> = (2..=254).map(peer).collect();
        assert_eq!(next_address(&full), None);
    }

    #[test]
    fn wireguard_client_config_matches_template() {
        let p = StoredPeer {
            name: "phone".into(),
            private_key: "PRIV=".into(),
            address: Ipv4Addr::new(10, 66, 0, 7),
            created_at: 1,
        };
        assert_eq!(
            render_client_config(&p, "PUB=", "vpn.example.com:51820"),
            "[Interface]\nPrivateKey = PRIV=\nAddress = 10.66.0.7/32\nDNS = 10.66.0.1\nMTU = 1420\n\n\
             [Peer]\nPublicKey = PUB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820\n\
             PersistentKeepalive = 25\n"
        );
    }

    #[test]
    fn wireguard_key_file_is_created_once_and_reused() {
        let tmp = Tmp::new();
        let path = tmp.0.join("_wireguard").join("wireguard.json");
        let first = load_or_create(&path).unwrap();
        assert!(first.peers.is_empty());
        assert!(first.server_secret().is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let dir_mode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700);
        }
        let second = load_or_create(&path).unwrap();
        assert_eq!(first.server_key, second.server_key);
    }

    #[test]
    fn wireguard_corrupt_key_file_is_an_error_and_left_alone() {
        let tmp = Tmp::new();
        let path = tmp.0.join("wireguard.json");
        for bad in [
            &b"{not json"[..],
            br#"{"server_key":"c2hvcnQ=","peers":[]}"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            let err = load_or_create(&path).unwrap_err();
            assert_matches!(err, WireGuardError::KeyFile { .. }, "{err}");
            assert_eq!(std::fs::read(&path).unwrap(), bad);
        }
    }
}
