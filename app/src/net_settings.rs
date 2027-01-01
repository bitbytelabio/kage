//! Settings › Proxy listener: runtime listeners (`listen.ls`, `listen.add`, `listen.rm`;
//! DR-18). Settings › Connections: CA certificate (`daemon.status`, PEM fingerprint and
//! read-only OS trust check) and client certificates (`net.show`, `net.cert_add`, `net.cert_rm`);
//! PKCS#11 modules only from kaged's `--pkcs11-module` allowlist (DR-6).

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine as _;
use gpui::component::checkbox::Checkbox;
use gpui::component::input::{Editor, EditorState};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::*;

/// Listener kinds `listen.add` starts.
pub(super) const KINDS: &[&str] = &[
    "reverse",
    "tcp_reverse",
    "quic_reverse",
    "transparent",
    "transparent_udp",
    "dns",
    "socks5",
    "wireguard",
];
/// Listener kinds of which only one instance may run at a time.
const SINGLE_KINDS: &[&str] = &[
    "quic_reverse",
    "transparent",
    "transparent_udp",
    "dns",
    "socks5",
    "wireguard",
];
/// Largest CA certificate file read.
const MAX_CA: u64 = 1 << 20;
/// Where a new wireguard listener listens: devices reach it over the network.
const WIREGUARD_LISTEN: &str = "0.0.0.0:51820";
const CERT_KINDS: &[&str] = &["PEM", "PKCS#12", "PKCS#11"];

/// A `listen.ls` item.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(super) struct ListenerRow {
    pub id: String,
    pub kind: String,
    pub listen: String,
    pub bound: String,
    pub target: String,
    pub upstream: String,
    pub udp: bool,
    pub public: bool,
    pub source: String,
    pub hint: Option<String>,
}

/// Editable fields backing the listener add/edit form.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ListenerDraft {
    kind: usize,
    listen: String,
    target: String,
    upstream: String,
    udp: bool,
    public: bool,
    persist: bool,
}

/// Subset of `daemon.status` carrying the active CA certificate path.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct DaemonStatus {
    ca: String,
}

/// The parts of `net.show` these pages read.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct NetShow {
    pub client_certs: Vec<CertRow>,
    pub pkcs11_modules: Vec<String>,
    pub upstream_cli: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CertRow {
    pub host: String,
    pub cert: String,
    pub key: String,
    pub pkcs11: Option<Value>,
}

/// Where the project's files live: the parent of `kage-data/`, else the data dir (DR-3).
pub(super) fn project_root(data: &Path) -> PathBuf {
    match (data.file_name(), data.parent()) {
        (Some(n), Some(p)) if n == "kage-data" => p.to_path_buf(),
        _ => data.to_path_buf(),
    }
}

/// `path` relative to the project folder `root`; an error naming the folder when it is
/// outside.
pub(super) fn project_relative(root: &Path, path: &Path) -> Result<String, String> {
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let (root, path) = (canon(root), canon(path));
    path.strip_prefix(&root)
        .ok()
        .filter(|r| !r.as_os_str().is_empty())
        .map(|r| r.to_string_lossy().into_owned())
        .ok_or_else(|| format!("Pick a file inside the project folder ({})", root.display()))
}

/// Which certificate file a picker fills.
#[derive(Clone, Copy)]
enum CertFile {
    Cert,
    Key,
}

/// Which CA value was last copied, for transient confirmation labels.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CaCopyField {
    Path,
    Fingerprint,
    Command,
}

/// Read-only OS trust-store inspection result for the Kage CA.
#[derive(Clone, Debug, PartialEq, Eq)]
enum TrustStatus {
    Trusted(&'static str),
    Untrusted(&'static str),
    Unknown(String),
}

#[derive(Clone, Debug)]
struct CaInfo {
    fingerprint: Result<String, String>,
    trust: TrustStatus,
}

/// Outcome of a listener replace RPC sequence.
enum ReplaceOutcome {
    Replaced {
        hint: Option<String>,
        warning: Option<String>,
    },
    FailedRestored {
        error: String,
        restored: ListenerRow,
    },
    FailedUnchanged {
        error: String,
    },
    FailedLost {
        error: String,
    },
}

fn pem_cert_der(pem: &str) -> Result<Vec<u8>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem
        .find(BEGIN)
        .ok_or_else(|| "PEM file has no CERTIFICATE block.".to_owned())?
        + BEGIN.len();
    let len = pem[start..]
        .find(END)
        .ok_or_else(|| "PEM file has an unterminated CERTIFICATE block.".to_owned())?;
    let b64: String = pem[start..start + len]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("Invalid certificate PEM: {e}"))
}

fn format_sha256_colon(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(32 * 3 - 1);
    for (i, b) in digest.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn format_sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Checks whether a `certutil -L` listing marks `kage-ca-<16 hex>` as a trusted SSL CA.
#[cfg(any(target_os = "linux", test))]
fn nss_listing_trusts(listing: &str, hex_digest: &str) -> bool {
    let Some(prefix) = hex_digest.get(..16) else {
        return false;
    };
    let nick = format!("kage-ca-{prefix}");
    listing.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some(nick.as_str())
            && words
                .last()
                .and_then(|trust| trust.split(',').next())
                .is_some_and(|ssl| ssl.contains('C'))
    })
}

#[cfg(target_os = "macos")]
fn check_os_trust(path: &Path, hex_digest: Option<&str>) -> TrustStatus {
    if hex_digest.is_none() {
        return TrustStatus::Unknown(
            "Cannot check login Keychain without a valid PEM certificate.".into(),
        );
    }
    match Command::new("security")
        .args(["verify-cert", "-c"])
        .arg(path)
        .args(["-l", "-L", "-q", "-p", "ssl"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) if status.success() => TrustStatus::Trusted("Trusted in login Keychain"),
        Ok(_) => TrustStatus::Untrusted("Not trusted in login Keychain"),
        Err(e) => TrustStatus::Unknown(format!("Could not check login Keychain: {e}")),
    }
}

#[cfg(target_os = "linux")]
fn check_os_trust(_path: &Path, hex_digest: Option<&str>) -> TrustStatus {
    let Some(hex_digest) = hex_digest else {
        return TrustStatus::Unknown("Cannot check NSS DB without a valid PEM certificate.".into());
    };
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        return TrustStatus::Unknown("HOME is not set; cannot locate NSS DB.".into());
    };
    let home = Path::new(&home);
    let legacy = home.join(".pki/nssdb");
    let db = if legacy.is_dir() {
        legacy
    } else if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        Path::new(&xdg).join("pki/nssdb")
    } else {
        home.join(".local/share/pki/nssdb")
    };
    if !db.join("cert9.db").is_file() {
        return TrustStatus::Untrusted("Not trusted in NSS shared DB");
    }
    let mut db_arg = std::ffi::OsString::from("sql:");
    db_arg.push(&db);
    match Command::new("certutil")
        .args(["-L", "-d"])
        .arg(db_arg)
        .args(["-f", "/dev/null"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            if nss_listing_trusts(&String::from_utf8_lossy(&out.stdout), hex_digest) {
                TrustStatus::Trusted("Trusted in NSS shared DB")
            } else {
                TrustStatus::Untrusted("Not trusted in NSS shared DB")
            }
        }
        Ok(out) => TrustStatus::Unknown(format!(
            "Could not check NSS DB: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            TrustStatus::Unknown("Install libnss3-tools or nss-tools to check NSS DB.".into())
        }
        Err(e) => TrustStatus::Unknown(format!("Could not check NSS DB: {e}")),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn check_os_trust(_path: &Path, _hex_digest: Option<&str>) -> TrustStatus {
    TrustStatus::Unknown("Trust status check is unavailable on this OS.".into())
}

fn trust_command() -> (&'static str, &'static str) {
    by_os!(
        (
            "kage ca trust --keychain",
            "Adds the Kage CA to your login Keychain as a trusted SSL root so every app for this user trusts HTTPS through Kage."
        ),
        (
            "kage ca trust",
            "Adds the Kage CA to the browser NSS shared DB (~/.pki/nssdb or XDG data dir). Add --system to also install it in the system trust store."
        )
    )
}

/// The CA certificate `pem`, read from `path` on the machine of kaged: another one (`host`) has
/// its own trust store, which is not asked.
fn inspect_ca(pem: Result<Vec<u8>, String>, path: &Path, host: Option<&str>) -> CaInfo {
    let (fingerprint, hex_digest) = match pem {
        Ok(pem) => match pem_cert_der(&String::from_utf8_lossy(&pem)) {
            Ok(der) => {
                let digest: [u8; 32] = Sha256::digest(&der).into();
                (
                    Ok(format_sha256_colon(&digest)),
                    Some(format_sha256_hex(&digest)),
                )
            }
            Err(e) => (Err(e), None),
        },
        Err(e) => (Err(format!("Could not read {}: {e}", path.display())), None),
    };
    let trust = match host {
        Some(host) => TrustStatus::Unknown(format!(
            "This CA belongs to {host}. Export the PEM, then add it to the trust store of the device that sends traffic through it."
        )),
        None => check_os_trust(path, hex_digest.as_deref()),
    };
    CaInfo { fingerprint, trust }
}

fn reverse_kind(kind: &str) -> bool {
    matches!(kind, "reverse" | "tcp_reverse" | "quic_reverse")
}

/// Whether `listen.add` takes this `target` of a `kind` listener.
fn has_target(kind: &str, target: &str) -> bool {
    reverse_kind(kind) || (kind == "wireguard" && !target.is_empty())
}

/// Validates an `http(s)://host[:port]` target without the `url` crate, matching the checks
/// `listen.add` performs via `url::Url::parse`.
fn valid_http_target(target: &str, https_only: bool) -> bool {
    let Some((scheme, rest)) = target.split_once("://") else {
        return false;
    };
    let scheme_ok = scheme.eq_ignore_ascii_case("https")
        || (!https_only && scheme.eq_ignore_ascii_case("http"));
    if !scheme_ok {
        return false;
    }
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let hostport = match authority.rsplit_once('@') {
        Some((userinfo, hp)) => {
            if userinfo
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            {
                return false;
            }
            hp
        }
        None => authority,
    };
    let (host, port) = if let Some(after) = hostport.strip_prefix('[') {
        let Some((addr, tail)) = after.split_once(']') else {
            return false;
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            (addr, None)
        } else if let Some(port) = tail.strip_prefix(':') {
            (addr, Some(port))
        } else {
            return false;
        }
    } else {
        let (h, p) = match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        };
        if h.is_empty()
            || h.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || matches!(
                        c,
                        '#' | '%'
                            | '/'
                            | ':'
                            | '<'
                            | '>'
                            | '?'
                            | '@'
                            | '['
                            | '\\'
                            | ']'
                            | '^'
                            | '|'
                    )
            })
        {
            return false;
        }
        let trimmed = h.strip_suffix('.').unwrap_or(h);
        if trimmed
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
            && trimmed.parse::<Ipv4Addr>().is_err()
        {
            return false;
        }
        (h, p)
    };
    if host.is_empty() {
        return false;
    }
    match port {
        None | Some("") => true,
        Some(p) => p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok(),
    }
}

fn draft_from_row(l: &ListenerRow) -> ListenerDraft {
    let kind = KINDS.iter().position(|&k| k == l.kind).unwrap_or(0);
    ListenerDraft {
        kind,
        listen: l.listen.clone(),
        target: l.target.clone(),
        upstream: l.upstream.clone(),
        udp: l.udp,
        public: l.public,
        persist: l.source == "config",
    }
}

fn args_from_row(l: &ListenerRow) -> Value {
    let mut args = json!({
        "kind": l.kind,
        "listen": l.listen,
        "public": l.public,
        "persist": l.source == "config",
    });
    if has_target(&l.kind, &l.target) {
        args["target"] = json!(l.target);
    }
    if l.kind == "dns" && !l.upstream.is_empty() {
        args["upstream"] = json!(l.upstream);
    }
    if l.kind == "socks5" {
        args["udp"] = json!(l.udp);
    }
    args
}

/// Validates listener fields against the same constraints as `listen.add` before stopping an
/// existing listener during replacement.
fn validate_listener(
    d: &ListenerDraft,
    listeners: &[ListenerRow],
    editing_id: Option<&str>,
) -> Result<Value, String> {
    let kind = KINDS
        .get(d.kind)
        .copied()
        .ok_or_else(|| "Choose a valid listener kind.".to_owned())?;
    let listen = d.listen.trim();
    let addr: SocketAddr = listen.parse().map_err(|_| {
        "Enter the address to listen on as ip:port (for example 127.0.0.1:8081).".to_owned()
    })?;
    if !addr.ip().is_loopback() && !d.public {
        return Err(format!(
            "Address {addr} is not loopback. Check Public to bind it (asks for approval)."
        ));
    }
    let target = d.target.trim();
    match kind {
        "reverse" | "quic_reverse" => {
            let https_only = kind == "quic_reverse";
            if !valid_http_target(target, https_only) {
                let want = if https_only { "https" } else { "http(s)" };
                return Err(format!(
                    "{kind} target must be {want}://host[:port], got {target:?}."
                ));
            }
        }
        "tcp_reverse" => {
            let valid = target
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0));
            if !valid {
                return Err(format!(
                    "tcp_reverse target must be host:port, got {target:?}."
                ));
            }
        }
        "wireguard" if target.contains(|c: char| c.is_whitespace() || c == '/') => {
            return Err(format!(
                "Devices dial must be a host or host:port, got {target:?}."
            ));
        }
        _ => {}
    }
    let upstream = d.upstream.trim();
    if kind == "dns" && !upstream.is_empty() && upstream.parse::<SocketAddr>().is_err() {
        return Err(format!("DNS upstream must be ip:port, got {upstream:?}."));
    }
    if kind == "transparent_udp" && !cfg!(target_os = "linux") {
        return Err("transparent_udp needs Linux (TPROXY).".into());
    }
    if kind == "transparent" && !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err("transparent needs Linux or macOS.".into());
    }
    if SINGLE_KINDS.contains(&kind)
        && listeners
            .iter()
            .any(|l| l.kind == kind && Some(l.id.as_str()) != editing_id)
    {
        return Err(format!(
            "A {kind} listener is already running; edit or remove it before starting another."
        ));
    }
    let mut args = json!({
        "kind": kind,
        "listen": listen,
        "public": d.public,
        "persist": d.persist,
    });
    if has_target(kind, target) {
        args["target"] = json!(target);
    }
    if kind == "dns" && !upstream.is_empty() {
        args["upstream"] = json!(upstream);
    }
    if kind == "socks5" {
        args["udp"] = json!(d.udp);
    }
    Ok(args)
}

/// Returns `true` when the new listener can be bound before stopping `old`, avoiding any
/// interruption if binding fails. The same port on another address may clash as well:
/// `0.0.0.0:8081` holds `127.0.0.1:8081`.
fn can_add_before_remove(old: &ListenerRow, new_kind: &str, new_listen: &str) -> bool {
    if SINGLE_KINDS.contains(&new_kind) && old.kind == new_kind {
        return false;
    }
    let port = |addr: &str| addr.parse::<SocketAddr>().ok().map(|a| a.port());
    match port(new_listen) {
        Some(0) => true,
        new => new != port(&old.bound) && new != port(&old.listen),
    }
}

pub(super) struct NetForms {
    ca_path: Option<String>,
    ca_info: Option<CaInfo>,
    ca_error: Option<String>,
    ca_notice: Option<String>,
    ca_status_task: Option<Task<()>>,
    ca_inspect_task: Option<Task<()>>,
    ca_export_task: Option<Task<()>>,
    ca_copied: Option<CaCopyField>,
    ca_copy_task: Option<Task<()>>,
    pub listeners: Vec<ListenerRow>,
    listen_task: Option<Task<()>>,
    /// `listen.ls`: apart from `listen_task`, so a listener event's reload never drops an
    /// add or remove in flight.
    ls_task: Option<Task<()>>,
    listen_error: Option<String>,
    /// What a started listener still needs (pf rules), shown copyable.
    hint: Option<Entity<EditorState>>,
    adding: bool,
    editing: Option<ListenerRow>,
    confirm_rm_listener: Option<String>,
    kind: usize,
    listen: Entity<InputState>,
    target: Entity<InputState>,
    upstream: Entity<InputState>,
    /// wireguard: what devices dial.
    dial: Entity<InputState>,
    udp: bool,
    public: bool,
    persist: bool,
    pub net: Option<NetShow>,
    net_task: Option<Task<()>>,
    cert_adding: bool,
    confirm_rm_cert: Option<String>,
    cert_kind: usize,
    host: Entity<InputState>,
    cert: Option<String>,
    key: Option<String>,
    password: Entity<InputState>,
    module: usize,
    token: Entity<InputState>,
    key_label: Entity<InputState>,
    pin: Entity<InputState>,
    cert_error: Option<String>,
    cert_task: Option<Task<()>>,
    picker: Option<Task<()>>,
}

impl NetForms {
    pub(super) fn new(window: &mut Window, cx: &mut App) -> Self {
        Self {
            ca_path: None,
            ca_info: None,
            ca_error: None,
            ca_notice: None,
            ca_status_task: None,
            ca_inspect_task: None,
            ca_export_task: None,
            ca_copied: None,
            ca_copy_task: None,
            listeners: Vec::new(),
            listen_task: None,
            ls_task: None,
            listen_error: None,
            hint: None,
            adding: false,
            editing: None,
            confirm_rm_listener: None,
            kind: 0,
            listen: field("127.0.0.1:8081", window, cx),
            target: field("http://127.0.0.1:9000", window, cx),
            upstream: field("resolver ip:port (default: the system's)", window, cx),
            dial: field(
                "host or host:port (default: this computer's address)",
                window,
                cx,
            ),
            udp: false,
            public: false,
            persist: true,
            net: None,
            net_task: None,
            cert_adding: false,
            confirm_rm_cert: None,
            cert_kind: 0,
            host: field(
                "host rule: api.example.com, *.corp, 10.0.0.0/8:443",
                window,
                cx,
            ),
            cert: None,
            key: None,
            password: secret_field("{{secret:NAME}} or the password", window, cx),
            module: 0,
            token: field(
                "token label (default: the first holding the key)",
                window,
                cx,
            ),
            key_label: field("key label on the token", window, cx),
            pin: field("{{secret:NAME}}", window, cx),
            cert_error: None,
            cert_task: None,
            picker: None,
        }
    }

    /// Forget references that are valid only for the previous daemon instance.
    pub(super) fn forget_listeners(&mut self) {
        self.listeners.clear();
        self.listen_task = None;
        self.ls_task = None;
        self.listen_error = None;
        self.confirm_rm_listener = None;
        self.hint = None;
        if self.editing.take().is_some() && self.adding {
            self.listen_error = Some(
                "The connection changed. The draft now starts a new listener; choose Edit again to replace one."
                    .to_owned(),
            );
        }
    }

    /// Forgets the previous project's listeners, CA state, and network settings.
    pub(super) fn clear(&mut self) {
        self.ca_path = None;
        self.ca_info = None;
        self.ca_error = None;
        self.ca_notice = None;
        self.ca_status_task = None;
        self.ca_inspect_task = None;
        self.ca_export_task = None;
        self.ca_copied = None;
        self.ca_copy_task = None;
        self.adding = false;
        self.forget_listeners();
        self.net = None;
        self.net_task = None;
        self.cert_adding = false;
        self.confirm_rm_cert = None;
        self.module = 0;
        self.cert = None;
        self.key = None;
        self.cert_error = None;
        self.cert_task = None;
        self.picker = None;
    }

    fn apply_listener_draft(&mut self, d: ListenerDraft, window: &mut Window, cx: &mut App) {
        self.kind = d.kind;
        fill(&self.listen, d.listen, window, cx);
        let (target, dial) = if KINDS[d.kind] == "wireguard" {
            (String::new(), d.target)
        } else {
            (d.target, String::new())
        };
        fill(&self.target, target, window, cx);
        fill(&self.dial, dial, window, cx);
        fill(&self.upstream, d.upstream, window, cx);
        self.udp = d.udp;
        self.public = d.public;
        self.persist = d.persist;
    }

    /// Chooses the kind of the listener in the form. A wireguard listener is for other devices:
    /// its address is filled in as one they can reach, unless one is typed.
    fn set_kind(&mut self, kind: usize, window: &mut Window, cx: &mut App) {
        let was = std::mem::replace(&mut self.kind, kind);
        let listen = self.listen.read(cx).value();
        if KINDS[kind] == "wireguard" && listen.trim().is_empty() {
            fill(&self.listen, WIREGUARD_LISTEN, window, cx);
            self.public = true;
        } else if KINDS[was] == "wireguard"
            && KINDS[kind] != "wireguard"
            && listen == WIREGUARD_LISTEN
        {
            fill(&self.listen, "", window, cx);
            self.public = false;
        }
    }

    fn listener_draft(&self, cx: &App) -> ListenerDraft {
        let target = if KINDS[self.kind] == "wireguard" {
            &self.dial
        } else {
            &self.target
        };
        ListenerDraft {
            kind: self.kind,
            listen: self.listen.read(cx).value().to_string(),
            target: target.read(cx).value().to_string(),
            upstream: self.upstream.read(cx).value().to_string(),
            udp: self.udp,
            public: self.public,
            persist: self.persist,
        }
    }
}

impl Desktop {
    /// Reads the listeners, CA certificate metadata, and `net.show` for the Proxy and
    /// Connections pages.
    pub(super) fn load_net(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if cx.global::<Shared>().api.is_none() {
            self.settings.net.clear();
            cx.notify();
            return;
        }
        self.load_ca(window, cx);
        self.settings.net.ls_task = Some(shared::request(
            window,
            cx,
            false,
            "listen.ls",
            json!({}),
            |app: &mut Self, r: Result<shared::Items<ListenerRow>, String>, _, cx| {
                let n = &mut app.settings.net;
                n.ls_task = None;
                match r {
                    Ok(items) => {
                        let previous = n.listeners.iter().find(|l| l.kind == "wireguard");
                        let current = items.items.iter().find(|l| l.kind == "wireguard");
                        if current.is_none() {
                            app.settings.wg.close_devices();
                        } else if previous.is_some() && previous != current {
                            app.settings.wg.hide_device_config();
                        }
                        n.listeners = items.items;
                    }
                    Err(e) => n.listen_error = Some(e),
                }
                cx.notify();
            },
        ));
        self.settings.net.net_task = Some(shared::request(
            window,
            cx,
            false,
            "net.show",
            json!({}),
            |app: &mut Self, r: Result<NetShow, String>, _, cx| {
                let n = &mut app.settings.net;
                n.net_task = None;
                match r {
                    Ok(show) => {
                        n.module = n.module.min(show.pkcs11_modules.len().saturating_sub(1));
                        n.net = Some(show);
                    }
                    Err(e) => n.cert_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn load_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if cx.global::<Shared>().api.is_none() {
            return;
        }
        self.settings.net.ca_error = None;
        self.settings.net.ca_status_task = Some(shared::request(
            window,
            cx,
            false,
            "daemon.status",
            json!({}),
            |app: &mut Self, r: Result<DaemonStatus, String>, window, cx| {
                app.settings.net.ca_status_task = None;
                match r {
                    Ok(status) if !status.ca.is_empty() => {
                        let path = status.ca;
                        app.settings.net.ca_path = Some(path.clone());
                        let site = cx.global::<Shared>().site.clone();
                        let job = app.runtime.spawn(async move {
                            let host = site.as_ref().and_then(|s| s.host()).map(str::to_owned);
                            let pem = remote::read(site, path.clone(), MAX_CA).await;
                            tokio::task::spawn_blocking(move || {
                                inspect_ca(pem, Path::new(&path), host.as_deref())
                            })
                            .await
                        });
                        app.settings.net.ca_inspect_task =
                            Some(cx.spawn_in(window, async move |this, cx| {
                                let result = job.await.and_then(|r| r);
                                let _ = this.update(cx, |app, cx| {
                                    app.settings.net.ca_inspect_task = None;
                                    match result {
                                        Ok(info) => app.settings.net.ca_info = Some(info),
                                        Err(e) => {
                                            app.settings.net.ca_error = Some(format!(
                                                "Could not inspect CA certificate: {e}"
                                            ))
                                        }
                                    }
                                    cx.notify();
                                });
                            }));
                    }
                    Ok(_) => {
                        app.settings.net.ca_path = None;
                        app.settings.net.ca_info = None;
                        app.settings.net.ca_error =
                            Some("The daemon did not report a CA certificate path.".into());
                    }
                    Err(e) => {
                        app.settings.net.ca_error =
                            Some(format!("Could not read daemon status: {e}"));
                    }
                }
                cx.notify();
            },
        ));
    }

    fn export_ca_pem(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(path) = self.settings.net.ca_path.clone() else {
            self.settings.net.ca_error =
                Some("No CA certificate path is available yet. Click Check again.".into());
            cx.notify();
            return;
        };
        let site = cx.global::<Shared>().site.clone();
        self.settings.net.ca_error = None;
        self.settings.net.ca_notice = None;
        self.settings.net.ca_export_task = Some(shared::save_as(
            window,
            cx,
            "kage-ca.pem",
            move |_api| async move {
                let pem = remote::read(site, path.clone(), MAX_CA)
                    .await
                    .map_err(|e| format!("Could not read {path}: {e}"))?;
                String::from_utf8(pem).map_err(|_| format!("{path} is not a PEM file."))
            },
            |app: &mut Self, r: Result<Option<PathBuf>, String>, _, cx| {
                app.settings.net.ca_export_task = None;
                match r {
                    Ok(Some(dest)) => {
                        app.settings.net.ca_notice =
                            Some(format!("Exported CA certificate to {}.", dest.display()));
                    }
                    Ok(None) => {}
                    Err(e) => app.settings.net.ca_error = Some(format!("Export PEM: {e}")),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn copy_ca_text(
        &mut self,
        field: CaCopyField,
        text: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.settings.net.ca_copied = Some(field);
        self.settings.net.ca_copy_task = Some(cx.spawn_in(window, async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(1200))
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.settings.net.ca_copied == Some(field) {
                    app.settings.net.ca_copied = None;
                    cx.notify();
                }
            });
        }));
        cx.notify();
    }

    fn save_listener(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let n = &self.settings.net;
        let draft = n.listener_draft(cx);
        let editing = n.editing.clone();
        let editing_id = editing.as_ref().map(|l| l.id.as_str());
        let args = match validate_listener(&draft, &n.listeners, editing_id) {
            Ok(args) => args,
            Err(msg) => {
                self.settings.net.listen_error = Some(msg);
                cx.notify();
                return;
            }
        };
        let kind = KINDS[draft.kind];
        let listen = draft.listen.trim().to_owned();
        self.settings.net.listen_error = None;
        let Some(old) = editing else {
            self.settings.net.listen_task = Some(shared::request(
                window,
                cx,
                true,
                "listen.add",
                args,
                |app: &mut Self, r: Result<ListenerRow, String>, window, cx| {
                    app.settings.net.listen_task = None;
                    match r {
                        Ok(l) => {
                            app.settings.net.adding = false;
                            app.show_next_step(&l.kind, l.hint, window, cx);
                            app.load_net(window, cx);
                        }
                        Err(e) => app.settings.net.listen_error = Some(e),
                    }
                    cx.notify();
                },
            ));
            cx.notify();
            return;
        };

        let add_first = can_add_before_remove(&old, kind, &listen);
        let restore_args = args_from_row(&old);
        self.settings.net.listen_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                if add_first {
                    let added: ListenerRow = match live::call(&mut api, false, "listen.add", args)
                        .await
                    {
                        Ok(l) => l,
                        Err(e) => {
                            return Ok(ReplaceOutcome::FailedUnchanged {
                                error: format!(
                                    "Could not start the new listener: {e}. The previous {} listener on {} is still running.",
                                    old.kind, old.listen
                                ),
                            });
                        }
                    };
                    let warning = match live::call::<Value>(
                        &mut api,
                        false,
                        "listen.rm",
                        json!({"id": old.id}),
                    )
                    .await
                    {
                        Ok(_) => None,
                        Err(e) => Some(format!(
                            "Started the new listener on {}, but could not remove the old listener {}: {e}.",
                            added.bound, old.id
                        )),
                    };
                    return Ok(ReplaceOutcome::Replaced {
                        hint: added.hint,
                        warning,
                    });
                }
                if let Err(e) =
                    live::call::<Value>(&mut api, false, "listen.rm", json!({"id": old.id})).await
                {
                    return Ok(ReplaceOutcome::FailedUnchanged {
                        error: format!(
                            "Could not replace the listener because stopping {} failed: {e}.",
                            old.id
                        ),
                    });
                }
                match live::call::<ListenerRow>(&mut api, false, "listen.add", args).await {
                    Ok(added) => Ok(ReplaceOutcome::Replaced {
                        hint: added.hint,
                        warning: None,
                    }),
                    Err(add_err) => {
                        match live::call::<ListenerRow>(&mut api, false, "listen.add", restore_args)
                            .await
                        {
                            Ok(restored) => Ok(ReplaceOutcome::FailedRestored {
                                error: format!(
                                    "Could not start the new listener: {add_err}. The previous {} listener on {} was restored and is running.",
                                    old.kind, old.listen
                                ),
                                restored,
                            }),
                            Err(restore_err) => Ok(ReplaceOutcome::FailedLost {
                                error: format!(
                                    "Could not start the new listener: {add_err}. Failed to restore the previous {} listener on {}: {restore_err}.",
                                    old.kind, old.listen
                                ),
                            }),
                        }
                    }
                }
            },
            |app: &mut Self, r: Result<ReplaceOutcome, String>, window, cx| {
                app.settings.net.listen_task = None;
                match r {
                    Ok(ReplaceOutcome::Replaced { hint, warning }) => {
                        app.settings.net.adding = false;
                        app.settings.net.editing = None;
                        app.settings.net.listen_error = warning;
                        app.show_next_step(kind, hint, window, cx);
                        app.load_net(window, cx);
                    }
                    Ok(ReplaceOutcome::FailedRestored { error, restored }) => {
                        app.settings.net.editing = Some(restored);
                        app.settings.net.listen_error = Some(error);
                        app.load_net(window, cx);
                    }
                    Ok(ReplaceOutcome::FailedUnchanged { error }) => {
                        app.settings.net.listen_error = Some(error);
                    }
                    Ok(ReplaceOutcome::FailedLost { error }) => {
                        app.settings.net.editing = None;
                        app.settings.net.listen_error = Some(error);
                        app.load_net(window, cx);
                    }
                    Err(e) => app.settings.net.listen_error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// What a started listener still needs: the device to connect, or `hint` to copy.
    fn show_next_step(
        &mut self,
        kind: &str,
        hint: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if kind == "wireguard" {
            self.settings.net.hint = None;
            self.open_devices(window, cx);
            return;
        }
        self.settings.net.hint = hint.map(|h| {
            let state = cx.new(|cx| EditorState::new(window, cx).soft_wrap(true));
            state.update(cx, |s, cx| s.set_value(h, window, cx));
            state
        });
    }

    fn edit_listener(&mut self, row: ListenerRow, window: &mut Window, cx: &mut Context<Self>) {
        let draft = draft_from_row(&row);
        let n = &mut self.settings.net;
        n.apply_listener_draft(draft, window, cx);
        n.editing = Some(row);
        n.adding = true;
        n.confirm_rm_listener = None;
        n.listen_error = None;
        cx.notify();
    }

    fn remove_listener(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.settings.net.confirm_rm_listener = None;
        self.settings.net.listen_error = None;
        self.settings.net.listen_task = Some(shared::request(
            window,
            cx,
            true,
            "listen.rm",
            json!({"id": id}),
            move |app: &mut Self, r: Result<Value, String>, window, cx| {
                app.settings.net.listen_task = None;
                match r {
                    Ok(_) => {
                        if app
                            .settings
                            .net
                            .editing
                            .as_ref()
                            .is_some_and(|l| l.id == id)
                        {
                            app.settings.net.editing = None;
                            app.settings.net.adding = false;
                        }
                        app.load_net(window, cx);
                    }
                    Err(e) => app.settings.net.listen_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn pick_cert_file(&mut self, which: CertFile, window: &mut Window, cx: &mut Context<Self>) {
        self.settings.net.picker = Some(shared::pick_project_path(
            window,
            cx,
            "Choose",
            /* directories: */ false,
            move |app: &mut Self, picked, _, cx| {
                let n = &mut app.settings.net;
                n.picker = None;
                match picked {
                    Ok(Some(picked)) => {
                        n.cert_error = None;
                        // kage.toml keeps naming the file.
                        let path = picked.keep();
                        match which {
                            CertFile::Cert => n.cert = Some(path),
                            CertFile::Key => n.key = Some(path),
                        }
                    }
                    Ok(None) => {}
                    Err(e) => n.cert_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn add_cert(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let n = &self.settings.net;
        let text = |i: &Entity<InputState>| i.read(cx).value().trim().to_owned();
        let host = text(&n.host);
        let mut args = json!({"host": host});
        let mut missing = None;
        match CERT_KINDS[n.cert_kind] {
            "PEM" => {
                match &n.cert {
                    Some(c) => args["cert"] = json!(c),
                    None => missing = Some("Choose the PEM certificate file."),
                }
                if let Some(k) = &n.key {
                    args["key"] = json!(k);
                }
            }
            "PKCS#12" => {
                match &n.cert {
                    Some(c) => args["cert"] = json!(c),
                    None => missing = Some("Choose the .p12/.pfx file."),
                }
                let pass = text(&n.password);
                if !pass.is_empty() {
                    args["password"] = json!(pass);
                }
            }
            _ => {
                let modules = n
                    .net
                    .as_ref()
                    .map(|s| s.pkcs11_modules.clone())
                    .unwrap_or_default();
                let pin = text(&n.pin);
                match modules.get(n.module.min(modules.len().saturating_sub(1))) {
                    Some(module) => {
                        args["pkcs11_module"] = json!(module);
                        if !pin.starts_with("{{secret:") {
                            missing = Some("The PIN must be a vault reference: {{secret:NAME}}.");
                        }
                    }
                    None => {
                        missing =
                            Some("No PKCS#11 modules are allowed by kaged (--pkcs11-module).");
                    }
                }
                args["pkcs11_key"] = json!(text(&n.key_label));
                args["pkcs11_pin"] = json!(pin);
                let token = text(&n.token);
                if !token.is_empty() {
                    args["pkcs11_token"] = json!(token);
                }
                if let Some(c) = &n.cert {
                    args["cert"] = json!(c);
                }
            }
        }
        if host.is_empty() {
            missing = Some("Enter the host rule.");
        }
        if let Some(m) = missing {
            self.settings.net.cert_error = Some(m.into());
            cx.notify();
            return;
        }
        self.settings.net.cert_error = None;
        self.settings.net.cert_task = Some(shared::request(
            window,
            cx,
            true,
            "net.cert_add",
            args,
            |app: &mut Self, r: Result<Value, String>, window, cx| {
                app.settings.net.cert_task = None;
                match r {
                    Ok(_) => {
                        let n = &mut app.settings.net;
                        n.cert_adding = false;
                        n.cert = None;
                        n.key = None;
                        app.load_net(window, cx);
                        app.load_config(window, cx);
                    }
                    Err(e) => app.settings.net.cert_error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn remove_cert(&mut self, host: String, window: &mut Window, cx: &mut Context<Self>) {
        self.settings.net.confirm_rm_cert = None;
        self.settings.net.cert_task = Some(shared::request(
            window,
            cx,
            true,
            "net.cert_rm",
            json!({"host": host}),
            |app: &mut Self, r: Result<Value, String>, window, cx| {
                app.settings.net.cert_task = None;
                match r {
                    Ok(_) => {
                        app.load_net(window, cx);
                        app.load_config(window, cx);
                    }
                    Err(e) => app.settings.net.cert_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    /// The last cell of a settings table row: `icons` icon buttons, Edit and Remove. The header
    /// gets an empty one, so its cells stand over the rows'.
    pub(super) fn row_actions(&self, icons: u8) -> Div {
        // The two labels grow with the UI font; paddings, gaps and icon buttons do not.
        let width = 48. + 6.4 * self.store.prefs.ui_size + 32. * f32::from(icons);
        h_flex().flex_none().justify_end().gap_2().w(px(width))
    }

    /// One table row: cells with fixed widths, then trailing actions.
    fn net_row(cells: Vec<(f32, SharedString)>, cx: &App) -> Div {
        let t = cx.theme();
        h_flex()
            .min_h(px(28.))
            .gap_2()
            .border_b_1()
            .border_color(t.border)
            .children(cells.into_iter().map(|(w, text)| {
                div()
                    .w(px(w))
                    .flex_none()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .child(text)
            }))
    }

    /// Settings › Connections: the Kage root CA path, fingerprint, trust state, CLI command,
    /// and phone instructions. Never modifies the OS trust store.
    pub(super) fn ca_section(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let n = &self.settings.net;
        let ready = cx.global::<Shared>().api.is_some();
        let path_str = n.ca_path.clone();
        let (cmd, cmd_doc) = trust_command();
        // Its trust command would add this computer's CA.
        let site = cx.global::<Shared>().site.as_ref();
        let remote = site.is_some_and(|s| s.host().is_some());
        let busy = n.ca_status_task.is_some() || n.ca_inspect_task.is_some();
        let fingerprint_text = match (ready, &n.ca_info, busy) {
            (false, _, _) => "—".to_owned(),
            (true, _, true) => "Computing…".to_owned(),
            (true, Some(info), false) => match &info.fingerprint {
                Ok(fp) => fp.clone(),
                Err(_) => "Unavailable".to_owned(),
            },
            (true, None, false) => "—".to_owned(),
        };
        let fingerprint_copy = n
            .ca_info
            .as_ref()
            .and_then(|i| i.fingerprint.as_ref().ok().cloned());
        let trust_row = match (ready, &n.ca_info, busy) {
            (false, _, _) => (
                IconName::Info,
                t.muted_foreground,
                "Open a project to check the OS trust store.".to_owned(),
            ),
            (true, _, true) => (
                IconName::Info,
                t.muted_foreground,
                "Checking OS trust store…".to_owned(),
            ),
            (true, Some(info), false) => match &info.trust {
                TrustStatus::Trusted(msg) => (IconName::Check, t.success, (*msg).to_owned()),
                TrustStatus::Untrusted(msg) => {
                    (IconName::TriangleAlert, t.warning, (*msg).to_owned())
                }
                TrustStatus::Unknown(msg) => (IconName::Info, t.muted_foreground, msg.clone()),
            },
            (true, None, false) => (
                IconName::Info,
                t.muted_foreground,
                "Trust status unknown.".to_owned(),
            ),
        };
        let label_cell = |text: &'static str| {
            div()
                .w(px(120.))
                .flex_none()
                .text_color(t.muted_foreground)
                .child(text)
        };
        v_flex()
            .flex_none()
            .gap_2()
            .p_3()
            .mb_2()
            .rounded(t.radius)
            .border_1()
            .border_color(t.border)
            .bg(t.secondary)
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::heading("CA certificate", cx))
                    .child(div().flex_1())
                    .child(
                        self.button("ca-refresh", "Check again")
                            .ghost()
                            .icon(IconName::RefreshCw)
                            .disabled(!ready || busy)
                            .tooltip("Re-read the CA certificate and check OS trust status")
                            .on_click(cx.listener(|app, _, w, cx| app.load_ca(w, cx))),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .min_w_0()
                    .child(label_cell("Path"))
                    .child({
                        let shown = path_str
                            .clone()
                            .unwrap_or_else(|| if ready { "—".into() } else { "Not connected".into() });
                        let tip = path_str.clone().unwrap_or_default();
                        div()
                            .id("ca-path-value")
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(shown)
                            .when(!tip.is_empty(), |el| {
                                el.tooltip(move |w, cx| Tooltip::new(tip.clone()).build(w, cx))
                            })
                    })
                    .child(
                        self.button(
                            "ca-copy-path",
                            if n.ca_copied == Some(CaCopyField::Path) {
                                "Copied"
                            } else {
                                "Copy path"
                            },
                        )
                        .disabled(path_str.is_none())
                        .on_click(cx.listener(|app, _, w, cx| {
                            if let Some(p) = app.settings.net.ca_path.clone() {
                                app.copy_ca_text(CaCopyField::Path, p, w, cx);
                            }
                        })),
                    )
                    .child(
                        self.button("ca-export", "Export PEM…")
                            .disabled(path_str.is_none() || n.ca_export_task.is_some())
                            .loading(n.ca_export_task.is_some())
                            .on_click(cx.listener(|app, _, w, cx| app.export_ca_pem(w, cx))),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .min_w_0()
                    .child(label_cell("SHA-256"))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .typeset(CAPTION)
                            .child(fingerprint_text),
                    )
                    .when_some(fingerprint_copy, |el, fp| {
                        let copied = n.ca_copied == Some(CaCopyField::Fingerprint);
                        el.child(
                            Button::new("ca-copy-fp")
                                .ghost()
                                .small()
                                .icon(if copied {
                                    IconName::Check
                                } else {
                                    IconName::Copy
                                })
                                .tooltip(if copied {
                                    "Copied fingerprint"
                                } else {
                                    "Copy SHA-256 fingerprint"
                                })
                                .accessibility_label("Copy SHA-256 fingerprint")
                                .on_click(cx.listener(move |app, _, w, cx| {
                                    app.copy_ca_text(CaCopyField::Fingerprint, fp.clone(), w, cx);
                                })),
                        )
                    }),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(label_cell("OS trust"))
                    .child(Icon::new(trust_row.0).xsmall().text_color(trust_row.1))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_color(trust_row.1)
                            .child(trust_row.2),
                    ),
            )
            .when(!remote, |el| {
                el.child(
                v_flex()
                    .gap_1()
                    .child(
                        h_flex()
                            .gap_2()
                            .child(label_cell("Trust command"))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .px_2()
                                    .py_1()
                                    .rounded(px(4.))
                                    .bg(self.metrics.input_bg)
                                    .border_1()
                                    .border_color(t.border)
                                    .font_family(t.mono_font_family.clone())
                                    .truncate()
                                    .child(cmd),
                            )
                            .child(
                                self.button(
                                    "ca-copy-cmd",
                                    if n.ca_copied == Some(CaCopyField::Command) {
                                        "Copied"
                                    } else {
                                        "Copy command"
                                    },
                                )
                                .on_click(cx.listener(move |app, _, w, cx| {
                                    app.copy_ca_text(CaCopyField::Command, cmd.to_owned(), w, cx);
                                })),
                            ),
                    )
                    .child(
                        div()
                            .pl(px(128.))
                            .typeset(CAPTION)
                            .text_color(t.muted_foreground)
                            .child(cmd_doc),
                    ),
            )
            })
            .child(
                h_flex()
                    .items_start()
                    .gap_2()
                    .child(label_cell("Phone / device"))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .typeset(CAPTION)
                            .text_color(t.muted_foreground)
                            .child(
                                "For all traffic of a device, apps that ignore proxy settings included, add a wireguard listener under Proxy listener. Or set Proxy listener › Listener address to this computer's network address (or 0.0.0.0:8080), restart kaged, and point the device's HTTP proxy at it. Then open http://kage/ in the device's browser and download kage-ca.pem from the CA certificate link. Install it and enable root certificate trust in the device settings. The page is served locally by the proxy and not recorded.",
                            ),
                    ),
            )
            .when_some(
                n.ca_info
                    .as_ref()
                    .and_then(|i| i.fingerprint.as_ref().err().cloned()),
                |el, e| el.child(widgets::banner(e, t.warning).mx_0()),
            )
            .when_some(n.ca_notice.clone(), |el, msg| {
                el.child(widgets::banner(msg, t.success).mx_0())
            })
            .when_some(n.ca_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
    }

    /// Settings › Proxy listener: the running listeners and the add/edit form.
    pub(super) fn listeners_section(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let n = &self.settings.net;
        let ready = cx.global::<Shared>().api.is_some();
        let header = h_flex()
            .min_h(px(28.))
            .gap_2()
            .border_b_1()
            .border_color(t.border)
            .text_color(t.muted_foreground)
            .typeset(CAPTION)
            .child(div().w(px(96.)).flex_none().child("Kind"))
            .child(div().w(px(124.)).flex_none().child("Listen"))
            .child(div().w(px(124.)).flex_none().child("Bound"))
            .child(div().flex_1().min_w_0().child("Target / upstream"))
            .child(div().w(px(86.)).flex_none().child("Source"))
            .child(self.row_actions(0));
        let rows = n.listeners.iter().map(|l| {
            let edit_row = l.clone();
            let rm_id = l.id.clone();
            let cli = l.source == "cli";
            let via = if l.upstream.is_empty() {
                l.target.clone()
            } else {
                l.upstream.clone()
            };
            h_flex()
                .min_h(px(28.))
                .gap_2()
                .border_b_1()
                .border_color(t.border)
                .child(
                    div()
                        .w(px(96.))
                        .flex_none()
                        .truncate()
                        .child(l.kind.clone()),
                )
                .child(
                    div()
                        .w(px(124.))
                        .flex_none()
                        .truncate()
                        .child(l.listen.clone()),
                )
                .child(
                    div()
                        .w(px(124.))
                        .flex_none()
                        .truncate()
                        .child(l.bound.clone()),
                )
                .child(div().flex_1().min_w_0().truncate().child(via))
                .when(l.kind == "wireguard", |el| {
                    el.child(
                        self.button("listen-devices", "Devices")
                            .ghost()
                            .on_click(cx.listener(|app, _, w, cx| app.toggle_devices(w, cx))),
                    )
                })
                .child(div().w(px(86.)).flex_none().truncate().child(format!(
                    "{}{}",
                    l.source,
                    if l.public { " · public" } else { "" }
                )))
                .child(
                    self.row_actions(0)
                        .child(
                            self.button(
                                ElementId::Name(format!("listen-edit-{}", l.id).into()),
                                "Edit",
                            )
                            .ghost()
                            .disabled(cli || n.listen_task.is_some())
                            .tooltip(if cli {
                                "Started by a kaged flag"
                            } else {
                                "Edit this listener (replaces it on save)"
                            })
                            .on_click(cx.listener(
                                move |app, _, w, cx| app.edit_listener(edit_row.clone(), w, cx),
                            )),
                        )
                        .child(
                            self.button(
                                ElementId::Name(format!("listen-rm-{}", l.id).into()),
                                "Remove",
                            )
                            .ghost()
                            .danger()
                            .disabled(cli || n.listen_task.is_some())
                            .tooltip(if cli {
                                "Started by a kaged flag"
                            } else {
                                "Stop it (and drop it from kage.toml)"
                            })
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.settings.net.confirm_rm_listener = Some(rm_id.clone());
                                    cx.notify();
                                },
                            )),
                        ),
                )
        });
        let confirm = n.confirm_rm_listener.as_ref().and_then(|id| {
            let l = n.listeners.iter().find(|l| &l.id == id)?;
            let rm_id = l.id.clone();
            Some(identity::confirm_box(
                format!("Stop {} listener on {}?", l.kind, l.listen),
                "Stops the listener immediately and removes it from kage.toml if saved there.",
                self.button("listen-rm-cancel", "Cancel")
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.settings.net.confirm_rm_listener = None;
                        cx.notify();
                    })),
                self.button("listen-rm-confirm", "Stop")
                    .danger()
                    .disabled(n.listen_task.is_some())
                    .on_click(
                        cx.listener(move |app, _, w, cx| app.remove_listener(rm_id.clone(), w, cx)),
                    ),
                cx,
            ))
        });
        let kind = KINDS[n.kind];
        let editing = n.editing.is_some();
        let form =
            v_flex()
                .gap_1()
                .p_2()
                .rounded(t.radius)
                .border_1()
                .border_color(t.border)
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Kind", cx))
                        .child(widgets::choice(
                            "listen-kind",
                            KINDS,
                            n.kind,
                            cx,
                            |app: &mut Self, i, w, cx| {
                                app.settings.net.set_kind(i, w, cx);
                                cx.notify();
                            },
                        ))
                        .child(widgets::label("Listen", cx))
                        .child(
                            div()
                                .w(px(180.))
                                .child(self.input(&n.listen, "Listen address")),
                        ),
                )
                .when(reverse_kind(kind), |el| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Target", cx))
                            .child(div().flex_1().child(self.input(&n.target, "Target"))),
                    )
                })
                .when(kind == "wireguard", |el| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Devices dial", cx))
                            .child(div().flex_1().child(self.input(&n.dial, "Devices dial"))),
                    )
                })
                .when(kind == "dns", |el| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Upstream", cx))
                            .child(
                                div()
                                    .flex_1()
                                    .child(self.input(&n.upstream, "DNS upstream")),
                            ),
                    )
                })
                .child(
                    h_flex()
                        .gap_3()
                        .when(kind == "socks5", |el| {
                            el.child(
                                Checkbox::new("listen-udp")
                                    .label("UDP")
                                    .checked(n.udp)
                                    .on_click(cx.listener(|app, on: &bool, _, cx| {
                                        app.settings.net.udp = *on;
                                        cx.notify();
                                    })),
                            )
                        })
                        .child(
                            Checkbox::new("listen-public")
                                .label("Public")
                                .checked(n.public)
                                .on_click(cx.listener(|app, on: &bool, _, cx| {
                                    app.settings.net.public = *on;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Checkbox::new("listen-persist")
                                .label("Keep after restart")
                                .checked(n.persist)
                                .on_click(cx.listener(|app, on: &bool, _, cx| {
                                    app.settings.net.persist = *on;
                                    cx.notify();
                                })),
                        )
                        .child(div().flex_1())
                        .child(self.button("listen-cancel", "Cancel").ghost().on_click(
                            cx.listener(|app, _, _, cx| {
                                app.settings.net.adding = false;
                                app.settings.net.editing = None;
                                app.settings.net.listen_error = None;
                                cx.notify();
                            }),
                        ))
                        .child(
                            self.button("listen-start", if editing { "Save" } else { "Start" })
                                .disabled(n.listen_task.is_some())
                                .loading(n.listen_task.is_some())
                                .on_click(cx.listener(|app, _, w, cx| app.save_listener(w, cx))),
                        ),
                )
                .when(n.public, |el| {
                    el.child(
                        div()
                            .typeset(CAPTION)
                            .text_color(t.warning)
                            .child("Binds a non-loopback address; asks for approval."),
                    )
                });
        v_flex()
            .flex_none()
            .gap_1()
            .mb_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::heading("Listeners", cx))
                    .child(
                        self.button("listen-add", "Add listener…")
                            .disabled(!ready || n.adding)
                            .on_click(cx.listener(|app, _, w, cx| {
                                app.settings.net.apply_listener_draft(
                                    ListenerDraft {
                                        kind: 0,
                                        listen: String::new(),
                                        target: String::new(),
                                        upstream: String::new(),
                                        udp: false,
                                        public: false,
                                        persist: true,
                                    },
                                    w,
                                    cx,
                                );
                                app.settings.net.editing = None;
                                app.settings.net.adding = true;
                                app.settings.net.confirm_rm_listener = None;
                                app.settings.net.listen_error = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(header)
            .children(rows)
            .when(n.listeners.is_empty(), |el| {
                el.child(widgets::label("None besides the proxy.", cx))
            })
            .when_some(confirm, |el, box_| el.child(box_))
            .children(self.devices_panel(cx))
            .when(n.adding, |el| el.child(form))
            .when_some(n.listen_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
            .when_some(n.hint.clone(), |el, hint| {
                el.child(widgets::label("Still to do (copy):", cx)).child(
                    div()
                        .h(px(120.))
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.border)
                        .overflow_hidden()
                        .child(
                            Editor::new(&hint)
                                .bordered(false)
                                .aria_label("Listener hint")
                                .h(relative(1.)),
                        ),
                )
            })
    }

    /// Settings › Connections: client certificates and the add form.
    pub(super) fn certs_section(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let n = &self.settings.net;
        let certs = n
            .net
            .as_ref()
            .map(|s| s.client_certs.clone())
            .unwrap_or_default();
        let modules = n
            .net
            .as_ref()
            .map(|s| s.pkcs11_modules.clone())
            .unwrap_or_default();
        let rows = certs.into_iter().map(|c| {
            let host = c.host.clone();
            let what = match &c.pkcs11 {
                Some(p) if !p.is_null() => format!(
                    "PKCS#11 {} key={}",
                    p.get("module").and_then(Value::as_str).unwrap_or_default(),
                    p.get("key").and_then(Value::as_str).unwrap_or_default()
                ),
                _ if c.key.is_empty() => c.cert.clone(),
                _ => format!("{} + {}", c.cert, c.key),
            };
            Self::net_row(vec![(200., c.host.clone().into()), (360., what.into())], cx).child(
                self.button(
                    ElementId::Name(format!("cert-rm-{}", c.host).into()),
                    "Remove",
                )
                .ghost()
                .danger()
                .disabled(n.cert_task.is_some())
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.settings.net.confirm_rm_cert = Some(host.clone());
                    cx.notify();
                })),
            )
        });
        let confirm = n.confirm_rm_cert.clone().map(|host| {
            let rm_host = host.clone();
            identity::confirm_box(
                format!("Remove client certificate for {host}?"),
                "Kage stops presenting this client certificate to matching upstream hosts.",
                self.button("cert-rm-cancel", "Cancel")
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.settings.net.confirm_rm_cert = None;
                        cx.notify();
                    })),
                self.button("cert-rm-confirm", "Remove")
                    .danger()
                    .disabled(n.cert_task.is_some())
                    .on_click(
                        cx.listener(move |app, _, w, cx| app.remove_cert(rm_host.clone(), w, cx)),
                    ),
                cx,
            )
        });
        let file_button = |id: &'static str,
                           label: &'static str,
                           value: &Option<String>,
                           which: CertFile| {
            h_flex().gap_2().child(widgets::label(label, cx)).child(
                self.button(id, value.clone().unwrap_or_else(|| "Choose…".into()))
                    .on_click(cx.listener(move |app, _, w, cx| app.pick_cert_file(which, w, cx))),
            )
        };
        let kind = CERT_KINDS[n.cert_kind];
        let p11_off = kind == "PKCS#11" && modules.is_empty();
        let form = v_flex()
            .gap_1()
            .p_2()
            .rounded(t.radius)
            .border_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::label("Host", cx))
                    .child(div().flex_1().child(self.input(&n.host, "Host rule")))
                    .child(widgets::choice(
                        "cert-kind",
                        CERT_KINDS,
                        n.cert_kind,
                        cx,
                        |app: &mut Self, i, _, cx| {
                            let n = &mut app.settings.net;
                            if n.cert_kind != i {
                                n.cert_kind = i;
                                n.cert = None;
                                n.key = None;
                                n.cert_error = None;
                                cx.notify();
                            }
                        },
                    ))
                    .when(p11_off, |el| {
                        el.child(widgets::help_text(
                            "pkcs11-help",
                            "PKCS#11 token",
                            "Start kaged with --pkcs11-module PATH to use a token (DR-6).",
                        ))
                    }),
            )
            .when(kind == "PEM", |el| {
                el.child(file_button(
                    "cert-file",
                    "Certificate",
                    &n.cert,
                    CertFile::Cert,
                ))
                .child(file_button(
                    "key-file",
                    "Key (if separate)",
                    &n.key,
                    CertFile::Key,
                ))
            })
            .when(kind == "PKCS#12", |el| {
                el.child(file_button(
                    "p12-file",
                    ".p12 / .pfx",
                    &n.cert,
                    CertFile::Cert,
                ))
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Password", cx))
                        .child(
                            div()
                                .flex_1()
                                .child(self.input(&n.password, "Password").mask_toggle()),
                        ),
                )
            })
            .when(kind == "PKCS#11" && !modules.is_empty(), |el| {
                el.child(
                    h_flex().gap_2().child(widgets::label("Module", cx)).child(
                        widgets::choice_list(
                            "p11-module",
                            modules
                                .iter()
                                .map(|m| SharedString::from(m.clone()))
                                .collect(),
                            n.module.min(modules.len().saturating_sub(1)),
                            cx,
                            |app: &mut Self, i, _, cx| {
                                app.settings.net.module = i;
                                cx.notify();
                            },
                        ),
                    ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Token", cx))
                        .child(div().flex_1().child(self.input(&n.token, "Token"))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Key label", cx))
                        .child(div().flex_1().child(self.input(&n.key_label, "Key label"))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("PIN", cx))
                        .child(div().flex_1().child(self.input(&n.pin, "PIN"))),
                )
                .child(file_button(
                    "p11-chain",
                    "Chain (optional)",
                    &n.cert,
                    CertFile::Cert,
                ))
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1())
                    .child(
                        self.button("cert-cancel", "Cancel")
                            .ghost()
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.settings.net.cert_adding = false;
                                app.settings.net.cert_error = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        self.button("cert-save", "Save certificate")
                            .disabled(n.cert_task.is_some())
                            .loading(n.cert_task.is_some())
                            .on_click(cx.listener(|app, _, w, cx| app.add_cert(w, cx))),
                    ),
            );
        v_flex()
            .flex_none()
            .gap_1()
            .mb_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::heading("Client certificates", cx))
                    .child(
                        self.button("cert-add", "Add certificate…")
                            .disabled(n.net.is_none() || n.cert_adding)
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.settings.net.cert_adding = true;
                                app.settings.net.confirm_rm_cert = None;
                                app.settings.net.cert_error = None;
                                cx.notify();
                            })),
                    ),
            )
            .children(rows)
            .when(
                n.net.as_ref().is_some_and(|s| s.client_certs.is_empty()),
                |el| el.child(widgets::label("None.", cx)),
            )
            .when_some(confirm, |el, box_| el.child(box_))
            .when(n.cert_adding, |el| el.child(form))
            .when_some(n.cert_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn project_files_are_relative_to_the_project_folder() {
        let dir = std::env::temp_dir().join(format!("kage-net-rel-{}", std::process::id()));
        let data = dir.join("kage-data");
        std::fs::create_dir_all(data.join("certs")).unwrap();
        std::fs::write(dir.join("client.pem"), b"x").unwrap();
        let root = project_root(&data);
        assert_eq!(root, dir);
        assert_eq!(
            project_relative(&root, &dir.join("client.pem")).unwrap(),
            "client.pem"
        );
        let outside = std::env::temp_dir().join(format!("kage-net-out-{}.pem", std::process::id()));
        std::fs::write(&outside, b"x").unwrap();
        let err = project_relative(&root, &outside).unwrap_err();
        assert!(
            err.starts_with("Pick a file inside the project folder ("),
            "{err}"
        );
        let _ = std::fs::remove_file(outside);
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(project_root(Path::new("/p/data")), Path::new("/p/data"));
    }

    #[test]
    fn pem_cert_der_extracts_and_rejects_bad_input() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"abc");
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n{}\n-----END CERTIFICATE-----\n",
            &b64[..2],
            &b64[2..]
        );
        let der = pem_cert_der(&pem).unwrap();
        assert_eq!(der, b"abc");
        assert!(pem_cert_der("not a pem").is_err());
        assert!(pem_cert_der("-----BEGIN CERTIFICATE-----\nYWJj\n").is_err());
    }

    #[test]
    fn nss_listing_matches_kage_nickname_and_c_trust() {
        let digest = "0123456789abcdef000000000000000000000000000000000000000000000000";
        assert!(nss_listing_trusts(
            "kage-ca-0123456789abcdef   C,,\n",
            digest
        ));
        assert!(!nss_listing_trusts(
            "kage-ca-0123456789abcdef   ,,\n",
            digest
        ));
        assert!(!nss_listing_trusts("other-ca   C,,\n", digest));
    }

    #[test]
    fn listener_row_round_trip_and_validation() {
        let rev = ListenerRow {
            id: "l1".into(),
            kind: "reverse".into(),
            listen: "127.0.0.1:8081".into(),
            bound: "127.0.0.1:8081".into(),
            target: "http://127.0.0.1:9000".into(),
            upstream: String::new(),
            udp: false,
            public: false,
            source: "config".into(),
            hint: None,
        };
        let draft = draft_from_row(&rev);
        assert!(draft.persist);
        let args = validate_listener(&draft, std::slice::from_ref(&rev), Some("l1")).unwrap();
        assert_eq!(args, args_from_row(&rev));
        assert!(!can_add_before_remove(&rev, "reverse", "127.0.0.1:8081"));
        assert!(can_add_before_remove(&rev, "reverse", "127.0.0.1:8082"));
        assert!(
            !can_add_before_remove(&rev, "reverse", "0.0.0.0:8081"),
            "the wildcard address needs the port the old listener holds"
        );
        assert!(
            can_add_before_remove(&rev, "reverse", "127.0.0.1:0"),
            "port 0 picks a free port"
        );

        let socks = ListenerRow {
            id: "l2".into(),
            kind: "socks5".into(),
            listen: "0.0.0.0:1080".into(),
            bound: "0.0.0.0:1080".into(),
            target: String::new(),
            upstream: String::new(),
            udp: true,
            public: true,
            source: "rpc".into(),
            hint: None,
        };
        let sd = draft_from_row(&socks);
        assert!(!sd.persist && sd.udp && sd.public);
        assert_eq!(
            validate_listener(&sd, std::slice::from_ref(&socks), Some("l2")).unwrap(),
            args_from_row(&socks)
        );
        assert!(!can_add_before_remove(&socks, "socks5", "127.0.0.1:1081"));
        assert!(validate_listener(&sd, std::slice::from_ref(&socks), None).is_err());

        let mut bad_pub = sd;
        bad_pub.public = false;
        assert!(validate_listener(&bad_pub, &[], None).is_err());

        let dns = ListenerRow {
            id: "l3".into(),
            kind: "dns".into(),
            listen: "127.0.0.1:5353".into(),
            bound: "127.0.0.1:5353".into(),
            target: String::new(),
            upstream: "1.1.1.1:53".into(),
            udp: false,
            public: false,
            source: "config".into(),
            hint: None,
        };
        assert_eq!(
            validate_listener(
                &draft_from_row(&dns),
                std::slice::from_ref(&dns),
                Some("l3")
            )
            .unwrap(),
            args_from_row(&dns)
        );
        let mut bad_dns = draft_from_row(&dns);
        bad_dns.upstream = "not-an-ip".into();
        assert!(validate_listener(&bad_dns, &[], None).is_err());

        let wg = ListenerRow {
            id: "l4".into(),
            kind: "wireguard".into(),
            listen: "0.0.0.0:51820".into(),
            bound: "0.0.0.0:51820".into(),
            target: "192.168.1.5".into(),
            public: true,
            source: "config".into(),
            ..ListenerRow::default()
        };
        let mut wg_draft = draft_from_row(&wg);
        assert_eq!(
            validate_listener(&wg_draft, std::slice::from_ref(&wg), Some("l4")).unwrap(),
            args_from_row(&wg)
        );
        wg_draft.target = String::new();
        let args = validate_listener(&wg_draft, &[], None).unwrap();
        assert!(args.get("target").is_none(), "kaged finds the address");
        for bad in ["wg://192.168.1.5", "a\nDNS = 1.1.1.1"] {
            wg_draft.target = bad.into();
            assert!(validate_listener(&wg_draft, &[], None).is_err(), "{bad:?}");
        }

        let mut bad_rev = draft_from_row(&rev);
        for bad in [
            "ftp://example.com",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:+80",
            "http://127.0.0.1:80:90",
            "http://bad host",
            "http://[::1]:99999",
            "http://[not-v6]:8080",
            "http://999.0.0.1:8080",
            "http://:8080",
            "http://",
        ] {
            bad_rev.target = bad.into();
            assert!(
                validate_listener(&bad_rev, &[], None).is_err(),
                "should reject {bad:?}"
            );
        }
        for good in [
            "http://127.0.0.1:9000",
            "https://example.com",
            "https://example.com:65535/api",
            "http://[::1]:8080",
            "http://[::1]",
            "http://user:pass@127.0.0.1:8080",
            "HTTPS://example.com:443",
        ] {
            bad_rev.target = good.into();
            assert!(
                validate_listener(&bad_rev, &[], None).is_ok(),
                "should accept {good:?}"
            );
        }
        assert!(!valid_http_target("http://127.0.0.1:9000", true));
        assert!(valid_http_target("https://127.0.0.1:9000", true));
    }

    #[test]
    fn inspect_ca_reports_unknown_trust_when_pem_missing() {
        let missing = std::env::temp_dir().join(format!(
            "kage-missing-ca-{}-{}.pem",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let info = inspect_ca(Err("no such file".into()), &missing, None);
        assert!(info.fingerprint.is_err());
        assert!(
            matches!(info.trust, TrustStatus::Unknown(_)),
            "expected Unknown trust for missing PEM, got {:?}",
            info.trust
        );
    }
}
