//! Browser fingerprint profiles captured with `kage fp serve` and embedded at build time
//! (`profiles/<browser>-<major>-<os>.json`): a TCP hello (+ HTTP/2 start) and a QUIC hello
//! (+ transport parameters and HTTP/3 start) per browser.
//!
//! They let a client seen on only one transport be mirrored on the other, and let the
//! Repeater send as a named browser.

use std::sync::LazyLock;

use kage_quic::h3::ClientSpec;
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::h2tap::H2Spec;
use super::hello::HelloSpec;
use super::quicspec::QuicSpec;

/// The embedded profile files, one line per committed profile.
// Desktop profiles first: identity matches take the first hit, mobile ones are listed last.
const PROFILE_FILES: &[&str] = &[
    include_str!("../../profiles/chrome-158-macos.json"),
    include_str!("../../profiles/chrome-158-windows.json"),
    include_str!("../../profiles/edge-158-windows.json"),
    include_str!("../../profiles/firefox-161-macos.json"),
    include_str!("../../profiles/firefox-162-windows.json"),
    include_str!("../../profiles/safari-27-macos.json"),
    include_str!("../../profiles/chrome-159-android.json"),
    include_str!("../../profiles/safari-26-ios.json"),
];

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct TcpPart {
    /// TLS records of the ClientHello, hex.
    #[serde(with = "hex")]
    pub hello: Vec<u8>,
    pub h2: Option<H2Spec>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct QuicPart {
    /// The ClientHello handshake message, hex.
    #[serde(with = "hex")]
    pub hello: Vec<u8>,
    pub spec: QuicSpec,
    pub h3: Option<ClientSpec>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct Profile {
    pub id: String,
    pub browser: String,
    pub version: String,
    pub os: String,
    pub user_agent: String,
    pub tcp: TcpPart,
    pub quic: Option<QuicPart>,
}

/// A profile with its hellos parsed once.
pub(crate) struct Loaded {
    pub profile: Profile,
    pub tcp_hello: HelloSpec,
    pub quic_hello: Option<HelloSpec>,
}

fn parse(raw: &str) -> Result<Loaded, String> {
    let profile: Profile = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let tcp_hello = HelloSpec::parse_records(&profile.tcp.hello)
        .ok_or_else(|| format!("{}: tcp hello does not parse", profile.id))?;
    let quic_hello = match &profile.quic {
        Some(q) => Some(
            HelloSpec::parse(&q.hello)
                .ok_or_else(|| format!("{}: quic hello does not parse", profile.id))?,
        ),
        None => None,
    };
    Ok(Loaded {
        profile,
        tcp_hello,
        quic_hello,
    })
}

static PROFILES: LazyLock<Vec<Loaded>> = LazyLock::new(|| {
    PROFILE_FILES
        .iter()
        .filter_map(|raw| match parse(raw) {
            Ok(p) => Some(p),
            Err(err) => {
                warn!("skipping embedded browser profile: {err}");
                None
            }
        })
        .collect()
});

pub(crate) fn all() -> &'static [Loaded] {
    &PROFILES
}

pub(crate) fn by_id(id: &str) -> Option<&'static Loaded> {
    all().iter().find(|p| p.profile.id == id)
}

fn major(p: &Loaded) -> u32 {
    p.profile.version.parse().unwrap_or(0)
}

/// Fallback when no identity matches: the newest Chrome (Windows first) for GREASE clients,
/// else the newest Firefox. When `require_quic` is set, only profiles with a QUIC hello qualify.
fn fallback(grease: bool, require_quic: bool) -> Option<&'static Loaded> {
    let family = |browser: &str| {
        all()
            .iter()
            .filter(move |p| {
                p.profile.browser == browser
                    && (!require_quic || p.quic_hello.is_some())
                    && !matches!(p.profile.os.as_str(), "android" | "ios")
            })
            .max_by_key(|p| (major(p), u8::from(p.profile.os == "windows")))
    };
    if grease {
        family("chrome")
    } else {
        family("firefox")
    }
}

/// The QUIC side of the profile matching a client's TCP hello.
pub(crate) fn quic_for_tcp(tcp: &HelloSpec) -> Option<(HelloSpec, QuicSpec)> {
    let p = quic_profile_for_tcp(tcp)?;
    Some((p.quic_hello.clone()?, p.profile.quic.as_ref()?.spec.clone()))
}

/// The profile whose QUIC side a TCP-only client presents over HTTP/3.
pub(crate) fn quic_profile_for_tcp(tcp: &HelloSpec) -> Option<&'static Loaded> {
    let identity = tcp.identity();
    all()
        .iter()
        .find(|p| p.quic_hello.is_some() && p.tcp_hello.identity() == identity)
        .or_else(|| fallback(tcp.uses_grease(), true))
}

/// The TCP side (hello and HTTP/2 start) of the profile matching a client's QUIC hello.
pub(crate) fn tcp_for_quic(quic: &HelloSpec) -> Option<(HelloSpec, Option<H2Spec>)> {
    let identity = quic.identity();
    let p = all()
        .iter()
        .find(|p| {
            p.quic_hello
                .as_ref()
                .is_some_and(|q| q.identity() == identity)
        })
        .or_else(|| fallback(quic.uses_grease(), false))?;
    Some((p.tcp_hello.clone(), p.profile.tcp.h2.clone()))
}

/// The HTTP/3 start of the profile matching a client's QUIC hello; Firefox's published shape
/// for Firefox without a capture, else a plain client.
pub(crate) fn h3_for_quic(quic: &HelloSpec) -> ClientSpec {
    let identity = quic.identity();
    let p = all()
        .iter()
        .find(|p| {
            p.quic_hello
                .as_ref()
                .is_some_and(|q| q.identity() == identity)
        })
        .or_else(|| fallback(quic.uses_grease(), false));
    h3_of(p)
}

fn h3_of(p: Option<&Loaded>) -> ClientSpec {
    match p {
        Some(p) => match p.profile.quic.as_ref().and_then(|q| q.h3.clone()) {
            Some(spec) => spec,
            None if p.profile.browser == "firefox" => ClientSpec::firefox_like(),
            None => ClientSpec::raw(),
        },
        None => ClientSpec::raw(),
    }
}

/// The HTTP/3 start of profile `p`.
pub(crate) fn h3_spec_of(p: &Loaded) -> ClientSpec {
    h3_of(Some(p))
}

/// One embedded browser profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrowserProfileInfo {
    pub id: String,
    pub browser: String,
    pub version: String,
    pub os: String,
    pub user_agent: String,
    pub has_quic: bool,
}

/// Every embedded browser profile.
pub fn browser_profiles() -> Vec<BrowserProfileInfo> {
    all()
        .iter()
        .map(|p| BrowserProfileInfo {
            id: p.profile.id.clone(),
            browser: p.profile.browser.clone(),
            version: p.profile.version.clone(),
            os: p.profile.os.clone(),
            user_agent: p.profile.user_agent.clone(),
            has_quic: p.profile.quic.is_some(),
        })
        .collect()
}

/// Profile `id` as a client fingerprint (TCP hello, HTTP/2 start and QUIC), for sending as
/// that browser.
pub fn profile_fingerprint(id: &str) -> Option<crate::ClientFingerprint> {
    let p = by_id(id)?;
    let h2_spec = p
        .profile
        .tcp
        .h2
        .as_ref()
        .and_then(|h| serde_json::to_string(h).ok());
    let akamai = p
        .profile
        .tcp
        .h2
        .as_ref()
        .map(H2Spec::akamai)
        .unwrap_or_default();
    let quic = match (&p.profile.quic, &p.quic_hello) {
        (Some(q), Some(hello)) => Some(crate::QuicFingerprint {
            raw_hello: q.hello.clone(),
            ja4: hello.ja4_quic(),
            spec: serde_json::json!({ "spec": q.spec, "h3": h3_spec_of(p) }).to_string(),
        }),
        _ => None,
    };
    Some(crate::ClientFingerprint {
        id: format!("profile:{id}"),
        raw_hello: p.profile.tcp.hello.clone(),
        ja4: p.tcp_hello.ja4(),
        h2_spec,
        akamai,
        quic,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_parse() {
        for raw in PROFILE_FILES {
            let p = parse(raw).unwrap_or_else(|e| panic!("embedded profile: {e}"));
            if let (Some(q), Some(hello)) = (&p.profile.quic, &p.quic_hello) {
                assert!(hello.ja4_quic().starts_with('q'));
                assert!(
                    q.spec
                        .transport_params
                        .iter()
                        .any(|e| e.id == kage_quic::quic::tp::INITIAL_SCID),
                    "{}: no initial_source_connection_id in the template",
                    p.profile.id
                );
            }
        }
        assert_eq!(all().len(), PROFILE_FILES.len());
    }

    #[test]
    fn fallback_is_desktop() {
        for (grease, require_quic) in [(true, false), (true, true), (false, false)] {
            if let Some(p) = fallback(grease, require_quic) {
                assert!(
                    ["macos", "windows", "linux"].contains(&p.profile.os.as_str()),
                    "fallback({grease}, {require_quic}) = {}",
                    p.profile.id
                );
            }
        }
    }

    #[test]
    fn every_profile_file_is_embedded() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/profiles");
        let mut files: Vec<String> = std::fs::read_dir(dir)
            .expect("profiles dir")
            .filter_map(|e| {
                let path = e.expect("dir entry").path();
                (path.extension()? == "json")
                    .then(|| path.file_stem()?.to_str().map(str::to_owned))
                    .flatten()
            })
            .collect();
        files.sort();
        let mut ids: Vec<String> = all().iter().map(|p| p.profile.id.clone()).collect();
        ids.sort();
        assert_eq!(files, ids, "profiles/*.json vs PROFILE_FILES");
    }
}
