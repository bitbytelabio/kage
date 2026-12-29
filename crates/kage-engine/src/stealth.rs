//! Browser profile shared by stealth normalization (proxy request rewriting, scanner defaults,
//! replay fallback) and the embedded `chrome-159-windows` fingerprint profile.
//!
//! The constants here are the single source of truth for the non-feature builds too; the
//! `browser-fingerprint` profile test asserts they match `profiles/chrome-159-windows.json`.

/// Embedded profile id stealth mode presents.
pub const PROFILE_ID: &str = "chrome-159-windows";

/// User-Agent of the `chrome-159-windows` profile.
pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

/// `Accept` of a modern Chrome navigation.
pub const ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";

/// `Accept-Language` matching the profile.
pub const ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";

/// `Sec-CH-UA` client hints of Chrome 159 on Windows.
pub const SEC_CH_UA: &str =
    "\"Google Chrome\";v=\"159\", \"Chromium\";v=\"159\", \"Not?A_Brand\";v=\"24\"";

/// `Sec-CH-UA-Mobile` for the Windows desktop profile.
pub const SEC_CH_UA_MOBILE: &str = "?0";

/// `Sec-CH-UA-Platform` for the Windows profile.
pub const SEC_CH_UA_PLATFORM: &str = "\"Windows\"";

/// User-Agent prefixes of scanners, scripts and platform-built-in clients that stealth mode
/// replaces with [`USER_AGENT`].
const SCANNER_PREFIXES: &[&str] = &[
    "sato-",
    "sato_",
    "sato/",
    "noruma/",
    "python-requests/",
    "python-urllib",
    "aiohttp/",
    "httpx",
    "curl/",
    "wget/",
    "go-http-client/",
    "fuzz faster u fool",
    "ffuf",
    "gobuster",
    "feroxbuster",
    "dirsearch",
    "wfuzz",
    "nuclei",
];

/// Whether `ua` is missing, empty or identifies a scanner/script client, and so should be
/// replaced by the stealth browser User-Agent.
///
/// Explicit probes of the `User-Agent` header (injection markers, quotes, template syntax) and
/// operator assessment identities (`SATO-Assessment/...`) are left untouched.
pub fn is_scanner_user_agent(ua: &str) -> bool {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "sato" || lower.starts_with("sato-assessment") {
        return false;
    }
    if ["${", "() {", "'", "\""]
        .iter()
        .any(|m| trimmed.contains(m))
    {
        return false;
    }
    SCANNER_PREFIXES.iter().any(|p| lower.starts_with(p))
}

#[cfg(all(test, feature = "browser-fingerprint"))]
mod tests {
    use super::*;

    #[test]
    fn constants_match_the_embedded_profile() {
        let p = crate::fingerprint::profiles::by_id(PROFILE_ID).expect("profile");
        assert_eq!(p.profile.user_agent, USER_AGENT);
    }

    #[test]
    fn classifies_scanner_and_probe_user_agents() {
        for ua in [
            "",
            "sato-i1592-recon/1.0",
            "sato/1.0",
            "noruma/0.1",
            "python-requests/2.31",
            "python-urllib/3.12",
            "curl/8.5.0",
            "Wget/1.21",
            "Go-http-client/1.1",
            "Fuzz Faster U Fool v2.1.0",
            "ffuf/2.1",
            "gobuster/3.6",
            "feroxbuster/2.10",
            "dirsearch/0.4",
            "wfuzz/3.1",
            "nuclei",
        ] {
            assert!(is_scanner_user_agent(ua), "{ua:?}");
        }
        for ua in [
            USER_AGENT,
            "SATO-Assessment/1.0 (engagement=ENG-1)",
            "curl/8.5.0 ${7*7}",
            "custom') OR 1=1 --",
            "\"probe\"",
        ] {
            assert!(!is_scanner_user_agent(ua), "{ua:?}");
        }
    }
}
