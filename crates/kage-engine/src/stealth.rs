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

/// `Sec-CH-UA` client hints of Chrome 159 on Windows. The order and the made-up brand follow from
/// the major version.
pub const SEC_CH_UA: &str =
    "\"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"";

/// `Sec-CH-UA-Mobile` for the Windows desktop profile.
pub const SEC_CH_UA_MOBILE: &str = "?0";

/// `Sec-CH-UA-Platform` for the Windows profile.
pub const SEC_CH_UA_PLATFORM: &str = "\"Windows\"";

/// User-Agent prefixes of scanners, scripts and platform-built-in clients that stealth mode
/// replaces with [`USER_AGENT`].
const SCANNER_PREFIXES: &[&str] = &[
    "sato/",
    "noruma/",
    "python-requests/",
    "python-urllib",
    "python-httpx/",
    "python/",
    "aiohttp/",
    "httpx",
    "curl/",
    "wget/",
    "go-http-client/",
    "sqlmap/",
    "fuzz faster u fool",
    "ffuf",
    "gobuster",
    "feroxbuster",
    "dirsearch",
    "wfuzz",
    "nuclei",
];

/// Substrings indicating a deliberate probe of the `User-Agent` header.
const PROBE_MARKERS: &[&str] = &[
    "${", "{{", "() {", "'", "\"", "<", ";", "|", "`", "../", "%",
];

/// Matches the built-in worker shape `sato-i<digits>-<label>/<version>` (already lowercased).
fn is_sato_worker_ua(lower: &str) -> bool {
    let Some(rest) = lower.strip_prefix("sato-i") else {
        return false;
    };
    let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return false;
    }
    let Some(rest) = rest[digit_len..].strip_prefix('-') else {
        return false;
    };
    let Some((label, version)) = rest.split_once('/') else {
        return false;
    };
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && version.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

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
    if lower.starts_with("sato-assessment") {
        return false;
    }
    if PROBE_MARKERS.iter().any(|m| trimmed.contains(m)) {
        return false;
    }
    lower == "sato"
        || is_sato_worker_ua(&lower)
        || SCANNER_PREFIXES.iter().any(|p| lower.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "browser-fingerprint")]
    #[test]
    fn constants_match_the_embedded_profile() {
        let p = crate::fingerprint::profiles::by_id(PROFILE_ID).expect("profile");
        assert_eq!(p.profile.user_agent, USER_AGENT);
    }

    #[test]
    fn client_hints_are_those_chromium_builds_for_the_version() {
        // The tables of `GenerateBrandVersionList` in Chromium's
        // `components/embedder_support/user_agent_utils.cc`.
        const CHARS: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
        const VERSIONS: [&str; 3] = ["8", "99", "24"];
        const ORDERS: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let (_, version) = USER_AGENT.split_once("Chrome/").expect("Chrome");
        let (major, _) = version.split_once('.').expect("version");
        let seed: usize = major.parse().expect("major version");
        let brands = [
            format!(
                "\"Not{}A{}Brand\";v=\"{}\"",
                CHARS[seed % CHARS.len()],
                CHARS[(seed + 1) % CHARS.len()],
                VERSIONS[seed % VERSIONS.len()]
            ),
            format!("\"Chromium\";v=\"{major}\""),
            format!("\"Google Chrome\";v=\"{major}\""),
        ];
        let mut list = [""; 3];
        for (brand, at) in brands.iter().zip(ORDERS[seed % ORDERS.len()]) {
            list[at] = brand;
        }
        assert_eq!(SEC_CH_UA, list.join(", "));
    }

    #[test]
    fn classifies_scanner_and_probe_user_agents() {
        for ua in [
            "",
            "   ",
            "sato",
            "sato-i1-test/1.0",
            "SATO-i42-probe_v2/2.3",
            "sato/1.0",
            "noruma/0.1",
            "python-requests/2.31",
            "python-urllib/3.12",
            "python-httpx/0.27",
            "httpx/1.6",
            "Python/3.12 aiohttp/3.10.5",
            "aiohttp/3.10",
            "sqlmap/1.8",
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
            "sato-company/1.0",
            "sato-custom-handle",
            "sato-intel/1.0",
            "sato-i12-company",
            "sato-i12-/1.0",
            "sato-i12-test/foo",
            "sato_custom/1.0",
            "curl/8.5.0 ${7*7}",
            "curl/8.5.0 {{7*7}}",
            "curl/8.5.0 () { :; };",
            "custom') OR 1=1 --",
            "\"probe\"",
            "curl/8.5.0 <script>",
            "curl/8.5.0;id",
            "curl/8.5.0|id",
            "curl/8.5.0 `id`",
            "curl/8.5.0 ../etc/passwd",
            "curl/8.5.0 %00",
        ] {
            assert!(!is_scanner_user_agent(ua), "{ua:?}");
        }
    }
}
