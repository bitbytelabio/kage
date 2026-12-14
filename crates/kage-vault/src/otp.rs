//! HOTP (RFC 4226), TOTP (RFC 6238) and Steam Guard codes, with every parameter open: any
//! key length, SHA-1/256/512, 1–10 digits, any period and T0, any counter (rollback included).

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

/// The HMAC hash of an OTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "otpauth", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "otpauth", serde(rename_all = "UPPERCASE"))]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    /// Parses `SHA1`, `SHA256`, `SHA512` (case-insensitive, `-` allowed).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().replace('-', "").as_str() {
            "" | "SHA1" => Some(Self::Sha1),
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

fn mac<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

fn hmac(alg: Algorithm, key: &[u8], msg: &[u8]) -> Vec<u8> {
    match alg {
        Algorithm::Sha1 => mac::<Hmac<Sha1>>(key, msg),
        Algorithm::Sha256 => mac::<Hmac<Sha256>>(key, msg),
        Algorithm::Sha512 => mac::<Hmac<Sha512>>(key, msg),
    }
}

/// RFC 4226 §5.3 dynamic truncation of the HMAC over the 8-byte counter.
fn truncate(alg: Algorithm, key: &[u8], counter: u64) -> u32 {
    let h = hmac(alg, key, &counter.to_be_bytes());
    let o = usize::from(h[h.len() - 1] & 0x0f);
    u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]])
}

/// The HOTP code for `counter` (`digits` 1..=10; 31-bit truncation as RFC 4226).
pub fn hotp(alg: Algorithm, key: &[u8], counter: u64, digits: u32) -> String {
    let digits = digits.clamp(1, 10);
    let bin = u64::from(truncate(alg, key, counter));
    let m = 10u64.pow(digits);
    format!("{:0width$}", bin % m, width = digits as usize)
}

/// The TOTP time step of unix time `t`: `floor((t − t0) / period)`.
pub fn totp_counter(t: i64, period: u64, t0: i64) -> u64 {
    let period = i64::try_from(period.max(1)).unwrap_or(i64::MAX);
    // `period` >= 1, so `div_euclid` cannot overflow; times out of range saturate.
    u64::try_from(t.saturating_sub(t0).div_euclid(period)).unwrap_or(0)
}

/// The TOTP code at unix time `t`.
pub fn totp(alg: Algorithm, key: &[u8], t: i64, period: u64, t0: i64, digits: u32) -> String {
    hotp(alg, key, totp_counter(t, period, t0), digits)
}

const STEAM_CHARS: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

/// Steam Guard's 5-character code at unix time `t` (SHA-1, 30 s).
pub fn steam(key: &[u8], t: i64) -> String {
    let mut v = truncate(Algorithm::Sha1, key, totp_counter(t, 30, 0));
    let mut out = String::with_capacity(5);
    for _ in 0..5 {
        out.push(char::from(STEAM_CHARS[(v % 26) as usize]));
        v /= 26;
    }
    out
}

/// Decodes base32 leniently: case-insensitive, spaces, dashes, whitespace and `=` padding
/// ignored; returns `None` if any remaining character is outside `[A-Z2-7]` or no full byte
/// is produced.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for ch in s.chars() {
        if matches!(ch, ' ' | '-' | '=' | '\t' | '\n' | '\r') {
            continue;
        }
        let val: u32 = match ch {
            'A'..='Z' => (ch as u32) - ('A' as u32),
            'a'..='z' => (ch as u32) - ('a' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => return None,
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Unpadded uppercase base32.
pub fn base32_encode(b: &[u8]) -> String {
    BASE32_NOPAD.encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_counter_saturates_instead_of_overflowing() {
        assert_eq!(totp_counter(i64::MAX, 30, -1), (i64::MAX / 30) as u64);
        assert_eq!(totp_counter(i64::MIN, 30, 1), 0);
        assert_eq!(steam(b"k", i64::MIN).len(), 5);
    }

    const RFC_SEED20: &[u8] = b"12345678901234567890";
    const RFC_SEED32: &[u8] = b"12345678901234567890123456789012";
    const RFC_SEED64: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn rfc4226_appendix_d() {
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (c, w) in want.iter().enumerate() {
            assert_eq!(
                hotp(Algorithm::Sha1, RFC_SEED20, c as u64, 6),
                *w,
                "counter {c}"
            );
        }
    }

    #[test]
    fn rfc6238_appendix_b() {
        let cases: &[(i64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, s1, s256, s512) in cases {
            assert_eq!(
                totp(Algorithm::Sha1, RFC_SEED20, *t, 30, 0, 8),
                *s1,
                "t={t}"
            );
            assert_eq!(
                totp(Algorithm::Sha256, RFC_SEED32, *t, 30, 0, 8),
                *s256,
                "t={t}"
            );
            assert_eq!(
                totp(Algorithm::Sha512, RFC_SEED64, *t, 30, 0, 8),
                *s512,
                "t={t}"
            );
        }
    }

    #[test]
    fn lenient_base32() {
        let key = base32_decode("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(key, RFC_SEED20);
        assert_eq!(base32_decode(&base32_encode(b"xyz")).unwrap(), b"xyz");
        assert!(base32_decode("!!").is_none());
    }

    #[test]
    fn base32_rejects_garbage_and_accepts_non_canonical_trailing_bits_and_crlf() {
        // Invalid single-char and trailing garbage must be rejected, never silently truncated.
        assert!(base32_decode("!").is_none());
        assert!(base32_decode("AA!").is_none());
        assert!(base32_decode("AAAAAA!").is_none());
        assert!(base32_decode("JBSW0Y3DP").is_none());
        assert!(base32_decode("JBSW1Y3DP").is_none());
        assert!(base32_decode("JBSW8Y3DP").is_none());
        assert!(base32_decode("JBSW\u{00e9}Y3DP").is_none());
        // Too short to produce any full byte (or empty after stripping whitespace/padding).
        assert!(base32_decode("").is_none());
        assert!(base32_decode("A").is_none());
        assert!(base32_decode("==== \t\r\n-").is_none());
        // Non-canonical leftover trailing bits are leniently dropped.
        assert_eq!(base32_decode("AB"), Some(vec![0x00]));
        assert_eq!(base32_decode("AF"), Some(vec![0x01]));
        // CRLF and mixed padding/dashes/lowercase are accepted.
        assert_eq!(base32_decode("JBSW\r\nY3DP"), Some(b"Hello".to_vec()));
        assert_eq!(base32_decode("jbsw-y3dp\r\n===="), Some(b"Hello".to_vec()));
    }

    #[test]
    fn t0_and_steam() {
        assert_eq!(totp_counter(100, 30, 40), 2);
        let s = steam(b"secretkey", 1_700_000_000);
        assert_eq!(s.len(), 5);
        assert!(s.bytes().all(|b| STEAM_CHARS.contains(&b)));
    }
}
