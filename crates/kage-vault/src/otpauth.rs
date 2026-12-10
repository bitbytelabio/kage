//! `otpauth://totp|hotp/<issuer:account>?secret=…&issuer&algorithm&digits&period&counter`
//! (Google Authenticator key URI format), parsed leniently, and QR enrolment.

use std::fmt::Write as _;

use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};

use crate::otp::{Algorithm, base32_decode, base32_encode};

/// TOTP, HOTP or Steam Guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpKind {
    #[default]
    Totp,
    Hotp,
    Steam,
}

impl OtpKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "totp" | "" => Some(Self::Totp),
            "hotp" => Some(Self::Hotp),
            "steam" => Some(Self::Steam),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Hotp => "hotp",
            Self::Steam => "steam",
        }
    }
}

/// Everything an OTP generator needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpSpec {
    pub kind: OtpKind,
    /// Raw key bytes.
    #[serde(with = "hex_bytes")]
    pub secret: Vec<u8>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub t0: i64,
    pub counter: u64,
    pub issuer: String,
    pub account: String,
}

impl Default for OtpSpec {
    fn default() -> Self {
        Self {
            kind: OtpKind::Totp,
            secret: Vec::new(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            t0: 0,
            counter: 0,
            issuer: String::new(),
            account: String::new(),
        }
    }
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

/// Why a URI or QR code was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("otpauth: {0}")]
pub struct OtpAuthError(pub String);

/// Parses an `otpauth://` URI (also `otpauth-migration`-free plain URIs only).
pub fn parse(uri: &str) -> Result<OtpSpec, OtpAuthError> {
    let err = |m: &str| OtpAuthError(m.to_owned());
    let rest = uri
        .trim()
        .strip_prefix("otpauth://")
        .ok_or_else(|| err("not an otpauth:// URI"))?;
    let (kind, rest) = rest.split_once('/').ok_or_else(|| err("missing type"))?;
    let kind = OtpKind::parse(kind).ok_or_else(|| err("type must be totp, hotp or steam"))?;
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
    let label = percent_decode_str(label).decode_utf8_lossy().into_owned();
    let (mut issuer, account) = match label.split_once(':') {
        Some((i, a)) => (i.trim().to_owned(), a.trim().to_owned()),
        None => (String::new(), label.trim().to_owned()),
    };
    let mut spec = OtpSpec {
        kind,
        account,
        ..OtpSpec::default()
    };
    let mut secret = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode_str(&v.replace('+', " "))
            .decode_utf8_lossy()
            .into_owned();
        match k.to_ascii_lowercase().as_str() {
            "secret" => {
                secret = Some(base32_decode(&v).ok_or_else(|| err("secret is not base32"))?)
            }
            "issuer" => issuer = v,
            "algorithm" => {
                spec.algorithm = Algorithm::parse(&v).ok_or_else(|| err("bad algorithm"))?
            }
            "digits" => spec.digits = v.parse().map_err(|_| err("bad digits"))?,
            "period" => {
                spec.period = v
                    .parse()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| err("bad period"))?
            }
            "counter" => spec.counter = v.parse().map_err(|_| err("bad counter"))?,
            "encoder" if v.eq_ignore_ascii_case("steam") => spec.kind = OtpKind::Steam,
            _ => {}
        }
    }
    spec.secret = secret.ok_or_else(|| err("missing secret"))?;
    spec.issuer = issuer;
    if spec.kind == OtpKind::Steam {
        spec.digits = 5;
    }
    Ok(spec)
}

/// Formats `spec` as an `otpauth://` URI.
pub fn format(spec: &OtpSpec) -> String {
    let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let label = if spec.issuer.is_empty() {
        enc(&spec.account)
    } else {
        format!("{}:{}", enc(&spec.issuer), enc(&spec.account))
    };
    let kind = if spec.kind == OtpKind::Hotp {
        "hotp"
    } else {
        "totp"
    };
    let mut s = format!(
        "otpauth://{kind}/{label}?secret={}&algorithm={}&digits={}",
        base32_encode(&spec.secret),
        spec.algorithm.as_str(),
        spec.digits
    );
    if !spec.issuer.is_empty() {
        let _ = write!(s, "&issuer={}", enc(&spec.issuer));
    }
    match spec.kind {
        OtpKind::Hotp => {
            let _ = write!(s, "&counter={}", spec.counter);
        }
        OtpKind::Totp => {
            let _ = write!(s, "&period={}", spec.period);
        }
        OtpKind::Steam => s.push_str("&encoder=steam"),
    }
    s
}

/// Every QR code payload in an image (PNG or JPEG bytes).
pub fn qr_decode(image_bytes: &[u8]) -> Result<Vec<String>, OtpAuthError> {
    let img = image::load_from_memory(image_bytes)
        .map_err(|e| OtpAuthError(format!("decode image: {e}")))?
        .to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(img);
    let mut out = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_, content)) = grid.decode() {
            out.push(content);
        }
    }
    if out.is_empty() {
        return Err(OtpAuthError("no QR code found".to_owned()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_roundtrips() {
        let s = parse("otpauth://totp/ACME%20Co:john@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60").unwrap();
        assert_eq!(
            (s.issuer.as_str(), s.account.as_str()),
            ("ACME Co", "john@example.com")
        );
        assert_eq!(
            (s.algorithm, s.digits, s.period),
            (Algorithm::Sha256, 8, 60)
        );
        assert_eq!(parse(&format(&s)).unwrap(), s);
        let h = parse("otpauth://hotp/x?secret=jbsw y3dp&counter=7").unwrap();
        assert_eq!((h.kind, h.counter), (OtpKind::Hotp, 7));
        assert!(parse("otpauth://totp/x?issuer=a").is_err());
    }

    #[test]
    fn decodes_qr_images() {
        let uri = "otpauth://totp/Kage:alice?secret=JBSWY3DPEHPK3PXP&issuer=Kage";
        let code = qrcode::QrCode::new(uri.as_bytes()).unwrap();
        let img = code
            .render::<image::Luma<u8>>()
            .quiet_zone(true)
            .min_dimensions(200, 200)
            .build();
        let mut png = Vec::new();
        image::DynamicImage::ImageLuma8(img)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        assert_eq!(qr_decode(&png).unwrap(), [uri]);
    }
}
