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

/// Largest image [`qr_decode`] decodes, in pixels: a full-page HiDPI screenshot fits, a
/// decompression bomb does not.
#[cfg(feature = "qr")]
pub const MAX_PIXELS: u64 = 8_000_000;

/// Every QR code payload in an image (PNG or JPEG bytes).
///
/// The dimensions are read first: an image over [`MAX_PIXELS`] is refused before any pixel
/// is decoded. Transparent pixels count as white, the page behind a QR code on screen.
#[cfg(feature = "qr")]
pub fn qr_decode(image_bytes: &[u8]) -> Result<Vec<String>, OtpAuthError> {
    let decode_err = |e: image::ImageError| OtpAuthError(format!("decode image: {e}"));
    let reader = || {
        image::ImageReader::new(std::io::Cursor::new(image_bytes))
            .with_guessed_format()
            .map_err(|e| OtpAuthError(format!("decode image: {e}")))
    };
    let (w, h) = reader()?.into_dimensions().map_err(decode_err)?;
    if u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(OtpAuthError(format!(
            "image too large ({w}x{h}); crop it to the QR code"
        )));
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(w);
    limits.max_image_height = Some(h);
    // 16-bit RGBA, the widest pixel a PNG decodes to.
    limits.max_alloc = Some(MAX_PIXELS * 8);
    let mut decoder = reader()?;
    decoder.limits(limits);
    let img = decoder.decode().map_err(decode_err)?.into_rgba8();
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(
        img.width() as usize,
        img.height() as usize,
        |x, y| {
            let [r, g, b, a] = img.get_pixel(x as u32, y as u32).0.map(u32::from);
            let l = (r * 299 + g * 587 + b * 114) / 1000;
            ((l * a + 255 * (255 - a)) / 255) as u8
        },
    );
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

/// The text of the first QR code in an image (PNG or JPEG bytes); see [`qr_decode`].
#[cfg(feature = "qr")]
pub fn qr_decode_first(bytes: &[u8]) -> Result<String, String> {
    qr_decode(bytes)
        .map_err(|e| e.0)?
        .into_iter()
        .next()
        .ok_or_else(|| "no QR code found".to_owned())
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

    #[cfg(feature = "qr")]
    const QR_URI: &str = "otpauth://totp/Kage:alice?secret=JBSWY3DPEHPK3PXP&issuer=Kage";

    #[cfg(feature = "qr")]
    fn qr_luma() -> image::GrayImage {
        qrcode::QrCode::new(QR_URI.as_bytes())
            .unwrap()
            .render::<image::Luma<u8>>()
            .quiet_zone(true)
            .min_dimensions(200, 200)
            .build()
    }

    #[cfg(feature = "qr")]
    fn encode(img: image::DynamicImage, format: image::ImageFormat) -> Vec<u8> {
        let mut out = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut out), format)
            .unwrap();
        out
    }

    #[cfg(feature = "qr")]
    #[test]
    fn decodes_qr_images() {
        let png = encode(
            image::DynamicImage::ImageLuma8(qr_luma()),
            image::ImageFormat::Png,
        );
        assert_eq!(qr_decode(&png).unwrap(), [QR_URI]);
        assert_eq!(qr_decode_first(&png).as_deref(), Ok(QR_URI));
        let jpeg = encode(
            image::DynamicImage::ImageLuma8(qr_luma()),
            image::ImageFormat::Jpeg,
        );
        assert_eq!(qr_decode_first(&jpeg).as_deref(), Ok(QR_URI));
        assert!(qr_decode_first(b"not an image").is_err());
    }

    #[cfg(feature = "qr")]
    #[test]
    fn a_transparent_background_reads_as_white() {
        // Dark modules opaque black, light modules transparent black: read as luma alone,
        // the whole image would be black.
        let luma = qr_luma();
        let rgba = image::RgbaImage::from_fn(luma.width(), luma.height(), |x, y| {
            let dark = luma.get_pixel(x, y).0[0] < 128;
            image::Rgba([0, 0, 0, if dark { 255 } else { 0 }])
        });
        let png = encode(
            image::DynamicImage::ImageRgba8(rgba),
            image::ImageFormat::Png,
        );
        assert_eq!(qr_decode_first(&png).as_deref(), Ok(QR_URI));
    }

    #[cfg(feature = "qr")]
    #[test]
    fn an_oversized_header_is_refused_before_decoding() {
        fn crc32(bytes: &[u8]) -> u32 {
            let mut c = !0u32;
            for &b in bytes {
                c ^= u32::from(b);
                for _ in 0..8 {
                    c = if c & 1 == 1 {
                        0xedb8_8320 ^ (c >> 1)
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        }
        fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
            out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            let start = out.len();
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            let crc = crc32(&out[start..]);
            out.extend_from_slice(&crc.to_be_bytes());
        }
        // A 4000x2001 8-bit greyscale header (just over MAX_PIXELS) and no real pixel data.
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&4000u32.to_be_bytes());
        ihdr.extend_from_slice(&2001u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
        chunk(&mut png, b"IHDR", &ihdr);
        chunk(&mut png, b"IDAT", &[0x78, 0x9c]);
        chunk(&mut png, b"IEND", &[]);
        let err = qr_decode(&png).unwrap_err();
        assert_eq!(
            err.0, "image too large (4000x2001); crop it to the QR code",
            "{err}"
        );
    }
}
