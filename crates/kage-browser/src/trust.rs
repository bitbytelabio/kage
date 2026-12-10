//! CA trust scoped to one browser: Chromium's `--ignore-certificate-errors-spki-list` with the
//! SHA-256 of the CA's SubjectPublicKeyInfo (a port of noruma-browser's `tls.rs`, PEM only).
//! Kage's proxy presents the CA in its chain, so a pinned CA covers every leaf it issues.

use base64::Engine as _;
use sha2::{Digest as _, Sha256};

use crate::{Error, Result};

/// Base64 SHA-256 SPKI pins of every certificate in a PEM bundle.
pub fn spki_pins(pem: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        let item = item.map_err(|e| Error::Engine(format!("CA PEM: {e}")))?;
        if item.label != "CERTIFICATE" {
            continue;
        }
        let cert = item
            .parse_x509()
            .map_err(|e| Error::Engine(format!("CA certificate: {e}")))?;
        let spki = cert.tbs_certificate.subject_pki.raw;
        out.push(base64::engine::general_purpose::STANDARD.encode(Sha256::digest(spki)));
    }
    if out.is_empty() {
        return Err(Error::Engine("no CERTIFICATE in the CA PEM".into()));
    }
    Ok(out)
}

/// The Chromium switch trusting the CA(s) of `pem`.
pub fn spki_flag(pem: &str) -> Result<String> {
    Ok(format!(
        "--ignore-certificate-errors-spki-list={}",
        spki_pins(pem)?.join(",")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_the_spki_of_each_certificate() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["kage-test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let want = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(
            rcgen::PublicKeyData::subject_public_key_info(&key),
        ));
        let pem = cert.pem();
        assert_eq!(spki_pins(&pem).unwrap(), std::slice::from_ref(&want));
        assert_eq!(
            spki_flag(&format!("{pem}{pem}")).unwrap(),
            format!("--ignore-certificate-errors-spki-list={want},{want}")
        );
        assert!(spki_flag("").is_err());
    }
}
