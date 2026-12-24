//! Random identifiers in the alphabets interactsh-server checks: the correlation id is an
//! xid-style base32hex label (`[0-9a-v]`) and the nonce is z-base-32. Since v1.4 the server
//! drops interactions whose label falls outside these alphabets.

use serde::{Deserialize, Serialize};

use crate::Error;

/// Length of the correlation id the server expects by default.
pub const CORRELATION_ID_LEN: usize = 20;
/// Length of the per-probe nonce appended to the correlation id.
pub const NONCE_LEN: usize = 13;
/// Length of a short probe nonce.
pub(crate) const SHORT_NONCE_LEN: usize = 4;

/// xid's base32hex alphabet (interactsh `xidAlphabetTable`).
pub(crate) const XID_ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
/// z-base-32 (interactsh `zbase32AlphabetTable`).
pub(crate) const ZBASE32_ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
/// Characters accepted by both alphabets, used to measure the id lengths.
const SHARED_ALPHABET: &[u8; 28] = b"13456789abcdefghijkmnopqrstu";

/// How long the two parts of a payload id are (`-cidl`, `-cidn` of the server). A server only sees ids of its own lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IdLengths {
    pub correlation: usize,
    pub nonce: usize,
}

impl IdLengths {
    /// Each at least 3, together at most 63 (one DNS label).
    pub fn new(correlation: usize, nonce: usize) -> Result<Self, Error> {
        if correlation < 3 || nonce < 3 {
            return Err(Error::Lengths(format!(
                "correlation id and nonce lengths must each be at least 3, got {correlation}/{nonce}"
            )));
        }
        if correlation + nonce > 63 {
            return Err(Error::Lengths(format!(
                "correlation id and nonce lengths together must be at most 63, got {correlation}/{nonce}"
            )));
        }
        Ok(Self { correlation, nonce })
    }

    pub fn total(self) -> usize {
        self.correlation + self.nonce
    }
}

impl Default for IdLengths {
    fn default() -> Self {
        Self {
            correlation: CORRELATION_ID_LEN,
            nonce: NONCE_LEN,
        }
    }
}

pub(crate) fn correlation_id(len: usize) -> Result<String, Error> {
    random_label(XID_ALPHABET, len)
}

pub(crate) fn nonce(len: usize) -> Result<String, Error> {
    random_label(ZBASE32_ALPHABET, len)
}

pub(crate) fn short_nonce() -> Result<String, Error> {
    random_label(ZBASE32_ALPHABET, SHORT_NONCE_LEN)
}

pub(crate) fn shared_label(len: usize) -> Result<String, Error> {
    random_label(SHARED_ALPHABET, len)
}

fn random_label(alphabet: &[u8], len: usize) -> Result<String, Error> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).map_err(|e| Error::Crypto(format!("random id: {e}")))?;
    Ok(buf
        .iter()
        .map(|b| char::from(alphabet[usize::from(*b) % alphabet.len()]))
        .collect())
}

/// Lower-case xid alphabet check (what a stored correlation id must be).
pub(crate) fn is_xid(s: &str) -> bool {
    s.bytes().all(is_xid_byte)
}

pub(crate) fn is_xid_byte(b: u8) -> bool {
    XID_ALPHABET.contains(&b)
}

/// Server alphabet checks accept either case (`isCorrelationID` in `util.go`).
pub(crate) fn is_xid_ci(s: &str) -> bool {
    s.bytes()
        .all(|b| XID_ALPHABET.contains(&b.to_ascii_lowercase()))
}

pub(crate) fn is_nonce_ci(s: &str) -> bool {
    s.bytes()
        .all(|b| ZBASE32_ALPHABET.contains(&b.to_ascii_lowercase()))
}

/// Whether `s` is an id of `lengths` (server alphabets, either case).
pub(crate) fn is_id_ci(s: &str, lengths: IdLengths) -> bool {
    s.len() == lengths.total()
        && s.split_at_checked(lengths.correlation)
            .is_some_and(|(cid, nonce)| is_xid_ci(cid) && is_nonce_ci(nonce))
}

/// The first window of `lengths` in `text` that looks like an id, lower case. Strangers choose
/// the text: a window that ends inside a character of several bytes is none.
pub(crate) fn find_id(text: &str, lengths: IdLengths) -> Option<String> {
    (0..text.len()).find_map(|i| {
        let window = text.get(i..i + lengths.total())?;
        is_id_ci(window, lengths).then(|| window.to_ascii_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_use_the_server_alphabets() {
        for _ in 0..50 {
            let cid = correlation_id(CORRELATION_ID_LEN).unwrap();
            let n = nonce(NONCE_LEN).unwrap();
            assert_eq!(cid.len(), CORRELATION_ID_LEN);
            assert_eq!(n.len(), NONCE_LEN);
            assert!(cid.bytes().all(|b| XID_ALPHABET.contains(&b)), "{cid}");
            assert!(n.bytes().all(|b| ZBASE32_ALPHABET.contains(&b)), "{n}");
        }
        assert_ne!(
            correlation_id(CORRELATION_ID_LEN).unwrap(),
            correlation_id(CORRELATION_ID_LEN).unwrap()
        );
    }

    #[test]
    fn lengths_are_bounded() {
        assert_eq!(IdLengths::default().total(), 33);
        assert_eq!(IdLengths::new(3, 3).unwrap().total(), 6);
        assert_eq!(IdLengths::new(60, 3).unwrap().total(), 63);
        assert!(IdLengths::new(2, 3).is_err());
        assert!(IdLengths::new(3, 2).is_err());
        assert!(IdLengths::new(61, 3).is_err());
        assert_eq!(SHARED_ALPHABET.len(), 28);
    }
}
