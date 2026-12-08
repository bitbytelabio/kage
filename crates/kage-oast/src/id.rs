//! Random identifiers in the alphabets interactsh-server checks: the correlation id is an
//! xid-style base32hex label (`[0-9a-v]`) and the nonce is z-base-32. Since v1.4 the server
//! drops interactions whose label falls outside these alphabets.

use crate::Error;

/// Length of the correlation id the server expects by default.
pub const CORRELATION_ID_LEN: usize = 20;
/// Length of the per-probe nonce appended to the correlation id.
pub const NONCE_LEN: usize = 13;

/// xid's base32hex alphabet (interactsh `xidAlphabetTable`).
pub(crate) const XID_ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
/// z-base-32 (interactsh `zbase32AlphabetTable`).
const ZBASE32_ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

pub(crate) fn correlation_id() -> Result<String, Error> {
    random_label(XID_ALPHABET, CORRELATION_ID_LEN)
}

pub(crate) fn nonce() -> Result<String, Error> {
    random_label(ZBASE32_ALPHABET, NONCE_LEN)
}

fn random_label(alphabet: &[u8; 32], len: usize) -> Result<String, Error> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).map_err(|e| Error::Crypto(format!("random id: {e}")))?;
    // 256 is a multiple of 32: every symbol is equally likely.
    Ok(buf
        .iter()
        .map(|b| char::from(alphabet[usize::from(*b % 32)]))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_use_the_server_alphabets() {
        for _ in 0..50 {
            let cid = correlation_id().unwrap();
            let n = nonce().unwrap();
            assert_eq!(cid.len(), CORRELATION_ID_LEN);
            assert_eq!(n.len(), NONCE_LEN);
            assert!(cid.bytes().all(|b| XID_ALPHABET.contains(&b)), "{cid}");
            assert!(n.bytes().all(|b| ZBASE32_ALPHABET.contains(&b)), "{n}");
        }
        assert_ne!(correlation_id().unwrap(), correlation_id().unwrap());
    }
}
