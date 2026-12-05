//! Random identifiers in the alphabet Interactsh labels use (`[a-z0-9]`).

use crate::Error;

/// Length of the correlation id the server expects by default.
pub const CORRELATION_ID_LEN: usize = 20;
/// Length of the per-probe nonce appended to the correlation id.
pub const NONCE_LEN: usize = 13;

const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

pub(crate) fn correlation_id() -> Result<String, Error> {
    random_label(CORRELATION_ID_LEN)
}

pub(crate) fn nonce() -> Result<String, Error> {
    random_label(NONCE_LEN)
}

fn random_label(len: usize) -> Result<String, Error> {
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 32];
    while out.len() < len {
        getrandom::fill(&mut buf).map_err(|e| Error::Crypto(format!("random id: {e}")))?;
        // Rejection sampling keeps every symbol equally likely: 252 = 7 * 36.
        for b in buf.iter().filter(|b| **b < 252) {
            if out.len() == len {
                break;
            }
            out.push(char::from(ALPHABET[usize::from(*b % 36)]));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_have_expected_shape() {
        for _ in 0..50 {
            let cid = correlation_id().unwrap();
            let n = nonce().unwrap();
            assert_eq!(cid.len(), CORRELATION_ID_LEN);
            assert_eq!(n.len(), NONCE_LEN);
            assert!(
                cid.bytes().chain(n.bytes()).all(|b| ALPHABET.contains(&b)),
                "{cid} {n}"
            );
        }
        assert_ne!(correlation_id().unwrap(), correlation_id().unwrap());
    }
}
