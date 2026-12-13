//! Vault errors and randomness, shared by the store and the pure passkey authenticator.

/// Vault failures.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0} already exists")]
    Exists(String),
    #[error("{0}")]
    Invalid(String),
    #[error(
        "the vault is sealed and its key is unavailable (set KAGE_VAULT_KEY or restore _vault/vault.key)"
    )]
    Sealed,
    #[cfg(feature = "store")]
    #[error(transparent)]
    Db(#[from] rusqlite::Error),
    #[cfg(feature = "store")]
    #[error(transparent)]
    Seal(#[from] crate::seal::SealError),
    #[cfg(feature = "store")]
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = VaultError> = std::result::Result<T, E>;

/// A random password of `len` characters (letters, digits, symbols; at least one of each
/// class when `len >= 4`).
pub fn gen_password(len: usize) -> Result<String> {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!#%+-=?@_";
    let len = len.clamp(4, 256);
    let all: Vec<u8> = [LOWER, UPPER, DIGIT, SYM].concat();
    let mut out = Vec::with_capacity(len);
    for class in [LOWER, UPPER, DIGIT, SYM] {
        out.push(class[rand_below(class.len())?]);
    }
    while out.len() < len {
        out.push(all[rand_below(all.len())?]);
    }
    // Fisher–Yates: the four class characters end up anywhere.
    for i in (1..len).rev() {
        out.swap(i, rand_below(i + 1)?);
    }
    Ok(String::from_utf8(out).expect("ASCII alphabet"))
}

/// A uniform index in `0..n` (`1 <= n <= 2^32`): rejection sampling, so no index is favoured.
fn rand_below(n: usize) -> Result<usize> {
    let n = u64::try_from(n).expect("usize fits u64");
    let zone = (1u64 << 32) / n * n;
    loop {
        let r =
            u64::from(getrandom::u32().map_err(|e| VaultError::Invalid(format!("random: {e}")))?);
        if r < zone {
            return Ok(usize::try_from(r % n).expect("below n"));
        }
    }
}

/// Random bytes.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|e| VaultError::Invalid(format!("random: {e}")))?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gen_password_holds_every_class_at_every_length() {
        let classes: [&[u8]; 4] = [
            b"abcdefghijkmnopqrstuvwxyz",
            b"ABCDEFGHJKLMNPQRSTUVWXYZ",
            b"23456789",
            b"!#%+-=?@_",
        ];
        for len in [0, 1, 4, 5, 6, 7, 8, 9, 16, 24, 256, 300] {
            for _ in 0..200 {
                let pw = gen_password(len).expect("random");
                assert_eq!(pw.len(), len.clamp(4, 256), "{pw}");
                for class in classes {
                    assert!(pw.bytes().any(|b| class.contains(&b)), "{pw} lacks a class");
                }
            }
        }
    }
}
