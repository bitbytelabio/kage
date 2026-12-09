//! Port of upstream `Bruteforce.generate`: words in base 27 over `0abcdefghijklmnopqrstuvwxyz`,
//! skipping every number whose representation contains `0`.

const ALPHABET: &[u8] = b"0abcdefghijklmnopqrstuvwxyz";

/// Maximum words generated in a single `bruteforce.generate` call (matches `Vec` cap).
const MAX_GENERATE: u64 = 1 << 20;

/// Generates `count` words starting at `seed`; returns the next seed and the words.
pub(crate) fn generate(seed: u64, count: u64) -> (u64, Vec<String>) {
    let count = count.min(MAX_GENERATE);
    let mut words = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    let mut num = seed;
    let mut limit = seed.saturating_add(count);
    while num < limit {
        match word(num) {
            Some(w) => words.push(w),
            None => limit = limit.saturating_add(1),
        }
        num = match num.checked_add(1) {
            Some(next) => next,
            None => break,
        };
    }
    (num, words)
}

fn word(mut num: u64) -> Option<String> {
    let base = ALPHABET.len() as u64;
    let mut digits = Vec::new();
    loop {
        let d = (num % base) as usize;
        if d == 0 {
            return None;
        }
        digits.push(ALPHABET[d]);
        num /= base;
        if num == 0 {
            break;
        }
    }
    digits.reverse();
    Some(digits.into_iter().map(char::from).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_like_upstream() {
        assert_eq!(
            generate(1, 3),
            (4, vec!["a".into(), "b".into(), "c".into()])
        );
        assert_eq!(generate(27, 2), (30, vec!["aa".into(), "ab".into()]));
    }
}
