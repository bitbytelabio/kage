//! Port of upstream `Bruteforce.generate`: words in base 27 over `0abcdefghijklmnopqrstuvwxyz`,
//! skipping every number whose representation contains `0`.

use tokio_util::sync::CancellationToken;

const ALPHABET: &[u8] = b"0abcdefghijklmnopqrstuvwxyz";

/// Maximum words generated in a single `bruteforce.generate` call (matches `Vec` cap).
const MAX_GENERATE: u64 = 1 << 20;

/// Smallest integer `>= n` whose base-27 representation contains no `0` digit, or `None` if no
/// such value fits in `u64`.
fn next_valid(n: u64) -> Option<u64> {
    if n == 0 {
        return Some(1);
    }
    let base = ALPHABET.len() as u64;
    let mut digits = [0u8; 16];
    let mut len = 0usize;
    let mut rem = n;
    while rem > 0 {
        digits[len] = (rem % base) as u8;
        rem /= base;
        len += 1;
    }
    let Some(high_zero) = (0..len).rev().find(|&i| digits[i] == 0) else {
        return Some(n);
    };
    for d in &mut digits[..=high_zero] {
        *d = 1;
    }
    let mut out = 0u64;
    for &d in digits[..len].iter().rev() {
        out = out.checked_mul(base)?.checked_add(u64::from(d))?;
    }
    Some(out)
}

/// Generates `count` words starting at `seed`; returns the next seed and the words.
#[cfg(test)]
pub(crate) fn generate(seed: u64, count: u64) -> (u64, Vec<String>) {
    generate_cancellable(seed, count, &CancellationToken::new())
}

/// Generates up to `count` words starting at `seed`, stopping early when `cancel` is triggered.
pub(crate) fn generate_cancellable(
    seed: u64,
    count: u64,
    cancel: &CancellationToken,
) -> (u64, Vec<String>) {
    let count = count.min(MAX_GENERATE);
    let mut words = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    let mut num = seed;
    for _ in 0..count {
        if cancel.is_cancelled() {
            break;
        }
        let Some(valid) = next_valid(num) else {
            num = u64::MAX;
            break;
        };
        if let Some(w) = word(valid) {
            words.push(w);
        }
        match valid.checked_add(1) {
            Some(next) => num = next,
            None => {
                num = u64::MAX;
                break;
            }
        }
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

    #[test]
    fn skips_large_base27_zero_gaps_instantly() {
        // 27^10 has 10 zero base-27 digits; next valid is (27^11 - 1) / 26 = "aaaaaaaaaaa".
        let seed = 27u64.pow(10);
        let want_first = (27u64.pow(11) - 1) / 26;
        let (next, words) = generate(seed, 2);
        assert_eq!(words, vec!["aaaaaaaaaaa", "aaaaaaaaaab"]);
        assert_eq!(next, want_first + 2);

        // Lower digits after a high zero must reset to 1, not keep their old values.
        let (next, words) = generate(27 * 27 + 5, 2);
        assert_eq!(words, vec!["aaa", "aab"]);
        assert_eq!(next, 27 * 27 + 27 + 1 + 2);

        // Cross-check against naive linear scan for seeds 0..=2000.
        for s in 0u64..=2000 {
            let expected_valid = (s..).find(|&n| word(n).is_some()).unwrap();
            assert_eq!(next_valid(s), Some(expected_valid), "seed {s}");
        }

        // Near u64::MAX must not overflow or hang.
        let (next, words) = generate(u64::MAX - 5, 10);
        assert!(words.len() <= 10);
        assert!(next >= u64::MAX - 5);
    }

    #[test]
    fn generate_cancellable_stops_when_cancelled() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (next, words) = generate_cancellable(27u64.pow(10), 100, &cancel);
        assert_eq!(next, 27u64.pow(10));
        assert!(words.is_empty());
    }
}
