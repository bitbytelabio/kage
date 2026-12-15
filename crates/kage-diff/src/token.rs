//! Sequencer: how random a sample of tokens (session ids, CSRF tokens, reset codes) is.
//!
//! The sample is analysed at two levels, as Burp Sequencer does:
//!
//! - **Characters**: per position, the Shannon entropy of the observed characters and a
//!   chi-square test of uniformity over the sample's alphabet.
//! - **Bits**: each token becomes a bit string (hex and base64 decode exactly; any other
//!   alphabet maps each character to its index in `ceil(log2 k)` bits). Per bit position, the
//!   count of ones and the count of flips between consecutive tokens must both look like fair
//!   coin tosses at the 1 % significance level; the positions that pass are the effective
//!   entropy. The concatenated bit stream also runs the FIPS 140-2 monobit, poker, runs and
//!   long-run tests on each 20 000-bit block.
//!
//! The estimate is only as good as the sample: fewer than 100 tokens is indicative, and the
//! FIPS tests need at least 20 000 bits.
//!
//! [`Extract`] reads a token out of a response; [`report_value`] is a report as JSON, and
//! [`redact_report`] removes from it what spells out the tokens.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};

/// Significance level of the per-position tests.
pub const SIGNIFICANCE: f64 = 0.01;
/// Tokens analysed; the rest of a larger sample is ignored.
pub const MAX_TOKENS: usize = 100_000;
/// Characters of a token analysed; the rest is ignored.
pub const MAX_TOKEN_CHARS: usize = 1024;
/// FIPS 140-2 block size in bits.
pub const FIPS_BLOCK_BITS: usize = 20_000;
/// FIPS blocks tested at most.
const MAX_FIPS_BLOCKS: usize = 64;
/// Positions listed in a report.
const MAX_LISTED: usize = 128;

/// How the tokens were turned into bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    /// Hexadecimal: 4 exact bits per character.
    Hex,
    /// Standard base64: 6 exact bits per character, padding ignored.
    Base64,
    /// URL-safe base64: 6 exact bits per character, padding ignored.
    Base64url,
    /// Decimal digits: the digit index in 4 bits (lossy: digits 10..15 never occur).
    Decimal,
    /// Any other alphabet: the character index in `ceil(log2 k)` bits (lossy unless `k` is a
    /// power of two).
    Raw,
}

impl Encoding {
    /// Whether every bit pattern of a character can occur, so the bit-level result is exact.
    fn exact(self, alphabet: usize, varying: usize, cols: &[BTreeMap<char, usize>]) -> bool {
        match self {
            Encoding::Hex => columns_share_alphabet(cols, 16),
            Encoding::Base64 | Encoding::Base64url => true,
            Encoding::Decimal => false,
            Encoding::Raw => {
                alphabet.is_power_of_two()
                    && varying == alphabet
                    && columns_share_alphabet(cols, alphabet)
            }
        }
    }
}

/// Whether at least half of the varying columns plausibly draw from a full `k`-symbol
/// alphabet rather than disjoint smaller sub-alphabets (e.g., a 6-letter varying prefix
/// paired with 15 random decimal digits whose union happens to have size 16).
fn columns_share_alphabet(cols: &[BTreeMap<char, usize>], k: usize) -> bool {
    if k <= 1 {
        return false;
    }
    let mut total_varying = 0usize;
    let mut full = 0usize;
    let kf = k as f64;
    for col in cols {
        if col.len() <= 1 {
            continue;
        }
        total_varying += 1;
        let samples: usize = col.values().sum();
        let expected = kf * (1.0 - (1.0 - 1.0 / kf).powf(samples as f64));
        let floor = (expected * 0.85).floor().max(2.0) as usize;
        if col.len() >= k || col.len() >= floor {
            full += 1;
        }
    }
    total_varying > 0 && full * 2 >= total_varying
}

/// Token lengths, in characters.
#[derive(Debug, Clone, Serialize)]
pub struct Lengths {
    pub min: usize,
    pub max: usize,
    pub distinct: usize,
}

/// One character position.
#[derive(Debug, Clone, Serialize)]
pub struct CharPosition {
    pub pos: usize,
    /// Tokens long enough to have this position.
    pub samples: usize,
    pub distinct: usize,
    /// Shannon entropy of the observed characters.
    pub entropy_bits: f64,
    /// p-value of the chi-square test against a uniform draw from the sample's alphabet.
    pub p_value: f64,
    pub pass: bool,
}

/// The character-level analysis.
#[derive(Debug, Clone, Serialize)]
pub struct CharLevel {
    /// Sum of the entropy of the positions that pass.
    pub entropy_bits: f64,
    pub positions: usize,
    pub passed: usize,
    /// Expected count per alphabet symbol is at least 5, so the chi-square p-values hold.
    pub reliable: bool,
    /// Positions, failing ones first (at most 128).
    pub detail: Vec<CharPosition>,
}

/// One bit position (in `failing`, one that failed).
#[derive(Debug, Clone, Serialize)]
pub struct BitPosition {
    pub pos: usize,
    /// Fraction of tokens with this bit set.
    pub ones: f64,
    pub p_count: f64,
    pub p_transitions: f64,
}

/// The bit-level analysis.
#[derive(Debug, Clone, Serialize)]
pub struct BitLevel {
    /// Bits per token tested (the shortest token's).
    pub bits: usize,
    /// Positions whose count and transition tests both pass: the effective entropy.
    pub effective_bits: usize,
    /// Every bit pattern of a character can occur (hex, base64, power-of-two alphabets).
    pub exact: bool,
    /// Failing positions (at most 128).
    pub failing: Vec<BitPosition>,
    /// Every position, when asked for ([`analyze_tokens_with`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<BitPosition>,
}

/// One FIPS 140-2 test over every block.
#[derive(Debug, Clone, Serialize)]
pub struct FipsTest {
    pub passed: usize,
    pub blocks: usize,
    /// The statistic of the first block.
    pub first: f64,
}

/// FIPS 140-2 statistical tests (20 000-bit blocks of the concatenated bit stream).
#[derive(Debug, Clone, Serialize)]
pub struct Fips {
    pub bits: usize,
    pub blocks: usize,
    pub monobit: FipsTest,
    pub poker: FipsTest,
    pub runs: FipsTest,
    pub long_run: FipsTest,
    /// Every test passed on every block.
    pub pass: bool,
}

/// Decimal tokens read as numbers.
#[derive(Debug, Clone, Serialize)]
pub struct Numeric {
    /// Each token is greater than the one before.
    pub increasing: bool,
    /// Every consecutive difference is the same (a counter).
    pub constant_delta: Option<i128>,
}

/// Everything known about a sample.
#[derive(Debug, Clone, Serialize)]
pub struct TokenReport {
    pub samples: usize,
    /// Tokens equal to an earlier one.
    pub duplicates: usize,
    pub lengths: Lengths,
    pub alphabet_size: usize,
    /// The alphabet when it has at most 100 characters.
    pub alphabet: String,
    pub encoding: Encoding,
    pub char_level: CharLevel,
    pub bit_level: BitLevel,
    /// `None` below 20 000 bits.
    pub fips: Option<Fips>,
    pub numeric: Option<Numeric>,
    /// The entropy estimate the rating uses: the bit-level effective bits when the bit mapping
    /// is exact, else the character-level entropy.
    pub entropy_bits: f64,
    /// extremely poor (< 16 bits), poor (< 32), reasonable (< 64), good (< 100), excellent.
    pub rating: &'static str,
    pub warnings: Vec<String>,
}

const B64_STD: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Analyses `tokens` (empty strings are skipped).
#[must_use]
pub fn analyze_tokens<S: AsRef<str>>(tokens: &[S]) -> TokenReport {
    analyze_tokens_with(tokens, false)
}

/// [`analyze_tokens`], listing every bit position in `bit_level.all` when `all_bits`.
#[must_use]
pub fn analyze_tokens_with<S: AsRef<str>>(tokens: &[S], all_bits: bool) -> TokenReport {
    let mut warnings = Vec::new();
    let toks: Vec<Vec<char>> = tokens
        .iter()
        .map(|t| t.as_ref().trim())
        .filter(|t| !t.is_empty())
        .take(MAX_TOKENS)
        .map(|t| t.chars().take(MAX_TOKEN_CHARS).collect())
        .collect();
    if tokens.len() > MAX_TOKENS {
        warnings.push(format!("only the first {MAX_TOKENS} tokens were analysed"));
    }
    let n = toks.len();
    let mut seen: HashSet<&[char]> = HashSet::with_capacity(n);
    let duplicates = toks.iter().filter(|t| !seen.insert(t.as_slice())).count();
    drop(seen);

    let lens: BTreeSet<usize> = toks.iter().map(Vec::len).collect();
    let lengths = Lengths {
        min: lens.first().copied().unwrap_or(0),
        max: lens.last().copied().unwrap_or(0),
        distinct: lens.len(),
    };
    let alphabet: BTreeSet<char> = toks.iter().flatten().copied().collect();
    let b64_shaped = !toks.is_empty() && toks.iter().all(|t| base64_shaped(t));
    let varying_cols = build_columns(&toks, b64_shaped);
    let varying_alphabet: BTreeSet<char> = varying_cols
        .iter()
        .filter(|c| c.len() > 1)
        .flat_map(|c| c.keys().copied())
        .collect();
    let encoding = detect_encoding(&alphabet, &varying_alphabet, &varying_cols, &toks);
    let alphabet_vec: Vec<char> = alphabet.iter().copied().collect();

    let padded = matches!(encoding, Encoding::Base64 | Encoding::Base64url);
    let char_cols = if padded == b64_shaped {
        varying_cols
    } else {
        build_columns(&toks, padded)
    };
    let char_level = char_level_from_columns(&char_cols);
    let (bit_level, stream) = bit_level(
        &toks,
        encoding,
        &alphabet_vec,
        varying_alphabet.len(),
        &char_cols,
        all_bits,
    );
    let fips = (stream.len() >= FIPS_BLOCK_BITS).then(|| fips(&stream));
    let numeric = (encoding == Encoding::Decimal)
        .then(|| numeric(&toks))
        .flatten();

    // A lossy bit mapping makes some bits of every character biased, so only an exact one
    // is trusted at the bit level.
    let entropy_bits = round3(if bit_level.exact {
        bit_level.effective_bits as f64
    } else {
        char_level.entropy_bits
    });

    if n < 100 {
        warnings.push(format!(
            "{n} samples: results are indicative only; collect at least 100 (1000+ for reliable per-position tests)"
        ));
    }
    if fips.is_none() {
        warnings.push(format!(
            "{} bits in total: the FIPS 140-2 tests need at least {FIPS_BLOCK_BITS}",
            stream.len()
        ));
    }
    if lengths.distinct > 1 {
        warnings.push(format!(
            "token lengths vary ({}..{}): bit positions are compared up to the shortest token",
            lengths.min, lengths.max
        ));
    }
    if duplicates > 0 {
        warnings.push(format!("{duplicates} duplicate token(s): tokens repeat"));
    }
    if !bit_level.exact {
        warnings.push(format!(
            "{} alphabet of {} characters maps to bits lossily: the estimate uses the character-level entropy",
            match encoding {
                Encoding::Decimal => "decimal",
                _ => "the",
            },
            alphabet_vec.len()
        ));
    }
    if let Some(num) = &numeric
        && num.constant_delta.is_some()
    {
        warnings.push("tokens form a counter (constant difference): fully predictable".to_owned());
    }

    let mut rating = rate(entropy_bits);
    if duplicates * 10 > n.max(1) || numeric.as_ref().is_some_and(|x| x.constant_delta.is_some()) {
        rating = "extremely poor";
    }

    TokenReport {
        samples: n,
        duplicates,
        lengths,
        alphabet_size: alphabet_vec.len(),
        alphabet: if alphabet_vec.len() <= 100 {
            alphabet_vec.iter().collect()
        } else {
            String::new()
        },
        encoding,
        char_level,
        bit_level,
        fips,
        numeric,
        entropy_bits,
        rating,
        warnings,
    }
}

fn rate(bits: f64) -> &'static str {
    match bits {
        b if b < 16.0 => "extremely poor",
        b if b < 32.0 => "poor",
        b if b < 64.0 => "reasonable",
        b if b < 100.0 => "good",
        _ => "excellent",
    }
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// Whether `t` is shaped like one base64 value: padding (at most two `=`) only at the end and
/// only on a length that is a multiple of 4, a body length a decoder accepts (never 1 mod 4),
/// and at least 8 characters.
fn base64_shaped(t: &[char]) -> bool {
    let pad = t.iter().rev().take_while(|c| **c == '=').count();
    let body = &t[..t.len() - pad];
    !body.contains(&'=')
        && pad <= 2
        && (pad == 0 || t.len().is_multiple_of(4))
        && body.len() % 4 != 1
        && body.len() >= 8
}

fn detect_encoding(
    alphabet: &BTreeSet<char>,
    varying: &BTreeSet<char>,
    cols: &[BTreeMap<char, usize>],
    toks: &[Vec<char>],
) -> Encoding {
    if alphabet.is_empty() {
        return Encoding::Raw;
    }
    let all = |set: &str| alphabet.iter().all(|c| *c == '=' || set.contains(*c));
    let varying_symbols = varying.iter().filter(|c| **c != '=').count();
    if alphabet.iter().all(char::is_ascii_digit) {
        return Encoding::Decimal;
    }
    let alpha_lower_hex = alphabet
        .iter()
        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(c));
    let alpha_upper_hex = alphabet
        .iter()
        .all(|c| c.is_ascii_digit() || ('A'..='F').contains(c));
    let varying_lower_hex = !varying.is_empty()
        && varying
            .iter()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(c));
    let varying_upper_hex = !varying.is_empty()
        && varying
            .iter()
            .all(|c| c.is_ascii_digit() || ('A'..='F').contains(c));
    if ((alpha_lower_hex && varying_lower_hex) || (alpha_upper_hex && varying_upper_hex))
        && varying_symbols >= 12
        && columns_share_alphabet(cols, 16)
    {
        return Encoding::Hex;
    }
    // An alphanumeric alphabet is base64 only when the varying positions show the extra
    // symbols, use most of the alphabet, and every token is shaped like one encoded value
    // (so paths such as `a/b` and prefixed base62 such as `sid_<base62>` stay raw).
    let varying_has = |c: char| varying.contains(&c);
    let shaped = toks.iter().all(|t| base64_shaped(t));
    if shaped && all(B64_STD) && (varying_has('+') || varying_has('/')) && varying_symbols >= 32 {
        return Encoding::Base64;
    }
    if shaped && all(B64_URL) && (varying_has('-') || varying_has('_')) && varying_symbols >= 60 {
        return Encoding::Base64url;
    }
    Encoding::Raw
}

fn data_len(t: &[char], strip_pad: bool) -> usize {
    if strip_pad {
        t.len() - t.iter().rev().take_while(|c| **c == '=').count()
    } else {
        t.len()
    }
}

/// For variable-length tokens that all split on the same non-alphanumeric delimiter into the
/// same number of parts with at least one constant-length non-empty part, returns the delimiter
/// maximizing total constant-part length along with each part's max length.
fn find_delimiter(slices: &[&[char]]) -> Option<(char, Vec<usize>)> {
    if slices.len() < 2 {
        return None;
    }
    let first_len = slices[0].len();
    if slices.iter().all(|s| s.len() == first_len) {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut candidates = Vec::new();
    for &c in slices[0] {
        if !c.is_alphanumeric() && c != '=' && seen.insert(c) {
            candidates.push(c);
        }
    }
    let mut best: Option<(usize, char, Vec<usize>)> = None;
    for d in candidates {
        let expected = slices[0].iter().filter(|&&c| c == d).count();
        if !slices[1..]
            .iter()
            .all(|s| s.iter().filter(|&&c| c == d).count() == expected)
        {
            continue;
        }
        let num_parts = expected + 1;
        let mut min_lens = vec![usize::MAX; num_parts];
        let mut max_lens = vec![0usize; num_parts];
        for s in slices {
            for (p, part) in s.split(|&c| c == d).enumerate() {
                min_lens[p] = min_lens[p].min(part.len());
                max_lens[p] = max_lens[p].max(part.len());
            }
        }
        let const_chars: usize = min_lens
            .iter()
            .zip(&max_lens)
            .filter(|&(&lo, &hi)| lo == hi && lo > 0)
            .map(|(&lo, _)| lo)
            .sum();
        if const_chars > 0 && best.as_ref().is_none_or(|(b, _, _)| const_chars > *b) {
            best = Some((const_chars, d, max_lens));
        }
    }
    best.map(|(_, d, max_lens)| (d, max_lens))
}

fn build_columns(toks: &[Vec<char>], strip_pad: bool) -> Vec<BTreeMap<char, usize>> {
    let slices: Vec<&[char]> = toks.iter().map(|t| &t[..data_len(t, strip_pad)]).collect();
    if let Some((delim, max_lens)) = find_delimiter(&slices) {
        let num_parts = max_lens.len();
        let mut part_offsets = Vec::with_capacity(num_parts);
        let mut total_cols = 0;
        for (p, &part_max) in max_lens.iter().enumerate() {
            if p > 0 {
                total_cols += 1;
            }
            part_offsets.push(total_cols);
            total_cols += part_max;
        }
        let mut columns = Vec::with_capacity(total_cols);
        columns.resize_with(total_cols, BTreeMap::new);
        for p in 1..num_parts {
            columns[part_offsets[p] - 1].insert(delim, slices.len());
        }
        for s in &slices {
            for (p, part) in s.split(|&c| c == delim).enumerate() {
                let base = part_offsets[p];
                for (i, &ch) in part.iter().enumerate() {
                    *columns[base + i].entry(ch).or_default() += 1;
                }
            }
        }
        return columns;
    }
    let max_len = slices.iter().map(|s| s.len()).max().unwrap_or(0);
    let mut columns = Vec::with_capacity(max_len);
    columns.resize_with(max_len, BTreeMap::new);
    for s in &slices {
        for (pos, &ch) in s.iter().enumerate() {
            *columns[pos].entry(ch).or_default() += 1;
        }
    }
    columns
}

fn char_level_from_columns(columns: &[BTreeMap<char, usize>]) -> CharLevel {
    let mut detail = Vec::with_capacity(columns.len());
    let mut entropy = 0.0;
    let mut passed = 0;
    let mut reliable = true;
    for (pos, counts) in columns.iter().enumerate() {
        let samples: usize = counts.values().sum();
        if samples < 2 {
            continue;
        }
        let nf = samples as f64;
        let h: f64 = counts
            .values()
            .map(|&c| {
                let p = c as f64 / nf;
                -p * p.log2()
            })
            .sum();
        let k = counts.len();
        let p_value = if k < 2 {
            0.0
        } else {
            let exp = nf / k as f64;
            if exp < 5.0 {
                reliable = false;
            }
            let observed: f64 = counts
                .values()
                .map(|&c| (c as f64 - exp).powi(2) / exp)
                .sum();
            chi2_sf(observed, (k - 1) as f64)
        };
        let pass = p_value >= SIGNIFICANCE && k > 1;
        if pass {
            passed += 1;
            entropy += h;
        }
        detail.push(CharPosition {
            pos,
            samples,
            distinct: k,
            entropy_bits: round3(h),
            p_value: round_p(p_value),
            pass,
        });
    }
    let positions = detail.len();
    detail.sort_by_key(|p| (p.pass, p.pos));
    detail.truncate(MAX_LISTED);
    CharLevel {
        entropy_bits: round3(entropy),
        positions,
        passed,
        reliable,
        detail,
    }
}

fn round_p(p: f64) -> f64 {
    if p < 1e-6 {
        0.0
    } else {
        (p * 1e6).round() / 1e6
    }
}

/// The bits of one token.
fn token_bits(t: &[char], enc: Encoding, alphabet: &[char]) -> Vec<bool> {
    let push = |out: &mut Vec<bool>, v: u32, width: u32| {
        for i in (0..width).rev() {
            out.push((v >> i) & 1 == 1);
        }
    };
    let mut out = Vec::with_capacity(t.len() * 6);
    match enc {
        Encoding::Hex => {
            for c in t {
                if let Some(v) = c.to_digit(16) {
                    push(&mut out, v, 4);
                }
            }
        }
        Encoding::Base64 | Encoding::Base64url => {
            let set = if enc == Encoding::Base64 {
                B64_STD
            } else {
                B64_URL
            };
            let mut chars = 0;
            for c in t.iter().filter(|c| **c != '=') {
                if let Some(v) = set.find(*c) {
                    push(&mut out, v as u32, 6);
                    chars += 1;
                }
            }
            // The last character's low bits are encoder padding (always zero for a decoded
            // value): keep whole decoded bytes only.
            out.truncate(chars * 6 / 8 * 8);
        }
        Encoding::Decimal => {
            for c in t {
                if let Some(v) = c.to_digit(10) {
                    push(&mut out, v, 4);
                }
            }
        }
        Encoding::Raw => {
            let width = bits_for(alphabet.len());
            for c in t {
                if let Ok(i) = alphabet.binary_search(c) {
                    push(&mut out, i as u32, width);
                }
            }
        }
    }
    out
}

fn bits_for(k: usize) -> u32 {
    if k <= 1 {
        1
    } else {
        usize::BITS - (k - 1).leading_zeros()
    }
}

fn bit_level(
    toks: &[Vec<char>],
    enc: Encoding,
    alphabet: &[char],
    varying_len: usize,
    cols: &[BTreeMap<char, usize>],
    all_bits: bool,
) -> (BitLevel, Vec<bool>) {
    let cap = FIPS_BLOCK_BITS * MAX_FIPS_BLOCKS;
    let mut stream: Vec<bool> = Vec::new();
    let mut ones: Vec<usize> = Vec::new();
    let mut flips: Vec<usize> = Vec::new();
    let mut width = usize::MAX;
    let mut prev: Option<Vec<bool>> = None;
    for t in toks {
        let bits = token_bits(t, enc, alphabet);
        if stream.len() < cap {
            let take = (cap - stream.len()).min(bits.len());
            stream.extend_from_slice(&bits[..take]);
        }
        width = width.min(bits.len());
        if ones.len() < bits.len() {
            ones.resize(bits.len(), 0);
            flips.resize(bits.len(), 0);
        }
        for (i, b) in bits.iter().enumerate() {
            if *b {
                ones[i] += 1;
            }
        }
        if let Some(p) = &prev {
            for (i, (a, b)) in p.iter().zip(&bits).enumerate() {
                if a != b {
                    flips[i] += 1;
                }
            }
        }
        prev = Some(bits);
    }
    if toks.is_empty() {
        width = 0;
    }
    let n = toks.len();
    let mut effective = 0;
    let mut failing = Vec::new();
    let mut all = Vec::with_capacity(if all_bits { width } else { 0 });
    for pos in 0..width {
        let p_count = binomial_p(ones[pos], n);
        let p_trans = binomial_p(flips[pos], n.saturating_sub(1));
        let pass = p_count >= SIGNIFICANCE && p_trans >= SIGNIFICANCE;
        if pass {
            effective += 1;
        }
        if all_bits || (!pass && failing.len() < MAX_LISTED) {
            let p = BitPosition {
                pos,
                ones: round3(ones[pos] as f64 / n.max(1) as f64),
                p_count: round_p(p_count),
                p_transitions: round_p(p_trans),
            };
            if !pass && failing.len() < MAX_LISTED {
                failing.push(p.clone());
            }
            if all_bits {
                all.push(p);
            }
        }
    }
    (
        BitLevel {
            bits: width,
            effective_bits: effective,
            exact: enc.exact(alphabet.len(), varying_len, cols),
            failing,
            all,
        },
        stream,
    )
}

/// Two-sided p-value of `k` successes in `n` fair coin tosses (normal approximation).
fn binomial_p(k: usize, n: usize) -> f64 {
    if n < 2 {
        return 0.0;
    }
    let nf = n as f64;
    let z = (k as f64 - nf / 2.0).abs() / (nf / 4.0).sqrt();
    erfc(z / std::f64::consts::SQRT_2)
}

fn fips(stream: &[bool]) -> Fips {
    let blocks = stream.as_chunks::<FIPS_BLOCK_BITS>().0;
    let mut tests = [(0usize, 0.0f64); 4];
    for (bi, b) in blocks.iter().enumerate() {
        let b = &b[..];
        let results = [monobit(b), poker(b), runs(b), long_run(b)];
        for (t, (stat, pass)) in results.into_iter().enumerate() {
            if pass {
                tests[t].0 += 1;
            }
            if bi == 0 {
                tests[t].1 = round3(stat);
            }
        }
    }
    let nb = blocks.len();
    let mk = |t: (usize, f64)| FipsTest {
        passed: t.0,
        blocks: nb,
        first: t.1,
    };
    Fips {
        bits: nb * FIPS_BLOCK_BITS,
        blocks: nb,
        pass: tests.iter().all(|t| t.0 == nb),
        monobit: mk(tests[0]),
        poker: mk(tests[1]),
        runs: mk(tests[2]),
        long_run: mk(tests[3]),
    }
}

/// Count of ones; passes when `9725 < X < 10275`.
fn monobit(b: &[bool]) -> (f64, bool) {
    let x = b.iter().filter(|x| **x).count();
    (x as f64, 9725 < x && x < 10275)
}

/// `X = 16/5000 · Σ f(i)² − 5000` over 4-bit nibbles; passes when `2.16 < X < 46.17`.
fn poker(b: &[bool]) -> (f64, bool) {
    let mut f = [0u64; 16];
    for nib in b.as_chunks::<4>().0 {
        let v = nib
            .iter()
            .fold(0usize, |acc, bit| (acc << 1) | usize::from(*bit));
        f[v] += 1;
    }
    let sum: f64 = f.iter().map(|&c| (c * c) as f64).sum();
    let x = 16.0 / 5000.0 * sum - 5000.0;
    (x, 2.16 < x && x < 46.17)
}

/// Runs of each length (1..=5, 6+) of zeros and of ones must fall in the FIPS 140-2 intervals;
/// the statistic is the number of out-of-range counts.
fn runs(b: &[bool]) -> (f64, bool) {
    const RANGES: [(usize, usize); 6] = [
        (2315, 2685),
        (1114, 1386),
        (527, 723),
        (240, 384),
        (103, 209),
        (103, 209),
    ];
    let mut counts = [[0usize; 6]; 2];
    for (bit, len) in run_lengths(b) {
        counts[usize::from(bit)][len.min(6) - 1] += 1;
    }
    let bad = counts
        .iter()
        .flat_map(|c| c.iter().zip(RANGES))
        .filter(|(c, (lo, hi))| **c < *lo || **c > *hi)
        .count();
    (bad as f64, bad == 0)
}

/// The longest run; fails at 26 or more.
fn long_run(b: &[bool]) -> (f64, bool) {
    let longest = run_lengths(b).map(|(_, l)| l).max().unwrap_or(0);
    (longest as f64, longest < 26)
}

fn run_lengths(b: &[bool]) -> impl Iterator<Item = (bool, usize)> + '_ {
    let mut i = 0;
    std::iter::from_fn(move || {
        let first = *b.get(i)?;
        let start = i;
        while i < b.len() && b[i] == first {
            i += 1;
        }
        Some((first, i - start))
    })
}

fn numeric(toks: &[Vec<char>]) -> Option<Numeric> {
    let nums: Vec<i128> = toks
        .iter()
        .map(|t| t.iter().collect::<String>().parse::<i128>().ok())
        .collect::<Option<_>>()?;
    if nums.len() < 3 {
        return None;
    }
    let deltas: Vec<i128> = nums.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
    Some(Numeric {
        increasing: deltas.iter().all(|d| *d > 0),
        constant_delta: deltas.iter().all(|d| *d == deltas[0]).then_some(deltas[0]),
    })
}

/// Survival function of the chi-square distribution: `Q(df/2, x/2)`.
fn chi2_sf(x: f64, df: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    gamma_q(df / 2.0, x / 2.0)
}

/// `erfc(x)` for `x ≥ 0` as `Q(1/2, x²)`.
fn erfc(x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    gamma_q(0.5, x * x)
}

/// Regularized upper incomplete gamma function (Numerical Recipes `gammq`).
fn gamma_q(a: f64, x: f64) -> f64 {
    if x < 0.0 || a <= 0.0 {
        return 1.0;
    }
    if x < a + 1.0 {
        1.0 - gamma_p_series(a, x)
    } else {
        gamma_q_cf(a, x)
    }
}

fn gamma_p_series(a: f64, x: f64) -> f64 {
    if x == 0.0 {
        return 0.0;
    }
    let mut ap = a;
    let mut del = 1.0 / a;
    let mut sum = del;
    for _ in 0..1000 {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if del.abs() < sum.abs() * 1e-15 {
            break;
        }
    }
    (sum * (-x + a * x.ln() - ln_gamma(a)).exp()).clamp(0.0, 1.0)
}

fn gamma_q_cf(a: f64, x: f64) -> f64 {
    const TINY: f64 = 1e-300;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..1000 {
        let an = -(i as f64) * (i as f64 - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < 1e-15 {
            break;
        }
    }
    ((-x + a * x.ln() - ln_gamma(a)).exp() * h).clamp(0.0, 1.0)
}

/// `ln Γ(x)` (Lanczos approximation, g = 7).
fn ln_gamma(x: f64) -> f64 {
    const G: f64 = 7.0;
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        return (std::f64::consts::PI / (std::f64::consts::PI * x).sin()).ln() - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let mut a = C[0];
    let t = x + G + 0.5;
    for (i, c) in C.iter().enumerate().skip(1) {
        a += c / (x + i as f64);
    }
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

/// Longest token an [`Extract`] returns, in chars.
pub const MAX_TOKEN: usize = 1024;
/// Character positions and failing bits a [`report_value`] lists without `full`.
const SHOWN_DETAIL: usize = 16;

/// Where a token sits in a response: a cookie, a header or the body, optionally narrowed by a
/// JSON pointer and a regex (group 1, else the whole match).
#[derive(Clone, Debug, Default)]
pub struct Extract {
    /// The value of the `Set-Cookie` cookie of that name.
    pub cookie: Option<String>,
    /// The first header of that name (any case).
    pub header: Option<String>,
    /// A JSON pointer (`/a/b`) into the cookie, header or body text.
    pub json: Option<String>,
    pub regex: Option<Regex>,
}

impl Extract {
    /// An extractor of the `cookie` or the `header` (at most one; else the body), narrowed by
    /// `pointer` (`/a/b`, or dotted `a.b`) and `regex`. Refused when the regex does not
    /// compile or nothing says where the token is.
    pub fn new(
        cookie: Option<String>,
        header: Option<String>,
        pointer: Option<String>,
        regex: Option<&str>,
    ) -> Result<Self, String> {
        let regex = regex
            .map(|r| Regex::new(r).map_err(|e| format!("regex: {e}")))
            .transpose()?;
        let json = pointer.map(|p| {
            if p.starts_with('/') {
                p
            } else {
                format!("/{}", p.replace('.', "/"))
            }
        });
        if cookie.is_some() && header.is_some() {
            return Err("pass only one of cookie or header".to_owned());
        }
        if cookie.is_none() && header.is_none() && json.is_none() && regex.is_none() {
            return Err("say where the token is: cookie, header, pointer or regex".to_owned());
        }
        Ok(Self {
            cookie,
            header,
            json,
            regex,
        })
    }

    /// Whether the token is in the body (else the response headers are enough).
    #[must_use]
    pub fn reads_body(&self) -> bool {
        self.cookie.is_none() && self.header.is_none()
    }

    /// The token in a response, if present: trimmed, at most [`MAX_TOKEN`] chars.
    #[must_use]
    pub fn apply(&self, headers: &[(String, String)], body: &[u8]) -> Option<String> {
        let mut text = if let Some(c) = &self.cookie {
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .find_map(|(_, v)| {
                    let pair = v.split(';').next()?;
                    let (k, val) = pair.split_once('=')?;
                    (k.trim() == c).then(|| val.trim().trim_matches('"').to_owned())
                })?
        } else if let Some(h) = &self.header {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(h))
                .map(|(_, v)| v.clone())?
        } else {
            let content_type = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map_or("", |(_, v)| v.as_str());
            kage_charset::decode(content_type, body).into_owned()
        };
        if let Some(p) = &self.json {
            let v: Value = serde_json::from_str(&text).ok()?;
            text = match v.pointer(p)? {
                Value::String(s) => s.clone(),
                Value::Null => return None,
                other => other.to_string(),
            };
        }
        if let Some(re) = &self.regex {
            let caps = re.captures(&text)?;
            text = caps.get(1).or_else(|| caps.get(0))?.as_str().to_owned();
        }
        let t = text.trim();
        (!t.is_empty()).then(|| t.chars().take(MAX_TOKEN).collect())
    }
}

/// The headers of a response head (`HTTP/1.1 200 OK\nName: value…`), names and values
/// trimmed.
#[must_use]
pub fn head_pairs(head: &str) -> Vec<(String, String)> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

/// The names of the cookies a response's `headers` set, in order (a repeat right after
/// itself listed once).
#[must_use]
pub fn set_cookie_names(headers: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split_once('=').map(|(n, _)| n.trim().to_owned()))
        .filter(|n| !n.is_empty())
        .collect();
    names.dedup();
    names
}

/// The regex (for [`Extract`]) that reads the value of the HTML form field `name`, as in a
/// hidden CSRF token.
#[must_use]
pub fn form_regex(name: &str) -> String {
    format!(r#"name="{}"[^>]*value="([^"]*)""#, regex::escape(name))
}

/// The report of `tokens` as JSON, every bit position listed when `full`; without `full`
/// only the failing character positions and at most 16 of them, and of the failing bits.
#[must_use]
pub fn report_value<S: AsRef<str>>(tokens: &[S], full: bool) -> Value {
    let r = analyze_tokens_with(tokens, full);
    let mut v = serde_json::to_value(&r).unwrap_or_default();
    if !full {
        if let Some(d) = v
            .pointer_mut("/char_level/detail")
            .and_then(Value::as_array_mut)
        {
            d.retain(|p| p["pass"] == json!(false));
            d.truncate(SHOWN_DETAIL);
        }
        if let Some(d) = v
            .pointer_mut("/bit_level/failing")
            .and_then(Value::as_array_mut)
        {
            d.truncate(SHOWN_DETAIL);
        }
    }
    v
}

/// Removes from a [`report_value`] what spells out the analysed tokens: the alphabet, and
/// which value a biased bit leans to (a bit every token shares is that bit of every token).
/// The bias stays, as `bias` = |2·ones − 1|.
pub fn redact_report(v: &mut Value) {
    if let Some(o) = v.as_object_mut() {
        o.remove("alphabet");
    }
    for list in ["/bit_level/failing", "/bit_level/all"] {
        let Some(d) = v.pointer_mut(list).and_then(Value::as_array_mut) else {
            continue;
        };
        for p in d {
            if let Some(o) = p.as_object_mut()
                && let Some(ones) = o.remove("ones").and_then(|x| x.as_f64())
            {
                o.insert("bias".to_owned(), json!((2.0 * ones - 1.0).abs()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic SplitMix64 stream, good enough to look random to these tests.
    fn splitmix(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn random_hex(n: usize, chars: usize) -> Vec<String> {
        let mut s = 42u64;
        (0..n)
            .map(|_| {
                let mut t = String::new();
                while t.len() < chars {
                    t.push_str(&format!("{:016x}", splitmix(&mut s)));
                }
                t.truncate(chars);
                t
            })
            .collect()
    }

    #[test]
    fn delimiters_and_prefixes_do_not_fail_random_positions() {
        let mut s = 7u64;
        let uuids: Vec<String> = (0..1000)
            .map(|_| {
                let (a, b) = (splitmix(&mut s), splitmix(&mut s));
                let h = format!("{a:016x}{b:016x}");
                let variant = ['8', '9', 'a', 'b'][(b >> 60) as usize & 3];
                format!(
                    "{}-{}-4{}-{variant}{}-{}",
                    &h[0..8],
                    &h[8..12],
                    &h[13..16],
                    &h[17..20],
                    &h[20..32]
                )
            })
            .collect();
        let r = analyze_tokens(&uuids);
        assert_eq!(r.encoding, Encoding::Raw);
        assert_eq!(r.alphabet_size, 17);
        assert!(r.char_level.passed >= 26, "{:?}", r.char_level);
        assert!(r.entropy_bits >= 100.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "excellent");

        let sids: Vec<String> = random_hex(1000, 32)
            .into_iter()
            .map(|h| format!("sid_{h}"))
            .collect();
        let r = analyze_tokens(&sids);
        assert!(r.entropy_bits >= 100.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "excellent");
    }

    #[test]
    fn math_helpers_match_known_values() {
        assert!((erfc(0.0) - 1.0).abs() < 1e-12);
        assert!((erfc(1.0) - 0.157_299_207).abs() < 1e-6);
        // chi-square 3.841 with 1 df is p = 0.05.
        assert!((chi2_sf(3.841_458_8, 1.0) - 0.05).abs() < 1e-4);
        // chi-square 18.307 with 10 df is p = 0.05.
        assert!((chi2_sf(18.307, 10.0) - 0.05).abs() < 1e-3);
        assert!((ln_gamma(5.0) - 24f64.ln()).abs() < 1e-10);
    }

    #[test]
    fn random_hex_tokens_rate_high_and_pass_fips() {
        let toks = random_hex(2000, 32);
        let r = analyze_tokens(&toks);
        assert_eq!(r.encoding, Encoding::Hex);
        assert_eq!(r.samples, 2000);
        assert_eq!(r.duplicates, 0);
        assert_eq!(r.bit_level.bits, 128);
        // At 1 % significance a handful of the 128 positions may fail by chance.
        assert!(
            r.bit_level.effective_bits >= 118,
            "{}",
            r.bit_level.effective_bits
        );
        let f = r.fips.as_ref().expect("256000 bits run FIPS");
        assert_eq!(f.blocks, 12);
        assert!(f.monobit.passed >= 11 && f.long_run.passed == 12, "{f:?}");
        assert_eq!(r.rating, "excellent");
    }

    #[test]
    fn constant_prefix_and_counter_are_caught() {
        let mut s = 7u64;
        let toks: Vec<String> = (0..500)
            .map(|_| format!("abc0{:08x}", splitmix(&mut s) as u32))
            .collect();
        let r = analyze_tokens(&toks);
        assert_eq!(r.encoding, Encoding::Hex);
        // 4 constant characters = 16 constant bits out of 48.
        assert!(
            r.bit_level.effective_bits <= 32,
            "{}",
            r.bit_level.effective_bits
        );
        assert!(r.bit_level.failing.iter().any(|p| p.pos == 0));
        assert!(r.bit_level.all.is_empty(), "every position only when asked");
        let full = analyze_tokens_with(&toks, true);
        assert_eq!(full.bit_level.all.len(), full.bit_level.bits);
        assert!(full.bit_level.all.iter().any(|p| p.pos == 0));
        assert_eq!(r.char_level.detail[0].pos, 0);
        assert!(!r.char_level.detail[0].pass);

        let counter: Vec<String> = (1000..1200).map(|i| i.to_string()).collect();
        let r = analyze_tokens(&counter);
        assert_eq!(r.encoding, Encoding::Decimal);
        assert_eq!(r.numeric.as_ref().and_then(|n| n.constant_delta), Some(1));
        assert_eq!(r.rating, "extremely poor");
    }

    #[test]
    fn fips_tests_reject_biased_streams() {
        let zeros = vec![false; FIPS_BLOCK_BITS];
        assert!(!monobit(&zeros).1);
        assert!(!long_run(&zeros).1);
        assert!(!poker(&zeros).1);
        let alt: Vec<bool> = (0..FIPS_BLOCK_BITS).map(|i| i % 2 == 0).collect();
        assert!(monobit(&alt).1);
        assert!(!runs(&alt).1);
    }

    /// Standard base64 of `bytes`, padded.
    fn b64(bytes: &[u8]) -> String {
        let set = B64_STD.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(set[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn padded_base64_of_random_bytes_is_exact() {
        let mut s = 11u64;
        let toks: Vec<String> = (0..1000)
            .map(|_| {
                let mut bytes = splitmix(&mut s).to_le_bytes().to_vec();
                bytes.extend_from_slice(&splitmix(&mut s).to_le_bytes());
                b64(&bytes)
            })
            .collect();
        assert_eq!(toks[0].len(), 24, "22 characters and `==`");
        let r = analyze_tokens(&toks);
        assert_eq!(r.encoding, Encoding::Base64);
        assert_eq!(r.bit_level.bits, 128, "whole decoded bytes only");
        let f = r.fips.as_ref().expect("128000 bits run FIPS");
        assert!(f.monobit.passed + 1 >= f.blocks, "{f:?}");
        assert!(f.poker.passed + 1 >= f.blocks, "{f:?}");
    }

    #[test]
    fn base64_and_duplicates() {
        let mut s = 3u64;
        let set: Vec<char> = B64_STD.chars().collect();
        let toks: Vec<String> = (0..1000)
            .map(|_| {
                (0..22)
                    .map(|_| set[(splitmix(&mut s) % 64) as usize])
                    .collect()
            })
            .collect();
        let r = analyze_tokens(&toks);
        assert_eq!(r.encoding, Encoding::Base64);
        assert!(r.bit_level.exact);
        assert!(
            r.bit_level.effective_bits >= 120,
            "{}",
            r.bit_level.effective_bits
        );

        // Paths are not base64 even when they use `/`.
        let paths = analyze_tokens(&["a/b", "c/d", "e/f"]);
        assert_eq!(paths.encoding, Encoding::Raw);

        let dup = vec!["same-token".to_owned(); 50];
        let r = analyze_tokens(&dup);
        assert_eq!(r.duplicates, 49);
        assert_eq!(r.rating, "extremely poor");
        assert_eq!(r.bit_level.effective_bits, 0);
    }

    #[test]
    fn prefixed_power_of_two_and_base62_tokens_rate_accurately() {
        let mut s = 101u64;
        // `token_` + 15 random digits -> full alphabet is 16 chars (power of 2), varying is 10.
        let tok_digits: Vec<String> = (0..1000)
            .map(|_| {
                let body: String = (0..15)
                    .map(|_| char::from(b'0' + (splitmix(&mut s) % 10) as u8))
                    .collect();
                format!("token_{body}")
            })
            .collect();
        let r = analyze_tokens(&tok_digits);
        assert_eq!(r.encoding, Encoding::Raw);
        assert_eq!(r.alphabet_size, 16);
        assert!(!r.bit_level.exact);
        assert!(r.entropy_bits >= 45.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "reasonable");

        // `TOKEN_` + 15 random [a-z] -> full alphabet is 32 chars (power of 2), varying is 26.
        let tok_lower: Vec<String> = (0..1000)
            .map(|_| {
                let body: String = (0..15)
                    .map(|_| char::from(b'a' + (splitmix(&mut s) % 26) as u8))
                    .collect();
                format!("TOKEN_{body}")
            })
            .collect();
        let r = analyze_tokens(&tok_lower);
        assert_eq!(r.encoding, Encoding::Raw);
        assert_eq!(r.alphabet_size, 32);
        assert!(!r.bit_level.exact);
        assert!(r.entropy_bits >= 64.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "good");

        // `sid_` + 32 random base62 -> `_` is only in constant prefix, so stays Raw (not Base64url).
        let b62: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            .chars()
            .collect();
        let sid_b62: Vec<String> = (0..1000)
            .map(|_| {
                let body: String = (0..32)
                    .map(|_| b62[(splitmix(&mut s) % b62.len() as u64) as usize])
                    .collect();
                format!("sid_{body}")
            })
            .collect();
        let r = analyze_tokens(&sid_b62);
        assert_eq!(r.encoding, Encoding::Raw);
        assert_eq!(r.alphabet_size, 63);
        assert!(!r.bit_level.exact);
        assert!(r.entropy_bits >= 160.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "excellent");

        // Genuine 16-symbol raw alphabet with all symbols varying stays exact.
        let custom16: Vec<String> = (0..1000)
            .map(|_| {
                (0..32)
                    .map(|_| char::from(b'a' + (splitmix(&mut s) % 16) as u8))
                    .collect()
            })
            .collect();
        let r = analyze_tokens(&custom16);
        assert_eq!(r.encoding, Encoding::Raw);
        assert!(r.bit_level.exact);
        assert!(r.entropy_bits >= 115.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "excellent");

        // Constant hex prefix `cafe` + 15 random digits -> full alphabet is 14 hex chars,
        // varying is only 10 digits: must not misclassify as Hex.
        let cafe_digits: Vec<String> = (0..1000)
            .map(|_| {
                let body: String = (0..15)
                    .map(|_| char::from(b'0' + (splitmix(&mut s) % 10) as u8))
                    .collect();
                format!("cafe{body}")
            })
            .collect();
        let r = analyze_tokens(&cafe_digits);
        assert_eq!(r.encoding, Encoding::Raw);
        assert!(!r.bit_level.exact);
        assert!(r.entropy_bits >= 45.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "reasonable");

        // Varying prefix `a..f` (6 chars) + 15 random digits (10 chars) -> pooled varying is
        // 16 hex chars, but per-column alphabets are disjoint (6 vs 10): must not use Hex/exact.
        let hex_prefix_digits: Vec<String> = (0..1000)
            .map(|_| {
                let p = char::from(b'a' + (splitmix(&mut s) % 6) as u8);
                let body: String = (0..15)
                    .map(|_| char::from(b'0' + (splitmix(&mut s) % 10) as u8))
                    .collect();
                format!("{p}{body}")
            })
            .collect();
        let r = analyze_tokens(&hex_prefix_digits);
        assert_eq!(r.encoding, Encoding::Raw);
        assert!(!r.bit_level.exact);
        assert!(r.entropy_bits >= 47.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "reasonable");

        // Varying non-hex prefix `g..l` (6 chars) + 15 random digits (10 chars) -> alphabet ==
        // varying == 16 (power of 2), but per-column alphabets are disjoint: Raw must stay lossy.
        let raw_prefix_digits: Vec<String> = (0..1000)
            .map(|_| {
                let p = char::from(b'g' + (splitmix(&mut s) % 6) as u8);
                let body: String = (0..15)
                    .map(|_| char::from(b'0' + (splitmix(&mut s) % 10) as u8))
                    .collect();
                format!("{p}{body}")
            })
            .collect();
        let r = analyze_tokens(&raw_prefix_digits);
        assert_eq!(r.encoding, Encoding::Raw);
        assert!(!r.bit_level.exact);
        assert!(r.entropy_bits >= 47.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "reasonable");
    }

    #[test]
    fn varying_prefix_and_delimited_variable_length_tokens_measure_random_body() {
        let mut s = 202u64;
        let mut mk_uuid = || {
            let (a, b) = (splitmix(&mut s), splitmix(&mut s));
            let h = format!("{a:016x}{b:016x}");
            let variant = ['8', '9', 'a', 'b'][(b >> 60) as usize & 3];
            format!(
                "{}-{}-4{}-{variant}{}-{}",
                &h[0..8],
                &h[8..12],
                &h[13..16],
                &h[17..20],
                &h[20..32]
            )
        };

        // Low-cardinality varying prefix (`us-` / `eu-`, skewed 80/20) must not fail UUIDv4 columns.
        let region_uuids: Vec<String> = (0..1000)
            .map(|i| {
                let prefix = if i % 5 == 0 { "eu-" } else { "us-" };
                format!("{prefix}{}", mk_uuid())
            })
            .collect();
        let r = analyze_tokens(&region_uuids);
        assert_eq!(r.encoding, Encoding::Raw);
        assert!(r.entropy_bits >= 100.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "excellent");

        // Variable-length `<uid>-<32 hex>` aligns the 32-hex segment cleanly.
        let hexes = random_hex(1000, 32);
        let uid_hex: Vec<String> = hexes
            .iter()
            .enumerate()
            .map(|(i, h)| format!("{}-{h}", i + 1))
            .collect();
        let r = analyze_tokens(&uid_hex);
        assert_eq!(r.encoding, Encoding::Raw);
        assert!(r.entropy_bits >= 100.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "excellent");

        // Multiple delimiters (`user_<uid>-<32 hex>`) pick `-` with the 32-char constant segment.
        let multi_delim: Vec<String> = hexes
            .iter()
            .enumerate()
            .map(|(i, h)| format!("user_{}-{h}", i + 1))
            .collect();
        let r = analyze_tokens(&multi_delim);
        assert!(r.entropy_bits >= 100.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "excellent");

        // Variable-length `<uid>-static` stays extremely poor.
        let weak: Vec<String> = (1..=1000).map(|i| format!("{i}-static")).collect();
        let r = analyze_tokens(&weak);
        assert!(r.entropy_bits < 16.0, "{}", r.entropy_bits);
        assert_eq!(r.rating, "extremely poor");
    }

    fn extract(
        cookie: Option<&str>,
        header: Option<&str>,
        pointer: Option<&str>,
        regex: Option<&str>,
    ) -> Result<Extract, String> {
        Extract::new(
            cookie.map(str::to_owned),
            header.map(str::to_owned),
            pointer.map(str::to_owned),
            regex,
        )
    }

    #[test]
    fn extracts_cookie_header_json_and_regex() {
        let headers = vec![
            ("Set-Cookie".to_owned(), "other=1; Path=/".to_owned()),
            (
                "set-cookie".to_owned(),
                "SID=\"abc123\"; HttpOnly".to_owned(),
            ),
            ("X-Token".to_owned(), "tok-77".to_owned()),
        ];
        let body = br#"{"data":{"token":"zz9"},"n":5}"#;
        let got = |e: Result<Extract, String>| e.expect("extractor").apply(&headers, body);
        assert_eq!(
            got(extract(Some("SID"), None, None, None)).as_deref(),
            Some("abc123")
        );
        assert_eq!(
            got(extract(None, Some("x-token"), None, Some("tok-(\\d+)"))).as_deref(),
            Some("77")
        );
        assert_eq!(
            got(extract(None, None, Some("data.token"), None)).as_deref(),
            Some("zz9")
        );
        assert_eq!(
            got(extract(None, None, Some("/n"), None)).as_deref(),
            Some("5")
        );
        assert_eq!(got(extract(Some("missing"), None, None, None)), None);
        assert!(!extract(Some("SID"), None, None, None).unwrap().reads_body());
        assert!(extract(None, None, Some("/n"), None).unwrap().reads_body());
        assert_eq!(
            extract(None, None, None, None).unwrap_err(),
            "say where the token is: cookie, header, pointer or regex"
        );
        assert_eq!(
            extract(Some("a"), Some("b"), None, None).unwrap_err(),
            "pass only one of cookie or header"
        );
        assert!(
            extract(None, None, None, Some("("))
                .unwrap_err()
                .starts_with("regex: ")
        );
    }

    #[test]
    fn extracted_tokens_are_capped() {
        let long = "a".repeat(MAX_TOKEN + 10);
        let e = extract(None, None, None, Some(".+")).unwrap();
        assert_eq!(
            e.apply(&[], long.as_bytes()).map(|t| t.chars().count()),
            Some(MAX_TOKEN)
        );
    }

    #[test]
    fn token_locations() {
        let headers = head_pairs(
            "HTTP/1.1 200 OK\nSet-Cookie: sid=abc; Path=/\r\nset-cookie: csrf=1\nX-A: b=c",
        );
        assert_eq!(headers[2], ("X-A".to_owned(), "b=c".to_owned()));
        assert_eq!(set_cookie_names(&headers), ["sid", "csrf"]);
        assert_eq!(
            form_regex("csrf.token"),
            r#"name="csrf\.token"[^>]*value="([^"]*)""#
        );
        let html = r#"<input type="hidden" name="csrf.token" value="t0k">"#;
        let re = form_regex("csrf.token");
        let e = extract(None, None, None, Some(re.as_str())).unwrap();
        assert_eq!(e.apply(&[], html.as_bytes()).as_deref(), Some("t0k"));
    }

    #[test]
    fn reports_hex_and_numeric_tokens() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let tokens: Vec<String> = (0..200)
            .map(|_| {
                (0..2)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        format!("{state:016x}")
                    })
                    .collect()
            })
            .collect();
        let r = report_value(&tokens, false);
        assert_eq!(r["encoding"], "hex", "{r}");
        assert!(
            r["char_level"]["detail"]
                .as_array()
                .is_none_or(|d| d.len() <= SHOWN_DETAIL)
        );
        let numeric: Vec<String> = (1..=50).map(|i| i.to_string()).collect();
        let r = report_value(&numeric, false);
        assert_eq!(r["numeric"]["increasing"], true, "{r}");
    }

    #[test]
    fn a_redacted_report_does_not_spell_out_the_tokens() {
        // A constant prefix makes constant bits: each one spells out that bit of every token.
        let toks: Vec<String> = (0..300u32)
            .map(|i| format!("abc0{:08x}", i.wrapping_mul(2_654_435_761)))
            .collect();
        let mut v = report_value(&toks, true);
        redact_report(&mut v);
        assert!(v.get("alphabet").is_none(), "{v}");
        let all = v["bit_level"]["all"]
            .as_array()
            .expect("every bit with full");
        assert_eq!(all.len() as u64, v["bit_level"]["bits"].as_u64().unwrap());
        assert!(
            all.iter()
                .all(|p| p.get("ones").is_none() && p.get("bias").is_some()),
            "{v}"
        );
        assert!(report_value(&toks, false)["bit_level"].get("all").is_none());
        let failing = v["bit_level"]["failing"].as_array().expect("failing bits");
        assert!(!failing.is_empty(), "{v}");
        for p in failing {
            assert!(p.get("ones").is_none(), "{p}");
            let bias = p["bias"].as_f64().expect("bias");
            assert!((0.0..=1.0).contains(&bias), "{p}");
        }
        assert_eq!(failing[0]["pos"], json!(0));
        assert_eq!(failing[0]["bias"], json!(1.0));
    }
}
