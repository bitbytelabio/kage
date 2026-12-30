//! Example scripts and wordlists embedded in the binary.

/// Bundled wordlists as `(name, text)`, every `wordlists/*.txt` sorted by name; scripts iterate
/// them as `wordlists.<name>`.
pub const WORDLISTS: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/wordlists.rs"));

/// Text of the bundled wordlist `name` (`params`, `api`, `common`, ...).
pub fn wordlist(name: &str) -> Option<&'static str> {
    WORDLISTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|&(_, text)| text)
}

/// Bundled example scripts as `(name, source)`, sorted by name; `name` is the file stem in
/// `scripts/`, and each source starts with a `// <description>` line.
pub const EXAMPLES: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/examples.rs"));

/// Up to `count` names closest to `wanted` by edit distance, ties by name.
fn nearest_names(wanted: &str, names: &[&str], count: usize) -> Vec<String> {
    let mut scored: Vec<(usize, &str)> = names
        .iter()
        .map(|&n| (edit_distance(wanted, n), n))
        .collect();
    scored.sort();
    scored
        .into_iter()
        .take(count)
        .map(|(_, n)| n.to_owned())
        .collect()
}

/// Levenshtein distance between two names.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// The source of the bundled example `name`.
///
/// # Errors
///
/// An unknown `name`; the message lists the available names.
pub fn example(name: &str) -> Result<&'static str, String> {
    EXAMPLES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|&(_, source)| source)
        .ok_or_else(|| {
            let names: Vec<&str> = EXAMPLES.iter().map(|&(n, _)| n).collect();
            let nearest = nearest_names(name, &names, 3);
            if nearest.is_empty() {
                format!("unknown example '{name}'; available: {}", names.join(", "))
            } else {
                format!(
                    "unknown example '{name}'; nearest: {}; available: {}",
                    nearest.join(", "),
                    names.join(", ")
                )
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn examples_are_sorted_and_described() {
        assert!(EXAMPLES.windows(2).all(|w| w[0].0 < w[1].0));
        for (name, source) in EXAMPLES {
            assert!(source.starts_with("// "), "{name} lacks a description line");
        }
    }

    #[test]
    fn wordlists_are_sorted_and_found_by_name() {
        assert!(
            WORDLISTS.windows(2).all(|w| w[0].0 < w[1].0),
            "sorted by name"
        );
        assert!(WORDLISTS.iter().all(|(n, t)| wordlist(n) == Some(*t)));
        assert_eq!(wordlist("nope"), None);
    }

    #[test]
    fn unknown_example_lists_names() {
        let err = example("nope").unwrap_err();
        assert!(
            err.starts_with("unknown example 'nope'; nearest: "),
            "{err}"
        );
        assert!(err.contains("available: auth-probe, "), "{err}");
    }
}
