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
            format!("unknown example '{name}'; available: {}", names.join(", "))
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
            err.starts_with("unknown example 'nope'; available: backslash-diff, "),
            "{err}"
        );
    }
}
