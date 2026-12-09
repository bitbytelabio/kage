//! Example scripts and wordlists embedded in the binary.

/// Bundled wordlists as `(name, text)`; scripts iterate them as `wordlists.<name>`.
pub(crate) const WORDLISTS: &[(&str, &str)] = &[
    ("common", include_str!("../wordlists/common.txt")),
    ("quickhits", include_str!("../wordlists/quickhits.txt")),
    ("api", include_str!("../wordlists/api.txt")),
    ("params", include_str!("../wordlists/params.txt")),
    ("extensions", include_str!("../wordlists/extensions.txt")),
    ("subdomains", include_str!("../wordlists/subdomains.txt")),
    ("passwords", include_str!("../wordlists/passwords.txt")),
    (
        "passwords_short",
        include_str!("../wordlists/passwords_short.txt"),
    ),
    ("usernames", include_str!("../wordlists/usernames.txt")),
    ("names", include_str!("../wordlists/names.txt")),
    (
        "special_chars",
        include_str!("../wordlists/special_chars.txt"),
    ),
    ("headers", include_str!("../wordlists/headers.txt")),
    ("crawl_seeds", include_str!("../wordlists/crawl_seeds.txt")),
];

/// Text of the bundled wordlist `name` (`params`, `api`, `common`, ...).
pub fn wordlist(name: &str) -> Option<&'static str> {
    WORDLISTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|&(_, text)| text)
}

/// Bundled example scripts as `(name, source)`, sorted by name; `name` is the file stem in
/// `scripts/`, and each source starts with a `// <description>` line.
pub const EXAMPLES: &[(&str, &str)] = &[
    (
        "backslash-diff",
        include_str!("../scripts/backslash-diff.rhai"),
    ),
    (
        "backslash-transform",
        include_str!("../scripts/backslash-transform.rhai"),
    ),
    ("basic", include_str!("../scripts/basic.rhai")),
    ("bruteforce", include_str!("../scripts/bruteforce.rhai")),
    (
        "cache-fat-get",
        include_str!("../scripts/cache-fat-get.rhai"),
    ),
    (
        "cache-unkeyed-param",
        include_str!("../scripts/cache-unkeyed-param.rhai"),
    ),
    ("csrf-chain", include_str!("../scripts/csrf-chain.rhai")),
    ("debug", include_str!("../scripts/debug.rhai")),
    ("decorators", include_str!("../scripts/decorators.rhai")),
    ("fuzz-params", include_str!("../scripts/fuzz-params.rhai")),
    (
        "header-discovery",
        include_str!("../scripts/header-discovery.rhai"),
    ),
    ("micro-crawl", include_str!("../scripts/micro-crawl.rhai")),
    (
        "multiple-parameters",
        include_str!("../scripts/multiple-parameters.rhai"),
    ),
    ("numbers", include_str!("../scripts/numbers.rhai")),
    ("param-bucket", include_str!("../scripts/param-bucket.rhai")),
    (
        "param-discovery",
        include_str!("../scripts/param-discovery.rhai"),
    ),
    (
        "race-single-packet-attack",
        include_str!("../scripts/race-single-packet-attack.rhai"),
    ),
    (
        "race-threaded",
        include_str!("../scripts/race-threaded.rhai"),
    ),
    ("recursive", include_str!("../scripts/recursive.rhai")),
    ("replay", include_str!("../scripts/replay.rhai")),
    (
        "smuggle-cl-te",
        include_str!("../scripts/smuggle-cl-te.rhai"),
    ),
    ("smuggle-cl0", include_str!("../scripts/smuggle-cl0.rhai")),
    (
        "smuggle-detect",
        include_str!("../scripts/smuggle-detect.rhai"),
    ),
    (
        "smuggle-h2-cl",
        include_str!("../scripts/smuggle-h2-cl.rhai"),
    ),
    (
        "smuggle-h2-te",
        include_str!("../scripts/smuggle-h2-te.rhai"),
    ),
    (
        "smuggle-h2-tunnel",
        include_str!("../scripts/smuggle-h2-tunnel.rhai"),
    ),
    (
        "smuggle-pause",
        include_str!("../scripts/smuggle-pause.rhai"),
    ),
    (
        "smuggle-te-cl",
        include_str!("../scripts/smuggle-te-cl.rhai"),
    ),
    ("timing", include_str!("../scripts/timing.rhai")),
    ("timing-state", include_str!("../scripts/timing-state.rhai")),
];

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
    fn unknown_example_lists_names() {
        let err = example("nope").unwrap_err();
        assert!(
            err.starts_with("unknown example 'nope'; available: backslash-diff, "),
            "{err}"
        );
    }
}
