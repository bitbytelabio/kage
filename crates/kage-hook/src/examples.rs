//! Ready-made tamper hooks, after Burp's default match-and-replace rules, embedded from
//! `scripts/*.rhai`.

/// A bundled hook: its label, the phase it runs in and its source, whose first line is a
/// `// <description>` comment.
#[derive(Clone, Copy, Debug)]
pub struct Example {
    pub name: &'static str,
    pub phase: &'static str,
    pub source: &'static str,
}

impl Example {
    /// The description on the source's first line.
    pub fn description(&self) -> &'static str {
        let first = self.source.lines().next().unwrap_or_default();
        first.strip_prefix("// ").unwrap_or(first)
    }
}

macro_rules! example {
    ($name:literal, $phase:literal, $file:literal) => {
        Example {
            name: $name,
            phase: $phase,
            source: include_str!(concat!("../scripts/", $file, ".rhai")),
        }
    };
}

/// The bundled hooks, request hooks first, in menu order.
pub const EXAMPLES: &[Example] = &[
    example!("Emulate Edge", "request", "emulate-edge"),
    example!("Emulate iOS", "request", "emulate-ios"),
    example!("Emulate Android", "request", "emulate-android"),
    example!("Require non-cached response", "request", "no-cache"),
    example!("Hide Referer header", "request", "hide-referer"),
    example!(
        "Require non-compressed responses",
        "request",
        "no-compression"
    ),
    example!("Rewrite Host header", "request", "rewrite-host"),
    example!("Add spoofed CORS origin", "request", "spoof-origin"),
    example!("Spoof client IP", "request", "spoof-client-ip"),
    example!("Ignore cookies", "response", "ignore-cookies"),
    example!("Remove HSTS headers", "response", "strip-hsts"),
    example!(
        "Disable browser XSS protection",
        "response",
        "disable-xss-protection"
    ),
    example!("Remove CSP headers", "response", "strip-csp"),
    example!(
        "Unhide hidden form fields",
        "response",
        "unhide-hidden-fields"
    ),
];
