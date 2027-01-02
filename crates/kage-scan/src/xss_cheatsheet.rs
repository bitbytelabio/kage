//! PortSwigger's XSS cheat sheet (`data/xss-cheatsheet-data`), embedded by `build.rs`.
//! `impossible.json` (unsolved labs, no vectors) is left out.

use std::collections::HashMap;

/// The vector works in Chrome.
pub const BROWSER_CHROME: u8 = 1;
/// The vector works in Firefox.
pub const BROWSER_FIREFOX: u8 = 2;
/// The vector works in Safari.
pub const BROWSER_SAFARI: u8 = 4;
/// The vector works in Edge.
pub const BROWSER_EDGE: u8 = 8;

/// One cheat-sheet vector. String fields the source entry lacks are `""`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vector {
    /// The category slug (file stem with `_` → `-`), one of [`CATEGORIES`].
    pub category: &'static str,
    pub description: &'static str,
    pub code: &'static str,
    /// `BROWSER_*` bits; 0 = no current browser (old-browser vectors).
    pub browsers: u8,
    /// The vector needs a user action.
    pub interaction: bool,
    /// `events`: the element name (`xss` = a custom tag); `""` otherwise.
    pub tag: &'static str,
    /// `events`: the handler attribute; `""` otherwise.
    pub event: &'static str,
    /// The injection context the data names (`js_string_single`, `attribute_double`, …).
    pub context: &'static str,
    /// The URL fragment the vector needs.
    pub hash: &'static str,
    /// PortSwigger's demo URL.
    pub url: &'static str,
    /// `content-types` / `response-content-types`: the content type the vector targets.
    pub content_type: &'static str,
    /// `angularjs`: the version range text; `vuejs`: the major version; `prototype-pollution`:
    /// the affected library versions.
    pub version: &'static str,
    /// Inclusive packed ([`version`]) version intervals the vector works in; empty = no version
    /// range.
    pub ranges: &'static [(u32, u32)],
    /// `angularjs` / `vuejs`: `reflected` or `dom`.
    pub kind: &'static str,
    /// `angularjs` / `vuejs`: the vector works under a Content-Security-Policy.
    pub csp: bool,
    /// `prototype-pollution`: markup that loads the gadget library.
    pub setup: &'static str,
}

/// Category slugs, sorted.
pub const CATEGORIES: &[&str] = include!(concat!(env!("OUT_DIR"), "/xss_categories.rs"));
/// Every vector, grouped by category in [`CATEGORIES`] order, in file order within one.
pub const VECTORS: &[Vector] = include!(concat!(env!("OUT_DIR"), "/xss_vectors.rs"));

const BROWSERS: [(u8, &str); 4] = [
    (BROWSER_CHROME, "chrome"),
    (BROWSER_FIREFOX, "firefox"),
    (BROWSER_SAFARI, "safari"),
    (BROWSER_EDGE, "edge"),
];

/// What a vector must satisfy; the default lets every vector through.
#[derive(Debug, Default, Clone, Copy)]
pub struct Filter<'a> {
    /// `BROWSER_*` bits the vector must all work in.
    pub browsers: u8,
    pub no_interaction: bool,
    /// Only vectors that need no URL fragment.
    pub no_hash: bool,
    /// The element name, any case.
    pub tag: Option<&'a str>,
    pub event: Option<&'a str>,
    pub context: Option<&'a str>,
    /// A packed version ([`version`]) the vector's range must include.
    pub version: Option<u32>,
    pub kind: Option<&'a str>,
    pub csp: Option<bool>,
}

impl Vector {
    /// "chrome", "firefox", "safari", "edge" in that order, for the browsers it works in.
    pub fn browser_names(&self) -> Vec<&'static str> {
        BROWSERS
            .into_iter()
            .filter(|(bit, _)| self.browsers & bit != 0)
            .map(|(_, name)| name)
            .collect()
    }

    pub fn fits(&self, f: &Filter<'_>) -> bool {
        self.browsers & f.browsers == f.browsers
            && !(f.no_interaction && self.interaction)
            && !(f.no_hash && !self.hash.is_empty())
            && f.tag.is_none_or(|t| self.tag.eq_ignore_ascii_case(t))
            && f.event.is_none_or(|e| self.event == e)
            && f.context.is_none_or(|c| self.context == c)
            && f.version
                .is_none_or(|v| self.ranges.iter().any(|&(lo, hi)| lo <= v && v <= hi))
            && f.kind.is_none_or(|k| self.kind == k)
            && f.csp.is_none_or(|c| self.csp == c)
    }
}

/// `chrome` / `firefox` / `safari` / `edge` (any case) → its bit; `""` or `any` → 0 (no
/// filter); else `None`.
pub fn browser(name: &str) -> Option<u8> {
    let name = name.to_ascii_lowercase();
    if name.is_empty() || name == "any" {
        return Some(0);
    }
    BROWSERS
        .into_iter()
        .find(|(_, n)| *n == name)
        .map(|(bit, _)| bit)
}

/// `1.4.7` → `1_004_007`, `2` → `2_000_000` (an optional leading `v`); `None` for more than
/// three parts, a part of 1000 or more, or a non-digit.
pub fn version(s: &str) -> Option<u32> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let mut parts = s.split('.');
    let mut packed = 0;
    for _ in 0..3 {
        let n = match parts.next() {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u32>().ok().filter(|n| *n < 1000)?
            }
            Some(_) => return None,
            None => 0,
        };
        packed = packed * 1000 + n;
    }
    parts.next().is_none().then_some(packed)
}

/// Vectors of `category` (`all`: every category, in [`CATEGORIES`] order) that fit `f`.
///
/// # Errors
/// `category` is neither `all` nor one of [`CATEGORIES`]. Without cheat sheets every name is
/// accepted and selects nothing.
pub fn select<'a>(
    category: &str,
    f: Filter<'a>,
) -> Result<impl Iterator<Item = &'static Vector> + use<'a>, String> {
    // `None` = every category; borrowing the 'static slug keeps the iterator free of `category`.
    let only: Option<&'static str> = if category == "all" || VECTORS.is_empty() {
        None
    } else {
        Some(
            CATEGORIES
                .iter()
                .copied()
                .find(|c| *c == category)
                .ok_or_else(|| {
                    format!(
                        "unknown XSS cheat sheet category {category:?}; categories: all, {}",
                        CATEGORIES.join(", ")
                    )
                })?,
        )
    };
    Ok(VECTORS
        .iter()
        .filter(move |v| only.is_none_or(|c| v.category == c) && v.fits(&f)))
}

/// The distinct non-empty `tag`s of `vectors`, most vectors first, then by name.
pub fn ranked_tags(vectors: &[&'static Vector]) -> Vec<&'static str> {
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    for v in vectors.iter().filter(|v| !v.tag.is_empty()) {
        *counts.entry(v.tag).or_default() += 1;
    }
    let mut tags: Vec<_> = counts.into_iter().collect();
    tags.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    tags.into_iter().map(|(t, _)| t).collect()
}

/// A library with prototype-pollution gadgets in the `prototype-pollution` category.
#[derive(Debug, Clone, Copy)]
pub struct Gadget {
    pub name: &'static str,
    /// Regex matching markup or script that loads the library.
    pub detect: &'static str,
    /// The `library` names of its vectors in the cheat sheet.
    pub libraries: &'static [&'static str],
}

/// Every library of the `prototype-pollution` category, each vector's library in exactly one.
pub const GADGETS: &[Gadget] = &[
    Gadget {
        name: "jQuery",
        detect: r"(?i)\bjquery(?:[.-][0-9][0-9a-z.-]*)?(?:\.min)?\.js|/\*!\s*jQuery v[0-9]",
        libraries: &[
            "$(html) jQuery",
            "$(x).off jQuery",
            "$(x).on jQuery",
            "$.get jQuery",
            "$.getScript jQuery",
        ],
    },
    Gadget {
        name: "Adobe Dynamic Tag Management",
        detect: r"(?i)assets\.adobedtm\.com/",
        libraries: &["Adobe Dynamic Tag Management"],
    },
    Gadget {
        name: "Akamai Boomerang",
        detect: r"(?i)\bboomerang(?:[.-][0-9a-z.-]+)?\.js|\bBOOMR\.init\b",
        libraries: &["Akamai Boomerang"],
    },
    Gadget {
        name: "Closure",
        detect: r"(?i)closure/goog/base\.js|\bgoog\.require\(",
        libraries: &["Closure"],
    },
    Gadget {
        name: "DOMPurify",
        detect: r"(?i)\bpurify(?:\.min)?\.js|\bDOMPurify\.sanitize\(",
        libraries: &["DOMPurify"],
    },
    Gadget {
        name: "Embedly Cards",
        detect: r"(?i)cdn\.embedly\.com/|embed\.redditmedia\.com/widgets/platform\.js|\bembedly-card\b",
        libraries: &["Embedly Cards"],
    },
    Gadget {
        name: "Google reCAPTCHA",
        detect: r"(?i)(?:google\.com|recaptcha\.net)/recaptcha/",
        libraries: &["Google reCAPTCHA"],
    },
    Gadget {
        name: "Knockout.js",
        detect: r"(?i)\bknockout(?:-[0-9][0-9.]*)?(?:-min|\.min)?\.js|/knockout/[0-9]",
        libraries: &["Knockout.js"],
    },
    Gadget {
        name: "Lodash",
        detect: r"(?i)\blodash(?:\.core)?(?:\.min)?\.js|/lodash(?:\.js)?[@/][0-9]",
        libraries: &["Lodash"],
    },
    Gadget {
        name: "Marionette.js / Backbone.js",
        detect: r"(?i)\bbackbone(?:-min|\.min)?\.js|backbone\.marionette|/backbone(?:\.js)?[@/][0-9]",
        libraries: &["Marionette.js / Backbone.js"],
    },
    Gadget {
        name: "Segment Analytics.js",
        detect: r"(?i)cdn\.segment\.(?:com|io)/analytics",
        libraries: &["Segment Analytics.js"],
    },
    Gadget {
        name: "Tealium Universal Tag",
        detect: r"(?i)tags\.tiqcdn\.com/utag/|/utag\.js\b",
        libraries: &["Tealium Universal Tag"],
    },
    Gadget {
        name: "Twitter Universal Website Tag",
        detect: r"(?i)static\.ads-twitter\.com/uwt\.js",
        libraries: &["Twitter Universal Website Tag"],
    },
    Gadget {
        name: "Wistia Embedded Video",
        detect: r"(?i)fast\.wistia\.(?:com|net)/",
        libraries: &["Wistia Embedded Video"],
    },
    Gadget {
        name: "js-xss",
        detect: r"(?i)/js-xss/|\bfilterXSS\(",
        libraries: &["js-xss"],
    },
    Gadget {
        name: "sanitize-html",
        detect: r"(?i)\bsanitize-html(?:\.min)?\.js|/sanitize-html[@/][0-9]",
        libraries: &["sanitize-html"],
    },
];

impl Gadget {
    /// Its `prototype-pollution` vectors.
    pub fn vectors(&self) -> impl Iterator<Item = &'static Vector> + use<> {
        let libraries = self.libraries;
        VECTORS.iter().filter(move |v| {
            v.category == "prototype-pollution" && libraries.contains(&v.description)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_and_vectors_agree() {
        assert!(!CATEGORIES.contains(&"impossible"));
        for c in CATEGORIES {
            assert!(
                VECTORS.iter().any(|v| v.category == *c),
                "{c} has no vectors"
            );
        }
        for v in VECTORS {
            assert!(CATEGORIES.contains(&v.category), "{:?}", v.code);
        }
    }

    #[test]
    fn events_have_tag_and_event() {
        for v in VECTORS.iter().filter(|v| v.category == "events") {
            assert!(!v.code.contains("<*"), "{:?}", v.code);
            assert!(!v.tag.is_empty() && !v.event.is_empty(), "{:?}", v.code);
            assert!(
                v.tag
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    && v.code.to_ascii_lowercase().contains(&format!("<{}", v.tag)),
                "element {:?} is not a tag of {:?}",
                v.tag,
                v.code
            );
        }
    }

    #[test]
    fn versions() {
        assert_eq!(version("1.4.7"), Some(1_004_007));
        assert_eq!(version("v1.4.7"), Some(1_004_007));
        assert_eq!(version("2"), Some(2_000_000));
        assert_eq!(version("x"), None);
        assert_eq!(version("1.2.3.4"), None);
        assert_eq!(version("1.1000"), None);
    }

    #[test]
    fn framework_selection() {
        let ng: Vec<_> = select(
            "angularjs",
            Filter {
                version: version("1.4.7"),
                kind: Some("reflected"),
                csp: Some(false),
                ..Filter::default()
            },
        )
        .expect("angularjs")
        .collect();
        assert_eq!(ng.len(), 1, "{ng:?}");
        assert_eq!(ng[0].description, "AngularJS 1.4.0 - 1.4.9");

        let modern = select(
            "angularjs",
            Filter {
                version: version("1.7.0"),
                ..Filter::default()
            },
        )
        .expect("angularjs");
        assert!(modern.map(|v| v.version).any(|r| r.starts_with(">=1.6.0")));

        let vue: Vec<_> = select(
            "vuejs",
            Filter {
                version: version("2.6.14"),
                ..Filter::default()
            },
        )
        .expect("vuejs")
        .collect();
        assert!(!vue.is_empty());
        assert!(vue.iter().all(|v| v.version == "2"));
    }

    #[test]
    fn event_selection_and_errors() {
        let img = select(
            "events",
            Filter {
                browsers: BROWSER_CHROME,
                no_interaction: true,
                tag: Some("img"),
                ..Filter::default()
            },
        )
        .expect("events");
        assert!(img.count() > 0);
        let err = select("nope", Filter::default()).err().expect("unknown");
        assert!(
            err.starts_with("unknown XSS cheat sheet category \"nope\""),
            "{err}"
        );
        assert_eq!(browser("Firefox"), Some(BROWSER_FIREFOX));
        assert_eq!(browser("any"), Some(0));
        assert_eq!(browser("opera"), None);
    }

    #[test]
    fn gadgets_cover_prototype_pollution() {
        for v in VECTORS
            .iter()
            .filter(|v| v.category == "prototype-pollution")
        {
            let owners = GADGETS
                .iter()
                .filter(|g| g.libraries.contains(&v.description))
                .count();
            assert_eq!(owners, 1, "{}", v.description);
        }
        for g in GADGETS {
            let re = regex::Regex::new(g.detect).expect(g.name);
            let vectors: Vec<_> = g.vectors().collect();
            assert!(!vectors.is_empty(), "{} has no vectors", g.name);
            assert!(
                vectors.iter().any(|v| re.is_match(v.setup)),
                "{} detect misses its setup",
                g.name
            );
        }
    }

    #[test]
    fn content_types_and_response_content_types_keep_all_entries() {
        let ct: Vec<_> = select("content-types", Filter::default())
            .expect("content-types")
            .collect();
        assert_eq!(ct.len(), 12, "all 12 content-types must be preserved");
        for want in ["application/xml", "text/xml", "image/svg+xml", "text/vtt"] {
            assert!(
                ct.iter().any(|v| v.content_type == want),
                "missing {want} in content-types"
            );
        }

        let rct: Vec<_> = select("response-content-types", Filter::default())
            .expect("response-content-types")
            .collect();
        assert_eq!(
            rct.len(),
            6,
            "all 6 response-content-types must be preserved"
        );
        let edge_count = select(
            "response-content-types",
            Filter {
                browsers: BROWSER_EDGE,
                ..Filter::default()
            },
        )
        .expect("edge")
        .count();
        let safari_count = select(
            "response-content-types",
            Filter {
                browsers: BROWSER_SAFARI,
                ..Filter::default()
            },
        )
        .expect("safari")
        .count();
        assert_eq!(edge_count, 3);
        assert_eq!(safari_count, 2);
    }

    #[test]
    fn angularjs_disjoint_ranges_do_not_match_patched_1_2_30_to_32() {
        for patched in ["1.2.30", "1.2.31", "1.2.32"] {
            let hits: Vec<_> = select(
                "angularjs",
                Filter {
                    version: version(patched),
                    csp: Some(false),
                    ..Filter::default()
                },
            )
            .expect("angularjs")
            .collect();
            assert!(
                hits.is_empty(),
                "patched AngularJS {patched} must not match disjoint 1.2.27-1.2.29/1.3.0-1.3.20 vectors: {hits:?}"
            );
        }
        // Boundary versions on either side of the gap still match the disjoint vectors.
        for vuln in ["1.2.27", "1.2.29", "1.3.0", "1.3.20"] {
            let hits: Vec<_> = select(
                "angularjs",
                Filter {
                    version: version(vuln),
                    csp: Some(false),
                    ..Filter::default()
                },
            )
            .expect("angularjs")
            .collect();
            assert!(
                hits.iter()
                    .any(|v| v.version == "1.2.27-1.2.29/1.3.0-1.3.20"),
                "AngularJS {vuln} should match 1.2.27-1.2.29/1.3.0-1.3.20"
            );
        }
    }
}
