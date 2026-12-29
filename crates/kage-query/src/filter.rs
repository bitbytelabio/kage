//! HTTP history filter settings: Burp-style gates (request type, MIME type, status class, file
//! extension) as terms of the query language, ANDed with what the user types.
//!
//! [`FilterSettings`] is persisted as JSON by the desktop, so its field names and serde
//! defaults are a storage format.

use serde::{Deserialize, Serialize};

use crate::TextOpts;
use crate::mime::{MIMES, Mime};

/// The status classes the settings panel lists: label and first code.
pub const STATUSES: [(&str, i32); 4] = [("2xx", 200), ("3xx", 300), ("4xx", 400), ("5xx", 500)];

/// The settings panel's state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterSettings {
    /// Only URLs the scope includes (applied by the caller, which holds the scope).
    pub in_scope: bool,
    /// Hide exchanges without a response (`s == 0`).
    pub hide_empty: bool,
    /// Only exchanges with a query string, or a POST/PUT/PATCH body.
    pub params_only: bool,
    /// Shown MIME classes, indexed like [`MIMES`].
    pub mime: [bool; 9],
    /// Shown status classes, indexed like [`STATUSES`]; other codes are never status-filtered.
    pub status: [bool; 4],
    /// Only show the extensions in `show_only_ext`.
    pub show_only: bool,
    /// Extensions `show_only` keeps, separated by commas or spaces (a leading `.` is ignored).
    pub show_only_ext: String,
    /// Hide the extensions in `hide_ext`.
    pub hide: bool,
    /// Extensions `hide` drops, in the form of `show_only_ext`.
    pub hide_ext: String,
    /// The search text is a regex.
    pub regex: bool,
    /// The search text matches case-sensitively.
    pub case: bool,
    /// Hide what the search text matches instead.
    pub negative: bool,
    /// Search text also searches request and response heads and bodies (kaged checks those).
    pub deep: bool,
}

impl Default for FilterSettings {
    fn default() -> Self {
        Self {
            in_scope: false,
            hide_empty: false,
            params_only: false,
            mime: MIMES.map(|(m, _)| !matches!(m, Mime::Css | Mime::Images | Mime::Fonts)),
            status: [true; 4],
            show_only: false,
            show_only_ext: "asp,aspx,jsp,php".into(),
            hide: false,
            hide_ext: "js,gif,jpg,png,css".into(),
            regex: false,
            case: false,
            negative: false,
            deep: false,
        }
    }
}

/// `"js, .PNG css"` → `["js", "png", "css"]`.
fn ext_list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect()
}

impl FilterSettings {
    /// One line describing what the settings hide, for the filter bar.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.in_scope {
            parts.push("In-scope only".to_owned());
        }
        if self.hide_empty {
            parts.push("Hiding items without responses".to_owned());
        }
        if self.params_only {
            parts.push("Parameterized only".to_owned());
        }
        let hidden_mimes: Vec<&str> = MIMES
            .iter()
            .zip(self.mime)
            .filter(|(_, on)| !on)
            .map(|((_, label), _)| *label)
            .collect();
        if !hidden_mimes.is_empty() {
            parts.push(format!("Hiding {}", hidden_mimes.join(", ")));
        }
        let hidden_status: Vec<&str> = STATUSES
            .iter()
            .zip(self.status)
            .filter(|(_, on)| !on)
            .map(|((label, _), _)| *label)
            .collect();
        if !hidden_status.is_empty() {
            parts.push(format!("Hiding {}", hidden_status.join(", ")));
        }
        let show = ext_list(&self.show_only_ext);
        if self.show_only && !show.is_empty() {
            parts.push(format!("Only .{}", show.join(", .")));
        }
        let hide = ext_list(&self.hide_ext);
        if self.hide && !hide.is_empty() {
            parts.push(format!("Hiding .{}", hide.join(", .")));
        }
        if parts.is_empty() {
            "Showing all items".to_owned()
        } else {
            parts.join(" · ")
        }
    }

    /// The settings as query terms, ANDed before the search text. `in_scope` adds no term.
    #[must_use]
    pub fn query(&self) -> String {
        let mut terms: Vec<String> = Vec::new();
        if self.hide_empty {
            terms.push("-status:0".into());
        }
        if self.params_only {
            terms.push("params:yes".into());
        }
        let hidden: Vec<&str> = MIMES
            .iter()
            .zip(self.mime)
            .filter(|(_, on)| !on)
            .map(|((m, _), _)| m.name())
            .collect();
        if !hidden.is_empty() {
            terms.push(format!("-class:{}", hidden.join(",")));
        }
        let hidden: Vec<&str> = STATUSES
            .iter()
            .zip(self.status)
            .filter(|(_, on)| !on)
            .map(|((label, _), _)| *label)
            .collect();
        if !hidden.is_empty() {
            terms.push(format!("-status:{}", hidden.join(",")));
        }
        let show = ext_list(&self.show_only_ext);
        if self.show_only && !show.is_empty() {
            terms.push(format!("ext:{}", show.join(",")));
        }
        let hide = ext_list(&self.hide_ext);
        if self.hide && !hide.is_empty() {
            terms.push(format!("-ext:{}", hide.join(",")));
        }
        terms.join(" ")
    }

    /// How the search text's bare words match.
    #[must_use]
    pub fn text_opts(&self) -> TextOpts {
        TextOpts {
            regex: self.regex,
            case: self.case,
            negative: self.negative,
            deep: self.deep,
        }
    }
}

/// The settings' terms (`gates`) ANDed with what the user typed.
pub fn combine(gates: &str, user: &str) -> String {
    let (gates, user) = (gates.trim(), user.trim());
    match (gates.is_empty(), user.is_empty()) {
        (_, true) => gates.to_owned(),
        (true, false) => user.to_owned(),
        (false, false) => format!("{gates} ({user})"),
    }
}

/// The filter bar's help: the query keys.
pub const QUERY_HELP: &str = "Words match URL, method, MIME type, tag, note and tool.\n\
host:  method:  status:4xx,500,>=400  ext:php  mime:  class:json  tag:  tool:proxy\n\
path:  url:  query:  len:>1000  id:  parent:  params:yes\n\
edited:yes|req|resp  dropped:yes  original:text (the request before it was edited)\n\
proto:2  ip:10.0.  tls:yes\n\
hl:red|any|none  note:text|any|none\n\
Headers and bodies (checked by kaged): req:  resp:  body:  header:  reqbody:  respbody:\n\
reqheader:  respheader:  any:  — a value, /regex/ or /regex/ism; quote values with spaces\n\
Combine with AND (or a space), OR, NOT or -term, and ( ). Commas OR values: method:GET,POST\n\
Quote a word with a colon to search it as text: \"a:b\"";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_become_query_terms() {
        let d = FilterSettings::default();
        assert_eq!(d.query(), "-class:css,image,font");
        let exts = FilterSettings {
            show_only: true,
            hide: true,
            ..FilterSettings::default()
        };
        assert_eq!(
            exts.query(),
            "-class:css,image,font ext:asp,aspx,jsp,php -ext:js,gif,jpg,png,css"
        );
        let gates = FilterSettings {
            hide_empty: true,
            params_only: true,
            status: [true, false, true, false],
            ..FilterSettings::default()
        };
        assert_eq!(
            gates.query(),
            "-status:0 params:yes -class:css,image,font -status:3xx,5xx"
        );
        assert_eq!(combine("a b", ""), "a b");
        assert_eq!(combine("", " x "), "x");
        assert_eq!(combine("a", "x OR y"), "a (x OR y)");
    }

    #[test]
    fn settings_keep_their_stored_shape() {
        let stored = serde_json::to_value(FilterSettings::default()).expect("serializes");
        let mut keys: Vec<&str> = stored
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "case",
                "deep",
                "hide",
                "hide_empty",
                "hide_ext",
                "in_scope",
                "mime",
                "negative",
                "params_only",
                "regex",
                "show_only",
                "show_only_ext",
                "status",
            ]
        );
        let partial: FilterSettings =
            serde_json::from_str(r#"{"hide_empty":true}"#).expect("missing fields default");
        assert_eq!(
            partial,
            FilterSettings {
                hide_empty: true,
                ..FilterSettings::default()
            }
        );
    }
}
