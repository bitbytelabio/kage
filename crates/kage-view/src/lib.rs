//! Agent views of captured traffic, shared by the `kage` CLI, `kaged` and embedders.
//!
//! - [`text`]: clipping, `--grep` with context, `--range`, hard wrapping below omp's column
//!   cap, untrusted fences, Markdown code fences and JSON pretty-printing.
//! - [`redact`]: credential header redaction and the masked form of vault secrets.
//! - [`spans`]: where values to hide stand in a text, overlapping ones taken together.
//! - [`handle`]: the `kage://` handle grammar.
//! - [`exchange`]: the clipped text view of one exchange.
//! - [`pretty`]: message bodies pretty-printed by content type (JSON and GraphQL, XML and
//!   HTML, JavaScript and CSS) and the readable text of an HTML page.
//! - [`inspector`]: the parameters, cookies and headers of one message or WebSocket frame.
//! - [`bytes`]: hex dumps, hex pairs and visible control characters, with their parsers.

#![forbid(unsafe_code)]

pub mod bytes;
pub mod exchange;
pub mod handle;
pub mod inspector;
pub mod json_spans;
pub mod jwt;
pub mod pretty;
pub mod redact;
pub mod spans;
pub mod text;

pub use exchange::{ExchangeView, HeadersMode, Part, PartView, ViewOptions, render_exchange};
pub use handle::{Handle, HandleError, Kind};
pub use pretty::{content_type_of, html_text, pretty_body, pretty_message};
pub use redact::{SECRET_SHOWN, is_credential_header, mask_secret, redact_head, redact_value};
pub use text::{
    DEFAULT_CLIP, MAX_CLIP, WRAP_WIDTH, clip, fence, fence_as, grep_lines, longest_run, md_fence,
    one_line, parse_range, pretty_for_grep, pretty_json, wrap,
};
