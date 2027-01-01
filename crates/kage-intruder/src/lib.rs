//! Turbo Intruder ported to Rust, scripted in [Rhai](https://rhai.rs) instead of Python.
//!
//! Derived from PortSwigger Turbo Intruder (Apache-2.0, releases up to 1.62); see `NOTICE`.
//!
//! A script defines `fn queue_requests(target, wordlists)` and
//! `fn handle_response(req, interesting)`, and optionally `fn completed(requests)` (called with
//! every row once all engines finished) and `fn decorators()`. Top-level statements run once,
//! before `queue_requests`. [`run`] runs a script to the end and returns the table rows.
//!
//! `table`, `target` and `wordlists` are reserved names visible everywhere, functions included:
//!
//! - `target.req` (the base request, Latin-1 text), `target.raw_req` (BLOB), `target.endpoint`,
//!   `target.base_input`, `target.run_id` (random, stored with every request a gate released);
//! - `wordlists.<name>`, bundled wordlists iterated with `for w in wordlists.<name>`:
//!   `common`, `quickhits`, `api`, `params`, `extensions`, `subdomains`, `passwords`,
//!   `passwords_short`, `usernames`, `names`, `special_chars` (from SecLists), `headers`
//!   (request header names from Param Miner; a few lines carry a value template after `~`,
//!   as in `x-forwarded-host~%s.%h`) and `crawl_seeds`, plus any `RunConfig::extra_wordlists`;
//!   besides `wordlists.observed_words`
//!   and `wordlists.clipboard` (always empty), and `wordlists.bruteforce.generate(seed,
//!   count)`, returning `#{ next, words }`;
//! - `table.add(req)` adds a request to the results.
//!
//! `request_engine(#{ endpoint: ..., ... })` (or `request_engine(endpoint)`) creates an engine.
//! Options: `engine` (`"threaded"` or `"http2"`), `concurrent_connections`,
//! `requests_per_connection`, `pipeline`, `max_queue_size`, `timeout`,
//! `max_retries_per_request`, `idle_timeout`, `callback`, `read_callback` (threaded),
//! `read_size`, `resume_ssl`, `auto_start`, `explode_on_early_read`, `warm_local_connection`,
//! `fat_packet` and `verify_certificates` (`timeout` 1–86400 s, `read_size` 1–1048576 bytes).
//! An engine has:
//!
//! - `queue(template)`, `queue(template, payloads)`, `queue(template, payloads, opts)`: each
//!   `%s` in `template` takes one payload, and `$randomplz` a fresh random value. Options:
//!   `learn`, `callback`, `gate`, `label`, `pause_before`, `pause_time`, `pause_marker`
//!   (threaded), `delay` (gated HTTP/2, max 3600000 ms), `fix_content_length` and `kettled` (HTTP/2, Turbo
//!   Intruder's `kettled=True`: keeps connection-specific fields such as `transfer-encoding`,
//!   lets `:method`/`:path`/`:scheme`/`:authority` lines replace the implied pseudo-headers,
//!   and decodes `^~` (CR LF), `^r`, `^n`, `^0`, `^s` (space), `^xNN` and `^^` in field names
//!   and values; unlike upstream, names are still lowercased and values trimmed before
//!   decoding, and a bad escape makes `queue` throw);
//! - `send(template)`, `send(template, payloads)`, `send(template, payloads, opts)`: queues
//!   one request ahead of the backlog and returns its `Request` once answered (a failed one
//!   has `status` 0 and `error` set), running other callbacks meanwhile; the request never
//!   reaches a callback. Options as `queue` without `gate`, `callback`, `delay`,
//!   `pause_before`, `pause_time`, `pause_marker`; `repeat_of: gate` marks it as
//!   the lone repeat of the requests that gate released, all answered by then; throws on an
//!   engine with an unopened gate;
//! - `open_gate(name)`: a threaded gate sends every request's last byte together; an HTTP/2
//!   gate sends its requests as one single-packet attack; `max_gated` is how many requests
//!   may wait behind the unopened gates of the engine;
//! - `start()`, `complete()`, `complete(timeout)`, `cancel()`, `apply_setting("ignore_length",
//!   bool)`, and callback-shared state through `state(key)`, `set_state(key, value)` and
//!   `user_state`.
//!
//! A `Request` (`req`) has `id`, `status` (`code`), `length`, `word_count`, `line_count`,
//! `response`, `response_text`, `response_bytes`, `request`, `request_bytes`, `label` (also
//! settable), `words`, `time` (`ttfb`), `ttlb`, `arrival` (microseconds), `connection_id`,
//! `interesting`, `error`, `gate`, `engine`, `template` (as passed to `queue`), `redirects`
//! (the redirects followed to reach it, with `RunConfig::redirects`) and `order`
//! (rank of its TTFB among its gate's answered requests, 0 = first; 0 when ungated, -1 without
//! a response).
//!
//! `decorators()` returns a map filtering what reaches `handle_response`: `match_status`,
//! `filter_status`, `match_size`, `filter_size`, `match_word_count`, `filter_word_count`,
//! `match_line_count`, `filter_line_count` (an int or an array of ints), the `*_size_range`,
//! `*_word_count_range` and `*_line_count_range` variants (`[min, max]`), `match_regex` and
//! `filter_regex` (anchored at the start of the response, case-insensitive), and
//! `unique_size`, `unique_word_count`, `unique_line_count` (instances per status and value).
//!
//! Helpers: `queue_forever(engine, template)`, `randstr()`, `randstr(len)`,
//! `randstr(len, allow_digits)`, `mean(array)`, `stddev(array)`, `sleep(ms)` (callbacks keep
//! running), `read_lines(path)` (lazy line iterator), `read_file(path)`, plus the `kage-hook`
//! helpers (`regex_*` including `regex_find_all`, `json_*`, `base64*`, `hex_*`, `url_*`,
//! `query_*`, `sha256*`, `hmac_sha256*`, `md5*`, `sha1*`, `sha512*`, `hmac_sha1*`,
//! `hmac_sha512*`, `aes_gcm_*`, `aes_cbc_*`, `random_bytes`, `base32_*`, `unix_time`, `totp`,
//! `jwt_decode`, `jwt_sign`).
//!
//! Raw HTTP/1 helpers (Latin-1 text in, new text out): `http_header(msg, name)` (first value
//! or `()`), `http_headers(msg, name)`, `http_body(msg)`, `http_response_cookies(resp)` (map of
//! `Set-Cookie` name to value), `http_set_header(req, name, value)`,
//! `http_remove_header(req, name)`, `http_set_cookie(req, name, value)`,
//! `http_set_param(req, name, value)` (form body or query; URL-encodes the value),
//! `http_set_request_line(req, method, target)` and `http_set_body(req, body)`.
//! `http_insertion_points(req)` lists the insertion points of a request (`#{id, kind, name,
//! value}`: path ids, query, headers, cookies, form, JSON leaves, multipart, and JSON or
//! base64 JSON nested in them) and `http_insert(req, id, payload[, raw])` writes a payload into
//! one, encoded for its place unless `raw` (on a nested point `raw` writes the payload as-is
//! into the innermost leaf; the enclosing document, base64 and root value stay encoded). A
//! queue option `literal: true` sends the template
//! as-is (no `%s` markers), for requests built with `http_insert`.
//!
//! With a [`RunPersona`], `persona_learn(req)` stores the `Set-Cookie` values of `req`'s
//! response in the persona and returns how many it saw, and `persona_refresh()` refreshes the
//! persona; neither runs on its own, and both throw without a persona. Requests queued before
//! a refresh keep the old session.
//!
//! [`EXAMPLES`] holds the bundled example scripts (`scripts/*.rhai`); [`example`] looks one up
//! by name.
//!
//! Besides scripts: [`payloads`] builds payload sets and processes them, [`classic`] plans the
//! classic attacks over marked positions, [`rank`] clusters a run's rows and scores the ones
//! that stand out, and [`shape`] changes a recorded request the way an active-scan probe does.

#![forbid(unsafe_code)]

mod bruteforce;
mod bundled;
mod capture;
pub mod classic;
mod engine;
mod error;
mod filters;
mod fingerprint;
mod gate;
mod h2;
mod log;
pub mod payloads;
pub mod rank;
mod record;
mod scope;
mod script;
pub mod shape;
mod template;

pub use bundled::{EXAMPLES, WORDLISTS, example, wordlist};
pub use capture::RawCapture;
pub use error::Error;
pub use kage_wire::endpoint::{Endpoint, Scheme};
pub use kage_wire::http1::split_message;
pub use log::LogSink;
pub use record::{Release, TableRow};
pub use scope::{gated_resolve, gated_resolve_for, gated_resolve_udp};
pub use script::http::{redirect, remove_header, set_header, set_request_line};
pub use script::insertion::{InsertionPoint, insert_payload, insertion_points};
pub use script::{
    CheckRequest, EditRequest, FillRequest, HideSecrets, Limits, OnResponse, OpenFile, Redirects,
    Resolve, RunConfig, RunOutcome, RunPersona, SendSlot, SendSlots, TableSink, UpstreamFor, check,
    run,
};
pub use tokio_util::sync::CancellationToken;
