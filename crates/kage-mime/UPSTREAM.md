# kage-mime upstream log

Fork of `mimetype-detector` (MIT OR Apache-2.0, see `LICENSE-MIT` and `LICENSE-APACHE`). Kept:
`src/{lib,constants,kind,macros,mime_type,tree}.rs` and `tests/{mimetype_tests,api_integration_tests}.rs`;
benches, examples, README, CHANGELOG, SUPPORTED_FORMATS and CI were not copied.

| Base | Value |
|---|---|
| Repository | <https://github.com/Asuan/mimetype-detector> |
| Commit | `b0331249ffc3936340bd5defdb573da9c9f08e27` |
| Version | `0.3.14` |

## Local patches `[kage-mime]`

Code edits carry a `[kage-mime]` marker.

1. **Crate shape**: crate path `mimetype_detector` → `kage_mime` in sources, docs and tests; edition
   2024, workspace lints, `rustfmt`.
2. **Registries and I/O removed** (`lib.rs`): `MIME_REGISTRY`, `EXT_REGISTRY`, `register_mime`,
   `register_extension`, `is_supported*`, `match_*`, `detect_reader*`, `detect_file*` and
   `tree::init_tree` are gone; `detect`/`detect_with_limit` walk the static `ROOT` (now
   `pub(crate)`) without init. `MimeType::register` became the crate-private `MimeType::visit`
   (same order: self, children, then ROOT's prefix-vector buckets 0x00..=0xFF). Tests of the
   removed APIs and the `match_extension` loop in the PyTorch test were deleted.
3. **`READ_LIMIT` is `pub`.**
4. **UTF-8 window fix** (`tree.rs`): `utf8()` accepts a multi-byte character cut at the end of
   the read window (`is_utf8_prefix`); its control-byte loop uses the shared
   `is_binary_data_byte` (WHATWG binary data bytes).
5. **Data patches** (`constants.rs` trailing `[kage-mime]` section, `tree.rs`):
   - declared-only nodes with no signature, never returned by `detect`: `CSS` (`text/css`),
     `PROTOBUF` (`application/x-protobuf` + `application/protobuf`,
     `application/vnd.google.protobuf`), `MSGPACK` (`application/msgpack` +
     `application/x-msgpack`, `application/vnd.msgpack`), `YAML` (`application/yaml` +
     `application/x-yaml`, `text/yaml`, `text/x-yaml`; `.yaml`, `.yml`), `GRAPHQL`
     (`application/graphql`; `.graphql`, `.gql`), `FORM_URLENCODED`
     (`application/x-www-form-urlencoded`, text) and `WEBMANIFEST`
     (`application/manifest+json`, `.webmanifest`, `parent: &JSON`), listed in `DECLARED_ONLY`;
   - `JSON` extension alias `.map` (source maps);
   - `JAVASCRIPT` aliases `application/x-javascript`, `text/ecmascript`,
     `application/ecmascript`, `text/x-javascript`; extension aliases `.mjs`, `.cjs`;
   - `JSON` aliases `text/json`, `application/x-json`; `JSON_FEED` gets `parent: &JSON`;
   - `WOFF` aliases `application/font-woff`, `application/x-font-woff`; `WOFF2` alias
     `application/font-woff2`;
   - PGP armor nodes (`PGP_MESSAGE`, `PGP_SIGNED_MESSAGE`, `PGP_PUBLIC_KEY`, `PGP_PRIVATE_KEY`,
     `PGP_SIGNATURE`) are `kind: TEXT` instead of `APPLICATION`: they match only ASCII armor;
   - helpers `utf16_root`, `xml_prolog` and `html_markup` expose the private
     `UTF16_LE`/`UTF16_BE`/`xml`/`html` matchers to the HTTP layer.

   No upstream test assertion had to change for these.
6. **HTTP layer** (`src/http.rs`, kage-only): `lookup` (Content-Type essence, aliases, RFC 6838
   `+suffix`), `by_extension`, `is_binary` (declared type + body head) and `sniff_content_type`
   (conservative, Go `DetectContentType`-like), over an index built once from `visit` plus
   `DECLARED_ONLY`. `is_binary` counts UTF-16 as text (a UTF-16 byte-order mark, or a
   `charset` naming UTF-16): kage-charset decodes it.
7. **Lint fixes** (Rust 1.100 clippy), in place: `is_multiple_of` instead of `% n == 0`,
   collapsed nested `if`s, `as_chunks::<8>()` instead of `chunks_exact(8)` in `find_byte`. No
   `#[allow]` was needed.

## Sync policy

- Diff upstream from the base commit above to the new head over `src/` and `tests/`, port the
  changes to the kept files, re-apply the patches above, run `cargo nextest run -p kage-mime`,
  then update the base table.
- New upstream registry or I/O APIs are not ported (patch 2).
- No reverse flow: fixes here are not pushed upstream.
