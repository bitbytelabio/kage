# kage-charset upstream log

Rust port of `html-encoding-sniffer` (MIT, see `LICENSE-MIT`), the WHATWG encoding sniffing jsdom
uses. Ported: `lib/html-encoding-sniffer.js` and the tests in `test/`; README, lint and CI
config were not.

| Base | Value |
|---|---|
| Repository | <https://github.com/jsdom/html-encoding-sniffer> |
| Commit | `221b17d884215d578f1aed0ca045caa3a716640b` |
| Version | `7.0.0` |

| Upstream | Port |
|---|---|
| `lib/html-encoding-sniffer.js` | `src/sniff.rs` |
| `test/meta.mjs`, `test/bom.mjs`, `test/xml.mjs`, `test/xml-declarations.mjs` | `tests/sniff.rs` |

## Local patches `[kage-charset]`

1. **JS → Rust**, function by function (`prescanHTMLEncoding` → `prescan_html_encoding`, …).
   Reads past the end of the input (JS `undefined`) are bounds-checked reads that compare
   unequal; attribute names and values are bytes, not Latin-1 strings.
2. **Argument validation dropped**: upstream's `RangeError` (`maxPrescanBytes`) and `TypeError`
   (`maxPrescanBytes` in XML mode) checks; the types enforce the first, and
   `SniffOptions::max_prescan_bytes` is ignored in XML mode. Their tests (`rejects invalid byte
   limits`, the `assert.throws` cases of `xml.mjs`) are not ported.
3. **Labels via encoding_rs**: `labelToName` is `Encoding::for_label`, `getBOMEncoding` is
   `Encoding::for_bom`; results are `&'static Encoding`. The default encoding is an encoding
   too, so a default given as `ISO-8859-1` reports `windows-1252` (one `xml.mjs` expectation
   changed accordingly).
4. **`default_encoding: None`** reports nothing when nothing is found (upstream always falls
   back to windows-1252 or UTF-8); `SniffOptions::HTML`/`XML` carry upstream's defaults.
5. **kage's API** (`src/lib.rs`, kage-only): `body_encoding` (sniff for HTML/XML, BOM and
   `charset` label otherwise, `replacement` ignored, then UTF-8 or a chardetng guess),
   `part_encoding`, `decode`, `decode_part`, `decode_clipped`, `decode_message`,
   `head_content_type`, `charset_label` and `encode`.

## Sync policy

- Diff upstream `lib/` and `test/` from the base commit above to the new head, port the changes,
  re-apply the patches above, run `cargo nextest run -p kage-charset`, then update the base
  table.
- No reverse flow: fixes here are not pushed upstream.
