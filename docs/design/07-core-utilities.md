# 07 — Core Utilities (`Collaborator`, `Sequencer`, `Decoder`, `Comparer`, `Logger`)

> **Burp Suite Parity Target:** Exact Burp Suite Professional v2026.11.x layouts for `Collaborator` (`06-collaborator.png`), `Sequencer` (`07-sequencer.png`), `Decoder` (`08-decoder.png`), `Comparer` (`09-comparer.png`), and `Logger` (`10-logger.png`).
> **Kage Backend Coverage:** `oast.*` (Interactsh probes, polling, carrying-exchange correlation, automatic blind issue filing, DR-2 server policy), `seq.*` & `job.start sequencer` (cookie/header/JSON-pointer/regex extractors, character-level entropy, bit-level FIPS 140-2), `codec.*` (8-layer `Smart decode`, `bake`/`unbake` recipes), `diff` (`kage-diff` word/byte diff), `history.*` all-origin traffic stream, and `audit.ls`.

---

## 1. `Collaborator` Tab (Out-of-Band / OAST)

Exact match to Burp 2026's multi-tab Collaborator workspace (`06-collaborator.png`) backed by Kage's Interactsh engine (`oast.*`).

### Layout Wireframe

```text
+------------------------------------------------------------------------------+
| [ 1: ssrf-probes (3) × ]  [ 2: xxe-blind × ]  [ + ]                  [🔍][^] |
+------------------------------------------------------------------------------+
| Payloads to generate: [ 1 ]  Label: [ ssrf-test ]  [ Copy to clipboard ]     |
| [x] Include server domain  ┆  [ Poll now ]  Auto-poll: [5s v]                |
|                                         OAST: ● oast.internal.lab (Self-host)|
+------------------------------------------------------------------------------+
| ▽ Filter [HTTP] [DNS] [SMTP] [Blind Issue]               [Search 🔍] [?] [⋮] |
+------------------------------------------------------------------------------+
| INTERACTIONS TABLE (Top 48% — Virtualized DataTable)                         |
| # ^ | Time     | Type | Probe / Label  | Source IP     | Carrying Ex | Note  |
|-----+----------+------+----------------+---------------+-------------+-------|
| 3   | 22:14:09 | HTTP | a8f2… (ssrf)   | 34.117.59.81  | ex/0042 ↗   | Hit!  |
| 2   | 22:14:08 | DNS  | a8f2… (ssrf)   | 172.217.34.2  | ex/0042 ↗   | A rec |
| 1   | 22:12:44 | SMTP | c1d0… (mail)   | 198.51.100.9  | —           |       |
+------------------------------------------------------------------------------+
                                     6px
+------------------------------------------------------------------------------+
| INTERACTION DETAIL (Bottom 52%)                                              |
| [ Description ]  [ Request to Collaborator ]  [ Response ]  [ Carrying Ex ↗] |
|------------------------------------------------------------------------------|
| The Collaborator server received an HTTP interaction on probe `a8f2…`        |
| (label: `ssrf-test`) from `34.117.59.81` at 22:14:09 UTC.                    |
| Correlated Request: POST https://api.target.com/v2/webhooks [Jump to Ex ↗]   |
| Auto-Filed Issue:   [HIGH] Blind SSRF (oast-interaction)   [Open Issue ↗]    |
+------------------------------------------------------------------------------+
```

### Key UX Specifications
- **Top Control Strip**:
  - `Payloads to generate` stepper (`1–50`), optional `Label` input (populates `oast.new --label` so hits self-identify), a `Form` choice (**Host · HTTP · HTTPS · Mail · LDAP · FTP · SMB · Short**; Short asks for a 4-character wildcard name), a `Domain` choice when the server has several payload domains, prominent **`Copy to clipboard`** (`accent.primary`, flips to `Copied!` for `1.2s`), `☑ Include server domain`, **`Host file…`** (`oast.upload` — hosts a project file and copies its URL), **`Poll now`** (`oast.poll` — shows spinner while polling), `Auto-poll` interval selector (`Off | 5s | 15s | 60s`).
  - **DR-2 OAST Server Status Pill** (right-aligned): Clearly distinguishes `Self-hosted (oast.example.com)` (green dot), `Public pool (opt-in)` (amber dot), or `Not configured — [Configure OAST…]` (red/muted pill so there is never silent public-pool fallback).
- **Filter Pill Bar**: Instant toggle chips `[HTTP]` `[DNS]` `[SMTP]` `[LDAP]` `[SMB]` `[FTP]` `[Unattributed]` + `Search 🔍` + `⋮` (`Clear interactions`, `Export interactions JSON`). Checking `Unattributed` lists the shared hits that belong to no probe and shows the note: *"Unattributed interactions prove nothing alone: strangers scan these ports all day; only the source address, the time or the user name in a captured hash can link them."*
- **Interaction Detail**: shows the hit's `source` (`session`, `shared`, `wildcard`) beside type, query type, full id, source address, SMTP from, probe, label time and carrying exchange.
- **Payloads Pane**: each `oast.ls` row also shows the ready URL asked for by `oast.new` and the hosted file of `oast.upload`.
- **Carrying Exchange & Blind Finding Correlation**: Every interaction automatically links back to the exact recorded exchange that carried the probe nonce (`Carrying Ex ↗` opens it in a side preview or jumps to History/Repeater) and shows an inline badge if the scanner auto-filed a blind finding.
- **Empty State**: Centered radar illustration matching Burp `06-collaborator.png` (*"Your interactions will appear here — Click `Copy to clipboard` or use `{{oast}}` in any Repeater/Intruder/Scan request."*).

---

## 2. `Sequencer` Tab (Token Randomness & Entropy Analysis)

Exact match to Burp 2026's 3-sub-tab Sequencer (`07-sequencer.png`) plus native GPU-rendered entropy charts via `gpui-kit` `Chart`.

### Sub-Tab Strip
`Live capture` | `Manual load` | `┆ ⚙ Sequencer settings` (plus dynamic **`Analysis Results`** sub-tab once analysis runs, or detachable window).

### 2.1 Sub-Tab 1: `Live capture`
- **Top Island (`Select live capture request`)**:
  - Left buttons `Remove`, `Clear` + table (`# ^ | Host | Method | Request`) populated via right-click `Send to Sequencer` or `+ Pick from History…`.
  - Target sample count input (`Default: 200`, up to `20,000`), Resource Pool / RPS selector, and **`Start live capture`** CTA button (when running, opens live progress strip: `Collected: 1,420 / 2,000 · 42 req/s` + **`Pause`**, **`Stop`**, **`Analyze now`**, `☑ Auto-analyze every 500 samples`).
- **Bottom Island (`Token location within response`)**:
  - Radio 1: **`Cookie`** — dropdown auto-populated from `Set-Cookie` headers of the selected request's recorded response (`SESSIONID`, `csrf_token`, etc.).
  - Radio 2: **`Header`** — dropdown of response headers (`X-CSRF-Token`, `Authorization`, etc.).
  - Radio 3: **`JSON Pointer (body)`** — input (e.g., `/data/access_token`) with live extracted preview from the base response.
  - Radio 4: **`Custom regex location`** — regex input (captures group 1 or whole match) + **`Configure…`** dialog highlighting the matched token right inside the recorded response!

### 2.2 Sub-Tab 2: `Manual load`
- Exact Burp manual loader + Kage's direct History extractor:
  - Buttons: **`Paste`**, **`Load from file…`** (DR-3 project-confined), **`Extract from History…`** (pick Host / Exchange IDs + Cookie/Header/Pointer/Regex extractor — displays an **Audited Reveal Notice** per Kage's credential-protection policy when reading tokens directly from traffic!), **`Clear`**.
  - Preview list (`Token # | Length | Value (masked toggle)`), sample count indicator (`< 100 samples` displays amber *"Indicative only — collect ≥ 100 tokens for reliable entropy"* banner), and **`Analyze now`** CTA.

### 2.3 Sub-Tab 3: `Sequencer settings`
- Token handling (`Pad short tokens`, `Base64-decode before analysis`, `Max token length`), Character-level & Bit-level analysis toggles, FIPS 140-2 test toggles (Monobit, Poker, Runs, Long Runs).

### 2.4 `Analysis Results` View (4 Sub-Tabs with `gpui-kit` `Chart`)

```text
+------------------------------------------------------------------------------+
| Sequencer Analysis — SESSIONID (2,000 samples · Length: 32 chars · Hex)      |
| [ Summary ]  [ Character-level ]  [ Bit-level (FIPS 140-2) ]  [ Tokens ]     |
+------------------------------------------------------------------------------+
| +-----------------------------------+  6px  +------------------------------+ |
| | OVERALL QUALITY                   |       | EFFECTIVE ENTROPY            | |
| | [  EXCELLENT  ] (Green Pill)      |       | 124.8 bits  (at 1% sig.)     | |
| | Reliability: High (2,000 samples) |       | Shannon: 127.9 bits          | |
| | Sample min/max len: 32 / 32       |       | FIPS 140-2: 4 / 4 PASSED     | |
| +-----------------------------------+       +------------------------------+ |
|                                     6px                                      |
| +--------------------------------------------------------------------------+ |
| | CHARACTER-LEVEL EFFECTIVE ENTROPY BY POSITION (gpui-kit Bar/Line Chart)  | |
| |  4.0 | ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ...   | |
| |  2.0 | ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ...   | |
| |  0.0 +---------------------------------------------------------------    | |
| |       0  2  4  6  8 10 12 14 16 18 20 22 24 26 28 30 (hover for stats)   | |
| +--------------------------------------------------------------------------+ |
+------------------------------------------------------------------------------+
```

- **`Summary`**: Quality rating badge (`Excellent` / `Good` / `Reasonable` / `Poor` / `Extremely Poor`), Effective Entropy bits, Reliability indicator, plain-language executive summary, and **`Copy Report`** / **`File Weak Token Issue`** button.
- **`Character-level`**: Interactive `gpui-kit` `Chart` plotting entropy/count per character position (click any bar to highlight its row) + per-position `DataTable` (`Pos | Unique Chars | Entropy | Chi-Square | Pass/Fail` with failed positions surfaced at top via filter toggle).
- **`Bit-level (FIPS 140-2)`**: Dedicated breakdown table of FIPS 140-2 statistical tests (`Monobit`, `Poker`, `Runs`, `Long Runs`) per bit position with `PASS` (green) / `FAIL` (red) badges and interactive distribution `Chart`.
- **`Tokens`**: Searchable list of collected tokens + Export CSV/TXT.

---

## 3. `Decoder` Tab (Codec & Reversible Recipe Pipeline)

Exact match to Burp 2026's clean cascading Decoder boxes (`08-decoder.png`), upgraded with Kage's 8-layer **`Smart decode`** (`codec.decode`) and reversible **`Bake / Unbake`** recipe tracking (`codec.bake` / `codec.unbake`).

### Layout Wireframe

```text
+------------------------------------------------------------------------------+
| Stage 1 (Input · 24 bytes)                             [• Text  ○ Hex]  (?)  |
| +------------------------------------------------------+ +-----------------+ |
| | JTNDc2NyaXB0JTNFYWxlcnQoMSklM0MlMkZzY3JpcHQlM0U=     | | Decode as…    v | |
| |                                                      | | Encode as…    v | |
| +------------------------------------------------------+ | Hash…         v | |
|                                                          | [Smart decode ] | |
|         ↓  Smart decode peeled 2 layers:                 | [Reverse/Unbake]| |
|            [base64_decode] → [url_decode]  [Copy Recipe] +-----------------+ |
|                                                                              |
| Stage 2 (Decoded · 25 bytes)                           [• Text  ○ Hex]  [×]  |
| +------------------------------------------------------+ +-----------------+ |
| | <script>alert(1)</script>                            | | Decode as…    v | |
| |                                                      | | Encode as…    v | |
| +------------------------------------------------------+ | Hash…         v | |
|                                                          | [Smart decode ] | |
+------------------------------------------------------------------------------+
```

### Key UX Specifications
- **Per-Stage Controls** (exact Burp right action rail, `165 px` wide):
  - Radio toggle: **`Text`** | **`Hex`** (switches stage box to live hex grid for binary/compressed bytes).
  - **`Decode as…`**: `URL`, `HTML`, `Base64`, `Base64URL`, `ASCII Hex`, `Gzip`, `Deflate`, `Brotli`, `Zstd`, `Unicode escapes`, `JWT (header + payload)`, `Octal`, `Binary`.
  - **`Encode as…`**: `URL`, `URL (all chars)`, `HTML`, `HTML (numeric)`, `Base64`, `Base64URL`, `ASCII Hex`, `Gzip`, `Deflate`, `Unicode escapes`.
  - **`Hash…`**: `MD5`, `SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `BLAKE2b`, `RIPEMD-160`, `CRC32`, `HMAC-SHA256…`.
  - **`Smart decode`**: Runs Kage's `codec.decode`, automatically peeling up to 8 nested layers and rendering the exact peeled pipeline as interactive step chips between stages (`[base64_decode] → [url_decode] → [gzip_decompress]`)!
  - **`Reverse / Unbake`**: Re-encodes any edits made in the bottom stage back up through the inverse recipe (`codec.unbake`)!
  - **`Copy as Rhai recipe`**: Copies the exact `bake` / `unbake` pipeline chain so operators can paste it directly into a Tamper Hook or Intruder processor.
- **Cascading Live Updates**: Editing text in Stage `N` immediately recalculates Stage `N+1`, `N+2`, … down the stack in real time.

---

## 4. `Comparer` Tab (Virtualized Words & Bytes Diff)

Exact match to Burp 2026's dual item-list selector (`09-comparer.png`), launching `gpui-kit`'s GPU-accelerated virtualized `Diff` view.

### Selector View Wireframe

```text
+------------------------------------------------------------------------------+
| Comparer                                                                 (?) |
| Select two items below to compare at word or byte level.                     |
|                                                                              |
| Select item 1:                                                               |
| +--------------------------------------------------------------+ +---------+ |
| | #  | Length | Source          | Preview                      | |  Paste  | |
| |----+--------+-----------------+------------------------------| |  Load…  | |
| | 1  |  1,420 | ex/0041 (Resp)  | HTTP/2 200 OK · {"role":"u…  | | Remove  | |
| | 2  |  1,488 | ex/0042 (Resp)  | HTTP/2 200 OK · {"role":"a…  | |  Clear  | |
| +--------------------------------------------------------------+ |  Swap   | |
|                                                                  +---------+ |
| Select item 2:                                                               |
| +--------------------------------------------------------------+             |
| | #  | Length | Source          | Preview                      |             |
| |----+--------+-----------------+------------------------------|             |
| | 1  |  1,420 | ex/0041 (Resp)  | HTTP/2 200 OK · {"role":"u…  |             |
| | 2  |  1,488 | ex/0042 (Resp)  | HTTP/2 200 OK · {"role":"a…  | Compare…  |
| +--------------------------------------------------------------+ +---------+ |
|                                                                  |  Words  | |
|                                                                  |  Bytes  | |
+------------------------------------------------------------------------------+
```

### Diff Results View (`gpui-kit` `Diff` — Docked Sub-Tab or Detached Window)
- **Top Summary Bar**: Mode pill (`Words` | `Bytes (Hex)` — switchable live!), Similarity score badge (`Similarity: 94.2%`), Diff counters (`3 Modified · 1 Deleted · 2 Added` with color swatches matching Burp legend), Navigation buttons **`↑ Prev diff`** / **`↓ Next diff`**, `☑ Sync views` (default ON), `☑ Hide unchanged lines`, `⤢ Detach to window`.
- **Dual Synchronized Panes**: Left (`Item 1`) and Right (`Item 2`) with gutter line numbers / hex offsets, full-line change washes (`diff.modified.bg`, `diff.removed.bg`, `diff.added.bg`), and sharper inline word/byte highlights so single-character differences pop instantly.

---

## 5. `Logger` Tab (`Traffic log` & `Audit log`)

Exact match to Burp 2026's `Logger` (`10-logger.png`), extended cleanly with Kage's **`Audit log` (`audit.ls`)** sub-tab so operators can inspect both wire traffic and every mutating/sending API/agent action.

### Sub-Tab Strip
`Traffic log` *(default)* | `Audit log (Session & Agent actions)`

### 5.1 Sub-Tab 1: `Traffic log`
- **Top Capture Strip** (exact Burp 2026 `10-logger.png`):
  - Clickable Capture Filter Bar: `▽ Capture filter: Recording all origins · Body preview up to 1 MB · Click to edit`
  - Right controls: **`Logging on`** toggle `Switch` (blue when recording) · `? Help`.
- **View Filter Bar**: Universal clickable filter summary bar allowing instant filtering by **Tool / Origin** (`Proxy`, `Repeater`, `Intruder`, `Scanner`, `Spider`, `API [gRPC/GQL]`, `Browser`, `Agent`, `Script`), Host, Method, Status, Search term, Session Tag, and Time range.
- **Virtualized Traffic `DataTable` (Top 50%)**:
  - Columns: `# (Pinned) | Time | Origin (Tool badge) | Tag / Session | Host | Method | URL | Status | Req Len | Resp Len | Duration (ms) | Proto | Notes`.
- **Bottom Split (50%)**: Universal Request / Response Message Viewer + Right-Hand `Inspector` / `Notes` / `Custom actions` rail.

### 5.2 Sub-Tab 2: `Audit log` (`audit.ls`)
- **Filter Bar**: Function prefix filter (`All | http.* | job.* | icpt.* | rewrite.* | vault.* | scope.* | browser.*`), Session / Agent ID dropdown, **`Errors only`** toggle pill, `Search 🔍`, `Export CSV/JSON`.
- **Virtualized `DataTable`**: `Time ⌄ | Session / Agent | Function | Effect Badge (Sends / Mutates / Reveal) | Target / Args Summary | Status (OK / Error Code) | Duration`.
- **Detail Strip**: Shows full sanitized argument summary, idempotency key (if used), and clickable link to any resulting Exchange, Issue, or Job.
