# 05 — Intruder Tab (Classic Marker Attacks & Turbo Rhai Engine)

> **Burp Suite Parity Target:** Exact Burp Suite Professional v2026.11.x side-by-side Intruder layout (`04-intruder.png` & `18-intruder-pool.png`): multi-attack tab strip, Attack Type dropdown + prominent `Start attack` CTA, Target + `Update Host header` row, `Add §` / `Clear §` / `Auto §` positions bar, color-highlighted `§marker§` request editor, right vertical tool-window rail (`Payloads`, `Resource pool`, `Settings`), and high-speed Attack Results workspace.
> **Kage Backend Coverage:** `kage-intruder` (derived from PortSwigger Turbo Intruder) + `job.start intruder` (`sniper`, `battering_ram`, `pitchfork`, `cluster_bomb`), all 6 payload generators (`list`, `file`, `num`, `date`, `chars`, `null`), payload processing pipelines, Resource Pools (`429/503` auto-backoff), Grep-Match & Grep-Extract, HTTP/2 & HTTP/3 & Single-Packet Gate race attacks, bundled Turbo Rhai scripts, and Anomaly Sort (`--sort anomaly`).

---

## 1. Multi-Attack Tab Strip & Mode Switcher

Matches Burp 2026's clean top tab strip directly under the primary tool tabs (`28 px` height):

```text
+------------------------------------------------------------------------------+
| [ 1: login-brute ● × ]  [ 2: race-coupon ▶ × ]  [ + ]               [🔍] [^] |
+------------------------------------------------------------------------------+
```

- **Tab Anatomy**: Status dot (`idle` neutral, `running` pulsing blue, `paused` amber, `done` green, `error` red) · Double-click renameable label · Close `×` (confirms if attack is running).
- **`+` New Tab**: Creates a blank Classic Intruder tab (or clicking the tiny split chevron opens `New Classic Attack` / `New Turbo Script (Rhai) Attack`).
- **Right Controls**: `🔍` Search across Intruder tabs · `^` Collapse/expand tab strip.
- **Mode Switcher Pill** (top-left of each tab canvas): Seamlessly switches a tab between **`Classic Markers`** *(default, 100% Burp Intruder)* and **`Turbo Script (Rhai)`** *(Turbo Intruder engine for single-packet races, HTTP/2 multiplexing, HTTP/3, and request smuggling)* while preserving the target & base request!

---

## 2. Mode A: Classic Marker Attack (100% Burp Suite 2026 Layout)

```text
+----------------------------------------------------+ 6px +----------------------+----+
| Mode: [Classic | Turbo Rhai]                       |     | Payloads     [◫][◨]× | $  |
| (?) [ Sniper attack              v ] [▶ Start atk] |     |----------------------| P  |
|----------------------------------------------------|     | Payload set: [1    v]| a  |
| Target [https://api.target.com:443 ] [x] Upd Host  |     | Payload type:[Num  v]| y  |
|----------------------------------------------------|     | Payload count: 1,000 | l  |
| Positions: [ Add § ] [ Clear § ] [ Auto § ]        |     | Request count: 3,000 | o  |
|----------------------------------------------------|     |----------------------| a  |
|  1 | POST /api/v2/users/§42§ HTTP/2                |     | v Payload config     | d  |
|  2 | Host: api.target.com                          |     |   From: [1   ] To:   | s  |
|  3 | Cookie: sid=§abc123§                          |     |   [1000] Step: [1  ] |    |
|  4 | Content-Type: application/json                |     |   Zero-pad width:[4 ]| ┆  |
|  5 |                                               |     |   Preview: 0001,0002 | ⏱  |
|  6 | {"role":"§user§"}                             |     |----------------------| R  |
|                                                    |     | v Payload processing | e  |
|                                                    |     |   [Add][Edit][Rm]▲▼  | s  |
|                                                    |     |   ☑ encode:url       | o  |
|                                                    |     |   ☑ prefix:usr_      | u  |
|                                                    |     |----------------------| r  |
|                                                    |     | v Payload encoding   | c  |
|                                                    |     |   [x] URL-encode:    | e  |
|----------------------------------------------------|     |   [ ./=<>?+&;:"{}^# ]|    |
| [?][⚙][←][→][ Search 🔍 ] 3 pos | 3,000 req | 162B |     |                      | ┆  |
+----------------------------------------------------+     +----------------------+ ⚙  |
```

### 2.1 Left Main Island: Attack Header, Target & Positions Editor

1. **Attack Type Row**:
   - `?` Contextual Help popover (shows a mini visual truth-table diagram comparing how `Sniper`, `Battering ram`, `Pitchfork`, and `Cluster bomb` distribute payload sets across positions).
   - **Attack Type `Select`**:
     - `Sniper attack` — 1 payload set, cycles through each `§position§` one at a time while others hold original values.
     - `Battering ram` — 1 payload set, places the identical payload into all `§positions§` simultaneously.
     - `Pitchfork` — `N` payload sets (1 per position), iterates in lockstep (`(a1, b1), (a2, b2)…`).
     - `Cluster bomb` — `N` payload sets, full Cartesian product across all positions (displays amber warning badge if estimated requests exceed `100,000` or hard cap `1,000,000`).
   - **`▶ Start attack`** primary CTA button (`accent.primary` solid fill, `Cmd/Ctrl+Enter` when focused). Disabled with clear tooltip when `0` positions or `0` payloads are configured.
2. **Target Bar**:
   - `Target` editable input (`https://api.target.com:443`) + Protocol dropdown (`Auto | H1 | H2 | H3`) + **`☑ Update Host header to match target`** checkbox (exact Burp 2026 layout!).
3. **Positions Toolbar**:
   - `Positions` label · **`Add §`** (wraps current selection or inserts empty `§§` at caret) · **`Clear §`** (clears markers in selection, or all markers if nothing selected) · **`Auto §`** (auto-detects query values, cookie values, form/JSON leaf values, and path IDs).
4. **Raw Request `Editor`**:
   - Line numbers + HTTP syntax highlighting.
   - Every `§marker§` renders with `syntax.marker.bg` (`#4D4520`) fill and crisp `#D9B63B` pill borders; hovering a marker shows a tooltip naming its **Position index** (`Position #2 · Payload Set 2`).
5. **Editor Footer**:
   - `?` · `⚙` · `←` · `→` · `Search 🔍` · **`N payload positions`** · **`Total planned requests`** · **`Length: N B`**.

### 2.2 Right Vertical Tool-Window Rail (`Payloads` · `Resource pool` · `Settings`)

Exact JetBrains/Burp 2026 vertical rail (`28 px` stripe) opening a `340 px` resizable configuration island with dock-position toggles (`[◫ Dock Right | ◨ Float]`) and `×` collapse:

#### Panel 1: `Payloads`
- **Top Summary**:
  - `Payload set` dropdown (`1..N` synced to Attack Type; shows `All payload positions` for Sniper/Battering ram).
  - `Payload type` dropdown mapping 1:1 to `kage-daemon` generators (`payloads.rs`):
    1. **`Simple list`** (`list:`): Exact Burp vertical button stack (`Paste`, `Load…`, `Remove`, `Clear`, `Deduplicate`) + virtualized list box + `Add` single-item input + `Add from list…` built-in wordlists dropdown (SQLi probes, XSS, common paths, integers, HTTP headers).
    2. **`File (Streaming wordlist)`** (`file:`): Project-confined file picker (DR-3, up to `64 MiB`), line count preview, ignore blank/comment lines toggles.
    3. **`Numbers`** (`num:FROM..TO[:STEP[:WIDTH]]`): Numeric inputs for `From`, `To` (supports descending ranges), `Step`, `Zero-pad width` (`0–64`), plus live sample preview (`0001, 0002, 0003 … 1000`).
    4. **`Dates`** (`date:YYYY-MM-DD..YYYY-MM-DD[:FORMAT][/STEPd]`): Date pickers `From` / `To`, `Step (days)`, `Format pattern` (`YYYY-MM-DD`, `DD/MM/YYYY`, custom tokens) + live sample preview.
    5. **`Brute forcer (Character set)`** (`chars:SET:LEN`): `Character set` input (with quick chips: `a-z`, `A-Z`, `0-9`, `hex`), `Length` (`1–12`), instant combination count calculator.
    6. **`Null payloads`** (`null:N`): Integer count `N` (ideal for race conditions, rate-limit tests, and cache probing).
  - Live `Payload count` and `Request count` readouts (`tabular-nums`).
- **Accordion 2 — `Payload processing`** (ordered pipeline):
  - Buttons: `Add`, `Edit`, `Remove`, `Up`, `Down` + table (`Enabled | Rule`).
  - Supported Kage processors: `Add prefix`, `Add suffix`, `Match / Replace (regex)`, `URL encode / decode`, `Base64 encode / decode`, `Hex encode / decode`, `Hash (MD5 / SHA-1 / SHA-256 / SHA-512)`, `Case transform (upper / lower)`.
  - Shows a live **"Sample Pipeline Preview"** line transforming the first payload through every enabled rule!
- **Accordion 3 — `Payload encoding`**:
  - `☑ URL-encode these characters:` editable character set input (default Burp set).

#### Panel 2: `Resource pool` (Exact Burp 2026 `18-intruder-pool.png` Parity!)
- Radio 1: **`Use existing resource pool`** — Table (`Selected | Resource pool | Concurrent requests | Request delay | Jitter | Auto-backoff`), defaulting to `default` (`32 concurrent`, `429/503 backoff ON`).
- Radio 2: **`Create new resource pool`** — Inline creation form mapping 100% to Kage's `PoolConfig`:
  - `Name`
  - `☑ Maximum concurrent requests` (`max_concurrent`)
  - `☑ Delay between requests` (`delay_ms`, ms) — radio options: `Fixed` vs `With random variations (jitter_ms)`
  - `☑ Automatic throttling (backoff)` — checkboxes `429`, `503`, `Other CSV` (`backoff_on`) + `Max backoff (secs)` (`max_backoff_secs`)
- Bottom Kage Policy Strip: Shows global `pacer.rps` ceiling (if stricter than pool) + Session `budget.requests` remaining.

#### Panel 3: `Settings` (Options, Grep & Session)
Collapsible accordions matching Burp Intruder Settings:
1. **`Request Engine & Transport`**: Protocol (`Auto | HTTP/1.1 | HTTP/2 | HTTP/3`), **`Single-Packet Gate (Race Attack)`** toggle (holds final frame/byte across connections and releases simultaneously!), `Request timeout`, `Max requests cap` (default `10,000`), `Persona` selector (injects session cookies/headers & auto re-login), `Browser Fingerprint profile` selector, `Apply Tamper Hooks` toggle.
2. **`Grep - Match`**: List of regex/literal patterns (`Add`, `Paste`, `Load`, `Remove`, `Clear`, `Case sensitive`). Each pattern creates a checkmark column in the Attack Results table!
3. **`Grep - Extract`**: List of named capture regexes (`Name | Pattern | Group`). Clicking **`Add`** opens an interactive response-preview dialog where highlighting text in the base response auto-generates the extraction regex and displays the extracted value as a dedicated column in Results!
4. **`Redirections`**: `Never` | `On-site only` | `In-scope only` | `Always` + `Max redirects`.
5. **`Request Headers`**: `Update Content-Length` (default ON), `Set Connection: close`.

---

## 3. Mode B: Turbo Script (Rhai) Mode (`kage-intruder` Native Power)

Toggling the top mode pill to **`Turbo Script (Rhai)`** transforms the workspace into a Turbo Intruder-style split workbench without leaving Kage:

```text
+---------------------------------------+  6px  +------------------------------------+
| BASE REQUEST TEMPLATE (42%)           |       | RHAI ATTACK SCRIPT (58%)           |
| Target: [https://api.target.com:443 ] |       | Example: [race-single-packet  v]   |
| [Insert %s] [Auto %s]                 |       | [✓ Validate]  [▶ Start Turbo Atk]  |
|---------------------------------------|       |------------------------------------|
|  1 | POST /api/coupons/redeem HTTP/2  |       |  1 | fn queue_requests(target, wl) |
|  2 | Host: api.target.com             |       |  2 |   let eng = request_engine(   |
|  3 | Cookie: sid=xyz                  |       |  3 |     endpoint: target.endpoint |
|  4 |                                  |       |  4 |     engine: "h2_single_pkt"   |
|  5 | {"code":"%s"}                    |       |  5 |   );                          |
|                                       |       |  6 |   ...                         |
+---------------------------------------+       +------------------------------------+
```

- **Bundled Examples Picker**: One-click templates shipped with `kage-intruder` (`race-single-packet-attack`, `smuggle-detect`, `h2-multiplex-burst`, `h3-quic-probe`, `basic-wordlist`).
- **Wordlist Bindings Bar** (collapsible below script): Attach project-confined wordlist files (`DR-3`) exposed to `wordlists.*`.
- **`✓ Validate`**: Dry-checks Rhai syntax and reports line/column diagnostics inline before sending a single packet.
- **`▶ Start Turbo Attack`**: Streams results directly into the exact same virtualized **Attack Results Workspace** below!

---

## 4. Attack Results Workspace (Docked Sub-Tab or Detached Floating Window)

Clicking **`Start attack`** opens the Attack Results view (default: docked tab inside the Intruder tab bar `1 · Results`, with one-click **`⤢ Detach to Window`** matching Burp's classic floating Attack Results window):

```text
+------------------------------------------------------------------------------+
| Attack #1: login-brute  [● Running]  [⏸ Pause] [■ Cancel] [↻ Restart] [⤢]    |
| [=============>                 ] 1,420 / 3,000 (47%) · 184 rps · ETA 8s · 0e|
+------------------------------------------------------------------------------+
| [★ Sort by Anomaly] ┆ ▽ Filter: All statuses · Show all   [Export ▾] [⚙ Cols]|
+------------------------------------------------------------------------------+
| RESULTS TABLE (Top 50% — Virtualized DataTable, 120 FPS)                     |
| Req# | Pos | Payload 1  | Status | Err | Len   | Sim   | Time | Anom | Grep1 |
|------+-----+------------+--------+-----+-------+-------+------+------+-------|
| 0    |Base | (baseline) |  401   |     |   412 | 1.00  |  34m | 0.00 |       |
| 847  | 1   | admin      |  200   |     | 2,940 | 0.14  |  51m | 0.96 |  ✓    |
| 102  | 1   | guest      |  403   |     |   488 | 0.72  |  40m | 0.44 |       |
| 1    | 1   | test       |  401   |     |   412 | 1.00  |  33m | 0.01 |       |
+------------------------------------------------------------------------------+
                                     6px
+------------------------------------------------------------------+  6px  +---+
| SELECTED RESULT VIEWER (Bottom 50%)     [Diff vs Baseline (ON)]  |       | I |
| Request (Payload highlighted)  | Response (Diff highlights)      |       | n |
|--------------------------------+---------------------------------|       | s |
| POST /login HTTP/2             | - HTTP/2 401 Unauthorized       |       | p |
| {"u":"admin","p":"..."}        | + HTTP/2 200 OK                 |       | e |
+--------------------------------+---------------------------------+       +---+
```

### Signature Results UX Features
- **`★ Sort by Anomaly` Toggle (`job.rows --sort anomaly`)**: One-click button pinning statistical outliers (unusual status code, response length, similarity drop, timing spike, or grep match) straight to the top of the table with an inline heat bar in the `Anom` column (`0.00–1.00`)!
- **Row `0` Baseline Anchor**: Always keeps the baseline request pinned at top (or toggleable) so operators can compare any row against baseline via **`Diff vs Baseline`** (`gpui-kit` `Diff`).
- **Dynamic Grep & Extract Columns**: Every configured `Grep - Match` appends a checkmark column; every `Grep - Extract` appends a sortable text column showing captured regex group values.
- **Live Controls**: `⏸ Pause` / `▶ Resume` (honors Kage's daemon job gate immediately), `■ Cancel`, `↻ Restart` (re-runs with updated config), `Export ▾` (`CSV`, `JSON`, `HAR 1.2`, `Save selected exchanges`).
- **Full Universal Context Menu**: Right-click any outlier row to `Send to Repeater`, `Send to Comparer`, `File as Issue`, `Highlight`, or `Add comment`.
