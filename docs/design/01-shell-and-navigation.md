# 01 — Application Shell, Navigation & Shared Primitives

> **Burp Suite Parity Target:** Exact v2026.11.x title bar, top tab bar, bottom tool-window drawers (`Event log`, `All issues`), right-hand vertical tool rail (`Inspector`, `Notes`, `Custom actions`), universal message editor, command palette, and right-click context menu.
> **Visual Framing:** JetBrains Islands Dark (`#2B2D30` canvas frame + `#191A1C` rounded islands separated by `6px` gutters).

---

## 1. Project Startup & Launcher Wizard

When Kage launches without an explicit project directory argument, it opens a focused two-step `Dialog` (`900 × 600 px`) modeled directly on Burp Suite's Project Launcher while adding native support for Kage's `kage-data/` directories, `.kpack` bundles, and read-only linked projects.

### Step 1: Project Selection

```text
+------------------------------------------------------------------------------+
| [● ● ●]                  Kage — Select Project                               |
+------------------------------------------------------------------------------+
|  (?) Welcome to Kage. Choose a project directory or start a temporary        |
|      session.                                    [ brand.launcher: KAGE ]    |
|                                                                              |
|  (•) Temporary project (ephemeral scratch dir, deleted on close)             |
|  --------------------------------------------------------------------------  |
|  ( ) New project on disk                                                     |
|        Project name:  [ acme-pentest-q4                                  ]   |
|        Data dir:      [ ~/engagements/acme/kage-data    ] [ Choose dir… ]    |
|  --------------------------------------------------------------------------  |
|  ( ) Open existing project / Import .kpack                                   |
|        +------------------------------------------------------------------+  |
|        | Name             | Path                          | Last Opened v |  |
|        +------------------------------------------------------------------+  |
|        | acme-prod        | ~/engagements/acme/kage-data  | Dec 11, 2026  |  |
|        | lab-graphql      | ~/labs/gql/kage-data          | Dec 09, 2026  |  |
|        +------------------------------------------------------------------+  |
|        Path / .kpack: [                                 ] [ Choose…      ]   |
|        [x] Trust project hooks & scan scripts   [ ] Start with tasks paused  |
|        [ ] Attach read-only (linked project inspection mode)                 |
|                                                                              |
|  Daemon: ● kaged ready (auto-managed)             [ Cancel ]  [  Next  ]     |
+------------------------------------------------------------------------------+
```

### Step 2: Session Configuration

```text
+------------------------------------------------------------------------------+
|  (?) Select the startup configuration for this project.   [ brand.launcher ] |
|                                                                              |
|  (•) Use project settings saved in kage.toml & scope.toml                    |
|  --------------------------------------------------------------------------  |
|  ( ) Use Kage defaults (proxy 127.0.0.1:8080, passive scan on)               |
|  --------------------------------------------------------------------------  |
|  ( ) Load configuration preset / import .kpack settings                      |
|        [ File path input ] [ Choose file… ]                                  |
|                                                                              |
|  [ ] Remember this choice for future launches                                |
|  [ ] Start with Tamper Hooks & Match/Replace disabled                        |
|  [ ] Enforce Target Scope immediately (scope.enforce = on)                   |
|                                                                              |
|                                         [ Cancel ]  [ Back ] [ Start Kage ]  |
+------------------------------------------------------------------------------+
```

**UX States**:
- **Existing Daemon Running**: If `kaged` is already serving the selected `kage-data/` (e.g., started by a CLI or agent session), displays an info banner: *"Live `kaged` session detected on `127.0.0.1:8080` — attaching to active state without restarting proxy."*
- **Vault Sealed**: If the opened project's vault is sealed, allows entry immediately and displays a subtle amber `Vault Sealed` badge in the Title Bar (unlockable in one click without blocking traffic inspection).

---

## 2. Main Application Shell Wireframe

```text
+------------------------------------------------------------------------------+
| [● ● ●] [K] acme-prod v | ● 127.0.0.1:8080 | [Shield] Scope Enforced |       |
|         [Vault: Unlocked]          [🌐 Browser] [>_ Cmd] [🔍 Search] [⚙ Set] |  <- 32px Title Bar (#2B2D30)
+------------------------------------------------------------------------------+
| Dashboard | Target | Proxy | Intruder | Repeater | Collaborator | Sequencer  |
| Decoder | Comparer | Logger | ┆ | Authz | Workspace | Scripts  [▾]  [MCP ●]  |  <- 30px Primary Tab Bar (#2B2D30)
+------------------------------------------------------------------------------+
|  +------------------------------------------------------------------------+  |
|  |                                                                        |  |
|  |                 ACTIVE TAB WORKSPACE (ISLANDS LAYOUT)                  |  |
|  |                 Nested DockArea / Resizable Islands                    |  |
|  |                 Background: #191A1C · Radius: 10px · Gutter: 6px       |  |
|  |                                                                        |  |
|  +------------------------------------------------------------------------+  |
|  (Optional Elevated Bottom Drawer Island: Event log / All issues)            |
+------------------------------------------------------------------------------+
| Event log (3) • | All issues (12) | ┆ Intercept: OFF | Budget: 42/5000 |     |
| Pacer: 10 rps | Jobs: 1 running     | Daemon: ● kaged | Mem: 118 MB [===  ]  |  <- 24px Status Bar (#2B2D30)
+------------------------------------------------------------------------------+
```

---

## 3. Top Title Bar Chrome (`32 px` compact height)

Maps directly to Burp Suite 2026's integrated title bar while surfacing critical Kage operational status at a glance (`gpui-kit` `TitleBar` + `Popover` triggers):

| Zone | Control | `gpui-kit` Widget | Behavior & Interaction |
| --- | --- | --- | --- |
| **Far Left** | Window Controls + `brand.titlebar` (`18×18 px` Swappable Logo Slot) | Custom logo container | Clicking logo opens `About Kage` / quick theme-logo switcher shortcut. |
| **Left** | **Project Switcher** (`acme-prod ⌄`) | `Popover` menu button | Shows active project name (plus `READ-ONLY` amber tag when viewing a linked project `@other`). Clicking opens switcher: Switch to Linked Project (`kage link`), Open/New Project, Export `.kpack`, Import `.kpack`, Reveal `kage-data/` in Finder/Explorer. |
| **Left-Center** | **Proxy Listener Pill** (`● 127.0.0.1:8080` or `+2 listeners`) | Status `Tag` + `Popover` | Green dot when proxy active, amber when listeners paused, red if port conflict. Hover shows all bound listeners (HTTP/S, SOCKS5/UDP, Reverse, QUIC, DNS, WireGuard); click opens quick listener toggle popover or jumps to `Proxy settings`. |
| **Left-Center** | **Scope Enforcement Shield** | Toggle `Badge` | Shows `Scope: View Only` (neutral gray) vs `Scope Enforced` (green shield, locked icon if immutable). Clicking opens a quick popover showing active include/exclude counts, `Enforce egress` switch, and DR-1 reminder (*"Capture proxy remains transparent; active sends & jobs are gated"*). |
| **Right** | **Open Browser** (`🌐`) | `IconButton` + `Tooltip` | Identical to Burp's top-right browser icon. Single-click launches the default ShardX anti-detect browser profile routed through Kage's proxy with CA trust; right-click or long-press opens a profile picker dropdown (`alice`, `bob`, `New profile…`). |
| **Right** | **Command Palette** (`>_`) | `IconButton` (`Cmd/Ctrl+K`) | Opens the global `Command` overlay. |
| **Right** | **Global Search** (`🔍`) | `IconButton` (`Cmd/Ctrl+Shift+F`) | Opens the project-wide Search dialog across HTTP History, Site Map, WebSockets, Issues, and Notes (regex, case-sensitive, in-scope only, req/resp header/body filters). |
| **Right** | **Settings** (`⚙`) | `IconButton` (`Cmd/Ctrl+,`) | Opens the Burp-style Settings `Dialog` (`All \| User \| Project`). |

---

## 4. Primary Top Tab Bar (`30 px` compact height)

Preserves Burp Suite's exact muscle-memory sequence from left to right, followed by a crisp `1 px` vertical separator and Kage's three native power tabs:

| Group | Order | Tab Name | Default Alert / Badge Behavior |
| --- | --- | --- | --- |
| **Burp Core** | 1 | `Dashboard` | Subtle animated spinner dot while a scan/crawl/intruder job is actively running |
| **Burp Core** | 2 | `Target` | No intrusive badge; subtle dot on first out-of-scope host discovery if configured |
| **Burp Core** | 3 | `Proxy` | **Burp Signature Alert**: Tab text & top dot glow `accent.alert.tab` (`#E07A38`) with held-count pill `(2)` whenever `Intercept` is holding message(s) |
| **Burp Core** | 4 | `Intruder` | Glowing orange dot on attack completion or anomaly threshold hit while unfocused |
| **Burp Core** | 5 | `Repeater` | Subtle flash dot when an in-flight response arrives on an unfocused tab |
| **Burp Core** | 6 | `Collaborator` | Glowing orange badge `(N)` when new unread OAST interactions arrive |
| **Burp Core** | 7 | `Sequencer` | Completion dot when live capture finishes sample target |
| **Burp Core** | 8 | `Decoder` | — |
| **Burp Core** | 9 | `Comparer` | Unread count dot when an item is sent to Comparer from another tool |
| **Burp Core** | 10 | `Logger` | Tiny muted pause indicator when logging is paused |
| *Divider* | — | `┆` (`1px × 14px`, `#43454A`) | Visual separation between classic Burp tabs and Kage extensions |
| **Kage Power** | 11 | `Authz` | Red dot if a live auto-test detects a `BYPASS / SAME` authorization finding |
| **Kage Power** | 12 | `Workspace` | Amber lock dot if Vault is sealed; blue dot on unread test mail arrival |
| **Kage Power** | 13 | `Scripts` | Red badge if a Tamper Hook throws a runtime error; blue dot on new Live Tap hit |

**Right-Aligned Tab Bar Slot** (matching Burp's `Burp AT` slot):
- Displays a compact **`MCP / Agent`** status pill (`MCP: Off` muted, or `MCP: 1 client · 1 approval` pulsing amber when `--approve` requests operator confirmation for an agent send). Clicking opens the Agent Sessions & Approval popover.

**Burp-Parity Tab Customization (`gpui-kit` `DockArea`)**:
- **Drag-to-Reorder**: Drag any top tab horizontally to reorder; layout persists per user.
- **Right-Click Tab Menu**: `Detach tab to new window`, `Hide tab`, `Reset tab order`, `Customize visible tabs…`.
- **Detached Window Indicator**: Just like Burp 2026, detaching a tab (`Repeater`, `Intruder`, `Logger`, `Task Detail`) shows a clean placeholder card inside the main window (`"Tab is open in another window"` + `Bring to front` and `Re-attach tab` buttons) until re-attached.

---

## 5. Bottom Status Bar & Slide-Up Drawers (`24 px` compact height)

Directly mirrors Burp Suite 2026's bottom status strip with two persistent drawer toggles on the left and live Kage operational telemetry on the right:

### Left Drawer Toggles (Click to Slide Up Elevated Island over Bottom ~35% of Viewport)

1. **`Event log (N) •`**:
   - Blue unread dot appears when new events arrive (`held`, `tap`, `oast`, `mail`, `job-progress`, `job-done`, `issue`, `captcha`, `passkey`, `scope-hidden`, `net-warning`, `vault-reveal`).
   - Opening slides up an elevated **Event log Island** (`v_resizable` height, dismissible via `×` or clicking the status button again):
     - Header: Icon + `Event log` | Right: `?`, `Clear`, `Detach`, `×`
     - Filter bar: Severity/Category pill toggles (`[Critical] [Error] [Warning] [Info] [OAST] [Tap] [Scope]`) + right `Search 🔍` + `⋮ Options`
     - `DataTable`: `Time ⌄ | Type | Source / Session | Scope | Message`
     - Bottom/Right Event Detail strip (collapsible): `Time`, `Type`, `Source`, `Sequence #`, full message + **`Copy to clipboard`** (`Copied!` feedback) + **`Jump to Exchange / Issue / Job`** button when correlated.
2. **`All issues (N)`**:
   - Opening slides up an elevated **All issues Island** accessible from *any* tab without losing your place in Proxy or Repeater:
     - Header: Icon + `All issues` ("All issues found by passive, active, authz, and manual checks") | Right: `Export report…`, `?`, `×`
     - Filter pill groups separated by dividers (matching Burp 2026):
       - Severity: `[Critical] [High] [Medium] [Low] [Info]`
       - Confidence: `[Certain] [Firm] [Tentative]`
       - Triage State: `[New] [Confirmed] [False positive] [Fixed]`
       - Scope: `[In scope]`
       - Source: `[Passive] [Active checks] [Custom Rhai] [Authz] [OAST] [Manual / Agent]`
       - Right: `Search 🔍` + `⋮ Options`
     - Split view: Top `DataTable` (`Time ⌄ | Source | Issue type | Host | Path | Insertion point | Severity | Confidence | State | CWE | Comment`) + Bottom collapsible **Advisory / Request / Response / Compare** detail pane!

### Right Status Telemetry Strip

| Segment | Display Example | Click Action |
| --- | --- | --- |
| **Intercept State** | `Intercept: OFF` (muted) / `Intercept: ON (2)` (orange pill) | Toggles master intercept or jumps to `Proxy → Intercept` |
| **Active Jobs** | `Jobs: 2 running` (spinner) | Opens mini popover with active jobs & pause/cancel buttons |
| **Pacer & Budget** | `10 rps · 142/5000` (amber at >80%, red at 100%) | Opens Session Budget & Pacer quick popover |
| **Vault State** | `🔒 Sealed` (amber) / `🔓 Vault` (subtle) | Opens Vault Unseal / Seal dialog |
| **Daemon Health** | `● kaged` (green) / `● Reconnecting…` (red) | Shows daemon PID, Unix socket path, uptime, project dir |
| **Memory** | `Mem: 148 MB` + subtle bar | Tooltip shows active exchanges count, cache size, GPU frame rate |

---

## 6. Universal Message Editor (Shared Across Proxy, Target, Repeater, Intruder, Logger, Issues)

Every HTTP request, HTTP response, WebSocket frame, gRPC payload, or GraphQL document in Kage uses one unified, zero-surprise editor built on `gpui-kit` `Editor` + `Tabs` + `Resizable`:

```text
+------------------------------------------------------------------------------+
| Request (or Response · 200 OK · 48 ms · 14.2 KB · HTTP/2 · TLS 1.3)          |
| [Pretty] [Raw] [Hex] [Render] [Structured] [Trace(2)]   [\n] [Wrap] [⋮] [◫⬓☐]|
+------------------------------------------------------------------------------+
|  1 | POST /api/v2/orders?tenant=acme HTTP/2                                  |
|  2 | Host: api.target.com                                                    |
|  3 | Authorization: Bearer {{acct:alice.token}}                              |
|  4 | Content-Type: application/json                                          |
|  5 | Content-Length: 94                                                      |
|  6 |                                                                         |
|  7 | {                                                                       |
|  8 |   "orderId": "ord_88412",                                               |
|  9 |   "callback": "https://{{oast}}/hook"                                   |
| 10 | }                                                                       |
|    |                                                                         |
+------------------------------------------------------------------------------+
| [?] [⚙] [←] [→] [ Search (regex / Aa)                  🔍 ]  2 matches | 184B|
+------------------------------------------------------------------------------+
```

### Representation Sub-Tabs

| Tab | Behavior |
| --- | --- |
| **`Pretty`** | Default view. Tree-sitter syntax-colored headers + auto-formatted body (JSON, XML, HTML, JS, CSS, GraphQL, URL-encoded form, Multipart form). Edits in Pretty sync back to Raw cleanly (and automatically recalculate `Content-Length` when enabled). |
| **`Raw`** | Exact wire-accurate bytes with zero reformatting. Preserves original header order, header name casing (critical for Kage's HTTP/1.1 fidelity), and CRLF line endings. |
| **`Hex`** | 3-column virtualized hex editor: `8-digit Offset` · `16-byte Hex Grid (8+8)` · `ASCII preview`. Clicking any byte highlights its twin in Hex & ASCII; editable in Repeater/Intercept with byte insert/overwrite toggle and inline search (`Hex` or `Text`). |
| **`Render`** | Available on HTML/SVG/Image responses. Displays images directly (`PNG`, `JPEG`, `WebP`, `GIF`, `SVG` sanitized) and renders HTML responses in a strictly sandboxed non-executing preview frame (or DOM summary toggle) so target JS cannot touch the app. |
| **`Structured`** | Contextually appears (with a teal dot badge) when `Content-Type` or magic bytes match **gRPC / Protobuf**, **MessagePack**, **CBOR**, or **GraphQL**. Shows typed field names when a `.pb` descriptor set is loaded (`history.show --proto` equivalent) or clean numbered-field JSON when schema-less, plus a quick `Select .pb descriptor…` picker! |
| **`Trace (N)`** | Appears only on recorded exchanges modified by `Match & Replace` rules or `Rhai Tamper Hooks` (`rewrite.trace`). Displays a chronological step list of each applied rule/hook + inline `Diff` of exact bytes changed (with sensitive values fingerprinted safely). |

### Editor Toolbar Controls (Top-Right)

- **`\n` (Show Non-Printable Characters)**: Toggles visible `\r` and `\n` pilcrow glyphs (essential for HTTP request smuggling & CRLF inspection).
- **`Auto-Format` / `Word Wrap`**: Independent toggles for soft-wrapping long lines (e.g., JWTs, minified JS).
- **`⋮` (Editor Actions)**: `Copy to clipboard`, `Copy body only`, `Save to file`, `Paste from file`, `Change encoding (UTF-8 / Latin-1 / Hex)`, `Insert placeholder ({{acct:…}} / {{secret:…}} / {{oast}} / {{mail:…}})`.
- **Layout Switcher** (on paired Request/Response views): Exact Burp 3-button segmented control `[ ◫ Side-by-side | ⬓ Top/Bottom | ☐ Tabbed ]`.

### Editor Bottom Search Bar

Matches Burp Suite's iconic bottom search bar 100%:
- `?` Help · `⚙` Search Options popover (`Case sensitive`, `Regex`, `Auto-scroll to match`, `Search in headers only / body only`) · `←` Prev Match · `→` Next Match · `Search` text input · Match counter (`3 highlights`) · Right-aligned byte length (`Length: 4,218 B`) + clickable exchange handle (`kage://ex/…` copy-on-click).

### Large / Binary / Untrusted Body Handling

- **Clipped Large Bodies (`> 2 MiB`)**: Displays an inline top strip inside the editor: *"Showing first 2.0 MiB of 18.4 MiB — [Load next 2 MiB] [Load full body] [Search on daemon (`--grep`)]"*, keeping 120 FPS fluid without blocking UI memory.
- **Vault Placeholders (`{{acct:…}}`, `{{secret:…}}`, `{{oast}}`, `{{mail:…}}`)**: Rendered as interactive blue pill chips inside editable views; hovering shows masked metadata (`‹password len=24 sha256:1a2b3c›`), never plaintext unless explicitly audited-revealed.
- **Recorded Target Data Safety**: In read-only views, literal `{{…}}` strings sent *by the target* are visually distinct from operator-inserted placeholders (unhighlighted plain text) so operators always know what will and will not expand on send.

---

## 7. Universal Right-Hand Vertical Tool Rail (`Inspector` · `Notes` · `Custom actions`)

Directly matching Burp Suite 2026 (`05-repeater.png`), every Request/Response surface includes a slim `28 px` vertical tool-window rail on its right edge with three tabs that toggle a `300 px` resizable drawer (`gpui-kit` `Sheet` + `Accordion`):

```text
+-----------------------------------+----+
| Inspector             [◫][◨][≡][×]| ⏣  |
+-----------------------------------+ I  |
| v Selection decoded (URL + B64)   | n  |
|   +-----------------------------+ | s  |
|   | {"role":"user","id":42}     | | p  |
|   +-----------------------------+ | e  |
|   [ Apply changes ] [ Send to Dec]| e  |
|-----------------------------------| c  |
| > Request attributes        (6)   | t  |
|-----------------------------------| o  |
| v Request query parameters  (2)   | r  |
|   tenant       | acme             |    |
|   debug        | false            | ┆  |
|   [ + Add ]                       | ▤  |
|-----------------------------------| N  |
| > Request body parameters   (4)   | o  |
|-----------------------------------| t  |
| > Request cookies           (3)   | e  |
|-----------------------------------| s  |
| > Request headers           (9)   |    |
|-----------------------------------| ┆  |
| > Response headers          (11)  | ⚡  |
|-----------------------------------| C  |
| > Placeholders & Vault      (+)   | u  |
+-----------------------------------+ s  |
```

### Rail Tab 1: `Inspector`
- **Live Selection Decoder (Auto-Appears on Text Highlight)**: Automatically peels URL encoding, Base64/Base64URL, Hex, HTML entities, Unicode escapes, Gzip, JWT header/payload/signature breakdown, and Unix timestamps via Kage's `codec.decode` engine. In editable contexts (Intercept, Repeater), editing the decoded text and clicking **`Apply changes`** re-encodes through the exact reverse recipe (`codec.unbake`) and updates the highlighted range seamlessly!
- **Collapsible `Accordion` Sections** (each displays live item count badge):
  1. **Request Attributes**: Method, Path, Query string, Protocol (`HTTP/1.1` / `HTTP/2` / `HTTP/3`), Target `host:port`, TLS/ALPN info, Browser Fingerprint Profile, Origin (`proxy` / `repeater` / `spider` / `scan`), Session Tag.
  2. **Request Query Parameters**: Key/Value editable grid + Add/Delete + URL-encode toggle.
  3. **Request Body Parameters**: Supports Form URL-encoded, Multipart, JSON leaf keys, XML attributes, and GraphQL variables.
  4. **Request Cookies**: Name/Value grid + flag badges (`HttpOnly`, `Secure`, `SameSite`).
  5. **Request Headers**: Ordered header list preserving wire order; click any row to edit Name/Value in place, add, or delete.
  6. **Response Headers**: Read-only (editable in Intercept Response phase) with security-header quick badges (CSP, HSTS, CORS, Set-Cookie flags).
  7. **Placeholders & Vault** *(Kage enhancement)*: Quick-insert list for `{{acct:<name>.password|totp|hotp|recovery}}`, `{{secret:<label>}}`, `{{oast}}`, `{{oast:<label>}}`, and `{{mail:<box>}}`.

### Rail Tab 2: `Notes`
- Per-exchange or per-Repeater-tab freeform Markdown/plain-text notes synced to the project database, plus quick 9-color **Highlight** swatch strip right at the top.

### Rail Tab 3: `Custom actions`
- Mirrors Burp 2026's `Custom actions` (Bambdas) rail, powered natively by **Rhai**:
  - Lists saved operator Rhai snippets that take the active request/response as input (e.g., *Sign HMAC header*, *Extract JWT claims*, *Test IDOR with Persona Bob*, *Compute GraphQL complexity*).
  - Clicking **`Run`** executes inside Kage's bounded Rhai engine and displays inline output + optional **`Apply to request`** button.
  - **`+ New action`** opens an inline Rhai mini-editor or jumps to the `Scripts` tab.

---

## 8. Universal Clickable Filter Summary Bar & Popover

Directly above every primary traffic table (`Target → Site map`, `Proxy → HTTP history`, `Proxy → WebSockets history`, `Logger`), Kage renders Burp's unmistakable single-line clickable filter bar (`28 px` height, `#222428` fill, `6px` radius):

```text
+------------------------------------------------------------------------------+
| ▽ Filter: In-scope only · Hiding CSS, images, 404s · Origin: all  [342 hid.] |
+------------------------------------------------------------------------------+
```

- **Clicking anywhere on the bar** opens an anchored `Popover` (`760 × 420 px`) containing structured filter groups (matching Burp's Filter Settings dialog — detailed per tool in `03`, `04`, and `07`):
  - **Filter by Request Type / Scope**: `Show only in-scope items`, `Show only parameterized requests`, `Hide items without responses`, `Exclude scanner/intruder probes`.
  - **Filter by MIME Type / Content-Type**: Checkboxes (`HTML`, `Script`, `XML`, `JSON`, `CSS`, `Other text`, `Images`, `Binary/Media`, `gRPC/Protobuf`, `DNS`).
  - **Filter by Status Code**: `[2xx]` `[3xx]` `[4xx]` `[5xx]` quick chips + exact code input.
  - **Filter by Origin & Session Tag**: Checkboxes (`Proxy`, `Repeater`, `Intruder`, `Scanner`, `Spider`, `API`, `Browser`, `Agent`) + Tag dropdown.
  - **Filter by Search Term**: Search string, `Regex`, `Case sensitive`, `Negative search`, target checkboxes (`Request headers`, `Request body`, `Response headers`, `Response body`).
  - **Filter by Annotation & Time**: `Show only commented items`, `Show only highlighted items` (color swatch filter), `Since / Until` relative presets (`Last 10m`, `1h`, `24h`, `All`).
  - **Footer**: `Reset defaults` | `Save as preset…` | `Cancel` | **`Apply & Close`**.
- **Out-of-Scope Hidden Pill**: Whenever `meta.hidden > 0`, the right end of the bar shows a subtle interactive pill (`342 out-of-scope hidden — Show all`) so operators never wonder why a request disappeared.

---

## 9. Global Command Palette (`Cmd/Ctrl+K`)

Modeled directly on Burp Suite 2026's Command Palette (`24-command-palette.png`), implemented with `gpui-kit` `Command`:

- **Dimensions**: Centered floating overlay (`620 px` wide, max `440 px` tall, top offset `14%`, surface `#2B2D30`, `12px` radius, crisp border `#43454A`).
- **Header**: Instant-focus search input (`Type a command, tab, setting, or kage action…` + trailing `🔍`).
- **Row Anatomy** (`32 px` height):
  - Left: `16 px` action icon · Command label (matched substring bolded in `#DFE1E5`) · inline `Kbd` keycap shortcut (e.g., `⌘F`, `⌘T`, `⌘R`).
  - Right: Muted category tag (`Intercept`, `Navigation`, `Repeater`, `Intruder`, `Scanner`, `Collaborator`, `Vault`, `Browser`, `Scope`, `Settings`).
- **Command Scope**: Instant switching to any tab/sub-tab, toggling Intercept/Scope Enforce/Logging, launching ShardX browser profiles, opening New Scan / Settings / Event Log / All Issues, triggering `Poll Collaborator now`, `Seal/Unseal Vault`, jumping to any named Repeater tab, and exporting `.kpack` or SARIF reports.

---

## 10. Universal Right-Click Context Menu Matrix

Right-clicking any exchange row (in Site Map, HTTP History, Logger, Dashboard Issues, Intruder Results) or inside any Request/Response editor opens a `gpui-kit` `ContextMenu` following Burp's exact top-to-bottom spatial hierarchy so muscle memory hits on the first try:

| Section | Menu Item | Shortcut | Target / Effect |
| --- | --- | --- | --- |
| **Primary Send** | `Send to Repeater` | `Cmd/Ctrl+R` | Creates a new HTTP/WS/gRPC/GraphQL Repeater tab pre-populated with the selected exchange(s); briefly flashes `Repeater` tab. |
| **Primary Send** | `Send to Intruder` | `Cmd/Ctrl+I` | Opens a new Intruder tab with request & target pre-filled (and auto-marks insertion points if enabled). |
| **Primary Send** | `Send to Sequencer` | — | Adds request to `Sequencer → Live capture` source list. |
| **Primary Send** | `Send to Comparer (Request)` / `(Response)` | — | Appends request or response bytes to Comparer item queue. |
| **Primary Send** | `Send to Decoder` | — | Sends selected text (or full body/request) into Decoder stage 1. |
| **Primary Send** | `Send to Authz Matrix` | — | Adds exchange(s) to `Authz` target request list. |
| *Divider* | | | |
| **Scan & Discover** | `Scan` ▸ (`Do active scan`, `Open scan launcher…`, `Crawl this host/branch`, `Inspect insertion points`) | — | Runs active checks immediately with project defaults or opens the New Scan wizard pre-seeded with selection. |
| **Scan & Discover** | `Request in browser (ShardX)` ▸ (`In original session`, `Choose browser profile…`) | — | Opens URL in selected ShardX profile routed through Kage proxy. |
| *Divider* | | | |
| **Scope & Rules** | `Add host to Scope` / `Exclude path from Scope` | — | Immediately updates `scope.toml` and refreshes scope badges. |
| **Scope & Rules** | `Create Rewrite rule from this…` / `Test Hook against this…` | — | Pre-fills Match & Replace or Tamper Hook dry-run with this Exchange ID. |
| *Divider* | | | |
| **Copy & Export** | `Copy URL` | `Cmd/Ctrl+Shift+C` | Copies full request URL. |
| **Copy & Export** | `Copy as…` ▸ (`curl command`, `Python requests`, `Raw HTTP`, `kage://ex/ handle`) | — | Uses Kage's `export.snippet` engine (triggers audited reveal confirmation if secrets are present). |
| **Copy & Export** | `Save / Export…` ▸ (`Export selected as HAR 1.2`, `Export to .kpack`, `File manual Issue…`) | — | Opens export dialog or manual finding modal pre-linked to Exchange ID. |
| *Divider* | | | |
| **Annotations** | `Highlight` — inline horizontal row of **9 Burp color swatches** + `Clear` (`⊘`) | — | Applies immediate row tint & `3px` left bar. |
| **Annotations** | `Add / Edit comment…` | `Cmd/Ctrl+/` | Opens inline popover/cell editor for row note. |
| **Editor-Only** *(when inside editor)* | `Convert selection` ▸ (`URL`, `Base64`, `Hex`, `HTML`, `Smart decode`), `Insert placeholder` ▸ (`Vault account`, `Secret`, `OAST probe`, `Test mailbox`), `Change request method (GET ↔ POST)`, `Change body encoding (Form ↔ Multipart ↔ JSON)` | — | Performs inline transformation in Repeater/Intercept editors. |
