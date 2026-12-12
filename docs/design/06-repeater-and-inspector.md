# 06 — Repeater Tab (`HTTP`, `WebSocket`, `gRPC`, `GraphQL`) & Inspector

> **Burp Suite Parity Target:** Exact Burp Suite Professional v2026.11.x Repeater layout (`05-repeater.png`): multi-tab strip with color-coded **Tab Groups**, `+` protocol picker, `Send` / `⚙` / `Cancel` / History `< ⌄ | > ⌄` toolbar, right-aligned `Target: host:port ✎ ?`, side-by-side/stacked/tabbed Request & Response editors, and right vertical tool-window rail (`Inspector`, `Notes`, `Custom actions`).
> **Kage Backend Coverage:** `http.send` (HTTP/1.1, HTTP/2, HTTP/3/QUIC, raw verbatim, Browser Fingerprint profiles, Personas with auto re-login, Redirects, Hooks/Rewrite toggle, `diff`), `http.ws` (WebSocket replay), `grpc.*` (reflection `grpc.ls`, `grpc.describe`, `grpc.call`, `grpc.decode`, gRPC / gRPC-Web / Connect), and `graphql.*` (`query`, `introspect`, `fingerprint`, `recover`).

---

## 1. Multi-Tab Strip & Burp Tab Groups (`28 px` height)

```text
+------------------------------------------------------------------------------+
| [▾ Auth (3) ●] [1: login ×] [2: refresh ×] [3: me ×] ┆ [4: ws-chat ×] [5: GetOrder (gRPC) ×] [ + v ] [🔍][^] |
+------------------------------------------------------------------------------+
```

### Tab & Group Mechanics (100% Burp Parity)
- **Tab Groups**: Operators can group related tabs into color-coded collapsible folders (`Create tab group…`, assign name + one of 9 Burp colors). Clicking the group pill collapses/expands its child tabs; clicking its `Send Group` action runs every tab in the group either **In sequence** (sharing cookies/redirects) or **In parallel (Single-Packet Gate)** for race-condition testing!
- **Protocol Micro-Badges**: HTTP tabs show clean numbering (`1`, `2` or custom renamed label); non-HTTP tabs show a crisp colored protocol prefix icon: `WS` (`#C77DBB`), `gRPC` (`#2AACB8`), `GQL` (`#D973B0`).
- **Tab Interactions**: Double-click to rename; middle-click to close; drag to reorder or drop into a Tab Group; right-click menu: `Rename tab`, `Duplicate tab`, `Add to tab group ▸`, `Send group in sequence / parallel`, `Detach tab to new window`, `Close tab`, `Close other tabs`, `Reopen closed tab (Cmd/Ctrl+Shift+T)`.
- **`+` New Tab Picker**: Clicking `+` opens a compact popover (matching Burp's HTTP/WebSocket picker, natively extended for Kage's API clients):
  - `HTTP` (HTTP/1.1, HTTP/2, HTTP/3)
  - `WebSocket`
  - `gRPC` (gRPC / gRPC-Web / Connect)
  - `GraphQL`
  - `Create tab group…`

---

## 2. Top Action Bar (`34 px` height)

Preserves Burp's exact left-to-right muscle memory (`05-repeater.png`), cleanly integrating Kage's Protocol, Browser Fingerprint, Persona, and Diff controls without visual clutter:

```text
+------------------------------------------------------------------------------+
| [ Send v ] [⚙] [Cancel] [< v][> v] ┆ [Proto: Auto v] [FP: None v] [Persona v]|
| [Diff]                                   Target: https://api.target.com:443 ✎ ?|
+------------------------------------------------------------------------------+
```

| Control | Behavior & Specification |
| --- | --- |
| **`Send ▾`** (`Cmd/Ctrl+Enter` or `Cmd/Ctrl+Space`) | Solid `accent.primary` button. Primary click sends the active tab's request immediately. While in flight, switches to subtle spinner + enables **`Cancel`**. **Split dropdown `⌄`** (when tab belongs to a Tab Group): `Send tab`, `Send group in sequence (separate connections)`, `Send group in sequence (single connection)`, `Send group in parallel (single-packet attack)`! |
| **`⚙` (Send Options Popover)** | Instant checkboxes matching Burp Repeater gear: `Update Content-Length`, `Unpack gzip/deflate/br/zstd`, `Follow redirections` (`Never | On-site | In-scope | Always`), `Process cookies in redirections`, `Apply live Rewrite & Tamper Hooks (--hooks)`, `Send raw verbatim (exact wire bytes, no normalization)`, `Timeout (secs)`. |
| **`Cancel`** | Aborts in-flight send immediately (`Esc` shortcut while sending). |
| **History `< ⌄` \| `> ⌄`** | Exact Burp back/forward history through every request/response iteration in this tab. Clicking `⌄` opens a dropdown timeline (`#1 200 OK 412B 14:02`, `#2 403 128B 14:03`, `#3 500 1.4KB 14:04`) for instant jump or pinning as Diff baseline. |
| **`Proto` Selector** | Compact dropdown: `Auto` · `HTTP/1.1` · `HTTP/2` · `HTTP/3 (QUIC)`. |
| **`FP` (Browser Fingerprint)** | Compact dropdown selecting Kage's embedded BoringSSL/HTTP2/QUIC browser profiles (`None / Default`, `chrome-macos`, `chrome-windows`, `firefox-macos`, `firefox-windows`, `edge-windows`, `safari-macos`, `chrome-android`, `safari-ios`, plus exact pinned majors). Shows teal badge when active! |
| **`Persona` Selector** | Compact dropdown (`None` or any configured Kage Persona e.g. `alice (admin)`, `bob (user)`). Attaching a Persona overlays its headers/cookies at send time and triggers automatic re-login if a logged-out indicator matches. |
| **`Diff` Toggle** | One-click toggle switching the Response pane into **`gpui-kit` `Diff`** comparing the latest response against the **Previous send** (or any **Pinned baseline** exchange from History dropdown), displaying similarity score (`sim: 0.87`) and `+ / -` line counts! |
| **`Target: host:port ✎`** | Right-aligned target summary. Clicking `✎` opens the **Target Details Popover** (`Host`, `Port`, `Use HTTPS/TLS` checkbox, `SNI override`, `Scope status badge`). |

---

## 3. Protocol Canvas 1: HTTP Repeater (Default)

```text
+----------------------------------+  6px  +-----------------------------------+----+
| Request                          |       | Response              [◫][⬓][☐]   | ⏣  |
| [Pretty] [Raw] [Hex]  [\n][W][⋮] |       | 200 OK · 48ms · 1.4KB · H2 · TLS  | I  |
|----------------------------------|       | [Pretty][Raw][Hex][Render][Diff]  | n  |
|  1 | POST /v2/orders HTTP/2      |       |-----------------------------------| s  |
|  2 | Host: api.target.com        |       |  1 | HTTP/2 200 OK                | p  |
|  3 | Cookie: sid=xyz             |       |  2 | content-type: app/json       | e  |
|  4 |                             |       |  3 | x-request-id: req_9921       | c  |
|  5 | {"item":"sku_1","qty":1}    |       |  4 |                              | t  |
|                                  |       |  5 | {                            | o  |
|                                  |       |  6 |   "status": "created",       | r  |
|                                  |       |  7 |   "id": "ord_88412"          |    |
|                                  |       |  8 | }                            | ┆  |
|----------------------------------|       |-----------------------------------| ▤  |
| [?][⚙][←][→][ Search 🔍 ]   142B |       | [?][⚙][←][→][ Search 🔍 ] 1,420B   | N  |
+----------------------------------+       +-----------------------------------+ o  |
| Ready · Last send: kage://ex/17968800-0042 · Persona: alice · FP: chrome-mac | t  |
+------------------------------------------------------------------------------+----+
```

### HTTP Repeater States
- **Empty / First Open**: Blank Request editor ready for typing or pasting; Response pane empty with subtle prompt *"Press `Send` (`Cmd/Ctrl+Enter`) to issue request"*.
- **In-Flight**: Subtle animated top progress bar along Response island top edge (`2 px`, `accent.primary`), elapsed timer ticking (`340 ms…`), `Cancel` enabled.
- **Redirect Followed**: When `Follow redirections` is off and a `3xx` arrives, a crisp **`Follow redirection`** action button appears right in the Response header bar (exact Burp Repeater muscle memory!).
- **Scope Blocked (`scope_blocked`)**: Response island displays a clear amber guardrail banner (*"Blocked by Scope Enforcement — `internal.corp` is outside Target Scope or resolves to a private IP"* + `[View Scope Rules]` button).
- **Bottom Mini Status Strip**: Exact Burp Repeater footer line (`Ready` / `Sending…` / `Error: TLS handshake failed`) + clickable recorded exchange handle (`kage://ex/…`), active Persona, and active Fingerprint profile.

---

## 4. Protocol Canvas 2: WebSocket Repeater

Matches Burp's WebSocket Repeater tab (`http.ws`):
- **Top Connection Bar**: `WS URL` (`wss://api.target.com/ws/orders`), **`Connect` / `Disconnect`** button, **`Reconnect…`** (opens editable HTTP Upgrade handshake dialog to tweak cookies/headers/Origin/subprotocols), live connection indicator (`● Connected · 2m 14s` or `○ Disconnected`).
- **Split Workspace (`v_resizable`)**:
  - **Top Island (`Message Composer`, 35%)**: Frame type selector (`Text` | `Binary Hex`), `Editor` with JSON/Text syntax highlighting & Vault/OAST placeholder support, **`Send`** (`Cmd/Ctrl+Enter`), **`Clear`**.
  - **Bottom Island (`WebSocket History & Inspector`, 65%)**: Left/Top virtualized `DataTable` (`# | Dir →/← | Opcode | Length | Time | Preview`) + Right/Bottom Message Viewer + Right vertical `Inspector` / `Notes` / `Custom actions` rail.

---

## 5. Protocol Canvas 3: gRPC Repeater (`grpc.*`)

Brings native, zero-plugin gRPC / gRPC-Web / Connect testing straight into the Repeater muscle-memory flow:

```text
+------------------------------------------------------------------------------+
| [ Call v ] [Cancel] [<][>]  Wire: [gRPC | gRPC-Web | Connect] [HTTP/3 ( )]   |
| Endpoint: [https://grpc.target.com:443] [↻ Reflect] [Load .pb Descriptor…]   |
| Service / Method: [ acme.v1.Orders / GetOrder                            v ] |
+------------------------------------------------------------------------------+
| REQUEST ISLAND (48%)                | RESPONSE ISLAND (52%)                  |
| [Message JSON] [Metadata] [Schema]  | gRPC Status: 0 OK · 31ms · 612 B       |
| Mode: [Typed Schema | Raw Field #s] | [Decoded JSON] [Trailers] [Raw Hex]    |
|-------------------------------------|----------------------------------------|
| {                                   | {                                      |
|   "orderId": "ord_88412",           |   "order": {                           |
|   "includeItems": true              |     "id": "ord_88412",                 |
| }                                   |     "totalCents": 4900                 |
|                                     |   }                                    |
|                                     | }                                      |
+-------------------------------------+----------------------------------------+
```

### Key UX Details
- **Schema Discovery**: Clicking **`↻ Reflect`** runs `grpc.ls` over server reflection and populates the searchable `Service / Method` `Combobox`, auto-generating a valid skeleton JSON request body from `grpc.describe`!
- **Descriptor Set Fallback**: **`Load .pb Descriptor…`** loads a project-confined `.pb` file (DR-3) when server reflection is disabled.
- **Schema-less Raw Mode**: Switching to **`Raw Field #s`** (`--raw`) accepts protobuf field-number JSON (`"1": "ord_88412"`) and displays unknown-field wire types cleanly in the Response pane.
- **Metadata & Trailers**: Dedicated sub-tabs for gRPC request metadata (headers, bearer tokens, Persona injection) and response trailers (`grpc-status`, `grpc-message`, binary `-bin` headers decoded cleanly).
- **Send to Intruder / Authz**: Any gRPC request can be sent directly to Intruder or Authz Matrix via the tab context menu.

---

## 6. Protocol Canvas 4: GraphQL Repeater (`graphql.*`)

Brings first-class GraphQL exploitation & schema exploration directly inside Repeater:

```text
+------------------------------------------------------------------------------+
| [ Send ] [Cancel] [<][>]  Endpoint: [https://api.target.com/graphql        ] |
| Tools: [🔍 Introspect] [🧬 Fingerprint Engine] [🔓 Recover Schema] [Schema ◨] |
+------------------------------------------------------------------------------+
| QUERY & VARIABLES (46%)             | RESPONSE (54%)                         |
| Operation: [ GetOrder (query)   v ] | 200 OK · 22ms · 840 B · No GQL errors  |
|-------------------------------------| [Pretty JSON] [Raw] [Headers] [Diff]   |
|  1 | query GetOrder($id: ID!) {     |----------------------------------------|
|  2 |   order(id: $id) {             | {                                      |
|  3 |     id                         |   "data": {                            |
|  4 |     status                     |     "order": { "id": "88412" }         |
|  5 |   }                            |   }                                    |
|  6 | }                              | }                                      |
|-------------------------------------|                                        |
| VARIABLES (v_resizable)             |                                        |
| { "id": "ord_88412" }               |                                        |
+-------------------------------------+----------------------------------------+
```

### Key UX Details
- **`🔍 Introspect`** (`graphql.introspect`): Runs introspection (automatically trying bypass variants if standard introspection is blocked), displays detected engine pill (Apollo, Hasura, GraphQL Yoga, Strawberry, etc.), and offers a one-click **`Import all operations into Site Map`** checkbox/button!
- **`🧬 Fingerprint Engine`** (`graphql.fingerprint`): Displays engine identity & confidence badge in the toolbar.
- **`🔓 Recover Schema`** (`graphql.recover`): When introspection is off, opens a compact popover to pick a project wordlist (DR-3) and recovers field names from GraphQL "Did you mean…" validation suggestions (safely sending only failing validation queries so no resolver executes).
- **Collapsible Schema Explorer Drawer (`[Schema ◨]`)**: Tree of Queries, Mutations, Subscriptions, and Input Types; double-clicking any operation auto-populates the Query & Variables skeleton!

---

## 7. Repeater Right-Hand Vertical Rail (`Inspector` · `Notes` · `Custom actions`)

Identical to the Universal Tool Rail specified in [01-shell-and-navigation.md](01-shell-and-navigation.md#7-universal-right-hand-vertical-tool-rail-inspector--notes--custom-actions), with Repeater-specific power behaviors:
- **Live Editable Inspector**: Editing a Query Parameter, Body Parameter, Cookie, or Request Header inside the Inspector updates the Request Editor live in real time and marks the tab dirty (`•`) without requiring an extra Apply click (only Selection Decoder requires explicit **`Apply changes`** to re-encode highlighted bytes).
- **Notes**: Persisted per Repeater tab AND optionally copied to the recorded exchange on Send (`☑ Attach tab note to sent exchanges`).
- **Custom Actions (Rhai)**: One-click Rhai helper buttons (e.g., *Recalculate AWS SigV4 / HMAC*, *Mutate JWT `alg: none`*, *Replace parameter with fresh `{{oast}}` probe*, *Replay as Persona Bob & Diff*) executed in-place on the active Repeater tab!
