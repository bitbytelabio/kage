# 04 — Proxy Tab (`Intercept`, `HTTP history`, `WebSockets history`, `Match and replace`, `Proxy settings`)

> **Burp Suite Parity Target:** Exact Burp Suite Professional v2026.11.x `Proxy` sub-tab bar (`Intercept` | `HTTP history` | `WebSockets history` | `Match and replace` | `⚙ Proxy settings`), split `Forward ⌄` & `Drop ⌄` buttons, `Open browser`, clickable History Filter bar, high-density traffic tables, and dedicated HTTP + WebSocket Match & Replace workspace.
> **Kage Backend Coverage:** `icpt.*` (Request/Response/WebSocket hold queue with Rhai/host/method/URL-regex filters), `history.*` (HTTP/1.1, HTTP/2, HTTP/3/QUIC, DNS, HAR/Spec import-export), `ws.*` (live socket list, message inject, close), `rewrite.*` (match/replace, dry-run `rewrite.test`, `rewrite.trace`), `net.*` & listeners.

---

## 1. Sub-Tab Navigation Strip (`28 px` height)

```text
+------------------------------------------------------------------------------+
| Intercept (2) | HTTP history | WebSockets history | Match and replace | ┆ ⚙ Proxy settings |
+------------------------------------------------------------------------------+
```

- Exact Burp 2026 sub-tab sequence (with `Match and replace` promoted to a first-class sub-tab and `⚙ Proxy settings` separated by a hairline divider).
- When `Intercept` holds queued item(s), `Intercept` displays an orange count badge `(2)` synchronized with the top `Proxy` tab alert.

---

## 2. Sub-Tab 1: `Intercept`

### Top Control Strip & Held Queue Wireframe

```text
+------------------------------------------------------------------------------+
| [● Intercept on ] [→ Forward v] [Drop v] [Action v] ┆ Hold: [Req][Resp][WS]  |
|   Quick Filter: [Host: *.target.com ×] [+ Rhai / Regex]   [🌐 Open browser v]|
+------------------------------------------------------------------------------+
| HELD QUEUE (2 items)                               [Forward all] [Drop all]  |
|  (•) #14 [REQ]  POST https://api.target.com/v2/transfer · tag:alice · 112s   |
|  ( ) #15 [WS →] wss://api.target.com/ws/orders          · tag:alice · 118s   |
+------------------------------------------------------------------------------+
| +--------------------------------------------------------------+  6px  +---+ |
| | REQUEST TO https://api.target.com:443 (HTTP/2 · TLS)         |       | I | |
| | [Pretty] [Raw] [Hex]                      [\n] [Wrap] [⋮]    |       | n | |
| |--------------------------------------------------------------|       | s | |
| |  1 | POST /v2/transfer HTTP/2                                |       | p | |
| |  2 | Host: api.target.com                                    |       | e | |
| |  3 | Content-Type: application/json                          |       | c | |
| |  4 |                                                         |       | t | |
| |  5 | {"to": "acct_991", "amount": 100}                       |       | o | |
| |                                                              |       | r | |
| |--------------------------------------------------------------|       | ┆ | |
| | [?] [⚙] [←] [→] [ Search                    🔍 ]  Length: 142|       | N | |
| +--------------------------------------------------------------+       +---+ |
+------------------------------------------------------------------------------+
```

### Control Specifications (100% Burp Parity + Kage Queue Superpowers)

| Control | Behavior & Visual State |
| --- | --- |
| **`Intercept off` / `Intercept on`** (`Cmd/Ctrl+T`) | Burp's signature master toggle. **OFF**: neutral button `#222428` with off-toggle icon. **ON**: vivid armed fill (`state.intercept.armed` `#D96B27`, white bold text). Toggling from ON → OFF while items are held automatically forwards all remaining held items (or asks if `Confirm before auto-forward on disable` is enabled). |
| **`→ Forward ⌄`** (`Cmd/Ctrl+F`) | Primary action when an item is held; disabled when queue is empty. Main click forwards the selected item (applying any edits made in Editor or Inspector). **Dropdown `⌄`** reveals: `Forward`, `Forward and intercept response` (sets one-shot response hold on this flow), `Forward unchanged (discard edits)`, `Forward all held items`. |
| **`Drop ⌄`** (`Cmd/Ctrl+D`) | Drops the selected held item cleanly without reaching upstream (or client). **Dropdown `⌄`**: `Drop selected`, `Drop all held items`. |
| **`Action ▾`** | Opens the exact Universal Context Menu for the held item (`Send to Repeater`, `Send to Intruder`, `Send to Comparer`, `Send to Decoder`, `Do active scan`, `Copy URL`, `Copy as curl/Python`, `Highlight`, `Add comment`, `Do intercept ▸ Response to this request`, `Don't intercept requests ▸ To this host / To this IP / For this file extension`). |
| **Phase Pills (`[Req] [Resp] [WS]`)** | Quick toggles for Kage's `icpt.on` phases (`requests`, `responses`, `websocket`) without opening Settings. |
| **Inline Quick Filter Strip** | Shows active `icpt.on` narrowing chips (`Host`, `Methods`, `URL Regex`, `Rhai filter`, `Include out-of-scope`, `Timeout: 120s / ∞`). Clicking `+ Filter` opens an anchored `Popover` to edit `hosts`, `methods`, `url_regex`, `filter` (Rhai expression with live syntax check), and `timeout` (`0 = hold forever`). |
| **`🌐 Open browser ▾`** | Launches Kage's ShardX anti-detect Chrome profile pre-wired to Kage's proxy, CA trust, and source tag. Dropdown selects a specific profile (`alice`, `bob`, `ephemeral`) or `Manage browser profiles…`. |
| **Held Items Queue Strip** (`icpt.ls`) | Collapses automatically when 0 or 1 item is held (keeping 100% uncluttered Burp focus!); expands cleanly up to 4 visible rows (`v_resizable`) when multiple concurrent items are held (HTTP requests, HTTP responses, or WebSocket frames), showing ID, Phase badge (`REQ` / `RESP` / `WS →` / `WS ←`), URL, Source Tag, size, and countdown timer when `timeout > 0`. |

### Empty States (Matching Burp 2026 `03-proxy.png`)
- **Intercept is OFF**: Centered traffic-light illustration, headline **`Intercept is off`**, helper copy (*"Turn Intercept on to pause, inspect, and modify HTTP requests, responses, and WebSocket frames before forwarding."*), buttons: **`Turn Intercept on`** (primary) and **`Open browser`** (secondary).
- **Intercept is ON (Queue Empty)**: Subtle pulsing amber radar icon, headline **`Intercept is on — waiting for traffic`**, displays active listener (`127.0.0.1:8080`), active phase chips (`Requests`, `WebSockets`), and quick filter summary so the operator immediately knows if a filter might be excluding traffic.

---

## 3. Sub-Tab 2: `HTTP history`

The highest-frequency screen in any assessment. Built around a virtualized `gpui-kit` `DataTable` capable of 120 FPS scrolling across 500,000+ recorded exchanges.

### Layout Wireframe

```text
+------------------------------------------------------------------------------+
| ▽ Filter: In-scope · All methods · All statuses · 24 hidden [Show all]       |
|   [Import HAR / Spec ▾]  [Export HAR]  [⚙ Columns]          [Quick Search 🔍]|
+------------------------------------------------------------------------------+
| HTTP HISTORY TABLE (Top Island — 48% height, v_resizable)                    |
| # v | Host         | Method | URL             | P | Ed | St  | Len    | MIME |
|-----+--------------+--------+-----------------+---+----+-----+--------+------|
| 412 | api.targ…    | POST   | /v2/orders      | ✓ | ✎  | 201 |  1,420 | JSON |
| 411 | api.targ…    | GET    | /v2/users?id=42 | ✓ |    | 200 |  4,892 | JSON |
| 410 | █ api.targ…  | GET    | /v2/admin       |   |    | 403 |    218 | JSON |
| 409 | dns://api…   | QUERY  | /?type=A        |   |    |  0  |     64 | DNS  |
+------------------------------------------------------------------------------+
                                     6px
+------------------------------------------------------------------+  6px  +---+
| MESSAGE VIEWER (Bottom Island — 52% height)         [◫][⬓][☐]   |       | I |
| Request (HTTP/2 · TLS · 28 ms · Rewrite Trace: 1 rule)  | Resp…  |       | n |
| [Pretty] [Raw] [Hex] [Trace(1)]     | [Pretty][Raw][Hex][Render] |       | s |
|-------------------------------------+----------------------------|       | p |
| POST /v2/orders HTTP/2              | HTTP/2 201 Created         |       | e |
| Host: api.target.com                | Content-Type: app/json     |       | c |
| ...                                 | {"id":"ord_88412"}         |       | t |
+-------------------------------------+----------------------------+       +---+
```

### Column Specification (Exact Burp Default Sequence + Kage Extensions)

| # | Column | Default Visible | Width | Sortable | Notes |
| --- | --- | --- | --- | --- | --- |
| 1 | `#` | Yes (Pinned Left) | `58 px` | Yes (default Desc/Asc toggle) | Sequential exchange index (`tabular-nums`); tooltip shows full `kage://ex/<id>` handle |
| 2 | `Host` | Yes | `170 px` | Yes | `scheme://host` (shows non-default port); `3 px` left color bar renders here when highlighted |
| 3 | `Method` | Yes | `68 px` | Yes | Semantic colored monospace (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`, `QUERY` for DNS) |
| 4 | `URL` | Yes | `280 px` (flex) | Yes | Path + query string (truncated with crisp ellipsis, full URL in hover tooltip) |
| 5 | `Params` | Yes | `54 px` | Yes | `✓` icon when query or body parameters are detected |
| 6 | `Edited` | Yes | `54 px` | Yes | `✎` badge when modified in Intercept or by a Rewrite/Tamper Hook (tooltip lists rule/hook names!) |
| 7 | `Status` | Yes | `64 px` | Yes | Color-coded status code (`200`, `302`, `403`, `500`, `—` for spec-only) |
| 8 | `Length` | Yes | `82 px` | Yes | Response byte length (`tabular-nums`) |
| 9 | `MIME type` | Yes | `86 px` | Yes | `JSON`, `HTML`, `Script`, `XML`, `CSS`, `Image`, `Protobuf`, `GraphQL`, `DNS`, `Binary` |
| 10 | `Extension` | Yes | `68 px` | Yes | File extension (`js`, `json`, `php`, `png`, etc.) |
| 11 | `Title` | Yes | `140 px` | Yes | Page `<title>` or GraphQL op / gRPC method |
| 12 | `Notes` | Yes | `150 px` | Yes | Double-click cell (or `Cmd/Ctrl+/`) edits comment inline |
| 13 | `Proto / TLS` | Yes | `74 px` | Yes | `H1.1` / `H2` / `H3` / `DNS` + lock icon for TLS/QUIC (hover shows ALPN & JA4/fingerprint profile) |
| 14 | `Time` | Yes | `86 px` | Yes | `HH:MM:SS` (tooltip shows ISO-8601 + duration ms) |
| 15 | `Origin` | Optional (On in Wide) | `74 px` | Yes | Kage origin pill (`proxy`, `repeater`, `intruder`, `scan`, `spider`, `api`, `browser`) |
| 16 | `Tag` | Optional | `90 px` | Yes | Session / browser profile tag (`profile-alice`, agent session id) |
| 17 | `Parent` | Optional | `70 px` | No | Clickable link to parent exchange `#` when replayed from Repeater/Intruder |

### Interactions & Ergonomics
- **Instant Keyboard Scrubbing**: Pressing `↑` / `↓` updates the bottom Request/Response pane immediately without losing table focus; `Cmd/Ctrl+R` sends current row straight to Repeater; `Cmd/Ctrl+I` sends straight to Intruder.
- **Original vs Edited Toggle**: When a row has `Edited = ✎`, the bottom Request/Response header includes a Burp-identical segmented toggle **`Original request` | `Edited request`** (and `Trace (N)` tab showing exact `rewrite.trace` step diffs!).
- **Quick Search Bar**: Instant substring filter on URL/Host right on the toolbar; full body/regex/header search opens inside the Filter Popover (or `Cmd/Ctrl+Shift+F` Global Search).
- **Empty State**: Centered icon, **`HTTP history is empty`**, helper copy, and buttons: **`Import HAR / Spec`** + **`Open browser`** (primary CTA, matching Burp `15-proxy-http-history.png`).

---

## 4. Sub-Tab 3: `WebSockets history`

Matches Burp 2026 (`16-proxy-ws-history.png`) while surfacing Kage's live WebSocket management (`ws.ls`, `ws.send`, `ws.close`).

### Layout Wireframe

```text
+------------------------------------------------------------------------------+
| LIVE WEBSOCKET CONNECTIONS (1 active)                                        |
|  ● ws_01  wss://api.target.com/ws/orders  · 38 frames · 4m 12s               |
|           [ ↗ Inject message… ]  [ Send to WS Repeater ]  [ × Close socket ] |
+------------------------------------------------------------------------------+
| ▽ Filter: Showing all WebSocket messages · Both directions       [Search 🔍] |
+------------------------------------------------------------------------------+
| WEBSOCKET MESSAGE TABLE (Top 48%)                                            |
| # v | URL                       | Dir | Ed | Opcode | Length | Time     | Nt |
|-----+---------------------------+-----+----+--------+--------+----------+----|
| 38  | wss://api.target.com/ws/… | ←   |    | Text   |    248 | 22:08:14 |    |
| 37  | wss://api.target.com/ws/… | →   | ✎  | Text   |     94 | 22:08:13 |    |
| 36  | wss://api.target.com/ws/… | ←   |    | Binary |  1,024 | 22:08:10 |    |
+------------------------------------------------------------------------------+
                                     6px
+------------------------------------------------------------------+  6px  +---+
| FRAME PAYLOAD VIEWER / LIVE INJECTOR (Bottom 52%)                |       | I |
| [Selected Frame]  |  [⚡ Inject into Live Socket (ws_01)]        |       | n |
| [Pretty] [Raw] [Hex] [Structured]  Direction: ← To client        |       | s |
|------------------------------------------------------------------|       | p |
| { "event": "order_filled", "orderId": "ord_88412", "total": 99 } |       | e |
+------------------------------------------------------------------+       +---+
```

### Key UX Details
- **Direction Icons**: Distinct color-coded arrows matching Burp: **`→ To server`** (amber/blue) and **`← To client`** (green/teal).
- **Live Socket Strip**: Collapses when no WebSockets are currently open; when sockets are live (`ws.ls`), each active connection shows pulsing green dot, URL, frame counter, uptime, **`Inject message`** (focuses the bottom inline composer targeting that socket), **`Send to WS Repeater`**, and **`Close socket`** (`ws.close`).
- **Inline Live Injector Tab**: Lets the operator type/paste a Text or Hex Binary payload, choose Direction (`To server` or `To client` — matching `ws.send --to client`), insert Vault/OAST placeholders, and hit **`Send frame`** (`Cmd/Ctrl+Enter`) directly into the live proxied socket without disconnecting the browser!

---

## 5. Sub-Tab 4: `Match and replace`

Matches Burp 2026's dedicated `Match and replace` sub-tab (`17b-proxy-match-replace.png`) with two stacked rule islands (**HTTP Match & Replace Rules** + **WebSocket Match & Replace Rules**), enhanced with Kage's **Dry-Run Tester (`rewrite.test`)** and **Quick Link to Rhai Tamper Hooks**.

### Layout Wireframe

```text
+------------------------------------------------------------------------------+
| HTTP match and replace rules                                [⚡ Rhai Hooks ↗]|
| [x] Only apply to in-scope items           [🧪 Dry-run test on Exchange ID…] |
| +---------+ +--------------------------------------------------------------+ |
| |   Add   | | On | Phase | Name      | Scope / Match     | Action  | Note | |
| |  Edit   | |----+-------+-----------+-------------------+---------+------| |
| | Remove  | | ☑  | Resp  | no-csp    | host: *.target…   | Del hdr |      | |
| |   Up    | | ☐  | Req   | spoof-ua  | header: User-Age… | Replace | iOS  | |
| |  Down   | | ☑  | Req   | map-local | /config.json      | Map loc | Mock | |
| |  Test   | |    |       |           |                   |         |      | |
| +---------+ +--------------------------------------------------------------+ |
+------------------------------------------------------------------------------+
                                     6px
+------------------------------------------------------------------------------+
| WebSocket match and replace rules                                            |
| [x] Only apply to in-scope items                                             |
| +---------+ +--------------------------------------------------------------+ |
| |   Add   | | On | Dir    | Name     | Match (Regex)     | Replace | Note | |
| |  Edit   | |----+--------+----------+-------------------+---------+------| |
| | Remove  | | ☑  | → Srv  | role-up  | "role":"user"     | "admin" | Test | |
| | Up/Down | |    |        |          |                   |         |      | |
| +---------+ +--------------------------------------------------------------+ |
+------------------------------------------------------------------------------+
```

### Add / Edit Rewrite Rule Dialog (`Dialog`, `620 × 560 px`)
Maps every `kage-rewrite` matcher & action cleanly:
- **Rule Name & Phase**: `Request` | `Response` | `WebSocket message`.
- **Matchers** (all optional, AND-combined): `Methods` (multi-select), `Host` (`exact` or `*.suffix`), `URL Path+Query Regex`, `Header Match` (`Name` or `Name: regex`), `Body Regex`, plus Response-only `Status (`404` / `4xx`)`, `Response Header`, `Response Body Regex`.
- **Action Type**:
  - `Set Header` / `Delete Header`
  - `Regex Replace` (target: `Body` | `URL` | `Header:<Name>` | `WS Payload`)
  - `Map Local` (serves project-confined file per DR-3)
  - `Map Remote / Set Target` (subject to `scope.enforce` per DR-1 — displays scope badge)
- **Inline Dry-Run Tester (`rewrite.test`)**: Clicking **`Test`** on any rule (or inside the edit dialog) opens a bottom split drawer where the operator picks an Exchange ID (from dropdown or paste) and immediately inspects a side-by-side **`Diff`** of the exchange *Before vs After* the rule without touching live traffic!
- **Load / Runtime Error Badge**: If a rule fails regex compilation or runtime limits, its row displays a red `!` badge with exact error message tooltip.

---

## 6. Sub-Tab 5: `Proxy settings` (Embedded Quick View)

Clicking `⚙ Proxy settings` inside the Proxy tab opens the Proxy section directly inline (synchronized live with `Settings → Tools → Proxy` & `Settings → Network`) so operators never lose Burp's instant settings access:

1. **Proxy Listeners Table**: Lists all configured listeners with status dot, protocol type badge (`HTTP(S)`, `SOCKS5`, `SOCKS5 UDP`, `Reverse HTTP(S)`, `Reverse QUIC/H3`, `DNS Forwarder`, `WireGuard`, `Transparent TCP/UDP`), Bind Address (`127.0.0.1:8080`), Invisible toggle, Upstream HTTP/3 mode (`Off | Alt-Svc | Force`), and Running switch. Includes `Add`, `Edit`, `Remove` and **CA Certificate Status Strip** (`SHA-256`, OS Keychain / NSS Trust status badge, one-click `Trust CA` / `Export PEM`).
2. **Interception Rules Tables**: Ordered `Request interception rules`, `Response interception rules`, and `WebSocket interception rules` matching Burp (`Enabled | Operator | Match type | Relationship | Condition`), plus a `Rhai Flow Filter` row option.
3. **TLS Pass-Through & Intercept-Only Lists (`net.pass_*`)**: Two clean tables for pinned hosts never MITMed (`*.apple.com`) vs exclusive intercept-only hosts.
4. **Upstream Proxies & Per-Host Routes (`net.route_*`)**: Ordered host-pattern routes (`*.corp → socks5h://127.0.0.1:1080`, `wireguard://NAME`, `direct`); tunnels are stored with `net.wg_*`.
5. **Active Tamper Hooks Quick List**: Read-only summary of enabled Rhai Tamper Hooks with quick enable switches and a `Manage in Scripts tab ↗` link.
