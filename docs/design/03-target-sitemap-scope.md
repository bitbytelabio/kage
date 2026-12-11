# 03 — Target Tab (`Site map`, `Scope`, `Issues`)

> **Burp Suite Parity Target:** Exact Burp Suite Professional v2026.11.x `Target` sub-tab bar (`Site map` | `Scope` | `Issues`), `URL view` vs `Crawl paths view` toggle, 3-pane Site Map islands, Basic & Advanced Scope tables, and Master-Detail Issue Definitions catalog.
> **Kage Backend Coverage:** `history.map`, `import.spec` (OpenAPI 3 / Swagger 2 / Postman v2.1 / GraphQL / WSDL), `import.har` / `export.har`, `scope.*` (including `scope.enforce`, `scope.check`, `scope.audit`), `scan.rules` (86 passive + active rules), and `scan.filter_*` Alert Filters.

---

## 1. Sub-Tab Navigation Strip (`28 px` height)

```text
+------------------------------------------------------------------------------+
| Site map  |  Scope  |  Issues                             [🌐 Open browser]  |
+------------------------------------------------------------------------------+
```

- Active sub-tab uses `2 px` bottom `accent.primary` indicator.
- Far-right quick **`Open browser`** button (matching Burp 2026's Target bar) launches the active ShardX browser profile to populate the Site Map immediately.

---

## 2. Sub-Tab 1: `Site map`

### Top Controls Bar
- **Left**: Segmented pill switch matching Burp 2026 (`02-target.png`): **`URL view`** *(default hierarchical host/directory tree)* | **`Crawl paths view`** *(interactive crawl state/navigation graph from static or SPA browser crawls)*.
- **Center**: Universal **Clickable Filter Summary Bar** (`▽ Filter: Showing all items · Click to configure`).
- **Right**: Quick actions **`Import Spec / HAR ▾`** (`OpenAPI 3 / Swagger 2`, `Postman v2.1`, `GraphQL SDL / Introspection`, `WSDL`, `HAR 1.2`) · **`Export HAR`** · Layout toggle (`Show/Hide Issues Column`).

### Populated Layout Wireframe (`URL view` — 3 Islands via `h_resizable` + `v_resizable`)

```text
+----------------------+  6px  +-----------------------------------+  6px  +-------------------+
| TARGET TREE (24%)    |       | CONTENTS TABLE (52% × Top 45%)    |       | ISSUES (24%)      |
| [Search hosts…   🔍] |       | Host | Method | URL | Params | St |       | Branch issues (7) |
|----------------------|       |-----------------------------------|       |-------------------|
| v 🌐 https://api.ta… |       | api..| GET    | /v2 |   -    |200 |       | ● High SQLi       |
|   ● [In Scope]       |       | api..| POST   | /v2/|  yes   |201 |       |   /v2/orders      |
|   v 📁 v2            |       | api..| GET    | /v2/|  yes   |200 |       |                   |
|     ● 📄 orders (2)  |       | api..| DELETE | /v2/|   -    |403 |       | ▲ Med  CORS wild… |
|     📄 users         |       |                                   |       |   /v2/users       |
|     ○ 📄 admin (unr) |       +-----------------------------------+       |                   |
|   > 📁 auth          |                      6px                          | ● Low  HSTS miss… |
| > 🌐 https://cdn.ta… |       +-----------------------------------+       |   (host-level)    |
|   (Out of scope)     |       | REQUEST / RESPONSE + INSPECTOR    |       |                   |
|                      |       | (52% × Bottom 55%)                |       |-------------------|
|                      |       | [Request]       | [Response]    |I|       | Advisory Preview  |
|                      |       | POST /v2/orders | HTTP/2 201    |n|       | (selected issue)  |
|                      |       | Host: api.ta…   | {"id":"8841"} |s|       | [Open Full View]  |
+----------------------+       +-----------------------------------+       +-------------------+
```

### 2.1 Left Island: Target Tree (`gpui-kit` `Tree`)
- **Hierarchy**: `scheme://host:port` → path segments (folders) → leaf endpoints (`GET/POST/...`).
- **Visual Node Semantics** (100% Burp-faithful):
  - **Requested vs Discovered-Only**: Endpoints with recorded responses use `text.primary` (`#BCBEC4`); discovered-only links (extracted from HTML/JS/OpenAPI/robots.txt but never sent yet) render in **muted italic** (`text.muted` `#5A5D63`) with an unfilled circle indicator (`○`) so operators instantly spot unvisited attack surface.
  - **Highest Issue Severity Dot**: Every host and folder bubbles up a `6 px` colored dot matching the highest-severity issue anywhere in its subtree (`Red` High/Crit → `Orange` Medium → `Blue` Low → `Gray` Info).
  - **Scope Visual Cue**: In-scope hosts show normal bright icon + subtle teal scope ring on hover; out-of-scope hosts render slightly dimmed with an `Out of scope` tooltip.
  - **Multi-Select**: Selecting a host, folder, or multiple branches (`Cmd/Shift+Click`) immediately filters both the **Contents Table** and the **Issues Panel** to that exact subtree.
- **Branch Right-Click Context Menu** (Exact Burp Target Tree Menu):
  - `Add to scope` / `Remove from scope` / `Exclude from scope`
  - `Actively scan this branch` / `Open scan launcher for this branch…`
  - `Crawl this branch (Static / Browser SPA)`
  - `Passively re-scan this branch`
  - `Import API spec into this host…` (OpenAPI / GraphQL / WSDL)
  - `Compare site maps…` (compare current branch against another host, persona, or linked project `@proj`)
  - `Expand branch` / `Collapse branch`
  - `Copy URLs in this branch` / `Export branch as HAR`
  - `Delete selected item(s)` (with confirmation dialog)

### 2.2 Center-Top Island: Contents Table (`gpui-kit` `DataTable`)
Default columns matching Burp Site Map Contents:

| Column | Default Width | Alignment | Notes |
| --- | --- | --- | --- |
| `Host` | `160 px` | Left | `scheme://host` (port shown if non-default) |
| `Method` | `68 px` | Left | Method semantic color (`GET`, `POST`, `gRPC`, `GQL`, `DNS`) |
| `URL` | `260 px` (flex) | Left | Path + query string (monospace) |
| `Params` | `56 px` | Center | Checkmark if query/body/path parameters exist |
| `Status` | `64 px` | Right | Status color family (`200`, `403`, `500`, or `—` for spec-imported unrequested items) |
| `Length` | `78 px` | Right | Response byte length (tabular numerals) |
| `MIME type` | `84 px` | Left | `JSON`, `HTML`, `Script`, `XML`, `Protobuf`, `GraphQL`, `Image` |
| `Title` | `150 px` | Left | HTML `<title>` or gRPC method / GraphQL operation name |
| `Origin` | `76 px` | Left | Kage pill (`proxy`, `spider`, `spec`, `repeater`, `scan`, `api`) |
| `Notes` | `140 px` | Left | Inline editable comment |

Supports all 9 Burp row highlight colors, multi-row selection, and full Universal Context Menu ([01-shell-and-navigation.md](01-shell-and-navigation.md#10-universal-right-click-context-menu-matrix)).

### 2.3 Center-Bottom Island: Request / Response Viewer + Right Inspector Rail
- Instant preview on arrow-key (`↑/↓`) or click selection in Contents Table.
- For **Spec-Imported Request-Only Exchanges** (from OpenAPI/GraphQL/WSDL), displays the generated Request on the left and a helpful action card on the right: *"Not yet sent — [Send via Repeater] [Send to Intruder] [Active Scan]"*.

### 2.4 Right Island: Branch Issues Panel (Collapsible)
- Lists every finding under the selected Site Map tree branch, sorted by Severity → Confidence → Time.
- Clicking an issue splits the bottom half of the right island to show a compact **Advisory & Evidence** summary with a button to open the full Request/Response evidence or jump to `All issues`.

### 2.5 `Crawl paths view` (Secondary Toggle)
When switched from `URL view` to **`Crawl paths view`**:
- Replaces the URL folder tree with a chronological/stateful navigation tree grouped by **Crawl Job → Entry URL → Discovered Click/Form State Transitions** (especially powerful for Kage's ShardX SPA Browser Crawler), showing exact DOM action triggers (`Click "Settings"`, `Submit form#search`) and the HTTP/XHR requests fired by each state transition.

### 2.6 Empty State (Matching Burp 2026 `02-target.png`)
Centered inside the canvas: subtle Site Map node illustration, headline **`Site map URL view is empty`**, concise helper text (*"Browse through Kage's proxy, launch a ShardX browser profile, run a crawl, or import an OpenAPI/GraphQL/HAR file to map your target."*), and three clean buttons: **`Import Spec / HAR`** (secondary), **`New Crawl`** (secondary), and **`Open browser`** (primary CTA).

---

## 3. Sub-Tab 2: `Scope`

Preserves Burp's classic two-table Scope editor (`13-target-scope.png`) on the left, paired with a dedicated **Kage Scope Safety & Diagnostics Island** on the right so `scope.enforce`, `scope.check`, and `scope.audit` are always first-class.

```text
+--------------------------------------------+  6px  +-------------------------+
| Target scope (62%)                         |       | Egress Safety & Tester  |
| (?) Define hosts & URLs in target scope.   |       | (38%)                   |
| [ ] Use advanced scope control             |       |-------------------------|
|                                            |       | ENFORCEMENT (DR-1)      |
| Include in scope                           |       | Enforce egress  (●  )   |
| +-------+ +------------------------------+ |       | Block private/metadata  |
| |  Add  | | En | Prefix          | Subd  | |       | IPs: Always ON when     |
| | Edit  | |------------------------------| |       | enforced.               |
| |Remove | | ☑  | https://api.t…  |  Yes  | |       | [🔒 Lock enforcement]   |
| |Paste  | | ☑  | https://app.t…  |  Yes  | |       |                         |
| |Load…  | |                              | |       | ⓘ Capture proxy stays   |
| +-------+ +------------------------------+ |       | transparent for browser |
|                                            |       | traffic; active sends & |
| Exclude from scope                         |       | jobs are strictly gated.|
| +-------+ +------------------------------+ |       |-------------------------|
| |  Add  | | En | Prefix          | Subd  | |       | LIVE SCOPE CHECK        |
| | Edit  | |------------------------------| |       | [https://api.t.com/v2 ] |
| |Remove | | ☑  | https://app…/logout | - | |       | [ Check URL ]           |
| |Paste  | | ☑  | *.analytics.t…  |  Yes  | |       | ● IN SCOPE (Rule #1)    |
| |Load…  | |                              | |       |-------------------------|
| +-------+ +------------------------------+ |       | OUT-OF-SCOPE HOSTS (4)  |
|                                            |       | cdn.target.com  [+ Add] |
|                                            |       | auth.partner.io [+ Add] |
|                                            |       | [ Run Scope Audit ]     |
+--------------------------------------------+       +-------------------------+
```

### 3.1 Left Island: Include & Exclude Rules (100% Burp Parity)
- **Checkbox**: `Use advanced scope control`.
  - **Basic Mode (Default)**: Columns `Enabled (checkbox) | Prefix / Host Pattern | Include subdomains`. Left vertical button stack: `Add`, `Edit`, `Remove`, `Paste URL`, `Load…` (imports host/URL list file inside project root).
  - **Advanced Mode**: Columns expand to `Enabled | Protocol (Any/HTTP/HTTPS) | Host / IP range (regex) | Port (regex) | File / Path (regex)`.
- **Add / Edit Rule Dialog**: Simple clean modal with live regex validation error messages and instant preview against existing history host count (*"Matches 142 existing exchanges"*).

### 3.2 Right Island: Kage Egress Safety & Diagnostics
1. **Egress Enforcement Card (`scope.enforce`)**:
   - Master `Switch`: **`Enforce egress scope`** (syncs live with Title Bar Shield).
   - Clear informational note reflecting **DR-1**: *"Proxied browser capture remains transparent. Enforcement blocks Repeater, Intruder, Scanner, Crawler, gRPC/GraphQL, WebSocket inject, Rewrite targets, and Agent sends outside scope or to private/metadata IPs."*
   - **`Lock enforcement`** button (sets `locked = true` in `scope.toml` so neither sessions nor agents can disable enforcement for the rest of the engagement; displays an immutable padlock icon when locked).
2. **Live Scope Check Tester (`scope.check`)**:
   - Text input + **`Check URL`** button (or instant check as you type).
   - Returns clear verdict badge: **`IN SCOPE`** (green, naming exact matched include rule) or **`OUT OF SCOPE`** (amber/red, naming matched exclude rule or *"No include rule matched"*, plus private/metadata IP warning if applicable).
3. **Discovered Hidden Out-of-Scope Hosts (`meta.hidden_hosts`)**:
   - Lists recently seen proxied hosts currently hidden by scope view filter, each with a hit counter and one-click **`+ Include`** button.
4. **`Run Scope Audit` (`scope.audit`)**:
   - Opens a compact report popover flagging broad wildcards, shadowed rules, regex syntax warnings, and any previously recorded out-of-scope agent sends.

---

## 4. Sub-Tab 3: `Issues` (Issue Definitions & Scan Policy)

Directly modeled on Burp 2026's Master-Detail Issue Definitions (`14b-target-issues.png`), expanded cleanly with Kage's live **Enable/Disable toggles**, **Scan Policy bar**, and **Alert Filters (`scan.filter_*`)**.

```text
+------------------------------------------------------------------------------+
| Scan Policy: Strength [Low | Medium | High]  Threshold [Tent | Firm | Cert]  |
| View: [All Rules (86)] [Active (48)] [Passive (38)] [Disabled (2)] [Filters] |
+------------------------------------------------------------------------------+
| RULE CATALOG (38%)                   |  RULE DETAIL & POLICY (62%)           |
| [Search name, rule id, CWE…     🔍]  |                                       |
|--------------------------------------|  OS Command Injection   [Active] (● ) |
| On | Name          | Sev  | Kind     |  Rule ID: active.cmdi · Scope: Point  |
|--------------------------------------|---------------------------------------|
| ☑  | OS command…   | High | Active   |  Description                          |
| ☑  | SQL injection | High | Active   |  Operating system command injection   |
| ☑  | Reflected XSS | High | Active   |  arises when user-controllable data…  |
| ☑  | Stored XSS    | High | Active   |                                       |
| ☑  | Blind SSRF    | High | Active   |  Remediation                          |
| ☑  | JWT none alg  | High | Passive  |  Avoid passing user input to shells…  |
| ☐  | Missing CSP   | Info | Passive  |                                       |
|                                      |  Vulnerability Classifications        |
|                                      |  [CWE-77] [CWE-78] [CWE-116]          |
|                                      |                                       |
|                                      |  References                           |
|                                      |  • OWASP Command Injection            |
|                                      |                                       |
|                                      |  Severity: High · Default Conf: Firm  |
|                                      |  [ + Add Alert Filter for this rule ] |
+--------------------------------------+---------------------------------------+
```

### Key UX Features
- **Top Policy Bar**:
  - Instant project-wide selectors for `Scan Strength` (`Low | Medium | High`) and `Confidence Threshold` (`Tentative | Firm | Certain`).
  - Segmented filter tabs: **`All Rules (86)`** · **`Active Checks (48)`** · **`Passive Rules (38)`** · **`Custom Rhai`** · **`Alert Filters (N)`**.
- **Master Table (`gpui-kit` `DataTable`)**:
  - Columns: `Enabled (checkbox)` | `Name` | `Rule ID` | `Typical Severity` (color dot + text) | `Kind` (`Active` / `Passive` / `Host`) | `CWE`.
  - Checking/unchecking `Enabled` immediately updates `[scan].disabled` in `kage.toml` with zero restart.
- **Detail Pane**: Matches Burp's clean typography (`Title`, `Description`, `Remediation`, clickable `CWE` tags, `References`, `Typical severity`, `Default confidence`, `Rule ID`) plus a one-click **`+ Add Alert Filter for this rule`** shortcut.
- **`Alert Filters` View** (`scan.filter_ls` / `add` / `rm`):
  - Ordered rule table evaluated top-to-bottom (first match wins): `Priority | Rule ID (or *) | URL Regex | Action (Drop / Info / Low / Medium / High / Critical) | Actions (Up/Down/Edit/Remove)`.
  - Includes **`+ Add Alert Filter`** inline modal with regex validation and drop-action warning badge.
