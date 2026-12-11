# 08 — Kage Power Tabs (`Authz`, `Workspace`, `Scripts`)

> **Placement:** Positioned immediately to the right of the subtle vertical divider in the Primary Top Tab Bar (`… Logger | ┆ | Authz | Workspace | Scripts`), matching Burp's `Organizer / Extensions` slot while keeping every tab pinnable, hideable, reorderable, and detachable.
> **Design Mandate:** 100% consistent JetBrains Islands Dark visual density, keyboard ergonomics, and right-click interoperability with every Burp core tab (`Send to Repeater`, `Send to Intruder`, `File as Issue`, etc.).

---

## 1. `Authz` Tab (Authorization & IDOR Matrix — `authz.matrix`)

Replaces third-party Autorize workflows with a native, multi-role, multi-tenant authorization testing workbench backed directly by Kage's `authz.matrix` engine (with configurable similarity threshold, default `0.85`).

### Layout Wireframe

```text
+------------------------------------------------------------------------------+
| [▶ Run Matrix]  [Live Auto-Test ( )]  Personas: [alice (admin) ×][bob ×][anon ×][+]|
| Threshold: [0.85]  Filter Verdicts: [BYPASS(2)] [DIFFERS(3)] [DENIED] [PUBLIC]|
+------------------------------------------------------------------------------+
| AUTHORIZATION MATRIX TABLE (Top 48% — Virtualized DataTable)                 |
| # | Method | URL                | Owner (alice) | bob (user)     | anon      |
|---+--------+--------------------+---------------+----------------+-----------|
| 1 | GET    | /api/v2/orders/88  | 200 · 1,420 B | ● BYPASS 98%   | ✓ DENIED  |
|   |        |                    |               |   200 · 1,418B |   401     |
| 2 | DELETE | /api/v2/users/42   | 200 ·   124 B | ✓ DENIED       | ✓ DENIED  |
|   |        |                    |               |   403 ·  88 B  |   401     |
| 3 | GET    | /api/v2/settings   | 200 · 3,210 B | ▲ DIFFERS 52%  | ✓ DENIED  |
|   |        |                    |               |   200 · 1,100B |   401     |
| 4 | GET    | /api/v2/health     | 200 ·    48 B | ⓘ PUBLIC 100%  | ⓘ PUBLIC  |
+------------------------------------------------------------------------------+
                                     6px
+------------------------------------------------------------------------------+
| RESPONSE DIFF: Owner (alice · 200) vs Selected Cell (bob · 200 · sim 0.98)   |
| [ File as High Issue ] [ Send to Repeater (as bob) ] [ Send to Comparer ]    |
|------------------------------------------------------------------------------|
|  1 | HTTP/2 200 OK                   |  1 | HTTP/2 200 OK                    |
|  2 | {"orderId":"88","owner":"alice" |  2 | {"orderId":"88","owner":"alice"  |
|  3 |  "total":4900,"card":"**4242"}  |  3 |  "total":4900,"card":"**4242"}   |
+------------------------------------------------------------------------------+
```

### Detailed UX Mechanics
- **Adding Target Requests**: Right-click any exchange(s) anywhere in Kage → `Send to Authz Matrix`, click **`+ Add from History…`**, or toggle **`Live Auto-Test`** (automatically replays every new in-scope proxied exchange matching an optional filter across the selected test personas!).
- **Dynamic Persona / Account Columns**: Multi-select chip bar lets operators compare 1 Owner baseline against any number of Personas or Vault Accounts (`role`, `tenant`, `unauthenticated`).
- **Matrix Cell Verdict Semantics** (instant visual scanning):
  - **`● BYPASS / SAME`** (`state.danger` red tint + solid left dot): Non-owner response matched owner (`sim ≥ threshold`, default `0.85`). Clicking shows **`File as Issue`** CTA immediately (or auto-files when `Auto-file bypasses` toggle is active).
  - **`▲ DIFFERS`** (`state.warning` amber tint): Non-owner received a `2xx` or non-denied response that differs structurally—requires manual review.
  - **`✓ DENIED`** (`state.success` muted green): Properly rejected (`401`/`403`/redirect to login).
  - **`ⓘ PUBLIC`** (`state.info` muted blue): Intentionally identical public/unauthenticated endpoint (mark row `Public` to suppress noise).
- **Bottom Split (`gpui-kit` `Diff`)**: Clicking any verdict cell immediately loads a side-by-side synchronized `Diff` between the **Owner's response** (left) and the **Selected Persona's response** (right), plus one-click **`Send to Repeater (as <persona>)`** and **`File as Issue`**.

---

## 2. `Workspace` Tab (Test Operations Hub — 5 Sub-Tabs)

Consolidates Kage's operational identity, browser, API catalog, and assist assets under one clean tab with 5 focused sub-tabs:

```text
+------------------------------------------------------------------------------+
| Vault & Accounts | Personas & Macros | Browsers (ShardX) | API Explorer | Mail & Captcha |
+------------------------------------------------------------------------------+
```

### 2.1 Sub-Tab 1: `Vault & Accounts` (`account.*`, `secret.*`, `otp.*`, `passkey.*`, `vault.*`)
- **Top Status Banner**:
  - **Unlocked**: Subtle bar showing `🔓 Vault Unlocked · 6 Accounts · 4 Secrets · 3 Passkeys` + **`+ New Account`**, **`+ New Secret`**, **`Import (FUJIN / .kpack)`**, **`Audit Log`**, **`🔒 Seal Vault`**.
  - **Sealed**: Prominent amber guardrail banner: *"Vault is sealed — secret resolution, OTP generation, and passkey signing are paused"* + **`Unlock Vault…`** button (passphrase/key input dialog).
- **Split Master-Detail Layout (`h_resizable`, `42% | 58%`)**:
  - **Left Island (Segmented Switch: `Accounts` | `Secrets` | `Vault Audit`)**:
    - `Accounts` `DataTable`: `Name | Role | Tenant | Target | Status | OTP | Passkeys | Profile`.
    - `Secrets` `DataTable`: `Label | Masked Value (‹len=32 sha256:…›) | Scope | Actions (Reveal / Copy Placeholder / Delete)`.
    - `Vault Audit` `DataTable`: Chronological log of every audited reveal, OTP read, and passkey export (`Time | Session | Action | Object | Allowed`).
  - **Right Island (Selected Account Inspector — Tabbed Sub-Sections)**:
    1. **`Profile & Credentials`**: Username, Email, Display name, Role, Tenant, Target host, Tags, Notes, Masked Password field (`‹password len=24 sha256:…›`) with **`Copy {{acct:alice.password}}`** (no reveal needed!) and **`👁 Audited Reveal`** (logs reveal event, auto-re-masks after `15s`). Quick links to linked **Mailbox**, **Persona**, and **ShardX Browser Profile**.
    2. **`MFA / OTP`**: Live `TOTP` / `HOTP` / `Steam` 6-digit code card with smooth `30s` circular countdown ring + `Copy code` + `Copy {{acct:alice.totp}}`. Includes **`+ Enrol OTP`** (`otpauth://` URI paste, **QR image upload** via `rqrr`, or manual Base32 secret), **HOTP Counter Rollback Control** (`Set counter = N` for replay testing!), and **Recovery Codes** list (`Add`, `Pop next unused`).
    3. **`Passkeys (WebAuthn)`**: Lists software authenticator credentials (`RP ID | Origin | Alg [ES256] | Sign Count | Flags [UP/UV/BE/BS] | Discoverable`) + **`+ New Passkey`**, **`Import / Export`**, **`Forge / Sign Assertion…`** modal exposing Kage's exact security-testing overrides (`Override counter`, `Flags: UP / UV / BE / BS`, `RP ID hash`, `Origin`, `User handle`) for WebAuthn rollback and swap testing!

### 2.2 Sub-Tab 2: `Personas & Macros` (`persona.*`, `browser.record_*`)
- **Left Island (`Personas` List)**: Lists every Persona (`alice`, `bob`, `admin`) with Status dot (`Fresh`, `Expired / Logged out`, `Refreshing…`), Linked Account, Cookie count, Header count, Generation #, **`↻ Refresh / Re-login`**, **`+ New Persona`**.
- **Right Island (Selected Persona Workbench — 3 Stacked Cards)**:
  1. **Active Session State**: Editable Headers table + Cookie Jar table (Name, Value masked toggle, Domain, Path, Expires, Secure/HttpOnly).
  2. **Logged-Out Detection Trigger**: Configures when automatic re-login fires (`Status codes: [401, 403]` · `Body contains/regex: [Sign in]` · `Redirect location regex`).
  3. **Multi-Step Login Macro Builder**:
     - Header buttons: **`+ Add Step from History`**, **`🎥 Record Login in Browser`** (launches guided ShardX browser recording wizard `browser.record_start / show / stop` that captures the real login flow into reusable macro steps!), **`🧪 Test Full Macro`**.
     - Ordered step cards (`Step 1: GET /login` → `Capture: csrf ← body_regex` → `Step 2: POST /login` with `csrf={{var:csrf}}&u={{acct:alice.user}}&p={{acct:alice.password}}`), showing live test execution status & captured variable values.

### 2.3 Sub-Tab 3: `Browsers (ShardX)` (`browser.*`)
- **Top Bar**: Engine status pill (`ShardX Engine: Installed v…` or `Not installed — [Install Engine]`), **`+ New Browser Profile`** (name, linked Vault Account, anti-detect OS/hardware template picker, Headless toggle), `Active running count / browser.max_running`.
- **Left Island (`Profiles` Cards / `DataTable`)**: Profile Name, Running pulse (`● Running` / `○ Stopped`), Linked Account (with `Passkeys synced` badge!), Source Tag (`profile-alice`), Template (`macOS Chrome`), CA Trust badge (`✓ SPKI/Keychain`), Quick buttons: **`▶ Start` / `■ Stop`**, **`🌐 Navigate`**, **`📷 Shot`**.
- **Right Island (Selected Profile Console — 4 Sub-Tabs)**:
  1. **`Live View & Navigate`**: URL bar (`Go`, `Reload`, `Capture Screenshot`), crisp live screenshot viewport (`browser.shot`) + quick link **`Filter Proxy History by tag:profile-alice ↗`**.
  2. **`Cookies & Storage`**: Live tabs for `Cookies` (editable/importable via `browser.set_cookies`), `localStorage`, and `sessionStorage`.
  3. **`CDP & JS Eval`**: Interactive JS expression bar (`browser.eval`) + raw CDP Method/Params runner (`browser.cdp`) with formatted JSON result viewer.
  4. **`WebAuthn Negative Testing`**: Dedicated toggle switches for Kage's virtual authenticator fault injection (`browser.webauthn`):
     - `Simulate Bad User Verification (--bad-uv)`
     - `Simulate Bogus Signature (--bogus-signature)`
     - `Custom Counter / Flag Overrides`
     - Prominent **`Reset to Valid Authenticator`** button (plus amber banner while any fault-injection flag is active so operators never forget it's on!).

### 2.4 Sub-Tab 4: `API Explorer` (`import.spec`, `grpc.*`, `graphql.*`)
- Unified schema & specification manager across the project:
  - Top Import Strip: **`+ Import OpenAPI 3 / Swagger 2`**, **`+ Import Postman v2.1`**, **`+ Import GraphQL (SDL / Live Introspect / Recover)`**, **`+ Import WSDL`**, **`+ Load Protobuf .pb Descriptor`**.
  - Left `Tree`: Imported Specs & Services → Operations / RPC Methods / GraphQL Queries & Mutations.
  - Right Detail Island: Endpoint URL, Operation Schema/Parameters preview, and one-click action buttons: **`Import all into Site Map`**, **`Open in Repeater`**, **`Send to Intruder`**, **`Launch API-only Scan`**.

### 2.5 Sub-Tab 5: `Mail & Captcha` (`mail.*`, `captcha.*`)
Clean `h_resizable` two-island split (`55% | 45%`):
- **Left Island — `Test Mailboxes`**:
  - Top bar: **`+ New Mailbox`** (Provider `fumi` vs `Interactsh SMTP`, optional linked Account) · **`↻ Poll`**.
  - Mailbox selector chips (`k-9f2a@fumi.lab [Copy {{mail:m1}}] [2 msgs]`) → Message List (`Time | From | Subject | Extracted Codes/Links`).
  - Selected Message Reader: Highlighted **Auto-Extracted Verification Codes & Links** strip at the top (one-click `Copy code 482910` or `Open verification link in ShardX Browser`) above clean plain-text & raw RFC 5322 views!
- **Right Island — `Captcha Assist (2Captcha)`**:
  - Top Status Card: API Key status (`● Configured in Vault` / `Missing key — [Set Secret]`), **Daily Usage Cap Gauge** (`12 / 50 solves today` + session `captcha.max_solves` counter).
  - **Widget Detector**: Input Exchange ID or running Browser Profile → **`Detect Widgets`** → lists detected reCAPTCHA v2/v3/Enterprise, Turnstile, hCaptcha, FunCaptcha, GeeTest, Friendly, MTCaptcha with sitekey & one-click **`Solve & Inject into Browser`** (or copy token).
  - **Solve History Table**: `Time | Kind | Status (OK/Err) | Cost | Task ID | Report Bad`.

---

## 3. `Scripts` Tab (Rhai Automation Workbench — 4 Sub-Tabs)

Kage's first-party native counterpart to Burp `Extensions` & `Bambdas`, powered by Kage's sandboxed Rhai runtime (`hook.*`, `tap.*`, `kage exec`, `job.start script`).

```text
+------------------------------------------------------------------------------+
| Tamper Hooks | Live Taps | Rhai Exec REPL | Script Jobs    [Hook RPC: Off ⓘ] |
+------------------------------------------------------------------------------+
```

### 3.1 Sub-Tab 1: `Tamper Hooks` (`hook.*`)
- **Left Island (28% — Hook List)**: **`+ New Hook`**, Hook rows (`Enabled switch | Priority | Name | Phase [Req/Resp/WS] | Error badge`), drag-to-reorder priority, `Delete`.
- **Right Island (72% — Split Editor + Dry-Run Tester)**:
  - Header: Editable Name, Phase selector (`request` | `response` | `ws_message`), Matchers Popover (`Host`, `Methods`, `URL Regex`, `Headers`, `Status`), **`Save & Reload Live`**, and **DR-5 Hook RPC Status Pill** (read-only: `Hook RPC: Enabled (unix://…)` green when `kaged` started with `--hook-rpc`, or `Hook RPC: Disabled` muted with tooltip explaining startup flag).
  - Main Rhai `Editor` (Tree-sitter syntax highlighting, inline helper reference autocomplete for `base64*`, `aes_*`, `hmac_sha256*`, `jwt_*`, `totp`, `protobuf`, `local_rpc`).
  - **Bottom Collapsible Dry-Run Drawer (`hook.test`)**: Pick any recorded Exchange ID → **`Dry-Run Test`** → displays exact **Before vs After `Diff`** + execution time (ms) + console prints/errors without touching live proxy traffic!

### 3.2 Sub-Tab 2: `Live Taps` (`tap.*`)
- **Top Island (38%)**: Filter rule list (`+ New Tap`, Name, Rhai boolean predicate e.g. `f.status >= 500 || f.resp_body.contains("Traceback")`, Live hit counter, Mute/Delete).
- **Bottom Island (62%)**: Live streaming hit feed (`Time | Tap Name | Method | Host | URL | Status | Snippet`), clicking any hit previews Request/Response or jumps directly to HTTP History / Repeater.

### 3.3 Sub-Tab 3: `Rhai Exec REPL` (`kage exec` + `kage ref`)
- **Left/Main Island (70%)**:
  - Top bar: **`▶ Run (`Cmd/Ctrl+Enter`)`**, **`■ Cancel`**, **`Reset Session State`**, **`Save as Script Job`**, Budget indicator (`1M ops · 30s limit`).
  - Split top Rhai `Editor` (persistent session variables & functions) / bottom **Result Viewer** (auto-renders arrays of maps as a sortable mini `DataTable`, JSON tree, or raw text; handles `> 16 KiB` overflow cleanly with clickable `kage://out/<n>` paging).
- **Right Collapsible Drawer (30% — `kage ref` API Reference)**:
  - Live search box (`Search 175+ daemon functions…`, e.g., `"send as persona"`), showing function name, effect badge (`Reads` / `Mutates` / `Sends`), parameter table, and one-click `Insert example`.

### 3.4 Sub-Tab 4: `Script Jobs` (`job.start script`)
- Manages long-running background Rhai scripts: Left job list (`+ New Script Job`, Status, Progress, Pause/Resume/Cancel/Restart) + Right `Editor` / streaming **Job Rows `DataTable`** / Task Log.
