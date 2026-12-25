# 09 — Settings Dialog, Keyboard Shortcuts & Operational Edge Cases

> **Burp Suite Parity Target:** Exact Burp Suite Professional v2026.11.x Settings window (`21-settings.png`): left searchable category tree with `All | User | Project` segmented filter, breadcrumb header, instant live-persisted forms, plus full Burp-compatible hotkeys.
> **Kage Backend Coverage:** Every `kage.toml`, `scope.toml`, `net.*`, `pool.*`, `config.*`, `session.set`, `pack.*`, `link`, `ca`, `browser.engine_*`, `mcp` approval queue, plus User Display, **JetBrains Islands Skin**, and **Swappable Brand Logo Override** controls.

---

## 1. Settings Dialog (`Cmd/Ctrl+,`, `Dialog`, `1120 × 740 px`)

Modeled directly on Burp 2026 (`21-settings.png`) with an Islands Dark container, left searchable navigation sidebar (`260 px`), and right scrollable settings canvas.

```text
+------------------------------------------------------------------------------+
| [● ● ●]                          Settings                                    |
+--------------------------+---------------------------------------------------+
| [ Search settings…   🔍] |  Network  >  Listeners & Upstream   [Reset Page ⋮]|
| [ All ][ User ][Project] |---------------------------------------------------|
|                     ⤓ ⤒  |  (?) Proxy listeners                              |
|--------------------------|  +-------+ +------------------------------------+ |
| v Tools                  |  |  Add  | | On | Type   | Listen      | Inv    | |
|     Proxy                |  | Edit  | |----+--------+-------------+--------| |
|     Intruder             |  |Remove | | ☑  | HTTP/S | 127.0.0.1:8080 | ☐   | |
|     Repeater             |  +-------+ | ☑  | SOCKS5 | 127.0.0.1:1080 | -   | |
|     Sequencer            |            | ☐  | DNS    | 127.0.0.1:5353 | -   | |
|     Comparer             |            +------------------------------------+ |
|     Browser (ShardX)     |                                                   |
| v Project                |  CA Certificate                                   |
|     Scope & Safety       |  Path: ~/Library/Application Support/kage/ca/…    |
|     Scanner & Policy     |  SHA-256: 9a4f…c812   Keychain Trust: ● Trusted   |
|     Resource Pools       |  [ Trust in OS Keychain ] [ Export PEM ] [ Untr.] |
|     Collaborator (OAST)  |                                                   |
|     Vault & Confinement  |  (?) Upstream TLS & mTLS                          |
|     Assist (Mail/Captcha)|  [ ] Verify upstream TLS certificates             |
|     Sharing (.kpack/Link)|  [ ] Invisible proxying on main listener          |
|     MCP & Agent Bridge   |  ...                                              |
| v Network                |                                                   |
|     Listeners & Upstream |                                                   |
|     TLS, CAs & mTLS      |                                                   |
|     Pass-Through & H3    |                                                   |
| v User interface         |                                                   |
|     Appearance & Logo    |                                                   |
|     Inspector & Editors  |                                                   |
|     Hotkeys              |                                                   |
|     Layout & Startup     |                                                   |
|--------------------------|                                                   |
| 📖 Configuration presets |                                                   |
+--------------------------+---------------------------------------------------+
```

### Navigation Controls
- **Instant Search (`Search settings…`)**: Filters both left tree nodes and highlights matching section titles/labels on the right in real time.
- **`All | User | Project` Segmented Pill Filter**: Exact Burp 2026 filter separating user-global preferences (stored in user config) from project-specific settings (`kage.toml` / `scope.toml` inside `kage-data/`). Each section heading displays a subtle `[User]` or `[Project]` pill badge.
- **Expand All / Collapse All (`⤓` / `⤒`)** buttons beside the segmented filter.
- **Live Persistence**: Every edit persists immediately to `kaged` (`config.set`, `net.*`, `pool.*`) with subtle `Saved` micro-indicator and inline validation errors if a setting fails (e.g., invalid port, unloaded PKCS#11 module).

---

## 2. Complete Settings Category Catalog

### 2.1 `Tools`
- **`Proxy`**: Mirrors `Proxy → Proxy settings` (Listeners, CA Certificate, Request/Response/WebSocket Interception rules, Match & Replace defaults, `Update Content-Length`, `Fix trailing newlines`).
- **`Intruder`**: Default Resource Pool, Default Max Requests cap (`10,000`), Default Timeout, Auto-mark behavior, Default URL-encode character set.
- **`Repeater`**: Default Send options (`Update Content-Length`, `Unpack compression`, `Follow redirects`, `Apply Rewrite/Hooks`), Default HTTP protocol (`Auto/H1/H2/H3`), Default Browser Fingerprint profile, Default split orientation (`Side-by-side / Stacked / Tabbed`).
- **`Sequencer`**: Default sample count (`200`), Max token length (`1,024`), FIPS 140-2 default checks.
- **`Comparer`**: Default diff mode (`Words`), Ignore whitespace toggle, Sync scroll default.
- **`Browser (ShardX)`**: Engine installation status (`browser.engine_check` / **`Install / Update Engine`**), Widevine fetch toggle (`browser.widevine`), Max concurrent running profiles (`browser.max_running`), Default anti-detect OS template.

### 2.2 `Project`
- **`Scope & Safety`**: Links/mirrors `Target → Scope` + Session Request Budget (`budget.requests`), Session Captcha Budget (`captcha.max_solves`), Global Pacer (`pacer.rps`, `0 = unpaced`), Read-Only session indicator.
- **`Scanner & Policy`**: Default Attack Strength (`Low/Medium/High`), Confidence Threshold (`Tentative/Firm/Certain`), Custom Passive/Active Rhai Checks directory picker (DR-3), Quick link to 86-rule catalog & Alert Filters.
- **`Resource Pools`**: Master table of all `[pools.*]` (`default` + custom pools) with `Add / Edit / Remove` (`max_concurrent`, `delay_ms`, `jitter_ms`, `backoff`, `backoff_on [429, 503]`, `max_backoff_secs`).
- **`Collaborator (OAST)` (DR-2 Explicit UX)**:
  - Self-hosted Interactsh Server URL (`oast.server`) + Auth Token status (`secret: oast.token`, one-click `Set in Vault`).
  - Payload domains (`oast.domains`, one per line: more domains of the same server) and the id lengths (`oast.id_length` = `-cidl`, `oast.nonce_length` = `-cidn`; both set, or both 0 to measure a self-hosted server once and keep the result per server). A known public domain among them needs the opt-in below.
  - **`Check server`** button: runs `oast.check` end to end and shows the lengths, capabilities, per-domain HTTP/DNS results, listeners and one plain sentence per problem (undelegated domain, unreachable listener, wrong configured length, missing server feature).
  - Explicit opt-in switch: **`Allow public Interactsh pool (oast.pro … oast.me)`** (`oast.allow_public`, default OFF) with clear note: *"When a self-hosted server is configured, Kage never falls back to the public pool."*
  - Poll interval (`oast.poll_secs`, default `5s`).
  - Mailboxes: `mail.new --domain` picks the payload domain of an OAST mailbox (a self-hosted server takes mail on 25, 465 and 587).
- **`Vault & Confinement` (DR-3 Explicit UX)**:
  - Vault status (`Unlocked` / `Sealed`), Seal/Unseal actions, Session Reveal Policy (`Ask / Audited per-call` | `Never allow reveals [vault.reveal=never]`).
  - Read-only **Host File Confinement Box (DR-3)** displaying the resolved project root path where all file inputs/exports are confined and noting that internal `kage-data/_*`, `kage.toml`, `scope.toml`, `links.toml`, and user CA files are always off-limits.
- **`Assist (Mail & Captcha)`**:
  - `fumi` token (`fumi.token`, or the vault secret `fumi.token`). The Pull API URL (`fumi.url`, default `https://fumi.bitbytelab.dev`) is not shown: change it in `~/.kage/config.toml` (`[fumi] url = …`, global only) or with `KAGE_FUMI_URL`.
  - 2Captcha API base (`captcha.api`), Daily project cap (`captcha.cap`, default `50`), API Key vault status (`secret: 2captcha.api_key`).
- **`Sharing (.kpack & Linked Projects)`**:
  - **`.kpack` Export Wizard**: Choose Hosts / Exchange IDs, Include Issues, Include Scope, Include Account Metadata, optional **`Include encrypted secrets (age passphrase)`** checkbox.
  - **`.kpack` Import Wizard**: Preview `.kpack` manifest (`pack.show`: counts of exchanges, issues, accounts, encrypted secret flag) before confirming import.
  - **Linked Projects (`kage link`)**: Table of read-only linked sibling projects (`Alias (@b) | Path | Status | Switch / Remove`) + `+ Link Project Directory…`.
- **`MCP & Agent Bridge`**:
  - Status of `kage mcp` stdio sessions and optional `kaged --control-tcp` gRPC-Web endpoint.
  - Live **Approval Queue** for `kage mcp --approve`: shows pending agent send/mutation requests with exact HTTP request preview, **`Approve Once`**, **`Approve for Host`**, and **`Deny`** buttons (also triggers a non-blocking notification & top-bar badge so operators can approve immediately from any tab!).

### 2.3 `Network`
- **`Listeners & Upstream`**: Proxy Listeners table (HTTP/S, SOCKS5, SOCKS5 UDP, Reverse HTTP/S, Reverse QUIC, DNS Forwarder, WireGuard, Transparent TCP/UDP on Linux) + Per-Host Upstream Routes (`net.route_*`: host pattern → `http://…` / `socks5h://…` / `wireguard://NAME` / `direct`; tunnels: `net.wg_*`).
- **`TLS, CAs & mTLS` (DR-6 Explicit UX)**:
  - `Verify upstream TLS certificates` (`net.verify`), Extra trusted CA bundles (`net.ca_*`).
  - **Per-Host Client Certificates (mTLS)** (`net.cert_*`): Table (`Host Rule | Type [PEM / PKCS#12 / PKCS#11] | Cert / Token | Status`).
  - **PKCS#11 Hardware Modules Box (DR-6)**: Read-only list of native `.so`/`.dylib` modules allowlisted via `--pkcs11-module` at daemon startup (explaining clearly that adding new native libraries requires restarting `kaged` from the operator CLI).
- **`Pass-Through & HTTP/3`**:
  - `TLS Pass-Through` host list (`net.pass_add`) vs `Intercept-Only` host list.
  - `Invisible proxying` toggle (`net.invisible`).
  - `Upstream HTTP/3` selector (`Off | Alt-Svc | Force`) + Embedded Browser Fingerprint profiles status list (`chrome-macos`, `firefox-windows`, `safari-macos`, etc.).

### 2.4 `User interface` (Swappable Skin, Logo & Ergonomics)
- **`Appearance & Brand Logo`**:
  - **Theme Preset**: `JetBrains Islands Dark (Default)` · `JetBrains Islands Light` · `Import Custom Theme…`.
  - **Primary Accent Swatch**: `JetBrains Blue (#3574F0)` *(default)* · `Burp Orange (#E07A38)` · `Teal (#2AACB8)` · `Emerald (#57A866)` · `Custom Hex`.
  - **Swappable Brand Logo Slot**: Preview of `brand.titlebar` & `brand.launcher` showing current mark (`Default Kage Mark`) + **`Choose Custom SVG / PNG…`**, `Tile Style` (`Neutral | Accent | Transparent`), `Auto-Tint Monochrome` switch, **`Reset to Default`**.
  - **UI Density**: `Compact` *(Burp power-user default, 24px rows)* | `Default (28px)` | `Comfortable (32px)`.
  - **Fonts**: UI Sans family & base size (`12.5px`), Monospace family (`JetBrains Mono`) & editor size (`12.5px`), `Enable ligatures in Rhai editors only` switch.
- **`Inspector & Editors`**: Default Inspector position (`Right` | `Left`), Default Request/Response split, Show line numbers, Show `\r\n` by default, Word wrap default, Large body auto-clip threshold (`2 MiB`).
- **`Hotkeys`**: Searchable table of every shortcut (`Action | Category | Current Shortcut | Reset`), click-to-record new key chord with live conflict warning!
- **`Layout & Startup`**: Default startup mode, Persist open Repeater/Intruder tabs & dock splits per project, **`Reset Window & Dock Layout to Defaults`**.

---

## 3. Complete Burp-Parity Keyboard Shortcut Matrix

Every high-frequency Burp Suite shortcut works identically on day one (customizable in `Settings → User interface → Hotkeys`):

### Global & Navigation

| Action | macOS | Windows / Linux |
| --- | --- | --- |
| Open Global Command Palette | `⌘ K` | `Ctrl + K` |
| Open Global Search | `⌘ ⇧ F` | `Ctrl + Shift + F` |
| Open Settings Dialog | `⌘ ,` | `Ctrl + ,` |
| Toggle Bottom `Event log` Drawer | `⌘ ⇧ E` | `Ctrl + Shift + E` |
| Toggle Bottom `All issues` Drawer | `⌘ ⇧ A` | `Ctrl + Shift + A` |
| Jump to `Dashboard` / `Target` / `Proxy` | `⌘ ⇧ D` / `⌘ ⇧ T` / `⌘ ⇧ P` | `Ctrl + Shift + D` / `T` / `P` |
| Jump to `Intruder` / `Repeater` / `Logger` | `⌘ ⇧ I` / `⌘ ⇧ R` / `⌘ ⇧ L` | `Ctrl + Shift + I` / `R` / `L` |
| Switch Top Tab by Index (`1`–`9`) | `⌘ 1` … `⌘ 9` | `Ctrl + 1` … `Ctrl + 9` |
| Zoom Editor Font In / Out / Reset | `⌘ +` / `⌘ -` / `⌘ 0` | `Ctrl + +` / `-` / `0` |

### Traffic Transfer & Proxy Intercept

| Action | macOS | Windows / Linux |
| --- | --- | --- |
| **Send to Repeater** (from any table/editor) | `⌘ R` | `Ctrl + R` |
| **Send to Intruder** (from any table/editor) | `⌘ I` | `Ctrl + I` |
| **Toggle Intercept On / Off** | `⌘ T` | `Ctrl + T` |
| **Forward Intercepted Message** (in Intercept) | `⌘ F` | `Ctrl + F` |
| **Drop Intercepted Message** (in Intercept) | `⌘ D` | `Ctrl + D` |
| **Copy URL** (selected exchange) | `⌘ ⇧ C` | `Ctrl + Shift + C` |
| **Add / Edit Comment (Note)** | `⌘ /` | `Ctrl + /` |

### Repeater, Intruder & Editors

| Action | macOS | Windows / Linux |
| --- | --- | --- |
| **Send Request** (Repeater) / **Run Script** (REPL) | `⌘ Enter` or `⌘ Space` | `Ctrl + Enter` or `Ctrl + Space` |
| **Cancel In-Flight Request** | `Esc` | `Esc` |
| **New Tab** (in Repeater / Intruder / Collaborator) | `⌘ N` | `Ctrl + N` |
| **Close Active Sub-Tab** | `⌘ W` | `Ctrl + W` |
| **Reopen Last Closed Sub-Tab** | `⌘ ⇧ T` | `Ctrl + Shift + T` |
| **Previous / Next Repeater History** | `⌘ [` / `⌘ ]` | `Ctrl + [` / `Ctrl + ]` |
| **Toggle Diff vs Previous/Baseline** (Repeater) | `⌘ ⇧ B` | `Ctrl + Shift + B` |
| **Add / Clear Intruder `§` Marker** | `⌘ §` or `⌘ M` | `Ctrl + M` |
| **Find in Message Editor** | `⌘ F` | `Ctrl + F` |
| **Next / Previous Search Match** | `Enter` / `⇧ Enter` | `Enter` / `Shift + Enter` |
| **URL-Encode Selection** (inline in editor) | `⌘ U` | `Ctrl + U` |
| **URL-Decode Selection** (inline in editor) | `⌘ ⇧ U` | `Ctrl + Shift + U` |
| **Base64-Encode / Decode Selection** | `⌘ B` / `⌘ ⇧ B` *(in editor)* | `Ctrl + B` / `Ctrl + Shift + B` |
| **Toggle Right-Hand Inspector Drawer** | `⌘ ⇧ \` | `Ctrl + Shift + \` |

---

## 4. Cross-Cutting UX Edge Cases & Operational Guardrails

Every failure mode and high-stress scenario has an explicit, calm, non-blocking UI treatment:

| Scenario | Visual & Interaction Design |
| --- | --- |
| **Daemon Disconnected (`kaged` exit / idle timeout)** | Persistent slim top banner inside main window (amber/red): *"Connection to `kaged` lost — reconnecting automatically…"* with **`Restart Daemon`** button. All read-only tabs remain browsable from last frame while Send/Start controls temporarily disable with tooltip. |
| **Read-Only Linked Project (`@other`)** | Soft amber top-bar tag `READ-ONLY (@other)` next to Project Switcher + subtle `1 px` amber top hairline across window. Every mutating/sending button (`Send`, `Start attack`, `New scan`, `Intercept on`, `Reveal`) disables cleanly with tooltip *"Disabled in read-only linked project — switch to primary project or export `.kpack`."* |
| **Vault Sealed (`exit 9`)** | Title Bar shows amber `🔒 Vault Sealed` pill; any send containing `{{acct:…}}` or `{{secret:…}}` surfaces an inline toast with one-click **`Unlock Vault…`** CTA rather than failing cryptically. |
| **Scope Enforcement Blocked (`scope_blocked`)** | Non-blocking toast + inline response banner explaining *why* the send was refused (*"Outside include rules"*, *"Matched exclude rule"*, or *"Resolved to private/metadata IP `169.254.169.254`"*), with a direct **`Inspect Scope`** link (and respecting immutable lock if `locked = true`). |
| **Session Request or Captcha Budget Exhausted (`exit 7`)** | Status Bar budget pill turns red (`5000/5000`); in-flight job pauses cleanly with an alert banner offering **`Increase Session Budget…`** or **`Cancel Job`**. |
| **High-Throughput Traffic Bursts (`> 1,000 req/s`)** | `DataTable` batches row insertions at display refresh rate (`60–120 Hz`), pins the user's current row/scroll offset without jumping, and shows a small floating bottom pill **`↓ 418 new rows`** when scrolled away from latest. |
| **Huge / Binary / Non-UTF-8 Payloads** | Responses `> 2 MiB` auto-clip with explicit `[Load next 2 MiB]` / `[Load full]` / `[Daemon --grep]` controls; pure binary content automatically switches the editor to `Hex` (or `Structured` for Protobuf/gRPC/MsgPack) instead of garbling UTF-8 text. |
| **Host File Confinement Rejection (DR-3)** | File dialogs start inside the project root; if a user manually pastes a path outside the project root or targeting `kage-data/_*` / `kage.toml` / `scope.toml`, inline form validation displays: *"File must be a regular file inside the project directory (internal Kage config and CA files are protected)."* |
| **Untrusted Target Content Visual Isolation** | HTML `Render` previews run strictly sandboxed (zero script execution, zero external network fetches); issue advisories and email readers clearly distinguish operator notes from untrusted target-supplied strings. |
| **Multi-Monitor & Window Detachment (`DockArea`)** | Detached windows (`Repeater`, `Intruder Results`, `Logger`, `Task Details`) inherit the exact active theme, logo slot, and status-bar connection indicator; closing a detached OS window safely **re-attaches** the tab back into the main window rather than losing unsent edits! |
