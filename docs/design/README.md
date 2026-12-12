# Kage Desktop UX/UI Design Specification

> **Target Framework:** `gpui-kit` (GPU-accelerated native desktop toolkit on GPUI)
> **UX Reference Baseline:** Burp Suite Professional (v2026.11.x workflow & muscle memory)
> **Visual Aesthetic:** JetBrains Islands Dark (with token-swappable skin & logo architecture)
> **Document Scope:** 100% UX/UI design — layouts, visual tokens, interaction choreography, states, menus, shortcuts, and `gpui-kit` component mappings. Implementation code is intentionally excluded.

---

## 1. Design Philosophy

Kage Desktop is an operator-grade HTTP/S, HTTP/2, HTTP/3, WebSocket, gRPC, and GraphQL security testing workbench. Its interface rests on four non-negotiable pillars:

1. **100% Burp Suite Muscle Memory**: Security researchers spend thousands of hours inside Burp Suite. Kage preserves Burp's exact top-level tab order, sub-tab naming, split layouts, right-hand vertical tool-window rails (`Inspector`, `Notes`, `Custom actions`, `Payloads`, `Resource pool`, `Settings`), bottom slide-up drawers (`Event log`, `All issues`), clickable filter summary bars, right-click context menu hierarchy, and core keyboard shortcuts (`Cmd/Ctrl+R`, `Cmd/Ctrl+I`, `Cmd/Ctrl+T`, `Cmd/Ctrl+F`). Zero retraining required.
2. **JetBrains Islands Dark Clarity**: High information density demands visual calm. Instead of flat gray-on-gray dividers, Kage places every primary workspace pane inside a softly rounded **Island** sitting on a subtly lighter outer **Canvas** frame (`6px` gutters, `10px` island corner radius, hairline borders only on focus/elevation, zero double-dividers). Every pixel of chrome recedes so HTTP payloads, anomalies, and findings dominate attention.
3. **Swappable Skin & Brand Identity**: All surface tones, accents, syntax colors, and brand marks live behind semantic design tokens and a dedicated **Brand Logo Slot**. The current Kage geometric mark (`assets/brand/kage-mark.svg`) serves as the default placeholder; swapping the logo or loading an alternate skin (e.g., Islands Light or Classic Charcoal) changes zero layouts or component geometry.
4. **Native 120 FPS Ergonomics via `gpui-kit`**: Every high-volume surface (HTTP History, Logger, Site Map tree, Intruder results, large HTTP/Hex bodies, side-by-side Diffs, Sequencer charts) maps directly to virtualized, GPU-accelerated `gpui-kit` primitives (`DockArea`, `DataTable`, `Tree`, `Editor`, `Diff`, `Chart`, `Resizable`, `Sheet`, `Command`), eliminating JVM lag, table stutter, and dialog freezes.

---

## 2. Document Map

| # | Document | Covers |
| --- | --- | --- |
| **00** | [00-design-system.md](00-design-system.md) | JetBrains Islands Dark surfaces & geometry, full semantic color tokens (`gpui-kit` `ThemeColor` roles), HTTP/Severity/Highlight palettes, **Swappable Logo & Skin Contract**, typography & density tiers, `gpui-kit` component mapping catalog, motion & 120 FPS budgets. |
| **01** | [01-shell-and-navigation.md](01-shell-and-navigation.md) | Project Launcher wizard, Title Bar chrome, Primary Top Tab Bar (pin/hide/reorder/detach), Bottom Status Bar & Slide-Up Drawers (`Event log`, `All issues`), Universal HTTP/WS/Structured Message Editor, Right-Hand `Inspector` / `Notes` / `Custom actions` Rail, Clickable Filter Bars, Command Palette, and Universal Context Menu. |
| **02** | [02-dashboard-and-scanner.md](02-dashboard-and-scanner.md) | Dashboard (`Tasks` sidebar + live Task Detail workspace with `Summary`, `Audit items`, `Issues`, `Event log`, `Logger`, `Audit log`), New Scan & Crawl Launcher Wizard (`Crawl and audit`, `Crawl`, `API-only scan`), Live Task modal, Issue Advisory & Triage Inspector, Report Export Wizard (SARIF/JSON/MD/HTML). |
| **03** | [03-target-sitemap-scope.md](03-target-sitemap-scope.md) | `Target` tab: **Site map** (`URL view` & `Crawl paths view`, 3-pane tree/contents/issues layout, filter bar, branch context menus), **Scope** (Basic & Advanced include/exclude tables, Kage `scope.enforce` safety shield, live URL tester, Scope Audit, hidden-hosts drawer), **Issues** (86-rule Issue Definitions master-detail catalog, enable/disable toggles, Alert Filters & scan threshold). |
| **04** | [04-proxy-and-traffic.md](04-proxy-and-traffic.md) | `Proxy` tab: **Intercept** (`Intercept off/on`, split `Forward ⌄` & `Drop ⌄`, held-items queue, inline quick filter bar, `Open browser` ShardX launcher), **HTTP history** (clickable filter bar, high-density virtualized table, HAR/Spec import-export, Rewrite Trace pill), **WebSockets history** (live sockets strip, bidirectional frame table, live injector), **Match and replace** (HTTP + WS rules with inline dry-run diff), **Proxy settings**. |
| **05** | [05-intruder.md](05-intruder.md) | `Intruder` tab: Multi-attack tab strip, **Classic Marker Attack** (Attack Type selector, Target bar, `Add §`/`Clear §`/`Auto §` positions editor, right vertical tool rail: `Payloads`, `Resource pool` with Automatic Throttling, `Settings` with Grep-Match & Grep-Extract), **Turbo Script (Rhai)** mode (single-packet race, H2/H3, smuggling), and **Attack Results** workspace with Anomaly Sort & Baseline Diff. |
| **06** | [06-repeater-and-inspector.md](06-repeater-and-inspector.md) | `Repeater` tab: Multi-tab strip with Burp **Tab Groups**, `+` protocol picker (`HTTP`, `WebSocket`, `gRPC`, `GraphQL`), Action bar (`Send`, `Cancel`, `Send Group`, History `< ⌄ \| > ⌄`, Target/Protocol/Fingerprint/Persona/Redirects/Hooks/Diff controls), all 4 protocol canvases, and the full Right-Hand `Inspector` / `Notes` / `Custom actions` rail. |
| **07** | [07-core-utilities.md](07-core-utilities.md) | `Collaborator` (OAST probes, poll, HTTP/DNS/SMTP filter pills, carrying-exchange correlation), `Sequencer` (`Live capture`, `Manual load`, `Sequencer settings`, Entropy/FIPS 140-2 Charts), `Decoder` (cascading pipeline + Kage 8-layer `Smart decode` & reversible `Unbake`), `Comparer` (dual item picker + virtualized `Words`/`Bytes` side-by-side `Diff`), `Logger` (all-origin stream + `Audit log` sub-tab). |
| **08** | [08-kage-power-tabs.md](08-kage-power-tabs.md) | Kage-native tabs to the right of the divider: **Authz** (multi-persona Authorization Matrix + Owner-vs-Persona Diff), **Workspace** (`Vault & Accounts`, `Personas & Login Macros`, `Browsers [ShardX]`, `API Explorer`, `Mail & Captcha`), and **Scripts** (`Tamper Hooks`, `Live Taps`, `Rhai Exec REPL`, `Script Jobs`). |
| **09** | [09-settings-modals-shortcuts.md](09-settings-modals-shortcuts.md) | **Settings Dialog** (`All \| User \| Project` searchable category tree covering Network/Listeners/TLS/mTLS/PKCS#11/QUIC/DNS/WireGuard, Scope, Proxy, Scanner, Resource Pools, OAST, Vault, Assist, `.kpack`/Linked Projects, MCP/Agent Approval, Display/Logo/Skin, Hotkeys, CA Trust, Browser Engine), complete **Keyboard Shortcut Matrix**, and **Cross-Cutting Edge Cases & Operational Guardrails**. |

---

## 3. Top-Level Navigation Topology

```mermaid
flowchart TB
    Shell["Kage Main Window (Title Bar + Top Tab Bar + Bottom Status Bar)"]
    Shell --> Core["Burp Suite Core Tabs (Left — 100% Familiar Order)"]
    Shell --> Kage["Kage Power Tabs (Right of Divider — Pin/Hide/Reorder/Detach)"]
    Shell --> Chrome["Global Chrome (Title Bar & Bottom Drawers)"]

    Core --> T1["Dashboard"]
    Core --> T2["Target"]
    Core --> T3["Proxy"]
    Core --> T4["Intruder"]
    Core --> T5["Repeater"]
    Core --> T6["Collaborator"]
    Core --> T7["Sequencer"]
    Core --> T8["Decoder"]
    Core --> T9["Comparer"]
    Core --> T10["Logger"]

    Kage --> K1["Authz"]
    Kage --> K2["Workspace"]
    Kage --> K3["Scripts"]

    Chrome --> C1["Project Switcher · Open Browser · Command Palette · Global Search · Settings"]
    Chrome --> C2["Bottom Drawers: Event Log · All Issues · Live Status Bar"]
```

---

## 4. Complete Burp Suite → Kage Feature Parity Matrix

Every Burp Suite Professional workflow and every native `kage-daemon` backend capability has a single, unambiguous home:

| Burp Suite Concept | Kage UI Location | Kage Native Capabilities Exposed |
| --- | --- | --- |
| **Project Startup Wizard** | Startup Modal & Title Bar Project Switcher | Project data directory (`kage-data/`), Temporary project, Recent projects, `.kpack` import, Read-Only Linked Projects (`@project`), `kaged` auto-attach |
| **Dashboard (Tasks, Summary, Audit Items, Issues)** | `Dashboard` tab + Bottom `Event log` & `All issues` drawers | Live passive scan, Active scans (48 checks / 86 rules), Crawl (static + live DOM/SPA browser), Intruder, Sequencer, Authz, Script jobs; SARIF/JSON/MD/HTML reports |
| **Target → Site map** | `Target → Site map` (`URL view` & `Crawl paths view`) | Host/path hierarchy, discovered vs requested nodes, status/severity dots, branch Scan/Crawl, OpenAPI/Swagger/Postman/GraphQL/WSDL import |
| **Target → Scope** | `Target → Scope` | Basic & Advanced include/exclude rules + `scope.enforce` egress shield, private/metadata IP block, live `Scope Check` tester, `Scope Audit`, hidden hosts drawer |
| **Target → Issue definitions** | `Target → Issues` | All 86 built-in + custom Rhai passive/active rules, per-rule enable/disable, Alert Filters (`drop`/severity override), scan strength & confidence threshold |
| **Proxy → Intercept** | `Proxy → Intercept` | Master `Intercept off/on`, split `Forward ⌄` / `Drop ⌄`, multi-item held queue (HTTP Request, Response, WebSocket), inline Rhai/host/method/regex quick filter, `Open browser` (ShardX) |
| **Proxy → HTTP history** | `Proxy → HTTP history` | Clickable filter bar, virtualized high-density table, HTTP/1.1–2–3/QUIC & DNS records, HAR/Spec import-export, Rewrite/Hook Trace audit, Request/Response + Inspector |
| **Proxy → WebSockets history** | `Proxy → WebSockets history` | Active socket strip, bidirectional frame table, live message injector (to server or client, text/binary), close live socket |
| **Proxy → Match and replace** | `Proxy → Match and replace` | HTTP & WebSocket rewrite rules with inline `Test on Exchange ID` dry-run diff + per-exchange trace |
| **Proxy → Proxy settings** | `Proxy → Proxy settings` (synced with Settings Dialog) | HTTP(S), SOCKS5/UDP, Reverse HTTP/QUIC, DNS forwarder, WireGuard, Transparent listeners; TLS Pass-Through/Intercept-Only; Invisible; Upstream routes; mTLS & PKCS#11; CA trust |
| **Intruder** | `Intruder` tab (Classic + Turbo Script modes) | Sniper, Battering Ram, Pitchfork, Cluster Bomb; generators (`list`, `file`, `num`, `date`, `chars`, `null`); processing chains; Resource Pools (`429/503` backoff); Grep-Match/Extract; Turbo Rhai single-packet race/H2/H3/smuggling; Anomaly Sort |
| **Repeater** | `Repeater` tab (`HTTP`, `WebSocket`, `gRPC`, `GraphQL`) | Color-coded Tab Groups, `Send` & `Send Group` (sequence/single-packet), History timeline, HTTP/1–2–3, Browser Fingerprint profile, Persona injection, Baseline Diff, gRPC Reflection/Protobuf, GraphQL Introspect/Fingerprint/Recover, Right `Inspector` / `Notes` / `Custom actions` rail |
| **Collaborator** | `Collaborator` tab | Interactsh probe generation (`Copy to clipboard`, labels, `{{oast}}`), `Poll now`, HTTP/DNS/SMTP filter pills, self-hosted vs opt-in public pool indicator (DR-2), carrying-exchange jump & blind finding correlation |
| **Sequencer** | `Sequencer` tab | `Live capture` (Cookie / Header / JSON Pointer / Regex), `Manual load` (paste/file/history), `Sequencer settings`, Character-level Entropy `Chart`, Bit-level FIPS 140-2 Monobit/Poker/Runs/Long Runs analysis |
| **Decoder** | `Decoder` tab | Cascading transform pipeline (`Text`/`Hex`), Decode/Encode/Hash menus, Kage 8-layer `Smart decode` with step chips, reversible `Unbake`, copy as Rhai recipe |
| **Comparer** | `Comparer` tab | Dual item picker (`Item 1` / `Item 2`), `Words` and `Bytes` triggers, virtualized side-by-side synchronized `Diff` with inline word/byte highlights |
| **Logger** | `Logger` tab (`Traffic log` + `Audit log`) | All-origin stream (`proxy`, `repeater`, `intruder`, `scan`, `spider`, `api`, `browser`, `agent`, `script`), capture filter & limit, plus `Audit log` of every mutating/sending session & agent call |
| **Autorize / Organizer** | `Authz` tab | Multi-persona/account Authorization Matrix (`BYPASS/SAME`, `DIFFERS`, `DENIED`, `PUBLIC`), similarity threshold, side-by-side Owner-vs-Persona Diff, one-click File Issue |
| **Sessions / Browser / API / Accounts** | `Workspace` tab (5 sub-tabs) | `Vault & Accounts` (masked secrets, audited reveal, TOTP/HOTP/QR, software Passkeys/WebAuthn + negative-test flags, FUJIN import), `Personas & Login Macros` (multi-step capture + browser login recorder), `Browsers` (ShardX profiles, CDP, live shot, WebAuthn toggles), `API Explorer`, `Mail & Captcha` (fumi/SMTP boxes + 2Captcha) |
| **Extensions / Bambdas / BChecks** | `Scripts` tab (4 sub-tabs) | `Tamper Hooks` (Rhai live hooks + dry-run diff + Hook RPC status DR-5), `Live Taps` (real-time Rhai match alerts), `Rhai Exec REPL` (persistent session console + `kage ref` drawer), `Script Jobs` |
| **Settings & Command Palette** | Top-right `Settings` gear + `Cmd/Ctrl+K` Palette | Searchable `All \| User \| Project` tree, Display/Skin/Swappable Logo, Hotkeys, CA Keychain/NSS trust, MCP/Agent approval queue, `.kpack` export/import & linked projects |

---

## 5. Architectural Guardrails Reflected in the UI

All screens explicitly surface the operational constraints recorded in [../decisions.md](../decisions.md):

- **DR-1 (Transparent Capture Proxy)**: The UI visually distinguishes between *Scope View Filtering* (which hides out-of-scope rows without blocking proxied browser traffic) and *Egress Enforcement* (`scope.enforce`), which actively gates Repeater, Intruder, Scanner, Crawler, API, WebSocket inject, and Agent sends.
- **DR-2 (OAST Server Policy)**: Collaborator and OAST Settings clearly indicate whether the active server is self-hosted or using the opt-in public pool; no silent fallback occurs.
- **DR-3 (Host File Confinement)**: File pickers for payload files, descriptor sets, wordlists, certs, custom scan checks, and report exports default to and display the project root confinement boundary, explaining clearly if an out-of-project path is rejected.
- **DR-5 (Hook RPC Bridge)**: Tamper Hooks display a read-only status pill indicating whether the daemon was started with an operator-supplied Hook RPC socket (`Enabled` vs `Disabled by daemon startup`).
- **DR-6 (PKCS#11 Hardware Keys)**: Client certificate (mTLS) forms clearly show the daemon-allowlisted PKCS#11 modules and disallow arbitrary library paths from the UI.

---

## 6. Specification Conventions Used Across This Suite

- **Wireframes**: Plain ASCII box diagrams indicate exact structural zones, proportions, split handles, and control ordering. Width percentages (e.g., `20% | 55% | 25%`) denote default split ratios on a `1440×900` logical viewport.
- **`gpui-kit` Component Tags**: Names in backticks such as `DockArea`, `DataTable`, `Tree`, `Editor`, `Diff`, `Chart`, `Sheet`, `Tabs`, `Accordion`, `Dialog`, `Popover`, `ContextMenu`, `Command` refer strictly to conceptual `gpui-kit` UI widgets and their UX contracts — never implementation code.
- **Shortcuts**: Written as `Cmd/Ctrl+<Key>` (macOS `⌘` / Windows & Linux `Ctrl`).
- **States**: Every major surface specifies **Empty**, **Populated**, **Active / In-Flight**, **Filtered / Partial**, and **Error / Guarded** states.
