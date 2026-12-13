# 02 — Dashboard, Scanner & Crawl Workbench

> **Burp Suite Parity Target:** Exact Burp Suite Professional v2026.11.x Dashboard architecture (`Tasks` sidebar + full-width Live Task Detail workspace with `Summary`, `Audit items`, `Issues`, `Event log`, `Logger`, `Audit log`), plus the multi-step `New scan` wizard (`Crawl and audit`, `Crawl`, `API-only scan`), `New live task` modal, and global Issue Advisory / Report Export workflows.
> **Kage Backend Coverage:** Live passive scan, 52 built-in active checks across 91 rules, custom Rhai scan checks, static & live-DOM/SPA browser crawl, Intruder/Sequencer/Authz/Script job tracking, and SARIF/JSON/Markdown/HTML reporting.

---

## 1. Dashboard Layout Wireframe

Following Burp Suite 2026's clean master-detail architecture, the Dashboard consists of two primary JetBrains Islands separated by a `6 px` resizable gutter (`h_resizable`): a **`220 px` Tasks Sidebar Island** on the left and a **flexible Task Detail Island** on the right. Global `Event log` and `All issues` remain one click away in the persistent bottom drawers (see [01-shell-and-navigation.md](01-shell-and-navigation.md#5-bottom-status-bar--slide-up-drawers-24-px-compact-height)).

```text
+-----------------------+  6px  +--------------------------------------------------+
| Tasks                 |       | 📡 2. Live audit from Proxy (all traffic)  ⏸ ⚙ ? |
| [ New scan ][New live]|       |--------------------------------------------------|
| [⏸] [⚙] [?]           |       | Summary | Audit items | Issues | Event log |     |
| [▽ Filter v][Search 🔍]|      | Logger  | Audit log                              |
|-----------------------|       |--------------------------------------------------|
| +-------------------+ |       | +-----------------------+ +--------------------+ |
| | 2. Live audit..⏸⋮ | |       | | Most serious vulns    | | Task configuration | |
| | Passive · 111 rules| |       | | found (live)  View all| | [View config]      | |
| | Capturing   (●  ) | |       | |-----------------------| | Type: Live audit   | |
| | Issues:           | |       | | Issue ^ | Host | Time | | Scope: Proxy (all) | |
| | [1][3][5][12]     | |       | |-----------------------| | Policy: Passive    | |
| +-------------------+ |       | | ● High SQLi  api.. 2m | | Strength: Medium   | |
|                       |       | | ▲ Med  CORS  app.. 4m | | Capturing   (●  )  | |
| +-------------------+ |       | | ● Low  CSP   app.. 5m | +--------------------+ |
| | 1. Live passive.. | |       | |                       | | Task progress      | |
| | Populate Site map | |       | |                       | | Total items:   148 | |
| | Capturing   (●  ) | |       | |                       | | Pending:         0 | |
| +-------------------+ |       | |                       | | In progress:     2 | |
|                       |       | |                       | | Completed:     146 | |
| +-------------------+ |       | |                       | | Requests:    1,204 | |
| | 3. Active Scan ⏸⋮ | |       | |                       | | Errors:          1 | |
| | app.target.com    | |       | |                       | | [=== RPS Chart ==] | |
| | [======>    ] 64% | |       | |                       | +--------------------+ |
| | 52 checks · Med   | |       | |                       | | Task log           | |
| | [2][4][1][0]      | |       | |                       | | 22:04 Active probe | |
| +-------------------+ |       | +-----------------------+ +--------------------+ |
+-----------------------+       +--------------------------------------------------+
```

---

## 2. Left Island: `Tasks` Sidebar (`220 px` default, resizable `180–360 px`)

### Header & Controls
- **Title**: `Tasks` (`14 px` SemiBold).
- **Primary Action Row**: Two equal-width primary buttons:
  - **`New scan`** (`accent.primary` solid fill) — opens the New Scan / Crawl Launcher Wizard.
  - **`New live task`** (`accent.primary` or elevated secondary) — opens the Live Task modal (Live Passive Audit, Live Passive Crawl, Live Active Scan from Proxy/Repeater).
- **Global Task Strip**: `⏸ Pause all tasks` (flips to `▶ Resume all tasks` + top amber banner *"Task execution is paused — [Resume]"* when paused, matching Burp 2026) · `⚙ Task Settings` · `? Help`.
- **Filter & Search Row**: `Filter ⌄` (`Popover` with checkboxes: Status [`Running`, `Paused`, `Finished`, `Failed`, `Cancelled`] × Kind [`Live task`, `Active scan`, `Crawl`, `Intruder`, `Sequencer`, `Authz`, `Script`]) + compact `Search 🔍` input.

### Task Card Anatomy (`island.secondary`, `8 px` radius)
Every active or completed Kage job (`job.ls`) and live daemon pipeline renders as a scannable card:

| Element | Design Specification |
| --- | --- |
| **Selection Frame** | Active card uses `1.5 px` `border.focus` (`#3574F0`) border and subtle `#1E2533` wash; idle card uses `1 px` `border.subtle`. |
| **Header Row** | `<Job #>. <Truncated Title>` (bold) · right controls: `⏸/▶` Pause/Resume toggle + `⋮` Overflow menu (`Rename`, `View configuration`, `Detach to window`, `Restart job`, `Cancel`, `Delete`). |
| **Subtitle** | 1–2 lines muted text summarizing target/config (e.g., `app.target.com · 48 built-in checks · Medium` or `Browser SPA crawl · profile: alice`). |
| **Live Capture Toggle** *(live tasks)* | `Capturing` label + inline `Switch` (blue when ON). |
| **Progress Bar** *(bounded jobs: Scan, Crawl, Intruder, Sequencer, Authz, Script)* | `4 px` `Progress` bar + right-aligned percentage / counter (`64% · 320/500 pages`) + resource pool badge (`pool: default`). |
| **Severity Summary Pills** *(audit & scan cards)* | `Issues:` followed by 4 compact rounded counter pills in exact Burp order: **High/Critical** (`#E05252`), **Medium** (`#E07A38`), **Low** (`#56A8F5`), **Info** (`#6F737A`) — tabular numerals, dimmed when `0`. |

---

## 3. Right Island: Selected Task Detail Workspace

Selecting any task card loads its full operational console on the right (`gpui-kit` `Tabs` + nested Islands):

### Header Row
- Left: Task kind icon + Editable Task Title (`2. Live audit from Proxy (all traffic)`) + inline `✎` Rename button + Status pill (`Running` green / `Paused` amber / `Finished` neutral / `Error` red).
- Right: `⏸ Pause` / `▶ Resume` · `↻ Restart` (for completed/cancelled jobs) · `■ Cancel` · `⤢ Detach to window` · `⚙ Settings` · `? Help`.

### Sub-Tabs (Exact Burp 2026 Order)

1. **`Summary`** (Default view, 2-column Island layout `55% | 45%`):
   - **Left Island (`Most serious vulnerabilities found`)**: Header with `View all` link (switches straight to `Issues` sub-tab); compact `DataTable` (`Issue type ^ | Host | Path | Severity | Confidence | Time`); clicking a row opens its Advisory/Evidence directly. For **Crawl** tasks, this left island shows `Items added to site map` (`Host | Method | URL | Status | MIME`) + `View site map` link.
   - **Right Top Island (`Task configuration` + `Task progress`)**:
     - Config summary (`Task type`, `Scope`, `Configuration / Checks`, `Strength & Threshold`, `Persona / Browser Profile`, `Resource pool`, `Capturing` switch + `View configuration` link).
     - 2-column numeric metrics grid (`Total audit items`, `Pending`, `In progress`, `Completed`, `Requests`, `Network errors`, `Avg RPS`, `Elapsed`) + a compact `64 px` `gpui-kit` `Chart` sparkline showing live Requests/sec vs Errors/sec.
   - **Right Bottom Island (`Task log`)**: Chronological monospace log of task milestones, skipped rules, OAST probe correlations, and rate-limit backoffs (`429/503`).
2. **`Audit items`** (Active/Live Scan tasks):
   - Virtualized `DataTable`: `# | URL | Method | Status | Insertion points | Progress | Issues found | Requests | Errors | Time`.
   - Clicking an item reveals a bottom strip listing its discovered **Insertion Points** (`scan.points`: query params, body JSON/XML/form fields, headers, cookies, path segments) with per-point probe status (`Pending`, `Auditing`, `Done`, `Skipped`).
3. **`Issues`** (Scoped to this Task):
   - Identical filter pill bar and split `DataTable` + **Issue Advisory & Evidence Inspector** (detailed in Section 6 below).
4. **`Event log`**: Task-filtered view of `EventBus` records.
5. **`Logger`**: Task-filtered traffic table of every probe/crawl request sent by this specific task (clicking any row previews Request/Response + Inspector).
6. **`Audit log`**: Records every policy decision, pause/resume, scope-skip, and budget consumption event for this task.

**Detached Task State**: When a task detail is popped out into a separate window (`DockArea`), the right island displays a centered card: *"Task detail is open in another window"* with **`Bring to front`** and **`Re-attach tab`** buttons—matching Burp 2026 verbatim.

---

## 4. New Scan & Crawl Launcher Wizard (`Dialog`, `980 × 680 px`)

Clicking **`New scan`** (or `Scan → Open scan launcher…` from any right-click menu) opens a multi-step modal modeled on Burp 2026 (`20-new-scan.png`) with a left vertical step rail (`160 px`) and a clean form canvas on the right.

```text
+------------------------------------------------------------------------------+
| [● ● ●]                          New scan                                    |
+----------------+-------------------------------------------------------------+
| [📡] Scan type |  Scan type                                                  |
|                |  Select the type of scan you'd like to run.                 |
|  1. Scan type  |                                                             |
|  2. Details    |  +----------------+ +----------------+ +-----------------+  |
|  3. Config     |  | (•) Crawl and  | | ( ) Crawl      | | ( ) API-only    |  |
|  4. Login      |  |     audit      | |                | |     scan        |  |
|  5. Pool       |  | Maps attack    | | Maps attack    | | Import OpenAPI, |  |
|                |  | surface & runs | | surface via    | | Swagger, Postman|  |
|                |  | active checks  | | static or live | | GraphQL, WSDL   |  |
|                |  | on endpoints.  | | DOM browser.   | | & audit ops.    |  |
|                |  +----------------+ +----------------+ +-----------------+  |
|                |                                                             |
|                |  [ ] Audit selected items only (skip crawl — enabled when   |
|                |      launched from Site Map / History selection)            |
+----------------+-------------------------------------------------------------+
|  (?)                              [ Cancel ] | [ ← Prev ] [ Next → ] [Scan 📡]|
+------------------------------------------------------------------------------+
```

### Step-by-Step Specification

#### Step 1 — `Scan type`
Three large selectable cards (`180 × 150 px`, `10 px` radius, `border.focus` when selected):
- **`Crawl and audit`**: Runs Kage Crawler then Active Scan over discovered & selected endpoints.
- **`Crawl`**: Discovers routes, links, forms, JS paths, `robots.txt`, `sitemap.xml`, or interactive SPA states (feeds Site Map + Live Passive Scanner).
- **`API-only scan`**: Imports or selects an OpenAPI 3, Swagger 2, Postman v2.1, GraphQL (SDL/Introspection), or WSDL definition (DR-3 project-confined file picker or live endpoint URL) and audits generated operations.
- *(Contextual 4th option when invoked from a History/Site Map selection)*: **`Audit selected items`** pre-selected by default, skipping Step 1 straight to Step 2 with target exchanges pre-listed.

#### Step 2 — `Scan details` (URLs, Scope & Crawl Mode)
- **Target URLs / Seed Items**: Multi-line URL input (or read-only list of pre-selected Exchange IDs with `Add / Remove`).
- **Scope Boundary**: Radio — `Use project Target Scope` (recommended, shows live summary of include/exclude rules + `scope.enforce` status) vs `Detailed scope for this scan` (custom URL prefixes & exclusions).
- **Crawl Engine** *(visible for `Crawl and audit` & `Crawl`)*:
  - Segmented toggle: **`Static HTTP Crawler`** (fast, parses HTML/forms/JS/robots/sitemap) vs **`Browser Profile Crawler (ShardX Live DOM)`** (renders JS, captures XHR/fetch through proxy).
  - Browser Crawler options: Profile selector, **`Explore SPA states`** toggle (clicks buttons & submits forms), **`Submit forms with default values`** toggle, **`Avoid destructive text regex`** input (pre-filled with Kage's safe default avoiding logout/delete/remove/destroy/unsubscribe).
  - Bounds: `Max pages` (default `500`), `Max depth` (default `5`), `Skip static asset extensions` toggle.

#### Step 3 — `Scan configuration` (Active Checks, Strength & Custom Rhai)
- **Preset Selector**: `Full Audit (All 48 Built-in Checks)` · `Fast Triage (Low Strength)` · `Deep Audit (High Strength + Blind OAST)` · `Passive Only` · `Custom Selection`.
- **Scan Strength & Confidence**:
  - `Attack Strength`: Segmented pills `Low` | `Medium` *(default)* | `High`.
  - `Minimum Confidence to File`: Segmented pills `Tentative` *(default)* | `Firm` | `Certain`.
  - `OAST Blind Probes`: Status pill showing active Collaborator server (or warning link to Settings if OAST is unconfigured per DR-2).
- **Built-in Active Checks Matrix (`52 checks / 91 rules`)**: Searchable grouped checkbox list by category:
  - *Injection* (`sqli`, `cmdi`, `ssti`, `ldap`, `xpath`, `nosql`, `crlf`, `header-injection`)
  - *Cross-Site & Client* (`xss`, `xss-stored`, `xss-blind`, `dangling-markup`, `open-redirect`, `cors`)
  - *Server-Side & Files* (`ssrf`, `xxe`, `path-traversal`, `hidden-files`, `backup-files`)
  - *Auth, Session & Protocol* (`jwt`, `cache-poisoning`, `request-smuggling`, `host-header`, `graphql`, `xml-soap`)
  - Each row shows check name, scope badge (`Insertion Point` vs `Host-level once per origin`), severity range, and toggle switch.
- **Custom Rhai Active Checks (`--checks`)**: Optional project-confined directory picker (with DR-3 confinement helper text) listing detected `.rhai` check files and their load validation status.

#### Step 4 — `Application login` (Personas & Browser Auth)
- Radio selection:
  - `Unauthenticated`
  - **`Attach Kage Persona`** (dropdown of configured Personas with indicator of multi-step login macro & auto re-login status)
  - **`Attach ShardX Browser Profile`** (for browser crawl / WebAuthn-authenticated flows)
- Quick button: `+ Configure Persona / Record Login…` (opens Workspace login recorder).

#### Step 5 — `Resource pool`
- Exact same Resource Pool selector as Intruder (`Use existing resource pool` table + `Create new resource pool` form with `max_concurrent`, `delay_ms`, `jitter_ms`, `Automatic throttling` on `429/503`, `max_backoff_secs`, plus active global `pacer.rps` ceiling indicator and session `budget.requests` remaining counter).

---

## 5. New Live Task Modal (`Dialog`, `620 × 480 px`)

Mirrors Burp's `New live task` dialog:
- **Task Type**: `Live audit` (passive scan rules over incoming traffic) or `Live passive crawl` (auto-populate Site Map from links/forms).
- **Tools / Origins Scope**: Checkboxes (`Proxy`, `Repeater`, `Intruder`, `Browser`, `API`, `Agent`) + `In-scope items only` toggle + `Ignore duplicate URL templates` toggle.
- **Policy**: Uses project Scan Policy (`scan.rules` + Alert Filters) or custom rule subset.
- **Action**: `Cancel` | **`Create & Start`**.

---

## 6. Issue Advisory, Triage & Evidence Inspector

Shared identically across `Dashboard → Task → Issues`, the bottom `All issues` drawer, and `Target → Site map → Issues`:

```text
+------------------------------------------------------------------------------+
| [HIGH] SQL injection (error-based)   [Firm]   [CWE-89]   State: [New     v]  |
| https://api.target.com/v2/orders?sort=price   Source: active · rule: sqli    |
| [ Advisory ] [ Request ] [ Response ] [ Diff vs Base ] [ Notes ]  [Export ▾] |
+------------------------------------------------------------------------------+
|  ISSUE DETAIL & EVIDENCE                                                     |
|  The query parameter `sort` triggered a PostgreSQL syntax error when         |
|  probed with `'`. Matched evidence in response body:                         |
|  ┌────────────────────────────────────────────────────────────────────────┐  |
|  │ ERROR: syntax error at or near "'" LINE 1: ...ORDER BY price'          │  |
|  └────────────────────────────────────────────────────────────────────────┘  |
|                                                                              |
|  REMEDIATION                                                                 |
|  Use parameterized queries or an explicit allowlist for ORDER BY columns...  |
|                                                                              |
|  LINKED EXCHANGE: [kage://ex/17968800-0042 ↗]  [Send to Repeater] [Intruder] |
+------------------------------------------------------------------------------+
```

### Triage Controls & Micro-Interactions
- **State Dropdown (`issue.set`)**: `New` · `Confirmed` (green check) · `False positive` (strikethrough/muted row) · `Ignored` · `Fixed`.
- **Severity & Confidence Override**: Operators can promote/demote severity (`Critical`, `High`, `Medium`, `Low`, `Info`) or confidence (`Certain`, `Firm`, `Tentative`) inline.
- **Evidence Highlighting**: Switching to the `Request` or `Response` tab auto-scrolls directly to the scanner's `marker` span highlighted in warm amber/red with a top bar `1 evidence highlight — [Jump to marker]`.
- **`Diff vs Base`**: When an active check probed a baseline exchange, opens `gpui-kit` `Diff` comparing baseline response vs probe response side-by-side.
- **Right-Click on Issue Row**: `Set state ▸`, `Set severity ▸`, `Set confidence ▸`, `Add Alert Filter for this rule…` (pre-fills `scan.filter_add`), `Disable rule <id>`, `Send carrying request to Repeater / Intruder`, `Export selected issues…`, `Delete issue`.

---

## 7. Issue Report Export Wizard (`Dialog`, `640 × 520 px`)

Triggered via `Export report…` in `All issues`, Dashboard, or `Target`:
1. **Format Selection Cards**: `SARIF 2.1.0` (CI/GitHub security tab) · `HTML Report` (stakeholder-ready standalone report) · `Markdown` (ticket/PR ready) · `JSON` (machine-readable).
2. **Scope & Filters**: `All project issues` vs `Filtered / Selected issues only`; include toggles by Severity (`Critical/High/Medium/Low/Info`), State (`Include False Positives?` off by default), and `Include Request/Response snippets` (with automatic Vault secret masking notice).
3. **Output Path**: Project-confined save path (DR-3) + **`Generate Report`** button → success toast with `Reveal file` action.
