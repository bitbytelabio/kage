# 00 — Design System & `gpui-kit` Visual Architecture

> **Visual Baseline:** JetBrains Islands Dark (default) + JetBrains Islands Light (parity theme)
> **Skin & Logo Status:** Fully token-driven and swappable without touching any screen layout
> **Framework:** `gpui-kit` (`gpui` + `gpui-base` + `gpui-component`)

---

## 1. Visual Philosophy: JetBrains Islands Dark Meets Burp Density

Burp Suite excels at information density and spatial predictability, while traditional flat Swing borders create visual fatigue during 8-hour assessments. **JetBrains Islands Dark** solves this cleanly through **depth-by-surface-contrast**:

1. **Frame-vs-Island Contrast**: The outer application shell (`Canvas`) uses a slightly lighter charcoal surface (`#2B2D30`), while every active workspace panel (`Island` — Tasks sidebar, Site Map tree, HTTP History table, Request/Response editors, Inspector drawer, bottom Event Log) sits inside a recessed, darker container (`#191A1C` or `#1E1F22`) with `10px` rounded corners and `6px` gutters between adjacent islands.
2. **No Harsh Double Borders**: Toolbars, side rails, and status bars use **transparent structural borders**. Separation comes from the `6px` canvas gutter between rounded islands. Hairline `1px` borders (`#393B40`) appear only on inputs, cards, popovers, and tables; focused islands receive a crisp `1.5px` JetBrains Blue focus ring (`#3574F0`).
3. **Zero Decorative Noise**: No gradients, drop-shadow bloat, marketing illustrations, or glassmorphism over dense tables. Color carries strict operational meaning: HTTP methods, status families, issue severity, intercept armed state, scope enforcement, and Burp row highlights.
4. **High-Contrast Ergonomics**: Primary text (`#BCBEC4`) and editor code ink (`#CED0D6`) avoid harsh `#FFFFFF` halation on dark surfaces while maintaining WCAG AA (`≥ 7:1` for primary prose, `≥ 4.5:1` for metadata and badges).

### Surface Elevation Hierarchy

```text
+------------------------------------------------------------------------------+
|  LAYER 0: CANVAS / OUTER CHROME (#2B2D30)                                    |
|  Title bar · Top tab strip · 6px inter-island gutters · Vertical tool rails  |
|  Bottom status bar                                                           |
|                                                                              |
|  +-----------------------------+  6px  +----------------------------------+  |
|  | LAYER 1: ISLAND (#191A1C)   | <---> | LAYER 1: ISLAND (#191A1C)        |  |
|  | Radius: 10px                |       | Radius: 10px                     |  |
|  | Border: 1px #2E3035 (idle)  |       | Border: 1.5px #3574F0 (focused)  |  |
|  |                             |       |                                  |  |
|  |  +-----------------------+  |       |  +----------------------------+  |  |
|  |  | LAYER 2: SURFACE CARD |  |       |  | LAYER 2: TABLE HEADER /    |  |  |
|  |  | (#222428) Radius: 8px |  |       |  | SUB-TOOLBAR (#222428)      |  |  |
|  |  +-----------------------+  |       |  +----------------------------+  |  |
|  +-----------------------------+       +----------------------------------+  |
|                                                                              |
|            +--------------------------------------------------+              |
|            | LAYER 3: OVERLAY / POPOVER / MENU / DIALOG       |              |
|            | Surface: #2B2D30 · Border: 1px #43454A           |              |
|            | Radius: 10px–12px · Crisp 16px dark drop shadow  |              |
|            +--------------------------------------------------+              |
+------------------------------------------------------------------------------+
```

---

## 2. Semantic Color Token System (`gpui-kit` `ThemeColor` Mapping)

All UI surfaces reference **semantic tokens** exclusively—never raw hex literals. Every token below maps 1:1 to `gpui-kit`'s semantic `ThemeColor` architecture so future custom skins override a single theme preset cleanly.

### 2.1 Structural & Chrome Tokens

| Semantic Token | `gpui-kit` `ThemeColor` Role | Islands Dark (Default) | Islands Light (Parity) | Usage |
| --- | --- | --- | --- | --- |
| `canvas.bg` | `title_bar` / `sidebar` / `tab_bar` | `#2B2D30` | `#EBECF0` | Outer window frame, title bar, top tab strip, vertical tool-window stripes, status bar, `6px` gutters between islands |
| `island.bg` | `background` / `editor` | `#191A1C` | `#FFFFFF` | Primary floating workspace islands (tables, trees, HTTP editors, Inspector body, Dashboard detail pane) |
| `island.secondary` | `secondary` / `group_box` | `#1E1F22` | `#F7F8FA` | Nested cards inside islands (Task cards, Summary cards, Intruder config accordions, Inspector collapsible sections) |
| `island.header` | `table_head` / `list_head` | `#222428` | `#F2F3F5` | Sticky table column headers, editor sub-bars, filter summary bar resting surface |
| `overlay.bg` | `popover` / `menu` / `dialog` | `#2B2D30` | `#FFFFFF` | Context menus, filter popovers, Command Palette, Settings dialog, New Scan wizard |
| `input.bg` | `input` | `#1E1F22` | `#FFFFFF` | Single-line inputs, search bars, dropdown triggers, number steppers |
| `border.subtle` | `border` | `#2E3035` | `#DFE1E5` | Idle island hairline edge, table grid lines, section dividers |
| `border.strong` | `input_border` / `popover_border` | `#43454A` | `#C9CCD6` | Input outlines, button outlines, popover/dialog frames |
| `border.focus` | `ring` / `accent` | `#3574F0` | `#3574F0` | Focused island ring, active input ring, active tab indicator, selected row focus outline |
| `gutter.transparent` | `transparent` | `#00000000` | `#00000000` | Explicit zero-border rule for top toolbar, vertical stripes, and status bar (core Islands rule) |

### 2.2 Typography & Icon Ink Tokens

| Semantic Token | `gpui-kit` Role | Islands Dark | Islands Light | Usage |
| --- | --- | --- | --- | --- |
| `text.primary` | `foreground` | `#BCBEC4` | `#1E1F22` | Primary labels, table cell values, panel headings, active tab text |
| `text.bright` | `accent_foreground` | `#DFE1E5` | `#08090A` | Emphasized headings, active request method, selected item text |
| `text.editor` | `editor_foreground` | `#CED0D6` | `#1E1F22` | Raw HTTP messages, JSON/HTML/XML bodies, Rhai scripts, hex ASCII |
| `text.secondary` | `muted_foreground` | `#868A91` | `#5A5D6B` | Column headers, timestamps, byte counts, secondary metadata, inactive tab labels |
| `text.muted` | `disabled_foreground` | `#5A5D63` | `#9DA0A8` | Placeholders, disabled controls, unrequested/discovered Site Map nodes, line numbers |
| `icon.default` | `icon` | `#9DA0A8` | `#6C707E` | Standard toolbar/rail icons |
| `icon.active` | `icon_active` | `#DFE1E5` | `#1E1F22` | Active/hovered icons |

### 2.3 Interactive & Accent Tokens

| Semantic Token | `gpui-kit` Role | Islands Dark | Islands Light | Usage |
| --- | --- | --- | --- | --- |
| `accent.primary` | `primary` | `#3574F0` | `#3574F0` | Primary actions (`Send`, `Start attack`, `New scan`, `Copy to clipboard`), active tab underline, active toggle switch |
| `accent.primary.hover` | `primary_hover` | `#4682FA` | `#2E65D6` | Primary CTA hover |
| `accent.primary.active` | `primary_active` | `#2B61CE` | `#2554B5` | Primary CTA pressed |
| `accent.selection.bg` | `list_active` / `table_active` | `#2E436E` | `#D4E2FF` | Selected table row, selected tree node, active Command Palette item |
| `accent.selection.muted` | `list_active_inactive` | `#262D3B` | `#E4EAF5` | Selected row when its island does not hold keyboard focus |
| `accent.hover.bg` | `list_hover` / `secondary_hover` | `#26282E` | `#EBECF0` | Row hover, ghost button hover, menu item hover |
| `accent.alert.tab` | `warning` | `#E07A38` | `#D9601A` | Burp-style **tab alert indicator** (e.g., `Proxy` tab text/dot pulsing when a message is held in Intercept; `Repeater`/`Intruder`/`Collaborator` new activity) |
| `state.intercept.armed` | `warning` (strong) | `#D96B27` | `#C85A17` | Prominent armed background for `Intercept on` button (unmistakable safety cue) |
| `state.danger` | `danger` | `#E05252` | `#CF3636` | Destructive actions (`Drop`, `Delete`, `Cancel attack`, `Seal vault`, `BYPASS` verdict) |
| `state.success` | `success` | `#57A866` | `#2E8540` | Live connected indicator, `2xx` status, `DENIED` (secure authz), `Scope Enforced` shield |
| `state.warning` | `warning` | `#E0A838` | `#B88014` | `3xx` redirects, `4xx` client errors, `Tentative` warnings, `DIFFERS` authz verdict, Vault unsealed notice |
| `state.info` | `info` | `#56A8F5` | `#2675BF` | Informational badges, `PUBLIC` authz verdict, OAST DNS events |

### 2.4 Security & Protocol Semantic Palettes

#### HTTP Methods (Compact Monospace Badges / Text)

| Method / Protocol | Dark Text | Dark Subtle Tint | Light Text |
| --- | --- | --- | --- |
| `GET` | `#6AAB73` | `#6AAB73` @ 12% | `#267A39` |
| `POST` | `#E0A838` | `#E0A838` @ 12% | `#A8710B` |
| `PUT` | `#56A8F5` | `#56A8F5` @ 12% | `#1F6AB8` |
| `PATCH` | `#2AACB8` | `#2AACB8` @ 12% | `#157A84` |
| `DELETE` | `#E05252` | `#E05252` @ 12% | `#C22E2E` |
| `OPTIONS` / `HEAD` | `#868A91` | `#868A91` @ 12% | `#5A5D6B` |
| `WS` (WebSocket) | `#C77DBB` | `#C77DBB` @ 12% | `#8D3E82` |
| `gRPC` | `#2AACB8` | `#2AACB8` @ 14% | `#127680` |
| `GQL` (GraphQL) | `#D973B0` | `#D973B0` @ 12% | `#A63578` |
| `DNS` | `#9E8CFC` | `#9E8CFC` @ 12% | `#5E49C9` |

#### HTTP Status Families

| Range | Dark Ink | Meaning |
| --- | --- | --- |
| `1xx` | `#56A8F5` | Informational / WebSocket `101 Switching Protocols` |
| `2xx` | `#6AAB73` | Success |
| `3xx` | `#56A8F5` | Redirect |
| `4xx` | `#E0A838` | Client error / Auth gate |
| `5xx` | `#E05252` | Server error (high-signal bug indicator) |
| `0 / ERR / TIMEOUT` | `#F26565` (italic) | Transport error, dropped, TLS failure, or timeout |

#### Issue Severity & Confidence (Burp-Compatible Visual Recognition)

| Severity | Pill / Dot Fill (Dark) | Pill Text | Icon Shape (Color-Blind Safe) |
| --- | --- | --- | --- |
| **Critical** | `#C93B3B` | `#FFFFFF` | Solid octagon with exclamation |
| **High** | `#E05252` | `#FFFFFF` | Solid circle with exclamation |
| **Medium** | `#E07A38` | `#191A1C` | Solid triangle |
| **Low** | `#56A8F5` | `#191A1C` | Solid circle |
| **Information** | `#6F737A` | `#FFFFFF` | Outlined info circle |

Confidence levels (`Certain`, `Firm`, `Tentative`) render as crisp secondary badges beside Severity (`Certain`: solid ring/dot, `Firm`: half-filled ring, `Tentative`: dashed outline) matching Burp's visual scannability.

#### Burp 9-Color Row Highlight Palette (Tuned for Islands Dark Legibility)

Preserves Burp's exact 9 highlight swatches in History, Site Map, WebSockets, Logger, and Intruder tables. Applied as a **subtle translucent row tint** (16% opacity) + a **`3px` solid left edge indicator bar** so text contrast never degrades:

| Swatch Name | Left Bar (`100%`) | Row Wash (Dark, `16%`) | Row Wash (Light, `18%`) |
| --- | --- | --- | --- |
| **Red** | `#E05252` | `#E0525229` | `#E052522E` |
| **Orange** | `#E08238` | `#E0823829` | `#E082382E` |
| **Yellow** | `#D9B63B` | `#D9B63B29` | `#D9B63B33` |
| **Green** | `#57A866` | `#57A86629` | `#57A8662E` |
| **Cyan** | `#2AACB8` | `#2AACB829` | `#2AACB82E` |
| **Blue** | `#4D8CEB` | `#4D8CEB29` | `#4D8CEB2E` |
| **Pink** | `#E06C9F` | `#E06C9F29` | `#E06C9F2E` |
| **Magenta** | `#B36EE0` | `#B36EE029` | `#B36EE02E` |
| **Gray** | `#7A7E85` | `#7A7E8529` | `#7A7E852E` |

#### Syntax Highlighting & Diff Tokens (JetBrains Islands Dark)

| Token Category | Dark Hex | Usage in HTTP / Code Editors |
| --- | --- | --- |
| `syntax.keyword` | `#CF8E6D` | HTTP methods, Rhai keywords, JSON keys, XML/HTML tags |
| `syntax.string` | `#6AAB73` | Header values, JSON strings, query values, quoted literals |
| `syntax.number` | `#2AACB8` | Status codes, numeric JSON values, hex offsets, ports |
| `syntax.function` | `#56A8F5` | Request URL paths, Rhai function names, GraphQL operations |
| `syntax.type` | `#C77DBB` | HTTP header names, Protobuf types, GraphQL types, Cookies |
| `syntax.comment` | `#7A7E85` | Code comments, HTTP version string, non-printable `\r\n` glyphs |
| `syntax.marker.bg` | `#4D4520` (border `#D9B63B`) | Intruder `§payload§` marker highlight pill |
| `syntax.placeholder.bg` | `#263B59` (border `#56A8F5`) | Kage dynamic placeholder chips (`{{acct:…}}`, `{{secret:…}}`, `{{oast}}`, `{{mail:…}}`) |
| `diff.added.bg` | `#233B28` (inline `#2E5936`) | Added lines & inline words in Comparer / Repeater Diff / Hook Dry-Run |
| `diff.removed.bg` | `#3F2326` (inline `#612C31`) | Deleted lines & inline words |
| `diff.modified.bg` | `#27354D` (inline `#354E75`) | Modified lines & inline words |

---

## 3. Swappable Brand Logo & Skin Override Contract

The visual skin and brand mark are **strictly decoupled** from layout geometry so you can replace the logo or redesign the theme palette at any time without modifying screen specifications.

### 3.1 Swappable Brand Logo Slots

Every location where the application brand mark appears uses a **fixed bounding slot** with automatic monochrome/color adaptation:

| Slot ID | Location | Box Dimensions | Safe Padding | Temporary Default Asset | Swap Behavior |
| --- | --- | --- | --- | --- | --- |
| `brand.titlebar` | Top-left Title Bar, immediately left of Project Switcher | `18 × 18 px` (inside `22 × 22 px` rounded tile) | `2 px` | `assets/brand/kage-mark.svg` (rendered in `#DFE1E5` on `#3574F0` or `#393B40` tile) | Accepts any square SVG or PNG (`1:1` aspect ratio); scales `contain` centered; optional tint-to-theme toggle |
| `brand.launcher` | Project Startup Wizard top-right lockup | `36 × 36 px` mark + wordmark slot (`max 180 × 36 px`) | `4 px` | `assets/brand/kage-mark.svg` + `KAGE` wordmark | Swaps cleanly to any custom SVG/PNG lockup; right-aligned inside fixed `44 px` header row |
| `brand.empty` | Empty-state hero badge (when a custom brand watermark is enabled; default uses functional tool icons) | `48 × 48 px` | `6 px` | Tool-specific monochrome line icon (e.g., Site Map tree, Traffic light, Radar) | Optional brand override in User Settings |
| `brand.appicon` | OS Window / Dock / Taskbar icon | OS native (`1024 × 1024 px` source) | OS standard | `assets/brand/kage-logo.png` | Replaced via app bundle asset without UI change |

### 3.2 User-Level Theme & Logo Override Controls (in `Settings → User interface → Appearance`)

- **Theme Preset Selector**: `Islands Dark (Default)` · `Islands Light` · `Custom Theme File (Import / Reload)`.
- **Accent Override**: Optional single-swatch override for `accent.primary` (default JetBrains Blue `#3574F0`; supports instant switch to Burp Orange `#E07A38`, Emerald, Monochrome, etc.).
- **Brand Logo Override**: `Default (Kage Mark)` vs `Custom SVG / PNG` file picker + `Tile Background` (`Transparent | Accent | Neutral`) + `Tint Monochrome` toggle + `Reset to Default`.

---

## 4. Typography & Density System

Security operators scan thousands of rows and raw HTTP bytes per hour. Typography prioritizes crisp horizontal rhythm, zero jitter on numeric updates, and selectable vertical density.

### Font Stacks

| Role | Primary Family | Fallback | Features |
| --- | --- | --- | --- |
| **UI Chrome** | `Inter` | `-apple-system`, `SF Pro Text`, `Segoe UI`, `sans-serif` | Crisp legibility at `11px–13px`; tabular figures enabled on all counters, badges, and timers |
| **Data, HTTP, Code & Hex** | `JetBrains Mono` | `SF Mono`, `Cascadia Code`, `monospace` | `tabular-nums`, ligatures **OFF** by default in HTTP/Hex editors (prevents `!=`, `->`, `<=` visual distortion in payloads!), optional ligatures ON in Rhai script editors |

### Type Scale

| Token | Size / Line-Height | Weight | Usage |
| --- | --- | --- | --- |
| `type.display` | `18px / 24px` | `600` | Wizard titles, empty-state headlines, Settings page headers |
| `type.section` | `14px / 20px` | `600` | Island titles (`Tasks`, `Issue definitions`, `Payloads`), modal titles |
| `type.ui` | `12.5px / 18px` | `400` / `500` | Primary tabs, buttons, form labels, context menu items, Inspector labels |
| `type.table` | `12px / 16px` | `400` | Virtualized table cells (tabular numerals for `#`, `Status`, `Length`, `Time`) |
| `type.code` | `12.5px / 18px` | `400` | HTTP Request/Response editors, Rhai scripts, Hex view, Decoder stages (user-scalable `10px–20px` via `Cmd/Ctrl + / -`) |
| `type.micro` | `11px / 14px` | `500` | Status bar telemetry, column headers, shortcut keycaps (`Kbd`), pill counters |

### Density Tiers (User Setting: `Compact` is Default for Burp Parity)

| Dimension | `Compact` (Default) | `Default` | `Comfortable` |
| --- | --- | --- | --- |
| Table Row Height | `24 px` | `28 px` | `32 px` |
| Tree Node Height | `22 px` | `26 px` | `30 px` |
| Title Bar Height | `32 px` | `36 px` | `38 px` |
| Top Tab Bar Height | `30 px` | `34 px` | `36 px` |
| Sub-Tab Bar Height | `28 px` | `32 px` | `34 px` |
| Bottom Status Bar Height | `24 px` | `26 px` | `28 px` |
| Island Gutter | `6 px` | `8 px` | `10 px` |
| Island Corner Radius | `10 px` | `10 px` | `12 px` |
| Control / Input Height | `26 px` | `28 px` | `32 px` |

---

## 5. `gpui-kit` Component Mapping Catalog

Every UI pattern across `01`–`09` maps onto a specific native `gpui-kit` widget family so design intent translates cleanly into high-FPS native behavior:

| UX Pattern in Kage | `gpui-kit` Component | Mandatory UX Behavior & Configuration |
| --- | --- | --- |
| **Root Window & Detachable Tabs** | `DockArea` + `DockPanel` | Supports nested horizontal/vertical splits, drag-to-reorder tabs, pop-out tab into floating OS window (e.g., Intruder Attack Results, Detached Repeater, Task Details), and persistent layout serialization per user. |
| **Adjustable Split Panes** | `Resizable` (`h_resizable` / `v_resizable`) | `6px` interactive gutter between Islands (doubles as drag handle with `2px` blue highlight on hover/drag; double-click gutter resets to default ratio). |
| **Top Tool Tabs & Sub-Tabs** | `Tabs` (Underline variant for primary/sub-tabs; Enclosed/Pill variant for view toggles like `URL view \| Crawl paths view` or `All \| User \| Project`) | Active bottom indicator bar (`2px` height, `accent.primary`), unread/alert badge dot (`accent.alert.tab`), horizontal scroll + overflow chevron when window narrows, middle-click close on dynamic tabs (Repeater/Intruder/Collaborator). |
| **High-Volume Traffic & Result Tables** | `DataTable` | Virtual scrolling (smooth 120 FPS at 500k+ rows), pinned `#` column, drag-reorderable & resizable columns, header click multi-sort indicator, column visibility menu, row highlight wash + `3px` left bar, arrow-key instant preview without lag, multi-row selection (`Cmd/Shift+Click`). |
| **Site Map, Settings & Schema Trees** | `Tree` | Virtualized hierarchical disclosure, keyboard `←/→/↑/↓` navigation, inline protocol/scope/severity dots, branch context menus, type-ahead jump. |
| **HTTP, Hex, JSON, GraphQL & Rhai Editors** | `Editor` (rope-backed, Tree-sitter) | Handles 200k+ lines smoothly; gutter line numbers; Tree-sitter HTTP/JSON/HTML/XML/JS/Rhai syntax coloring; custom inline range decorations for Intruder `§markers§`, Vault `{{placeholders}}`, and Scanner evidence highlights; integrated bottom search bar (`Cmd/Ctrl+F`). |
| **Comparer, Repeater Diff & Hook Dry-Run** | `Diff` | Virtualized side-by-side and unified patch view; synchronized scrolling; inline word/char change highlights; diff-hunk jump controls (`Prev / Next`); collapse unchanged context toggle. |
| **Right Vertical Tool Rails & Inspector** | `Sidebar` / `Sheet` + `Accordion` | Matches Burp's vertical right edge strip (`Inspector`, `Notes`, `Custom actions`; Intruder `Payloads`, `Resource pool`, `Settings`) with collapsible drawer width, dock-side toggle, and multi-open `Accordion` sections with item count badges. |
| **Bottom Slide-Up Drawers** | Bottom `DockPanel` / `Sheet` | `Event log` and `All issues` anchored to the bottom status strip; clicking toggles an elevated bottom island without navigating away from the current tab. |
| **Sequencer Entropy & Telemetry Graphs** | `Chart` (Bar / Line / Area) | Character-level entropy bar/line curves, bit-level distribution plots, Dashboard task RPS & error sparklines with hover crosshair tooltips. |
| **Global Command Palette** | `Command` (`Cmd/Ctrl+K`) | Fuzzy search across all tabs, actions, settings, recent Repeater tabs, and `kage ref` actions; displays icon, label, `Kbd` shortcut, and right-aligned category tag. |
| **Settings, New Scan Wizard & Filter Dialogs** | `Dialog` / `Popover` | `Dialog` for multi-step workflows (`New scan`, `Settings`, `Export Report`, `.kpack`); anchored `Popover` for quick table Filter editors and Target Target-Edit forms so context stays visible. |
| **Right-Click Menus** | `ContextMenu` | Nested submenus, inline `Kbd` hints, disabled-state explanations, and an embedded 9-swatch horizontal color picker row for `Highlight`. |
| **Status Pills, Severity & Counters** | `Badge`, `Tag`, `Progress`, `Spinner` | Compact rounded pills with tabular numerals; subtle pulse only for active in-flight tasks/intercepts (never distracting blinking). |
| **Forms & Toggles** | `Input`, `NumberInput`, `Textarea`, `Select`, `Combobox`, `Switch`, `Checkbox`, `Radio`, `Slider` | Consistent `26px` compact height, clear focus ring, inline validation message below field (never modal alert popups for form validation). |
| **Transient Feedback** | `Notification` / `Toast` + `Tooltip` | Bottom-right non-blocking toasts (`Copied probe to clipboard`, `Sent to Repeater #4`, `Scope blocked: private IP` with action link); instant `300ms`-delay tooltips with `Kbd` hint. |

---

## 6. Motion, Feedback & 120 FPS Performance Rules

Operator tools must feel **instantaneous**, like a native terminal or Zed editor:

1. **Zero Input Latency on High-Frequency Actions**: `Intercept → Forward`, `Intercept → Drop`, `Repeater → Send`, `History ↑/↓` row switching, and `Tab switching` have **0 ms animation delay** (instant state swap).
2. **Micro-Transitions Only on Overlays & Drawers**: Popovers, Command Palette, Bottom Drawers, and Right Inspector collapse use a crisp `110ms` ease-out transition (automatically disabled if OS Reduce Motion is enabled).
3. **Scroll & Stream Throttling**: When Proxy, Intruder, or Logger ingests bursts (>1,000 req/s), `DataTable` batches visual row updates at display cadence (`60–120 Hz`) while preserving the user's current scroll position and selection unless `Auto-scroll to latest` is explicitly pinned.
4. **Immediate Optimistic Feedback**: Clicking `Copy to clipboard` (Collaborator / Event detail / Request copy) flips the button label/icon to `Copied!` with a green check for `1.2s` before reverting—matching Burp Suite 2026's exact micro-interaction.
