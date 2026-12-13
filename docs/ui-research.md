# Kage Desktop UI Research & Gap Audit (vs. Burp Suite Pro & Caido)

> **Phạm vi audit (Re-audit lần 3):** Toàn bộ source code `kage-desktop` (`app/src/`, **57 file committed, 42.969 LOC** trên `HEAD 52010ad`, working tree sạch) đối chiếu với 36 module backend trong `crates/kage-daemon/src/fns/` (**199 RPC functions / 40 namespaces**), tài liệu thiết kế `docs/design/`, cùng bộ tính năng thực tế của **Burp Suite Professional (2025–2026)** và **Caido (2025–2026)**.
> **Tiến độ qua 3 mốc audit:**
> - **Lần 1 (`cd3b74d`):** 42 file · ~25.174 LOC · 66 / 197 RPC (33,5%) · 13 tab (+`Identity` WIP)
> - **Lần 2 (`e0f228d`, +2 commit):** 57 file · 38.427 LOC · 113 / 197 RPC (57,4%) · 14 tab (11/14 detachable)
> - **Lần 3 (`HEAD 52010ad`, +14 commit):** **57 file · 42.969 LOC** (+4.542 LOC; +6.359/-877 toàn repo) · **115 / 199 RPC (57,8%)** (+2 RPC mới `history.annotate` & `history.rm`, cả 2 đã nối UI) · 14 tab (**12/14 detachable**)
>
> **Nguyên tắc:** 100% bám theo code thực tế đang chạy trên `HEAD 52010ad`, không tính tính năng mới chỉ nằm trên tài liệu thiết kế (`docs/design/`). Mọi nhận định đều gắn tham chiếu `path:line` đã kiểm chứng.

---

## 1. Tóm tắt điều hành (Executive Summary)

### 1.1. Bức tranh hiện tại & tiến độ so với các mốc trước

| Chỉ số | Lần 1 (`cd3b74d`) | Lần 2 (`e0f228d`) | Hiện tại (`HEAD 52010ad`) | Ghi chú |
|---|---:|---:|---:|---|
| **UI Framework & Nền tảng** | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, **macOS-only** | `app/src/main.rs:1-18` vẫn chặn biên dịch Linux/Windows |
| **Quy mô `app/src/`** | 42 file · ~25.174 LOC | 57 file · 38.427 LOC | **57 file · 42.969 LOC** | +14 commit hoàn thiện Daily-Driver (Repeater, History, Intruder, MessageView, Shell) |
| **Top-level Tool Tabs** | 13 (+`Identity` WIP) | 14 (11/14 rời) | **14 tab (12/14 tách cửa sổ)** | Đã thêm `Identity` vào `DETACHABLE` (`app/src/tools.rs:28-41`) |
| **Độ phủ Daemon RPC** | **66 / 197 (33,5%)** | **113 / 197 (57,4%)** | **115 / 199 (57,8%)** | Daemon thêm `history.annotate` & `history.rm` (đều đã nối) · Còn **84 / 199 (42,2%)** chưa nối |
| **Độ phủ Namespace (40)** | 6 Full · 11 Partial · 23 Unexposed | 12 Full · 16 Partial · 12 Unexposed | **12 Full · 16 Partial · 12 Unexposed** | `history` nâng từ 6/9 lên **8/11**; 4/12 Unexposed chỉnh gián tiếp qua `config.set` |
| **`job.start` Kinds từ UI** | 3 / 6 | 4 / 6 | **4 / 6** (`crawl`, `intruder`, `sequencer`, `authz`) | Còn thiếu `scan` và `script` |

### 1.2. Điểm Kage Desktop ĐÃ đạt chuẩn Daily-Driver (hoặc vượt Burp/Caido)

1. **Hiệu năng native GPUI (`gpui-kit`) + Multi-window thực chiến (12/14 tool)**: Bảng ảo hóa, **cập nhật tăng dần (incremental append)** tránh re-filter toàn mảng mỗi giây (`app/src/history/table.rs:792-826, 1189-1235`), và 12 tool (kể cả `Identity`) tách ra cửa sổ native riêng có đầy đủ `KageShell` key context, chuyển tiếp 31 action/phím tắt, tự nạp `scope`/`jobs`/`prefs` và đồng bộ Proxy prefs (`app/src/tool_window.rs:47-52, 109-147`, `app/src/desktop.rs:740-772`).
2. **Repeater đã thực sự dùng làm việc hàng ngày (`app/src/repeater.rs`, 2.150 LOC)**: Lưu bền toàn bộ 4 loại tab (HTTP, WS, gRPC, GraphQL) vào `<data>/_desktop/repeater.json`, đổi tên inline, gắn 9 màu, duplicate (HTTP), đổi thứ tự trái/phải, dropdown lịch sử gửi `< | ⌄ | >`, tùy chọn `http.send` (Protocol H1/H2/H3, Browser Fingerprint, Persona, Timeout, Hooks, `Update Content-Length` body-safe cho smuggling), auto-diff badge `≈N% vs previous` + `Compare`, **Reflections (`Reflections (N)`)**, và nút `+` tạo được cả tab **WebSocket** trống có sửa URL/Handshake headers (`app/src/ws_repeater.rs:178-245`).
3. **HTTP History Triage hoàn chỉnh (`app/src/history/table.rs`, 1.833 LOC)**: 9 màu Highlight + inline Note lưu bền xuống `_kaged/state.sqlite` (`history.annotate`), `Col::Note` trên Proxy History & Logger, Multi-select (`⌘-click`/`Shift-click`) + Bulk Actions (Send to 7 tool kể cả `Authz`, Highlight, Copy URLs, Add/Exclude hosts vào Scope, Delete theo host & Clear all qua `history.rm`), Copy as cURL/Python, Export host as HAR, typed sort keys (`Col::Time` theo epoch), và Paced Backlog tới 200.000 dòng.
4. **Identity Suite & Cross-Tool Persona đã khép vòng lặp (`app/src/identity/`)**: 6 sub-tab (`Personas`, `Login recorder`, `Accounts`, `Secrets`, `Mail`, `Authz`) với input che mật khẩu/secret, `mail.read` đã `unfence`, `recorder` tự nhận diện phiên đang ghi, **Send to Authz** nối thẳng từ History, và dropdown chọn **Persona** đã có mặt trên **5 công cụ** (Repeater HTTP, Repeater GraphQL, Intruder, Discover, Sequencer).
5. **Intruder có Byte-Offset Positions + JSON Auto-Markers + Turbo Rhai (`app/src/intruder.rs`, `app/src/httpx.rs`)**: Hỗ trợ `§§` rỗng và chuỗi trùng lặp end-to-end qua `offsets` (tối đa `MAX_OFFSETS = 1024`), `Auto §` hiểu thêm JSON strings/numbers, cùng Turbo Intruder Rhai tích hợp sẵn.
6. **MessageView, FindBar & Pretty-Printer nâng cấp mạnh**: Inspector rail (Selection auto-decode + 6 nút encode/decode + Attributes/Query/Body/Cookies/Headers), `Convert selection` hoạt động cả trên read-only, Pretty-print đa định dạng (đã giữ `extensions` GraphQL & xử lý JS regex literal), `grpc.decode` (hỗ trợ `grpc-web-text` & `grpc-encoding`), `\n` invisibles có inlay hints `␍␊`/`␊` trên editable HTTP mà không gãy highlight body, `Load full` (32 MiB) & `Save body…`, và `FindBar` regex chạy off-thread tô sáng toàn bộ match (`1/10000+`).
7. **Proxy Powerhouse (`proxy.rs`, `match_replace.rs`, `hooks.rs`)**: Per-phase Intercept (`Requests`/`Responses`/`WebSockets`) với `Action ▾`/`⌘R`/`⌘I` và `held_editor` đúng `Part` theo phase; Structured Match & Replace hỗ trợ cả `ws_message`; **Proxy › Hooks** nối đủ `hook.*` (5/5) & `tap.*` (3/3); WS History có đủ 4 bộ lọc (đã debounce 300ms) + `"Load 1000 more"` + badge `Truncated`; HAR & 5 định dạng API Spec Import/Export (`transfer.rs`).
8. **Shell & Điều hướng**: Command Palette (`⌘K`) có 39–40 lệnh tĩnh kèm shortcut badges + dynamic search (Hosts, Issues, Jobs, Repeater tabs); `⌘1..9` đã khớp chính xác 9 tab đầu + `⌘⌥I` bật/tắt Intercept; Title/Status bar hiện tên Project, trạng thái Intercept, Project Switcher, OAST unseen badge và `scope_pill` bấm mở ngay Scope.

### 1.3. 3 nhóm khoảng trống lớn nhất CÒN LẠI (trọng tâm dịch chuyển sang Scanner, Utilities & Ổn định)

1. **Khoảng trống chức năng lớn nhất hiện nay — "Backend đã xong, UI vẫn 0%" (84 / 199 RPC):**
   - **Active Scanner (`scan.*` 0/8 + `job.start kind=scan`) & Issue Triage / Report Export (`issue.set`, `issue.add`, `issue.report` SARIF/HTML/MD/JSON):** Đây hiện là khoảng cách lớn nhất so với Burp Suite Pro; Dashboard vẫn không khởi chạy được Active Scan, Issues vẫn read-only 100%.
   - **Global Search (`⌘⇧F`)** (dù `history.search` đã có) — vẫn thiếu tính năng tương đương Caido `Search` và Burp `Locator` (2026).
   - **Core Utilities bị bỏ lại phía sau:** **Sequencer** vẫn 0 biểu đồ (vứt bỏ toàn bộ dữ liệu `char_level`/`bit_level`/FIPS từ `seq.analyze`), **Comparer** vẫn chưa có Side-by-Side Sync Scroll & tô màu Words diff, **Intruder** vẫn chỉ có 3 generator, thiếu Resource Pool (`pool.*`), Grep-Match/Extract và filter/context menu trên bảng Results.
   - **Hoàn thiện Identity / Vault / Browser / Networking:** **Secrets** vẫn chưa có nút reveal (`secret.get`/`vault.reveal`) hay Seal/Unseal (`vault.seal`/`unseal`), **Passkeys** (`passkey.*` 0/9) và **Captcha** (`captcha.*` 0/4) vẫn 0% UI, **Browser CDP** còn 10/20 RPC, **Networking/mTLS** (`net.*` 0/13) vẫn read-only/raw text, **`.kpack` Export** (`pack.export`/`show`), **`rewrite.test`/`trace`**, **`scope.check`/`audit`**, **`graphql.recover`**, **`oast.ls`**, **`ws.close`**, **`audit.ls`**, và **Rhai Exec REPL / Script Jobs (`job.start kind=script`)**.
2. **Khoảng trống UX nâng cao còn sót lại trên Daily-Driver:**
   - **MessageView:** Inspector vẫn **chỉ đọc** (chưa sửa hai chiều như Burp; chưa phân tích JWT/XML/`Set-Cookie`), Hex vẫn chỉ đọc, chưa có tab **HTML Render** preview, chưa có Notes/Custom Actions rail.
   - **History:** Chưa lọc được theo `Highlight` / `Note`, chưa có `⌘A` Select All, chưa có xóa từng exchange lẻ (chỉ xóa theo host / clear all), chưa có `Remove from scope`, tìm tự do vẫn chỉ tìm `url`/`ct` (không tìm headers/body), chưa có Saved Filter Presets, chưa ẩn/sắp xếp cột, vẫn dùng polling 1s (`exchanges: false`).
   - **Repeater & WS:** Chưa có Tab Groups/Collections, chưa có kéo thả tab, chưa có Follow Redirects, chưa có Send Group / Single-Packet Attack, chưa có inline text diff (nút `Compare` chỉ đẩy ngầm sang Comparer chứ không mở tab), `Cancel` không abort tác vụ phía server, và WS Repeater vẫn là 1-shot `http.ws` text-only (chưa persistent Reconnect).
3. **Cụm bug hồi quy mới trong 14 commit gần nhất + kiến trúc nền tảng:**
   - Phát hiện **1 lỗi Panic/Crash** mới trong `FindBar::replace_one` (`app/src/find.rs:362`) + hồi quy `watch_target` làm mất chọn match kế tiếp khi bấm `Replace` (`find.rs:115-117, 375-376`), cùng các lỗi mức High: stale `Content-Length` khi gửi `Browser fingerprint` + vault placeholder (`crates/kage-daemon/src/fns/http.rs:233, 700`), `Repeater::go_to` ghi đè `tab.source` làm hỏng `Browser fingerprint` (`app/src/repeater.rs:921, 1329`), `Desktop::shutdown` không flush `repeater.json` trước khi thoát (`app/src/desktop.rs:628-667`), lọc WS có thể rơi vào bão RPC `limit: 1` (`app/src/proxy.rs:2586-2594`), desktop bỏ qua event `"history-rm"` từ CLI/MCP (`app/src/desktop.rs:975-990`), và lệch `DefaultBrowser` / nút Intercept giữa các cửa sổ (`app/src/tools.rs:243-247`, `app/src/desktop.rs:750-755`).
   - Kiến trúc vẫn **macOS-only**, **UDS-only** (chưa remote `--control-tcp`), chưa ẩn/sắp xếp tab, chưa tùy biến hotkeys, chưa có Environments (`{{env}}`), Hosted Wordlists, Plugin SDK, và In-App AI / MCP Approval Queue.

---

## 2. Ma trận đối chiếu chi tiết theo 16 phân hệ (Kage vs Burp vs Caido)

> Ký hiệu trạng thái Kage Desktop: `✅ Có` · `🟡 Một phần` · `❌ Thiếu (Backend có)` · `⛔ Thiếu (Cả UI & Backend)`

### 2.1. Nền tảng, Kiến trúc, Cửa sổ & Remote Mode

| Tính năng | Burp Suite Pro | Caido | Kage Desktop (Thực tế) | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Cross-platform (macOS / Linux / Windows) | ✅ Đủ 3 OS | ✅ Đủ 3 OS + Web | ⛔ Chỉ macOS | `app/src/main.rs:1-18`, dùng trực tiếp `nix` & Unix `DirBuilderExt` (`daemon.rs:15`, `project.rs:4`, `transfer.rs:7`) |
| Client-Server / Remote Headless Instance (VPS/Docker) | 🟡 Burp Enterprise / headless CLI | ✅ Native `caido-cli` + Desktop/Web remote | ❌ Thiếu ở App | `kaged --control-tcp` hỗ trợ gRPC-Web (`README.md:132`), nhưng `app/` chỉ nối UDS local (`connection.rs:114`, `live.rs:356`) |
| **Multi-window / Detach Tab thành cửa sổ riêng** | ✅ Detach mọi tool/tab | ✅ Nhiều cửa sổ/tab trình duyệt | ✅ **Đã hoàn thiện cơ bản (12/14 tool)** | `tool_window.rs:47-147`, `tools.rs:28-41`: tách được **12/14 tool** (gồm cả `Identity`; trừ `Dashboard` & `Target`). Đã gắn `KageShell` key context + chuyển tiếp 31 action (`actions.rs:99-120`), tự nạp `scope`/`jobs`/`prefs` và đồng bộ Proxy prefs (`desktop.rs:740-772`). Còn lỗi: `forward()` giật focus về cửa sổ chính khi bấm `⌘⌥I`/`⌘⇧B`, không đồng bộ nút Intercept bấm trong Proxy hay `DefaultBrowser` (`tools.rs:243-247`), và tab Repeater rời không lưu bền |
| Multi-instance mở song song nhiều project | ✅ | ✅ Multi-workspace/instance | ✅ Có | Session keyed `desktop:<pid>` (`daemon.rs:23-26`), mỗi instance quản lý PID lease riêng |
| Auto-reconnect & quản lý vòng đời daemon | — (monolith) | ✅ | ✅ Có | `connection.rs:137-162` backoff 1–15s, overlay `Daemon details` có Restart/Stop |

### 2.2. Launcher, Project & Workspace Management

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Temporary project vs Disk project | ✅ | ✅ | ✅ Có | 2-step wizard (`launcher.rs:9-22, 488-868`), tự dọn temp dir khi tắt/crash (`daemon.rs:185-205`) |
| Save / Promote Temporary project ra đĩa | ✅ Save copy of project | ✅ | ⛔ Thiếu | Temp project vẫn bị xóa thẳng khi đổi project/thoát (`desktop.rs:646-660, 795-810`) |
| Recent projects: tìm kiếm, xóa khỏi list, đổi tên, xóa project | ✅ | ✅ | 🟡 Cơ bản | List tối đa 20 project (`preferences.rs:206`), cột `Last Opened ⌄` không sort được (`launcher.rs:630`), không filter/remove/rename |
| Export / Backup project archive (`.kpack` / `.burp`) | ✅ Auto-backup + Save copy | ✅ Export/Import project | ❌ Chỉ Import lúc mở | `pack.import` ở Launcher Step 2 (`launcher.rs:747`, `live.rs:480`, lỗi picker đã sửa đúng luồng về `launcher.error`); **`pack.export` & `pack.show` vẫn chưa có UI** |
| Read-only Linked Projects (`@project` / `links.toml`) | — | — | ❌ Thiếu | Backend hỗ trợ (`README.md:132`), desktop app chưa có UI |
| Hiển thị tên Project & chuyển nhanh Project | ✅ Title bar | ✅ Sidebar switcher | ✅ Có | Title bar `"{project} — Kage Proxy v{ver}"` (`shell.rs:243-247`), Status bar có Project Switcher (`shell.rs:1244-1253`) |

### 2.3. Shell, Điều hướng, Command Palette, Global Search & Phím tắt

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Ẩn / Hiện / Kéo thả sắp xếp lại / Pin Top Tabs | ✅ Hide/Reorder/Pin tabs | ✅ Customizable sidebar | ⛔ Thiếu | `widgets::tabs_with_menu` (`widgets.rs:123-152`, `shell.rs:1562-1595`) là `h_flex` tĩnh theo `Tool::ALL` |
| **Command Palette (`⌘K`)** | ✅ (2025+) | ✅ Rich palette | ✅ Mạnh | `actions.rs:406-550`: **39–40 lệnh tĩnh** kèm shortcut badges + dynamic search Hosts (≤500), Issues (≤500), Jobs, Repeater tabs (cửa sổ chính) |
| **Global Search xuyên suốt mọi tool** | ✅ `Locator` (2026) + Project Search | ✅ `Search` (HTTPQL toàn bộ traffic) | ❌ **Vẫn thiếu** | Chưa có Global Search (`⌘⇧F`) dù daemon có `history.search` (`crates/kage-daemon/src/fns/history.rs:1221`) |
| **Keyboard Shortcuts & Tùy chỉnh Hotkeys** | ✅ Settings › Hotkeys | ✅ Settings › Shortcuts | 🟡 **Đã sửa `⌘1..9` + `⌘⌥I`, chưa tùy chỉnh** | `actions.rs:59-69, 239-255`: **`⌘1..9` đã khớp chính xác 9 tab đầu** (`Dashboard`..`Sequencer`) + thêm **`⌘⌥I` (`ToggleIntercept`)**; 5 tab cuối chưa có phím tắt và toàn bộ phím tắt vẫn hardcode |
| Event Log & All Issues Drawers | ✅ Dashboard / Popout | ✅ Logs / Findings | ✅ Có (2 lỗi cũ còn) | `shell.rs:539-1170`; Event Log vẫn thiếu Export/Context menu, vẫn lệch UTC ở bảng vs Local ở detail (`shell.rs:590` vs `:784`) và filter `e.kind` vẫn case-sensitive (`events.rs:102`) |
| Trạng thái Intercept ON/OFF & OAST trên Title bar / Status bar | ✅ Proxy tab đổi màu cam | ✅ Sidebar indicator | ✅ Có | Title bar pill `Intercept on · N held` (`shell.rs:469-493`); Status bar `Intercept: On/Off` (`:1254-1268`) & `OAST` badge (`:1269-1286`; lưu ý `oast_unseen` không nhận biết Collaborator đang mở ở cửa sổ rời, `desktop.rs:983-985`) |
| **Scope Pill tương tác nhanh trên Title bar** | — | ✅ Quick Scope Switcher | ✅ **Đã tương tác** | `shell.rs:495-519`: bấm vào `Scope: Enforced / View only` gọi `app.show_scope(w, cx)` mở ngay `Target › Scope` |

### 2.4. Universal HTTP Message Editor, Viewer & Inspector (`message.rs`, `inspector.rs`, `pretty.rs`, `find.rs`, `highlight.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Pretty-print đa định dạng** | ✅ JSON, XML, HTML, JS, CSS, GraphQL, Multipart | ✅ JSON, XML, HTML, GraphQL, JS | ✅ Khá đầy đủ | `pretty.rs:20-47` (`PRETTY_MAX = 2 MiB`): JSON, GraphQL-in-JSON (**đã giữ `extensions`**, `:104-108`), raw GraphQL, XML/HTML/SVG, JS (**đã xử lý regex literal**, `:387-422, 491-496`), CSS. Thiếu Multipart/Form/YAML/JWT; còn lỗi nhỏ ở JS minify có license header (`:427-430`) & `<script>` trong chuỗi (`:352-365`) |
| **Syntax Highlighting** | ✅ HTTP + nhiều ngôn ngữ body | ✅ CodeMirror / HTTP + body | 🟡 Khá tốt | `highlight.rs:211-212` đã sửa lỗi bật `\n` làm gãy highlight body HTTP. Vẫn cắt `syntect` tại 32 KiB / dòng > 2 KiB (`:35-38`), chạy sync trên UI thread, `%s` false positives (`:319`), GraphQL-in-JSON tô màu kiểu JSON, chưa có lexer GraphQL/Protobuf |
| **HTTP Inspector Side Panel** | ✅ Right-hand Inspector **sửa hai chiều** + JWT + H2 | ✅ Selection Decode/Encode + Inspector | 🟡 **Vẫn chỉ đọc (trừ Selection)** | `inspector.rs` (237 dòng, chưa đổi từ `e0f228d`) + `message.rs:1375-1550`: Selection auto-decode + 6 nút convert + `Apply decoded`; Attributes/Query/Body/Cookies/Headers chỉ đọc (click copy, chuỗi JSON còn dính dấu ngoặc kép `:69`, >1 MiB JSON rỗng âm thầm `:160-171`, thiếu JWT/XML/`Set-Cookie` breakdown) |
| **HTML Render / Browser Preview** | ✅ Render tab (embedded browser) | ✅ View in Browser / Preview | ⛔ **Vẫn thiếu** | Chỉ có `Pretty`, `Raw`, `Hex` (`message.rs:82-88`) |
| **Hex Editor** | ✅ Sửa byte trực tiếp | 🟡 Hex viewer | 🟡 Read-only Hex preview | `message.rs:645-655, 1564-1567` vẫn chỉ xem preview, không sửa byte trực tiếp, `HEX_MAX = 256 KiB` |
| **Toggle ký tự không in được (`\r\n`, `\t`, spaces)** | ✅ Nút `\n` trên toolbar | ✅ Whitespace toggle | ✅ **Cả Read-only & Editable HTTP** | Read-only dùng `visible_controls()` (`message.rs:242-257`); Editable Raw gắn `LineEnds` `InlayHintProvider` hiển thị `␍␊`/`␊` (`message.rs:261-289, 433-437`). Lỗi nhỏ: `LineEnds` vẫn gắn trên WS JSON trong Intercept (`:434-437`) |
| **Auto-update Content-Length toggle** | ✅ Bật/tắt tùy ý | ✅ Bật/tắt tùy ý | ✅ **Hoạt động thật ở Repeater & Intruder** | Toggle ở Repeater (`repeater.rs:695`) & Intruder (`intruder.rs:434`) + daemon `wire_raw` đã bảo toàn byte body (`crates/kage-daemon/src/fns/http.rs:674-739`). Chưa có toggle trên Intercept (`proxy.rs:796-800`), và `Copy as Raw HTTP` vẫn bỏ qua toggle (`httpx.rs:235-237`) |
| **In-editor Right-Click Context Menu** | ✅ Menu sâu + `Ctrl+U`/`Ctrl+B` | ✅ Right-click Convert/Replay/Automate/cURL | ✅ Đầy đủ hơn | `message.rs:1317-1365`: `Convert selection` **đã hoạt động trên cả read-only** (`:1318-1329`), Send to Repeater/Intruder/Decoder/Comparer, Copy as cURL/Python/Raw HTTP, Insert `{{oast}}`/`{{secret:}}`/`{{acct:}}`. Thiếu Send to Organizer/Sequencer/Authz/Scan/Scope |
| **Find & Replace** trong Editor + Regex | ✅ Search/Replace + highlight-all | ✅ CodeMirror Search & Replace | 🟡 **Đã off-thread + highlight-all (còn bug crash/regression!)** | `find.rs` (`⌘F`): regex chạy trên blocking pool, tô sáng tất cả match (`RangeDecoration`, `1/10000+`), đã sửa `Replace all` trên regex khớp rỗng (`:84-97`). **Còn 2 bug lớn:** `replace_one` có thể **panic** nếu text vừa co ngắn (`:362`), `watch_target` hủy chọn match tiếp theo sau khi bấm `Replace` (`:115-117, 375-376`), và literal search vẫn nhảy qua match #1 |
| **Notes & Custom Actions Rail** | ✅ Notes + Bambda Custom Actions | ✅ Notes + Convert Workflows | ⛔ Thiếu | Chưa có trên `MessageView` (Notes nằm ở thanh dưới bảng History & trong Organizer) |
| **Protobuf / gRPC / GraphQL structured viewer** | ✅ Extensions / GraphQL tab | ✅ Plugins / Pretty GraphQL | ✅ Khá tốt | `message.rs:714-748` đã sửa `grpc-web-text`, truyền `grpc-encoding`, và áp dụng `capped(VIEW_MAX)`. Chưa chọn `.proto` schema |
| **Xem body lớn > 256 KiB ("Load full" / Save to file)** | ✅ Hỗ trợ lớn + Save body | ✅ Streaming / Download | ✅ **Đã sửa bug khóa nút & tải trùng** | `Load full` tách riêng `loading_full` (`message.rs:214-215, 1655`), binary Hex không còn tải trùng 32 MiB (`:1236-1242`), `Save body…` stream không giới hạn (`shared.rs:168-220`) |

### 2.5. Proxy — Intercept (`app/src/proxy.rs`, `crates/kage-proxy/src/intercept.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Intercept On/Off + Forward / Drop / Forward+Response | ✅ | ✅ | ✅ Có | Split buttons `Forward ⌄` & `Drop ⌄` (`proxy.rs:1866-1929`), kèm phím tắt toàn cục **`⌘⌥I`** (`actions.rs:255`) |
| Multi-item Held Queue | 🟡 Queue tuần tự | ✅ Queue list | ✅ Có (9 cột, đã sửa sort Time) | `proxy.rs:63, 1456`; `Don't intercept this host` **đã cập nhật đủ cả custom `response_rules` & `ws_rules`** (`proxy.rs:1724-1742`) |
| Tách riêng rule Intercept Request / Response / WebSocket | ✅ 2 bảng rule độc lập | ✅ HTTPQL `req.*`/`resp.*` | ✅ Đã tách 3 phase | `Requests | Responses | WebSockets` (`proxy.rs:1951-2048`), nối `icpt.on` `response_rules`/`ws_rules` (còn thiếu matcher Status/Direction chuyên biệt ngoài Rhai) |
| Action Menu / Send to Tools khi đang giữ | ✅ `Action ⌄` + `⌘R`/`⌘I` | ✅ Send to Replay/Automate | ✅ Có (đúng phase) | `held_editor` **đã đồng bộ `Part` theo phase** (`proxy.rs:1492-1503`), không còn lộ `Send to Repeater`/`Copy cURL` trên Response/WS; còn thiếu Send to Organizer/Sequencer/Authz |
| **Auto-update Content-Length khi sửa body lúc Intercept** | ✅ Bật/tắt tùy ý | ✅ Bật/tắt tùy ý | 🟡 Chưa có toggle & engine vẫn ghi đè | `held_editor` chưa bật `set_length_toggle(true)` (`proxy.rs:796-800`); `intercept.rs:265-302` đã giữ header khi body không đổi, nhưng `kage-engine/src/forward/request.rs:182-203` & `response.rs:125-128` vẫn ghi đè CL trên wire |
| Pretty / Hex / Inspector / Find & WS Highlight lúc Intercept | ✅ | ✅ | ✅ Có (đã sửa WS Hex) | `message.rs:812-818` đã sửa lỗi bọc `\r\n\r\n` vào WS Hex preview (còn lỗi nhỏ `LineEnds` gắn `␍␊` trên WS khi bật `\n`) |
| Rhai filter dialog đa dòng & Open Built-in Browser | ✅ | ✅ | ✅ Có | `RhaiFilterEditor` modal (`proxy.rs:780-787, 2212`) + `Open browser` (`⌘⇧B`, `:2169`) |
| Comment & Highlight ngay khi đang Intercept | ✅ | 🟡 | ⛔ Thiếu | `HeldItem` chưa có trường comment/highlight |

### 2.6. Proxy — HTTP History & Filtering (`app/src/history/`, `live.rs`, `traffic.rs`, `transfer.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Bảng ảo hóa + Resize cột + Typed Sort** | ✅ | ✅ | ✅ **Đã sửa sort Time** | 12 cột (+`Col::Note`, `proxy.rs:72-84`), typed `Key::Int(row.t)` (`history/table.rs:89-92, 170-179`); đã đồng nhất `Params` & `params_only` qua `traffic::has_params` (`traffic.rs:259-264`) |
| Ẩn/hiện cột, kéo thả đổi thứ tự cột, lưu độ rộng cột | ✅ Đầy đủ + Bambda cols | ✅ Đầy đủ | ⛔ Thiếu | `col_movable(false)` (`history/table.rs:904`), độ rộng cố định |
| **Color Highlighting & Row Comments / Notes** | ✅ 9 màu + `Notes` inline | 🟡 Findings/plugins | ✅ **Đã có (lưu SQLite)** | 9 màu (`widgets.rs:32-60`) + inline Note strip + `Col::Note`, lưu bền qua `history.annotate` (`history/table.rs:469-513, 1302-1389, 1593-1611`). **Thiếu:** lọc theo Highlight/Note |
| **Multi-select & Bulk Actions** | ✅ Multi-select + `⌘A` | ✅ Multi-select + bulk | ✅ **Đã có (`⌘`/`Shift`-click)** | `history/table.rs:362-405, 454-583`: bulk Send to 7 tool (kể cả `Authz`), Highlight, Copy URLs, Add/Exclude Scope, Delete N hosts' history (`history.rm`). **Thiếu:** `⌘A` Select All, xóa từng exchange lẻ, bulk Export HAR |
| **Query Language & Full-text Header/Body Search** | ✅ Search box (headers/body) + Bambda | ✅ **HTTPQL** (`req.raw`/`resp.raw`) | 🟡 Nửa vời | Structured terms (`host:`, `method:`, `status:`, `ext:`, `mime:`, `tag:`, `path:`, `url:`, `len:`), nhưng **text tự do vẫn chỉ tìm `url` & `ct`** (`history/filter.rs:402`) và chưa có term `hl:`/`note:` |
| Saved Filter Presets | ✅ Bambda library | ✅ **Filter Presets** | ⛔ Thiếu | Chỉ lưu 1 `FilterSettings` toàn cục (`preferences.rs:197`) |
| **Context Menu giàu tính năng** | ✅ Đầy đủ | ✅ Đầy đủ | ✅ **Nâng lên 15+ mục** | `history/table.rs:454-591`: 7× `Send to ...` (+`Authz`), `Highlight ▸`, `Edit note`, `Copy URL(s)`, `Copy as cURL`, `Copy as Python`, `Add/Exclude host(s) to scope`, `Export host as HAR…` (đã sửa IPv6), `Delete host(s)' history…`, `Clear all history…`. Vẫn thiếu: `Remove from scope`, `Active Scan`, `View in Browser` |
| Protocol / TLS / IP / Edited / Rewrite Trace badges | ✅ `Edited`, `TLS`, `IP` | ✅ `TLS`, `Source`, `Metadata` | ❌ Thiếu | `Row` (`live.rs:98-116`) chưa có các cột này; `rewrite.trace` chưa nối |
| **Pagination & Hiệu năng history lớn** | ✅ Project DB | ✅ Server cursor paging | 🟡 **Đã Incremental Append (200k RAM)** | Paced `Load older` tới `CAP = 200.000`, **đã sửa O(N) recompute mỗi giây cho append** (`history/table.rs:792-826, 1189-1235`), sửa `load_older` double-recompute & `known` FIFO eviction (`live.rs:276-306`). Vẫn poll 1s (`exchanges: false`) và bỏ qua event `"history-rm"` từ CLI/MCP |
| Import / Export (HAR, OpenAPI, Swagger, Postman, GraphQL, WSDL) | ✅ Đầy đủ | ✅ HAR, CSV | ✅ **Đã có & sửa deadlock** | `transfer.rs` đã tách `choosing`/`task` sửa deadlock Cancel (`:130-132, 245-266`) và tách `har_import_task`/`har_export_task` (`desktop.rs:308-309`). `export.har` vẫn hardcode `scope: "all"`, `max: 100_000` |

### 2.7. Proxy — WebSockets History & WS Repeater (`websocket.rs`, `proxy.rs`, `ws_repeater.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Danh sách WebSocket connections + Messages table + Filters | ✅ | ✅ | ✅ **Đủ 4 filter + debounce + Truncated badge** | `ws_search` đã debounce 300ms (`proxy.rs:834-843`), đổi filter không còn nhảy về Handshake (`:2524`), đã sửa sort `Started`/`Time` (`:2505`, `websocket.rs:112`), thêm badge `Truncated` (`proxy.rs:2856-2900`) |
| Đóng kết nối WS đang sống (Close live socket) | ✅ | ✅ | 🟡 Chỉ trong WS Repeater | WS History vẫn chưa nối `ws.close`; WS Repeater đóng qua `ws.send type=close` (`ws_repeater.rs:71-79`) |
| **WS Repeater**: tạo mới từ `+`, sửa Upgrade URL/headers, Reconnect | ✅ Tạo mới, sửa handshake, Persistent Reconnect | ✅ WS Replay | 🟡 **Đã tạo được từ `+` & sửa URL/headers, chưa Reconnect bền** | Repeater `+` tạo được `WebSocket` tab trống (`repeater.rs:787-796`) với ô URL (`wss://`) & Handshake headers (`ws_repeater.rs:178-245`), đã sửa bug kẹt frame & polling recovery (`:313-328`). **Vẫn là 1-shot `http.ws` text-only**, không giữ kết nối mở, chưa kiểm tra RFC 6455 close code phía UI |
| WS Frame Types (Text, Binary, Ping, Pong, Close) | ✅ | ✅ | ✅ Đủ 5 loại (live socket) | `New connection` vẫn chỉ gửi được Text (`ws_repeater.rs:583-588`) |
| WS Binary Hex viewer / JSON Pretty-print / Inspector | ✅ | ✅ | ⛔ Thiếu | `ws_msg_view` & `ws_repeater` vẫn dùng `Editor` thường tô màu `"json"` cứng, không Hex/Pretty/Inspector/Context menu/Cancel |
| **Giới hạn tin nhắn WS & Socket cũ** | ✅ Không cắt cứng | ✅ Cursor paging | 🟡 **Đã thêm `"Load 1000 more"` (còn bug lọc)** | `proxy.rs:58-60, 2567-2571, 2827-2849`: gỡ trần cứng 5.000 bằng nút `"Load 1000 more"`, nhưng khi có filter thì `limit = room.min(200)` có thể rơi xuống `limit: 1` gây bão RPC (`:2586-2594`); danh sách socket vẫn phụ thuộc `Traffic.rows` (`s == 101`, `:2475-2484`) |

### 2.8. Proxy — Match & Replace, Tamper Hooks & Live Taps (`match_replace.rs`, `hooks.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Structured Match & Replace (Edit-in-place, Reorder, Literal/Regex, Header/Line/WS actions, Matchers) | ✅ Đầy đủ + preset | ✅ Groups + Scope + Workflows | ✅ Có (đã sửa bug xóa rule đang sửa) | `match_replace.rs:1060-1068` đã clear `editing`/`json` khi bấm `Remove`. Chưa có preset mẫu (UA/CORS/cache) |
| Dry-run Test & Rewrite Trace cho Match & Replace | ✅ Test regex | ✅ Test bench | ❌ Backend có, UI thiếu | `rewrite.test` & `rewrite.trace` vẫn chưa nối |
| Programmable Live Tamper Hooks (`hook.*` 5/5) & Live Taps (`tap.*` 3/3) | ✅ Bambda M&R + Passive BChecks | ✅ Workflows | ✅ Có (`Proxy › Hooks`) | `app/src/hooks.rs` không đổi từ `e0f228d`; thiếu Before/After Diff cho `hook.test`, bảng hit riêng cho Taps, và thư viện snippet |

### 2.9. Target — Site Map, Scope & Discover (`sitemap.rs`, `shell.rs:1304-1505`, `discover.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Site Map Tree + Contents + Issues | ✅ 3-pane + Issue dots | ✅ Sitemap tree + scope | 🟡 2-pane tối giản | Không đổi: `MapNode.n`/`m` vẫn chưa render (`sitemap.rs:46-47`), chưa thêm `Col::Note` ở bảng Site Map (`:28-38`) |
| Site Map Context Menu & Filter bar | ✅ Đầy đủ | ✅ Scope/Delete/Filter | ⛔ Không menu / chỉ `In-scope only` | `sitemap.rs:291-338` |
| Scope Editor & Live URL Tester | ✅ Basic + Advanced + Load/Save | ✅ Named Scope Presets | 🟡 Cơ bản | `shell.rs:1336-1505`; chưa nối `scope.check` & `scope.audit` |
| **Crawler & Content Discovery (`Discover`)** | ✅ Crawl + Content Discovery | 🟡 Plugins / Automate | 🟡 **Đã thêm chọn Persona** | `discover.rs:452-463, 521, 600` đã có dropdown Persona cho cả Crawl & Content discovery. Vẫn thiếu Pause/Cancel ngay trong `Discover`, built-in wordlists, recursive scan, status/size filters |
| Import API Spec (OpenAPI/Swagger/Postman/GraphQL/WSDL) | ✅ API Scanning | 🟡 Plugins | ✅ Có (`transfer.rs`) | Menu `File` & `⌘K` (chưa đặt nút nhanh trên tab `Target`) |

### 2.10. Repeater / Replay (`repeater.rs`, `api_client.rs`, `ws_repeater.rs`)

> **Đánh giá:** Bước nhảy lớn nhất trong đợt update `e0f228d..52010ad` (`+1.856` dòng ở `repeater.rs`), đưa Repeater từ bản sơ khai lên gần ngang Burp/Caido ở thao tác đơn tab.

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Multi-tab + Rename + Color tag + Duplicate + Reorder + Close per-tab** | ✅ Đủ + Drag reorder | ✅ Đủ + Drag reorder | ✅ **Đã có gần đủ** | `repeater.rs:963-1072, 1545-1571`: Rename inline, 9 màu + dot, Duplicate (chỉ HTTP), `Move left`/`Move right` (chưa kéo thả), Close per-tab |
| Tab Groups (Burp) / Collections (Caido) | ✅ Tab Groups | ✅ Replay Collections | ⛔ Thiếu | Chỉ danh sách phẳng + chấm màu |
| **Lưu bền vững (Persistence) các tab Repeater** | ✅ Project file | ✅ Project DB | ✅ **Đã lưu 4 loại tab (1 bug lúc quit)** | Lưu `<data>/_desktop/repeater.json` (`repeater.rs:50-51, 1095-1173`) cho HTTP, WS, gRPC, GraphQL; tự flush khi đổi project. **Lỗi:** `Desktop::shutdown` (`desktop.rs:628-667`) không gọi `flush()`, mất thay đổi trong cửa sổ debounce 1s cuối; cửa sổ rời không lưu bền |
| **History Dropdown (`< ⌄ | > ⌄`)** | ✅ Dropdown + branch | ✅ Replay History list | ✅ **Đã có dropdown** | `repeater.rs:1397-1413, 1726-1780`: liệt kê `#i status len ms time` + dấu tick (chưa bảo vệ nháp chưa lưu khi nhảy bước, và `go_to` có bug ghi đè `tab.source`) |
| **Protocol (`H1/H2/H3`), Browser Fingerprint, Persona, Hooks, Timeout, Update CL** | ✅ Đủ | ✅ Đủ | ✅ **Đã nối gần đủ `http.send`** | Thanh tùy chọn thứ 2 (`repeater.rs:1801-1856`): Protocol `Auto/1.1/2/3`, `Browser fingerprint`, `Persona`, `Timeout (s)` `1..=300`, `Hooks`, `Update Content-Length` (body-safe!). **Vẫn thiếu:** **Follow Redirects** (cả backend chưa có), chọn named fingerprint profile, và `Cancel` vẫn chưa abort server-side |
| **Inline Response Diff & Reflections Highlight** | ✅ Inline Diff + Reflections (2026.12) | 🟡 Diff plugins | 🟡 **Đã có Badge Diff + Reflections dropdown** | `repeater.rs:1369-1394, 1858-1911`: tự gọi `http.send` `diff` hiện `≈N% vs previous` + nút `Compare` (lưu ý: chỉ đẩy ngầm sang Comparer chứ không chuyển tab!), và **`Reflections (N)`** tìm giá trị query/form/JSON phản chiếu (≥3 ký tự) rồi gọi `find_text` (chưa quét cookie/header/XML/multipart; `find_text` chưa auto-scroll do lỗi literal FindBar) |
| Send Group (Sequence / Parallel / **Single-Packet Attack**) | ✅ Single-Packet Attack | 🟡 Plugins / Automate | ⛔ Thiếu | Chỉ gửi từng tab đơn |
| **gRPC & GraphQL Repeater tabs** | ✅ GraphQL + gRPC ext | 🟡 GraphQL + plugins | ✅ **Nâng cấp (`api_client.rs`)** | Đã sửa `GrpcClient::describe` `/` đầu (`:241-246`), chuyển `http3` vào `base_args` (`:181-188`), **thêm Persona vào GraphQL** (`:740-751`) và lưu bền form. Vẫn thiếu `graphql.recover`, `import: true`, `.pb` `descriptor_set`, `encoding`, schema browser, `⌘F`, Cancel, và highlight `.proto`/SDL |

### 2.11. Intruder / Automate (`app/src/intruder.rs`, `httpx.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| 4 Attack Types + Turbo Rhai + Update CL + **Persona** | ✅ (Turbo cần ext) | ✅ | ✅ **Đã thêm Persona** | `intruder.rs:1626-1637` chọn Persona cho cả Classic & Turbo Script |
| **Payload Positions `§` ergonomics (`offsets` + `Auto §`)** | ✅ Byte-offset, `§§` rỗng, `Auto §` JSON/XML/multipart | ✅ Byte-offset | ✅ **Đã nâng lên byte-offset + JSON `Auto §`** | `httpx.rs:58-151, 311-453` + `jobs.rs:1875-2004` (`MAX_OFFSETS = 1024`): hỗ trợ `§§` rỗng, chuỗi trùng lặp, và `Auto §` hiểu JSON strings/numbers! **Còn thiếu:** `Auto §` cho XML/multipart/non-Cookie headers, và lỗi crash nếu raw request có sẵn `%s` (`jobs.rs:1886-1896`) |
| **Payload Generators** | ✅ 18+ loại | ✅ Simple, File, Numbers, Null... | 🟡 **Vẫn chỉ 3 loại** | `Simple list`, `Numbers`, `Null payloads` (`intruder.rs:62`). Vẫn thiếu `file:`, `date:`, `chars:` |
| Payload Processing Rules & Encoding | ✅ Per-position + Decode + Regex Skip | ✅ Preprocessors per-payload | 🟡 8 rule dùng chung toàn attack | `intruder.rs:339-344, 637-640` |
| Resource Pool / Concurrency / Throttle / 429 Backoff | ✅ Tab `Resource pool` | ✅ Concurrency/Delay/Retries | ❌ Vẫn thiếu trong Intruder | `intruder.rs:643-652` chưa truyền pool/concurrency |
| **Grep - Match / Grep - Extract / Redirections** | ✅ Đầy đủ | ✅ Filter / Extract | ❌ **Vẫn thiếu ở UI** | Backend có `--extract`, UI chưa có tab Settings/Grep |
| **Results Workspace** (Filter, Baseline Diff, Context Menu, Export, Tab Rename/Close) | ✅ Đầy đủ | ✅ HTTPQL + Export + Replay | 🟡 Cơ bản | `intruder.rs:1663-1731`: vẫn cắt cứng 5.000 rows (`:822`), thiếu filter bar, context menu trên bảng kết quả, Baseline Diff, Export, và Rename/Close tab |

### 2.12. Dashboard, Active/Passive Scanner & Findings / Issue Triage (`dashboard.rs`, `shell.rs`)

> **Không có thay đổi tính năng từ `cd3b74d`:** Đây là **khoảng trống số 1** trên toàn bộ Kage Desktop.

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Dashboard Tasks + Live Audit + Live Capture | ✅ | 🟡 Findings + Workflows | ✅ Khung UI có sẵn | `dashboard.rs:399-416`; `Recent requests` 100 dòng vẫn tĩnh không click được (`:871-941`) |
| **Khởi chạy Active Vulnerability Scan từ UI** | ✅ `New scan` wizard | 🟡 Scanner plugin | ❌ **Hoàn toàn thiếu** | Backend đã có 48 active checks / 86 rules (`job.start kind=scan`, `scan.points`, `scan.probe`) |
| Bật/tắt & Cấu hình Live Tasks | ✅ | ✅ Toggle Passive Workflows | ⛔ Thiếu | 2 card Live không có nút Pause/Edit |
| **Issue Definitions / Rule Catalog** (86 rules + Alert Filters) | ✅ Target › Issue definitions | ✅ Workflow/Plugin rules | ❌ Backend có, UI thiếu | `scan.*` (0/8 RPC); Settings chỉ bắt gõ tay ID vào ô text (`kage_settings.rs:915-927`) |
| Audit Items table | ✅ Dashboard › Audit items | — | ⛔ Thiếu | Job detail chỉ hiện JSON thô (`dashboard.rs:943-974`) |
| **Issue / Finding Triage** (False Positive / Confirmed / Severity / Note / Manual Finding) | ✅ Đầy đủ | ✅ **Findings** | ❌ **Vẫn Read-only 100%** | `shell.rs:812-1170`; `issue.set` & `issue.add` vẫn chưa nối |
| **Export Vulnerability Report (SARIF / HTML / Markdown / JSON)** | ✅ HTML/XML Report Wizard | ✅ Export Findings | ❌ Backend có, UI thiếu | `issue.report` (`crates/kage-daemon/src/fns/report.rs:286`) chưa có nút Export |

### 2.13. Core Utilities: Decoder, Comparer, Sequencer, Collaborator, Logger, Organizer

| Tool | Burp Suite Pro | Caido | Kage Desktop | Khoảng trống cụ thể (`path:line`) |
|---|---|---|---|---|
| **Decoder / Convert** | Cascading + Smart Decode + Hex edit | **Convert Workflows** | 🟡 `decoder.rs`: Cascading + Smart Decode + Rhai | Vẫn chỉ lộ **25 / 105** ops (`decoder.rs:28-79`), thiếu `codec.unbake`, lưu workflow, sửa Hex, Copy/Send to Repeater; bulk Send to Decoder ghi đè giữ mỗi dòng cuối (`:201-211`) |
| **Comparer** | Side-by-side Words/Bytes + Sync Scroll + Diff nav | Diff via plugins | 🟡 `comparer.rs`: Words & Bytes inline | Không đổi: **chưa có Side-by-Side Sync Scroll**, Words diff không tô màu (`comparer.rs:279-285`), thiếu ignore whitespace/case/headers, `unit: "line"`, prev/next hunk |
| **Sequencer** | Entropy Chart + Char/Bit + FIPS 140-2 + Pause/Analyze + Export | — | 🟡 `sequencer.rs` (+**Persona**) | Đã thêm chọn Persona cho Live capture (`sequencer.rs:460-469`), nhưng vẫn **0 biểu đồ**, chỉ in 7 dòng summary (`:542-629`) và vứt bỏ toàn bộ dữ liệu `char_level`/`bit_level`/FIPS từ `seq.analyze`; thiếu `header`/`pointer`/history extraction, Pause/Analyze-now, Export |
| **Collaborator (OAST)** | Multi-tab, custom count, DNS/HTTP/SMTP detail tabs, auto-poll | QuickSSRF / OAST plugins | 🟡 `collaborator.rs` (+typed sort Time) | Đã sửa sort `Time` (`collaborator.rs:297`); vẫn 1 client/project, chưa nối `oast.ls`, label `"desktop"`, detail raw text, thiếu Clear/Export |
| **Logger** | All-origin + Capture Filter + View Filter + Bambda + Export | **Search** (HTTPQL) | 🟡 `logger.rs` (+`Col::Note` & History Triage) | Thừa hưởng Highlight/Note/Multi-select/Delete từ `HistoryPane`, nhưng ô search **vẫn bỏ qua `Tool`/`Origin`, `Tag` và cả `Note`** (`logger.rs:84-88`); thiếu `Audit log` (`audit.ls`), Capture Filter, nút Clear & Export bảng hiện tại |
| **Organizer** | Status + Notes + Edit req + Collections + Export | Replay Collections + Findings | ✅ `organizer.rs`: 7/7 RPC (+typed sort Time) | Đã sửa sort `Time` (`organizer.rs:307`); vẫn thiếu Tags/Color, search chỉ tìm tên collection (`:402-406`), không sửa req/resp, thiếu Export, Rename collection; bulk Send to Organizer có race `self.task` (`:382`) |

### 2.14. Identity, Sessions, Browser Profiles, Environments & Hosted Files

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Session Handling / Personas / Login Macros / Recorded Logins** | ✅ Session Handling + AI Recorded Logins | ✅ Auth plugins + Workflows | ✅ **Khép vòng lặp chéo 5 tool** | `identity/personas.rs` (6/6) + `identity/recorder.rs` (3/3, đã sửa tự nhận diện phiên ghi & đồng bộ bước cuối khi Stop) + **Persona dropdown trên Repeater HTTP/GraphQL, Intruder, Discover, Sequencer**. Thiếu: edit-in-place persona, `extract`/`set_header` khi `persona.login` (JWT/Bearer), vô hiệu hóa dropdown profile khi đang ghi (`recorder.rs:474-507`) |
| **Authorization Matrix (Autorize / IDOR testing)** | 🟡 Extension Autorize | 🟡 Plugin Autorize | ✅ **Batch matrix + Send to Authz** | `identity/authz.rs`: đã sửa auto-select job, tách `open_task`, nối **`Send to Authz`** từ History (`history/table.rs:454-466`). **Thiếu so với Autorize:** chưa có chế độ live passive auto-replay trên Proxy, thiếu Pause/Resume/Restart, thiếu cột URL/Method & lọc verdict, thiếu 1-click Diff, cắt cứng 5.000 dòng, detail vẫn hiện `Status: 0` khi lỗi (`authz.rs:662`) |
| **Vault / Test Accounts / Secrets / OTP / Passkeys** | ⛔ Không có | ⛔ Không có | 🟡 **Đã che input & sửa filter, còn thiếu Reveal & Passkeys** | `accounts.rs` (11/12) + `secrets.rs` (đã mask input + eye toggle, sửa debounce/guard filter, `"passkey"` đã refresh `accounts`). **Vẫn thiếu:** **Reveal secret** (`secret.get`/`vault.reveal`), `vault.seal`/`unseal`/`import`, `account.otp_set`, `otp.code`, và toàn bộ **9 RPC `passkey.*`**; bảng `Secrets` & `Vault audit` vẫn thiếu `.sort_key` thời gian (`secrets.rs:274-314`) |
| **Disposable Mail & 2Captcha Assist** | ⛔ | ⛔ | 🟡 **Mail đã sửa `unfence` & copy; Captcha 0/4** | `identity/mail.rs`: đã `live::unfence` (`:393`), thêm chuột phải `"Copy address"` (`:111-123`) & sort `Time` (`:322`); còn thiếu `mail.wait`, `all: true`, auto-poll, và spinner `Check mail` vẫn quay trên nút `New mailbox` (`:496-539`). `captcha.*` (4 RPC) vẫn 0% UI |
| **Browser Profiles (ShardX) nâng cao** | 🟡 Burp Browser | ⛔ | 🟡 `browser.rs` + `recorder.rs` (**10/20 RPC**) | **Đã sửa bug `browser.start` ép `"headed": true`** (`browser.rs:344-345`) và sort `Created` (`:284`). Vẫn thiếu **10/20 RPC**: `profile`, `cookies`, `set_cookies`, `storage`, `eval`, `shot`, `cdp`, `webauthn`, `engine_check`, `engine_install` |
| Environments (`{{env}}`) & Hosted Files / Wordlists | 🟡 Macro / Built-in lists | ✅ Native `Environments` & `Files` | 🟡 Chỉ có `{{acct:}}`/`{{secret:}}` | Chưa có biến môi trường nhẹ Dev/Staging/Prod hay quản lý Hosted Wordlists (DR-3) |

### 2.15. Extensibility, Automation, Workflows & AI Integration

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Plugin / Extension SDK & Marketplace | ✅ Montoya API + BApp Store | ✅ JS/WASM SDK + Plugin Store | ⛔ Thiếu | Chưa có cơ chế nạp UI plugin / extension store |
| Lightweight Scripting / Workflows | ✅ Bambdas + BChecks + Library | ✅ Workflows + Store | 🟡 `Proxy › Hooks` + Rhai rải rác | Đã có Tamper Hooks (5/5) & Live Taps (3/3), nhưng vẫn thiếu tab `Scripts` tập trung, **Rhai Exec REPL**, **Script Jobs (`job.start kind=script`)**, **Snippet Library**, và **Custom Scan Checks** |
| AI Assistant tích hợp trực tiếp trong UI | ✅ Burp AI | ✅ Shift AI (BYOK LLM) | 🟡 Mạnh ở MCP ngoài, 0% In-App UI | Chưa có Explainer/Rhai generator hay giao diện duyệt `kage mcp --approve` |

### 2.16. Settings, Networking, TLS/mTLS, CA & Appearance (`settings.rs`, `kage_settings.rs`, `theme.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Multi-Listener Manager (HTTP, SOCKS5/UDP, Reverse, QUIC/H3, DNS, WireGuard) | ✅ Nhiều listener | ✅ Multiple listeners | 🟡 Chỉ 1 ô `proxy.listen` | `kage_settings.rs:845`; cần restart `kaged` |
| CA Certificate Export & One-Click OS Keychain Trust | ✅ Export + Import | ✅ Download CA | ❌ Backend có CLI `kage ca`, UI thiếu | Không có nút Download CA / Install & Trust Keychain |
| Client Certificates (mTLS) & PKCS#11 | ✅ Add/Edit/Remove | ✅ Upstream TLS/Auth | ❌ **Vẫn Read-only** | `kage_settings.rs:205-207, 876-886` vẫn chỉ đọc |
| Upstream Routes, Pass-Through, Invisible Proxy, Extra CAs | ✅ Bảng có cấu trúc | ✅ Bảng có cấu trúc | 🟡 Gõ raw text (đã giữ edits khi đổi layer) | `kage_settings.rs:413-453` đã auto-save trước khi đổi `Global`/`Project` (còn edge case lỗi parse off-page âm thầm chặn đổi layer); chưa nối `net.*` (0/13) |
| Theme & Font / Density | ✅ Dark/Light + Font + Scale | ✅ Dark/Light + CSS | ✅ Rất tốt (3 lỗi nhỏ còn) | Font phải gõ tay (`desktop.rs:378`); `Typeset` px cứng không scale theo `ui_size` (`theme.rs:46-88`); chưa có "Follow System"; `Reset layout` đã sửa `close_drawer` (`settings.rs:305, 487`) nhưng `Layout & startup` vẫn trống startup settings |

---

## 3. Danh mục "Backend đã sẵn sàng nhưng UI chưa nối" (84 / 199 Daemon RPCs)

> Tổng cộng `crates/kage-daemon/src/fns/` đăng ký **199 RPC trên 40 namespace** (+2 RPC mới ở commit `7b923db`: `history.annotate` và `history.rm`). Hiện `app/src/` (production code trên `HEAD 52010ad`, loại trừ `#[cfg(test)]`, config key `net.invisible` tại `kage_settings.rs:860` và arg key `"diff"` tại `repeater.rs:224`) gọi **115 RPC (57,8%)**. Còn lại **84 RPC (42,2%)** chưa nối.

### 3.1. Bảng tổng quan độ phủ 40 Namespaces

| Mức độ | Số NS | Danh sách Namespaces (Wired / Total RPC) |
|---|---:|---|
| **FULLY WIRED (100%)** | **12** | `organizer` (7/7), `persona` (6/6), `hook` (5/5), `grpc` (4/4), `config` (3/3), `tap` (3/3), `export` (2/2), `http` (2/2), `import` (2/2), `intruder` (2/2), `compare` (1/1), `seq` (1/1) |
| **PARTIALLY WIRED** | **16** | `account` (11/12), `job` (8/9 — `job.start` dùng 4/6 kinds), `icpt` (8/10), `codec` (4/5), `ws` (4/5), `graphql` (3/4), `mail` (3/4), **`history` (8/11)** *(+`annotate`, `rm`)*, `rewrite` (4/6), `scope` (4/6), `oast` (2/3), `secret` (3/5), `browser` (10/20), `issue` (2/5), `vault` (2/6), `pack` (1/3) |
| **UNEXPOSED (chỉnh gián tiếp qua `config.set`)** | **4** | `net` (0/13), `scan` (0/8), `captcha` (0/4), `pool` (0/3) |
| **COMPLETELY UNEXPOSED (0%)** | **8** | `passkey` (0/9), `session` (0/4), `audit` (0/1), `authz` (0/1 — *UI dùng async `job.start kind=authz`*), `daemon` (0/1), `diff` (0/1 — *Repeater dùng tham số `diff` của `http.send`*), `otp` (0/1), `out` (0/1) |

### 3.2. Danh sách đầy đủ 84 RPC chưa nối phân theo nhóm ưu tiên ROI

1. **Active Scanner, Issue Triage & Reporting (`11 RPC` + `job.start kind=scan`) — ROI #1**:
   - `scan.rules`, `scan.enable`, `scan.disable`, `scan.points`, `scan.probe`, `scan.filter_ls`, `scan.filter_add`, `scan.filter_rm`, `issue.add`, `issue.set`, `issue.report` (SARIF/HTML/MD/JSON).
2. **Quick-Win Polish cho các tab hiện có (`15 RPC`)**:
   - `history.search` → Global Search (`⌘⇧F`) & tìm full-text headers/body; (`history.body`, `history.request` đọc từng phần nhẹ).
   - `diff` → Inline diff trực tiếp giữa 2 exchange bất kỳ trong Repeater/History/Authz.
   - `rewrite.test`, `rewrite.trace` → Dry-run test trong Match & Replace & Rewrite Trace pill trong History.
   - `scope.check`, `scope.audit` → Live URL tester & Scope Audit trong `Target › Scope`.
   - `graphql.recover` → Khôi phục schema GraphQL qua field suggestions khi introspection tắt.
   - `oast.ls` → Danh sách OAST probes trong Collaborator.
   - `ws.close` → Đóng kết nối WebSocket trực tiếp từ WS History.
   - `codec.unbake` → Đảo ngược recipe trong Decoder.
   - `pack.export`, `pack.show` → Export/Inspect `.kpack` từ menu `File`.
   - `icpt.show`, `icpt.sources` → Trạng thái & danh sách nguồn Intercept chuẩn xác.
3. **Hoàn thiện Identity, Vault, Passkeys, Mail & Captcha (`23 RPC`)**:
   - `passkey.*` (**9 RPC**: `new`, `ls`, `register`, `sign`, `set`, `export`, `import`, `forge`, `rm`).
   - `vault.seal`, `vault.unseal`, `vault.reveal`, `vault.import`, `secret.get`, `secret.forget_derived` (**6 RPC** — mở khóa reveal secret, seal/unseal và nhập FUJIN CSV).
   - `captcha.detect`, `captcha.solve`, `captcha.report`, `captcha.usage` (**4 RPC**).
   - `account.otp_set`, `otp.code`, `mail.wait`, `authz.matrix` (**4 RPC**).
4. **Networking, mTLS & Resource Pools (`16 RPC`)**:
   - `net.*` (**13 RPC**: `show`, `cert_add`, `cert_rm`, `ca_add`, `ca_rm`, `route_add`, `route_rm`, `pass_add`, `pass_rm`, `verify`, `invisible`, `local_open`, `local_close`).
   - `pool.ls`, `pool.set`, `pool.rm` (**3 RPC**) → chọn Resource Pool ngay trong Intruder & Scanner.
5. **Browser CDP Inspection (`10 RPC`)**:
   - `browser.profile`, `browser.cookies`, `browser.set_cookies`, `browser.storage`, `browser.eval`, `browser.shot`, `browser.cdp`, `browser.webauthn`, `browser.engine_check`, `browser.engine_install`.
6. **Scripting Jobs, Observability & Audit (`9 RPC` + `job.start kind=script`)**:
   - `audit.ls`, `session.ls`/`info`/`set`/`emit`, `daemon.status`, `out.read`, `job.wait` (+ `job.start kind=script`).

---

## 4. Đối chiếu tiến độ thực tế so với Spec nội bộ (`docs/design/00..09`)

| Tài liệu Spec | Khối lớn ĐÃ làm trong `app/src/` (`HEAD 52010ad`) | Khối lớn trong Spec VẪN CHƯA có (0% hoặc mới stub) |
|---|---|---|
| `01-shell-and-navigation.md` | Title bar (Project + Intercept pill + **Scope pill bấm được**), Top Tab Bar (14 tab, **`⌘1..9` chuẩn** + **`⌘⌥I`**), **Detachable Windows (12/14 tool có `KageShell` & forwarding)**, Status bar (Project/Intercept/OAST), Event Log & All Issues drawers, Command Palette động, Inspector rail (read-only) & Context Menu | Pin/hide/reorder tabs, **Editable Inspector / Notes / Custom Actions rail**, **Global Search (`⌘⇧F`)**, đồng bộ nút Intercept/DefaultBrowser giữa các cửa sổ |
| `02-dashboard-and-scanner.md` | Dashboard Tasks sidebar, Live Audit/Capture cards, Job Pause/Resume/Cancel/Restart, Read-only Issue Advisory | **New Scan & Crawl Wizard (`job.start kind=scan`)**, Live Task config modal, `Audit items` sub-tab, **Issue Triage (`issue.set`/`add`)**, **Report Export Wizard (`issue.report`)** |
| `03-target-sitemap-scope.md` | 2-pane Site Map, Scope include/exclude + `scope.enforce`, Target › Issues, `Import API Definition…` (`import.spec`), **Discover chọn Persona** | `Crawl paths view`, 3-pane Site Map + branch context menus, **86-rule Issue Definitions catalog (`scan.rules`)**, Alert Filters UI (`scan.filter_*`), Live `Scope Check` & `Scope Audit` |
| `04-proxy-and-traffic.md` | Per-phase Intercept (`Req`/`Resp`/`WS`, đúng `Part` & skip-host), **History Triage (9 màu Highlight, Notes, Multi-select, Bulk Scope/Delete/Authz, Incremental Append 200k)**, WS History (4 filter debounced + `Load 1000 more` + `Truncated`), Structured Match & Replace, HAR Import/Export, Proxy › Hooks | Rewrite Trace pill (`rewrite.trace`), Match & Replace dry-run (`rewrite.test`), Proxy Settings sub-tab (multi-listeners/QUIC/DNS/mTLS/CA trust), lọc History theo Highlight/Note, `⌘A` & xóa từng exchange lẻ |
| `05-intruder.md` | Classic 4 attacks + Turbo Rhai + **Byte-offset `§§` positions (`offsets`)** + **JSON `Auto §`** + **Persona** + `Update Content-Length` | Generators (`file:`, `date:`, `chars:`), **Resource Pool (`pool.*`)**, **Grep-Match & Grep-Extract**, Baseline Diff, Result filter & table context menu, XML/multipart `Auto §` |
| `06-repeater-and-inspector.md` | HTTP, **Blank WS tab (URL/headers)**, gRPC & **GraphQL (+Persona)**, **Saved tabs (`repeater.json`)**, Rename/Color/Duplicate/Reorder, **History dropdown**, **Send options (`H1/H2/H3`/Fingerprint/Persona/Hooks/Timeout/Update CL body-safe)**, **Diff badge & Reflections**, Inspector (read-only), Find & Replace off-thread | **Tab Groups/Collections**, Drag-reorder, `Send Group` (sequence/single-packet), **Follow Redirects**, Persistent WS Reconnect, Inline Diff view, **Editable Inspector / Notes / Custom Actions**, Server-side Cancel |
| `07-core-utilities.md` | Collaborator, Sequencer (+**Persona**), Decoder + Smart Decode + Rhai, Comparer cơ bản, Logger (+History Triage) | **Sequencer Entropy & FIPS Charts**, Decoder `Unbake` & full 105 ops, **Side-by-Side synchronized Diff**, Logger `Audit log` (`audit.ls`) & tìm theo Tool/Tag/Note |
| `08-kage-power-tabs.md` | `Browser` (+sửa headless), `Identity` (6 sub-tab + **Send to Authz** + mask/unfence/adopt), `Proxy › Hooks`, `gRPC`/`GraphQL` trong Repeater | **`Scripts` top-level tab** (`Rhai Exec REPL`, `Script Jobs`, `Snippet Library`, `Custom Scan Checks`), `graphql.recover` + schema browser, **Passkeys (`passkey.*`)**, **Vault Seal/Unseal/Reveal**, Browser CDP/Cookies/WebAuthn/Shot, `Captcha` UI |
| `09-settings-modals-shortcuts.md` | 9 trang Settings (`Global`/`Project` có auto-save khi đổi layer + Appearance/Theme), Detachable windows, Command Palette, `⌘1..9` + `⌘⌥I` | Multi-listeners/QUIC/DNS/WireGuard/mTLS/PKCS#11 UI (`net.*`), CA Keychain Trust UI, **MCP/Agent Approval Queue**, **Custom Hotkeys**, **`.kpack` Export (`pack.export`)** & Linked Projects |

---

## 5. Danh sách lỗi cụ thể, giới hạn cứng & điểm nghẽn UX (Đã kiểm chứng trên `HEAD 52010ad`)

### 5.1. Bảng tổng kết lỗi từ đợt audit `e0f228d` đã ĐƯỢC SỬA trong 14 commit vừa qua
- ✅ **`transfer.rs` deadlock Cancel `Import API definition`** & tách task `import_har`/`export_har` (`transfer.rs:130-132, 180, 245-266, 346`).
- ✅ **`http.send` đổi `\n`→`\r\n` trong body** (`crates/kage-daemon/src/fns/http.rs:674-739` — chỉ chuẩn hóa head, giữ nguyên body).
- ✅ **`ToolWindow` mất `KageShell`/shortcuts/scope/jobs & `Tool::Identity` detachable** (`tool_window.rs:47-52, 109-147`, `tools.rs:28-41`).
- ✅ **`MessageView` & `Pretty` & `FindBar`:** `Load full` bị khóa sau Save/Copy (`message.rs:214-215, 1655`), double-fetch 32 MiB binary Hex (`:1236-1242`), `grpc-web-text`/`grpc-encoding`/`VIEW_MAX` (`:714-748`), `\n` làm gãy highlight body (`highlight.rs:211-212`), `Convert selection` trên read-only (`message.rs:1318-1329`), GraphQL `extensions` (`pretty.rs:104-108`), JS regex literals (`:387-422`), `FindBar` off-thread regex + highlight-all + `1/10000+` + `Replace all` trên khớp rỗng (`find.rs:75-97, 235-315`).
- ✅ **Intercept, WS History, Match & Replace, History:** `held_editor` `Part` theo phase (`proxy.rs:1492-1503`), WS Hex `\r\n\r\n` (`message.rs:812-818`), `Don't intercept this host` per-phase (`proxy.rs:1724-1742`), `ws_search` debounce 300ms & pane snap (`proxy.rs:834-843, 2524`), WS `"Load 1000 more"` & `Truncated` badge (`:2827-2900`), Match & Replace `Remove` while editing (`match_replace.rs:1060-1068`), IPv6 Export HAR (`traffic.rs:245-256`, `transfer.rs:341`), `Col::Time` typed sort & 7 bảng `Grid`, `Params` vs `params_only`, incremental append & `load_older` double-recompute & `known` FIFO eviction.
- ✅ **Repeater, WS Repeater, API Client, Intruder:** `GrpcClient::describe` `/` đầu & `http3` (`api_client.rs:181-188, 241-246`), WS Repeater stuck frame & polling recovery (`ws_repeater.rs:313-328`), Intruder `§§` rỗng & chuỗi trùng qua `offsets` (`httpx.rs:58-151`, `jobs.rs:1875-2004`).
- ✅ **Identity, Browser, Shell, Settings:** `mail.rs` `unfence` & chuột phải copy address (`:111-123, 393`), `recorder.rs` nhận diện phiên đang ghi & sync bước cuối (`:197-224, 386-390`), `accounts.rs`/`secrets.rs` mask input + `secrets.rs` filter debounce/guard + `"passkey"` refresh `accounts`, `authz.rs` auto-select & `open_task`, `browser.start` tôn trọng headless (`browser.rs:344-345`), `⌘1..9` khớp tab (`actions.rs:59-69`), `scope_pill` `.on_click` (`shell.rs:518`), `.kpack` error routing (`launcher.rs:123-125`), `Reset layout` `close_drawer` (`settings.rs:305, 487`), và `kage_settings.rs` auto-save khi đổi layer (`:413-453`).

### 5.2. Bug NGHIÊM TRỌNG / HỒI QUY MỚI phát hiện trong 14 commit (`e0f228d..52010ad`)

1. **[CRITICAL — PANIC/CRASH] `FindBar::replace_one` có thể crash app khi text vừa co ngắn (`app/src/find.rs:111-118, 353-367`)**: `watch_target` debounce 150ms mà **không xóa `bar.matches`/`bar.current`**. Nếu người dùng xóa/cắt bớt text khiến `text.len() + 1 < range.start` rồi bấm `Replace` trong 150ms (hoặc lúc regex scan đang chạy), `re.captures_at(&text, range.start)` (`find.rs:362`) chạm `assert!` trong `regex-automata` và **panic toàn bộ ứng dụng**.
2. **[HIGH — REGRESSION] `watch_target` phá hỏng tính năng nhảy match kế tiếp của `FindBar::replace_one` (`app/src/find.rs:115-117, 370-376, 393-396`)**: `e.replace(...)` xếp `InputEvent::Change` vào `pending_effects` của GPUI. Ngay khi `replace_one` đặt `self.reveal = true; self.search(...)` xong và trả về, GPUI xả `pending_effects` gọi `watch_target`, **hủy luôn `bar.search = None`, xóa `bar.reveal = false`** và đẩy lùi highlight 150ms — match tiếp theo không bao giờ được bôi đen. Thêm nữa, gõ vào ô regex không có debounce (`find.rs:135, 252-261`), thả `Task` cũ không hủy `spawn_blocking` nên gõ 10 ký tự trên body 32 MiB tạo 10 bản sao 32 MiB chạy song song.
3. **[HIGH] Sai `Content-Length` khi Repeater gửi đồng thời `Browser fingerprint` + vault placeholders (`app/src/repeater.rs:216-219` + `crates/kage-daemon/src/fns/http.rs:232-234, 538, 700`)**: Khi có `"from": source` + `"raw"`, `build_draft` mở rộng `{{secret:}}`/`{{acct:}}` trước (`mine(r)` tại `http.rs:233`), làm `written` truyền vào `wire_raw` đã mang độ dài mới → `body.len() == before` (`http.rs:700`) khiến `with_length()` không chạy, gửi đi `Content-Length` cũ bị cụt/treo.
4. **[HIGH] `Repeater::go_to` ghi đè `tab.source`, làm hỏng hoặc bật sai `Browser fingerprint` (`app/src/repeater.rs:921, 1329`)**: `load_request` luôn ghi đè `tab.source.clone_from(&id)`. Nhảy lịch sử `<`/`>` thay ID gốc của browser bằng ID gửi Repeater (không có `fp_id`) → tab gốc từ browser bị lỗi `FingerprintUnavailable`, còn tab HTTP trống lại bị bật nhầm checkbox `Browser fingerprint`.
5. **[HIGH] Mất dữ liệu Repeater khi thoát app trong 1 giây cuối (`app/src/desktop.rs:628-667`, `app/src/repeater.rs:1098, 1158-1173`)**: `Desktop::shutdown()` không gọi `RepeaterView::flush(cx)` (chỉ đổi project mới flush); ngoài ra bật/tắt `Update Content-Length` (`message.rs:1614-1620`) và đổi tab đang mở không gọi `changed()` nên không được lưu vào `repeater.json`.
6. **[HIGH] Intruder `offsets` vẫn lỗi nếu raw request chứa sẵn `%s` (`crates/kage-daemon/src/fns/jobs.rs:1886-1896`)**: `Positions::template()` thay các vùng `offsets` bằng `%s` rồi chuyển cho `kage_intruder::template::expand`, nên bất kỳ chuỗi `%s` bình thường nào trong request đều gây lệch số lượng marker.
7. **[HIGH] Lọc WS History có thể rơi vào bão RPC `limit: 1` (`app/src/proxy.rs:2586-2594` + `crates/kage-daemon/src/fns/ws.rs:191-264`)**: `load_messages` đặt `limit = room.min(200)` trong khi `ws.messages` dùng `limit` để giới hạn **số dòng DB thô quét** chứ không phải số dòng khớp filter → khi `room` gần 0 (ví dụ `1`), UI bắn hàng nghìn RPC `limit: 1` nối tiếp nhau.
8. **[HIGH] Desktop bỏ qua event `"history-rm"` từ daemon (`crates/kage-daemon/src/fns/history.rs:896-901`, `app/src/desktop.rs:975-990`)**: Xóa history qua CLI/MCP để lại dòng ma trong `Traffic.rows` cho tới khi reconnect; `history.annotate` cũng không phát event nên annotation từ CLI/agent không đồng bộ vào app.
9. **[HIGH] Lệch trạng thái giữa cửa sổ chính và cửa sổ tách rời (`app/src/tools.rs:243-247`, `app/src/desktop.rs:750-755`, `app/src/tool_window.rs:30-39`)**:
   - `ToolEntity::default_browser` chỉ cập nhật `Self::Proxy`, bỏ qua `Self::Browser` → đổi trình duyệt mặc định ở cửa sổ `Browser` rời làm `⌘⇧B` vẫn mở profile cũ!
   - Bấm nút Intercept ngay trong 1 cửa sổ `Proxy` không đồng bộ `intercept_on` sang cửa sổ `Proxy` còn lại.
   - `ToolWindow::forward` luôn giật focus về cửa sổ chính khi bấm `⌘⌥I`/`⌘⇧B`/`RefreshLive`; `Desktop::reset` ("Reset preferences", `settings.rs:299-309`) không đẩy lại `intercept`/`history_filter`/`default_browser` ra các view đang mở.
10. **[MEDIUM] Các lỗi logic khác ở Repeater, WS, History, Intercept, MessageView & Settings**:
    - **Repeater `Hooks`:** âm thầm bỏ header trùng tên, xóa header `Host` (hỏng test virtual host) và bỏ qua lựa chọn `Protocol` (`repeater.rs:182-215`); nút `Compare` không chuyển sang tab Comparer dù tooltip nói mở (`repeater.rs:1392-1393`, `desktop.rs:779-789`); `Cancel` không `.abort()` Tokio task (`repeater.rs:1270-1276`, `shared.rs:162-170`); `Move to new window` làm mất persistence (HTTP) & mất headers/name/color (WS).
    - **WS Repeater:** không xử lý khi server từ chối upgrade (HTTP 401/403/404 trả `id: ""` → gọi `ws.messages("")` báo lỗi khó hiểu, `ws_repeater.rs:610-626`); lỗi race `poll_failed` xóa thông báo lỗi send (`:321-336`).
    - **History:** Bulk `Send to Organizer` & `Send to Decoder` đè chung `self.task` làm rớt item (`organizer.rs:382`, `decoder.rs:201-211`); xóa/sửa note ở 1 `HistoryPane` để lại viewer/ô note cũ ở các pane khác (`history/table.rs:1249-1251, 1479-1486`).
    - **Intercept `Content-Encoding`:** chỉ sửa header vẫn gửi `"body"` decoded làm `restore_encoding` bị bỏ qua nhưng `b == r.body` lại giữ nguyên `ETag`/`Content-Md5`/`Digest` cũ (`crates/kage-proxy/src/intercept.rs:265-275, 874`, `proxy.rs:452`).
    - **MessageView & Find:** `LineEnds` (`2e9fd6c`) gắn nhầm `␍␊` lên frame WS JSON ở Intercept (`message.rs:434-437`); `find_text` (Repeater Reflections) & literal FindBar không scroll tới match #1 và bấm Enter nhảy sang match #2 (`find.rs:201-207, 241-242`); `forget_selection()` không hủy `selection_debounce` (`message.rs:610-614`); `Load full` biến mất khi body ≤256 KiB nhưng Pretty/Protobuf phình >256 KiB (`message.rs:1574-1575`).
    - **`kage_settings.rs`:** lỗi parse ở ô list của trang khác làm nút đổi `Global`/`Project` im lặng đứng hình, và lỗi validate từ daemon ghi đè mất nội dung người dùng vừa gõ (`kage_settings.rs:432-452, 503-506`).

### 5.3. Bug & điểm nghẽn cũ TỪ CÁC ĐỢT TRƯỚC VẪN CHƯA SỬA

1. **3 bảng `Grid` vẫn bị bỏ sót typed sort thời gian**: `WS Repeater` `Time` (`app/src/ws_repeater.rs:212, 441-453`), `Identity › Secrets` `Updated` (`app/src/identity/secrets.rs:114, 274-283`) và `Vault audit` `Time` (`secrets.rs:121, 304-314`).
2. **5 lỗi cũ trong `app/src/httpx.rs`**: `target_url` nối thiếu `/` trên target tương đối (`:295-302`), `split()` hỏng trên mixed line endings `\r\n\n`/`\n\r\n` (`:16-27`), `Snippet::Raw` bỏ qua `update_length` (`:234-237`), `Snippet::Python` ghi đè header trùng & lỗi `UnicodeEncodeError` với body non-Latin1 (`:262-279`), `Snippet::Curl` xuất `-H 'Name: '` thay vì `-H 'Name;'` (`:251-253`).
3. **Shell, Event Log, Settings, Dashboard, Theme, Logger**:
   - Event Log vẫn lệch giờ UTC ở bảng vs Local ở detail (`app/src/shell.rs:590` vs `:784`) và filter `e.kind` vẫn case-sensitive (`app/src/events.rs:102`).
   - `Typeset` constants vẫn dùng px cố định không scale theo `ui_size` (`app/src/theme.rs:46-88`).
   - `Dashboard › Live capture › Recent requests` vẫn là 100 dòng tĩnh không click được (`app/src/dashboard.rs:871-941`).
   - `Logger` search vẫn bỏ qua `Tool`/`Origin`, `Tag` và cả `Note` (`app/src/logger.rs:84-88`).
   - `Layout & startup` vẫn không có cài đặt startup nào (`app/src/settings.rs:475-495`); `oast_unseen` bỏ qua Collaborator ở cửa sổ rời (`desktop.rs:983-985`).
4. **Identity, WS Repeater, MessageView & API Client nhỏ còn sót**:
   - `identity/recorder.rs:474-507` vẫn để mở dropdown profile/account & URL khi đang ghi; `identity/mail.rs:496-539` dùng chung `action_task` làm quay spinner nhầm nút; `identity/authz.rs:662` vẫn hiện `Status: 0` trên dòng lỗi.
   - `ws_repeater.rs:160, 284, 480` vẫn trùng slot `self.load` và cắt cứng `limit: 200` ở `load_replay` (`:647`).
   - `message.rs:355-359` vẫn báo sai tổng byte khi Pretty-print body bị cắt ở 1 MiB; `api_client.rs:673` in raw JSON quotes (`"Introspection: \"post-json\""`); `pretty.rs:427-430, 352-365` còn lỗi JS minify sau license comment & `</script>` trong chuỗi.

---

## 6. Lộ trình đề xuất ưu tiên (Prioritized Roadmap — Cập nhật sau `52010ad`)

### P0 — Vá cụm bug hồi quy Crash/High & đánh bóng dứt điểm Daily-Driver (3–5 ngày)
> Mục tiêu: Đưa toàn bộ đợt nâng cấp Repeater + History + MessageView + Multi-window lên mức ổn định tuyệt đối trước khi mở tính năng lớn mới.

1. **Vá ngay các bug Crash & Data-integrity (Mục 5.2 #1–#8):**
   - `find.rs`: xóa `matches`/`current` ngay khi text đổi (hoặc kiểm tra `range.start <= text.len()`) để chặn panic `captures_at`; bỏ `watch_target` hủy `replace_one`'s search; thêm debounce cho gõ regex; sửa literal `FindBar` tự scroll tới match #1 (khắc phục luôn Repeater Reflections).
   - `crates/kage-daemon/src/fns/http.rs:233, 700`: giữ `before` trước `mine(r)` để `with_length()` tính lại đúng `Content-Length` khi dùng đồng thời `Browser fingerprint` + vault placeholders.
   - `repeater.rs` & `desktop.rs`: không ghi đè `tab.source` trong `go_to()`; gọi `RepeaterView::flush(cx)` trong `Desktop::shutdown()`; gọi `changed()` khi toggle `Update Content-Length`/đổi tab; gọi `.abort()` thật cho Cancel; sửa `Compare` tự chuyển sang Comparer & nạp cặp diff.
   - `crates/kage-daemon/src/fns/jobs.rs:1886-1896`: thoát/tránh va chạm literal `%s` trong chế độ `offsets`.
   - `proxy.rs:2586-2594`: tách `limit` quét DB khỏi `room` để hết bão RPC `limit: 1` khi lọc WS; xử lý event `"history-rm"` trên desktop để xóa ngay dòng ma khỏi `Traffic`.
   - `tools.rs` & `desktop.rs`: đồng bộ `DefaultBrowser` sang `Self::Browser`, đồng bộ `intercept_on` giữa các cửa sổ `Proxy`, đồng bộ `Desktop::reset` ra live views, sửa `ToolWindow::forward` không giật focus với action nền.
2. **Dọn nốt lỗi vặt tồn đọng (Mục 5.3):**
   - Thêm `.sort_key` cho 3 bảng `Grid` còn thiếu (`ws_repeater`, `secrets`, `vault audit`), sửa 5 lỗi `httpx.rs` (`split`, `target_url`, `Snippet`), sửa `LineEnds` không chạy trên WS, sửa Event Log UTC/Local & `e.kind`, sửa `Logger` tìm được `Tool`/`Tag`/`Note`, sửa `Typeset` scale theo `ui_size`, sửa bulk Send to Organizer/Decoder, và sửa `recorder.rs` khóa form khi đang ghi.

### P1 — Mở khóa cụm Backend giá trị cao nhất còn lại (2–4 tuần)
> Mục tiêu: Đưa độ phủ RPC từ **57,8% lên >85%**, xóa bỏ khoảng cách lớn nhất so với Burp Suite Pro & Caido.

1. **Active Scanner, Issue Triage & Reporting (`11 RPC` + `job.start kind=scan`) — Ưu tiên #1**:
   - Wizard `New Scan` trên Dashboard + nút Scan ngay từ Site Map & HTTP History.
   - Tab `Target › Issue definitions` (nối `scan.rules`, `scan.enable`/`disable`, `scan.filter_*`).
   - **Triage Issue** (`issue.set`: state/False Positive/severity/note), tạo Manual Issue (`issue.add`), và **Export Report** (`issue.report`: SARIF/HTML/MD/JSON).
2. **Global Search (`⌘⇧F` — kiểu Caido `Search` / Burp `Locator`)**:
   - Nối `history.search` + tìm full-text xuyên suốt History (headers & body), Logger, Organizer, Issues, Notes.
3. **Nâng cấp Sequencer, Comparer & Intruder**:
   - **Sequencer**: vẽ **Entropy & FIPS 140-2 Charts** (dùng dữ liệu `seq.analyze` sẵn có), mở `header`/`pointer`/history extraction, Pause/Analyze mid-capture, Export.
   - **Comparer**: đổi sang **Side-by-Side Diff đồng bộ cuộn**, tô màu diff trong Words mode, thêm `line` mode & ignore whitespace.
   - **Intruder**: nối **Resource Pool (`pool.*`)**, thêm generators `file:`/`date:`/`chars:`, **Grep-Match & Grep-Extract**, mở rộng `Auto §` sang XML/multipart, thêm filter/context menu/Baseline Diff/Export cho Results và Rename/Close tab.
4. **Hoàn thiện Identity, Vault, Passkeys & Captcha (`23 RPC`)**:
   - `Secrets`: nút audited **Reveal/Copy secret** (`secret.get`/`vault.reveal`), **Seal/Unseal Vault** (`vault.seal`/`unseal`), **FUJIN CSV Import** (`vault.import`).
   - `Passkeys` sub-tab (`passkey.*` 9/9 RPC), `account.otp_set`, `otp.code`, `mail.wait`, `Captcha` panel (`captcha.*` 4/4 RPC), và chế độ **Live Passive Auto-Replay** (kiểu Autorize) + Pause/Resume + Diff cho `Authz`.
5. **Quick-Win RPC Polish**:
   - `rewrite.test` & `rewrite.trace`, `scope.check` & `scope.audit`, `graphql.recover` + schema tree, `oast.ls`, `ws.close` trong WS History, `codec.unbake` + mở rộng đủ 105 ops trong Decoder, `pack.export`/`show`, `audit.ls` trong Logger.

### P2 — Ergonomics & Scale ngang Burp Pro & Caido (1–2 tháng)
> Mục tiêu: Đạt chuẩn công cụ chuyên nghiệp cho pentest quy mô lớn & tùy biến sâu.

1. **Bidirectional Editable Inspector + HTML Render Preview + Hex Editor**:
   - Sửa trực tiếp Headers/Query/Body Params/Cookies/JWT trong Inspector rail (tự serialize lại request), thêm tab **Render** (HTML preview) và Hex editor sửa byte trực tiếp trong `MessageView`.
2. **HTTPQL-style Full-Text Query Bar, Lọc Highlight/Note & Saved Filter Presets**:
   - Mở rộng query bar tìm `req.headers`, `req.body`, `resp.headers`, `resp.body`, `hl:`, `note:`, `origin:`, `tls:`, `protocol:` kèm autocomplete, **Saved Filter Presets**, `⌘A` Select All, xóa từng exchange lẻ, và `Remove from scope`.
3. **True Streaming Push cho Traffic & WebSocket lớn**:
   - Bật streaming push từ `kaged` thay vì poll 1s (`exchanges: false`), tách danh sách WS live socket khỏi `Traffic.rows`, và thêm nút chuyển `Intercept` hỗ trợ custom `Content-Length` xuống tận wire (khi bật chế độ raw smuggling).
4. **Top-level `Scripts` Workbench (vượt Burp Bambdas & Caido Workflows)**:
   - Gom `Tamper Hooks` + `Live Taps` + bổ sung **Rhai Exec REPL** (`kage exec` + `kage ref`), **Script Jobs** (`job.start kind=script`), **Snippet Library**, và **Custom Scan Checks**.
5. **Repeater Tab Groups / Collections + Single-Packet Attack + Follow Redirects + Persistent WS Reconnect**:
   - Nhóm tab theo thư mục/màu, kéo thả sắp xếp tab, `Send Group` (sequence, parallel, HTTP/2–3 single-packet race condition), tùy chọn Follow Redirects, và kết nối WS Repeater bền (Connect/Disconnect/Reconnect).
6. **Environments (`{{env}}`) & Hosted Wordlists**:
   - Biến môi trường nhẹ Dev/Staging/Prod + trình quản lý Wordlists nằm trong ranh giới confinement (DR-3).
7. **Networking, CA Trust, Browser CDP & 3-Pane Site Map**:
   - Multi-Listeners UI (HTTP, SOCKS5/UDP, Reverse, QUIC/H3, DNS), **One-click CA Keychain Trust/Export**, CRUD mTLS/PKCS#11 (`net.*` 13 RPC), **Browser CDP Inspector** (`browser.*` 10 RPC còn lại: Cookies, Storage, JS Eval, Screenshot, WebAuthn, Engine installer), và **3-Pane Site Map** có branch context menu & issue badges.

### P3 — Hệ sinh thái, Đa nền tảng & AI (Dài hạn)
> Mục tiêu: Cạnh tranh trực diện với Caido Remote/Plugins/Shift AI và Burp Enterprise/BApp/Burp AI.

1. **Remote Daemon Connection**: Kết nối `kage-desktop` tới `kaged` từ xa qua gRPC-Web/TCP/TLS hoặc SSH tunnel (tận dụng `--control-tcp` sẵn có).
2. **Cross-platform Linux & Windows**: Gỡ ràng buộc `#[cfg(target_os = "macos")]` và các API Unix-only.
3. **Tab Customization & Custom Hotkeys**: Ẩn/hiện/kéo thả/pin tab và trình cấu hình phím tắt tùy biến.
4. **In-App AI Copilot & MCP Agent Approval UI**: `Explain selection`, `Generate Rhai Filter / Hook / Payload`, `Edit Request with AI` trong Repeater, và giao diện duyệt yêu cầu từ coding agent (`kage mcp --approve`).
5. **Plugin / Extension SDK & Community Hub**: Đóng gói và chia sẻ Rhai recipes, Tamper hooks, Custom scan checks và Custom Actions.
