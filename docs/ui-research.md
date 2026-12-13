# Kage Desktop UI & CLI Contract Research & Gap Audit (vs. Burp Suite Pro & Caido)

> **Phạm vi audit (Re-audit lần 4):** Toàn bộ source code `kage-desktop` (`app/src/`, **57 file committed, 43.864 LOC**) và **CLI / MCP contract** (`crates/kage/src/`, **18 file, 6.054 LOC**) trên `HEAD 9847bf9` (working tree sạch), đối chiếu với 36 module backend trong `crates/kage-daemon/src/fns/` (**199 RPC functions / 40 namespaces**), `crates/kage-proxy/`, `crates/kage-engine/`, tài liệu thiết kế `docs/design/`, cùng bộ tính năng thực tế của **Burp Suite Professional (2025–2026)** và **Caido (2025–2026)**.
>
> **Tiến độ qua 4 mốc audit:**
> - **Lần 1 (`cd3b74d`):** 42 file · ~25.174 LOC · 66 / 197 RPC (33,5%) · 13 tab (+`Identity` WIP)
> - **Lần 2 (`e0f228d`, +2 commit):** 57 file · 38.427 LOC · 113 / 197 RPC (57,4%) · 14 tab (11/14 detachable)
> - **Lần 3 (`52010ad`, +14 commit):** 57 file · 42.969 LOC · 115 / 199 RPC (57,8%) · 14 tab (12/14 detachable) · phát hiện 10 cụm bug hồi quy Crash/High/Medium
> - **Lần 4 (`HEAD 9847bf9`, +2 commit `4f1b785`, `9847bf9`):** **57 file · 43.864 LOC** (+895 LOC trong `app/src/`; +2.946/-684 toàn repo gồm `Cargo.lock` & `docs/ui-research.md`) · **115 / 199 RPC (57,8%)** · **đóng sạch 100% cụm bug P0 Crash/High/Medium từ lần 3**, revamp Startup Wizard (radio groups + `gpui-kit` `test-support`), đồng bộ live events `history-rm`/`history-annotate` + multi-window state, **bổ sung audit chuyên sâu CLI Contract (`crates/kage/src/`, 6.054 LOC) & WebSocket Repeater (Client/Server)**.
>
> **Nguyên tắc:** 100% bám theo code thực tế đang chạy trên `HEAD 9847bf9`, không tính tính năng mới chỉ nằm trên tài liệu thiết kế (`docs/design/`). Mọi nhận định đều gắn tham chiếu `path:line` đã kiểm chứng.

---

## 1. Tóm tắt điều hành (Executive Summary)

### 1.1. Bức tranh hiện tại & tiến độ qua 4 mốc audit

| Chỉ số | Lần 1 (`cd3b74d`) | Lần 2 (`e0f228d`) | Lần 3 (`52010ad`) | Hiện tại (`HEAD 9847bf9`) | Ghi chú |
|---|---:|---:|---:|---:|---|
| **UI Framework & Nền tảng** | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, **macOS-only** | `app/src/main.rs:1-18` chặn biên dịch Linux/Windows; `app/Cargo.toml:30-31` thêm `gpui-kit` `test-support` |
| **Quy mô `app/src/`** | 42 file · ~25.174 LOC | 57 file · 38.427 LOC | 57 file · 42.969 LOC | **57 file · 43.864 LOC** | +2 commit (`4f1b785` Launcher revamp; `9847bf9` dọn sạch toàn bộ cụm P0 Crash/High/Medium lần 3) |
| **Top-level Tool Tabs** | 13 (+`Identity` WIP) | 14 (11/14 rời) | 14 (12/14 rời) | **14 tab (12/14 tách cửa sổ)** | `app/src/tools.rs:28-41`; cửa sổ rời đồng bộ `DefaultBrowser`/`Intercept`/Repeater tabs & không giật focus với action nền |
| **Độ phủ Daemon RPC (Desktop)** | **66 / 197 (33,5%)** | **113 / 197 (57,4%)** | **115 / 199 (57,8%)** | **115 / 199 (57,8%)** | Còn **84 / 199 (42,2%)** chưa nối trên Desktop UI |
| **Độ phủ Namespace (40)** | 6 Full · 11 Partial · 23 Unexposed | 12 Full · 16 Partial · 12 Unexposed | 12 Full · 16 Partial · 12 Unexposed | **12 Full · 16 Partial · 12 Unexposed** | 4/12 Unexposed chỉnh gián tiếp qua `config.set` |
| **`job.start` Kinds từ UI** | 3 / 6 | 4 / 6 | 4 / 6 | **4 / 6** (`crawl`, `intruder`, `sequencer`, `authz`) | Còn thiếu `scan` và `script` |
| **CLI & MCP Contract (`crates/kage/`)** | *(chưa audit)* | *(chưa audit)* | *(chưa audit)* | **18 file · 6.054 LOC · 199 RPC** | 100% qua `kage call`/`exec`/MCP `--tools all` (70 core / 199 all); **8 RPC bị Clap che (`history.*`, `session.emit`)**, 7 nhóm thiếu ở `--help`, `http.ws` bị ẩn & còn nhiều lỗ hổng WS Repeater |

### 1.2. Điểm Kage Desktop ĐÃ đạt chuẩn Daily-Driver & những nâng cấp lớn ở `4f1b785..9847bf9`

1. **Đóng sạch 100% cụm bug P0 Crash/High/Medium của lần 3 (`9847bf9`)**:
   - **`FindBar` an toàn & hết hồi quy (`app/src/find.rs`)**: chặn panic `captures_at` qua `expand_at()` kiểm tra biên byte/UTF-8 (`:118-131`), sửa hồi quy `watch_target` xóa match kế tiếp khi `Replace` bằng `cx.defer_in` (`:436-440`), thêm debounce 150ms cho gõ regex (`query_debounce`, `:170-176`) + hủy mềm `AtomicBool` (`stop`, `:67, 91, 303-319`), và sửa literal `FindBar` (cùng Repeater Reflections) tự select & cuộn tới match #1 (`:291-297`).
   - **Repeater hoàn thiện mạnh (`app/src/repeater.rs`, 2.260 LOC)**: `go_to` không còn ghi đè `tab.source` (`:1008, 1418`), `Desktop::shutdown` gom tab Repeater từ cửa sổ rời rồi `flush()` đồng bộ ra `repeater.json` (`desktop.rs:628-631`, `repeater.rs:1238-1253`), bật/tắt `Update Content-Length` (`message.rs:1650`) và đổi tab (`repeater.rs:889-895`) đều đánh dấu lưu, **`Cancel` hủy thật task Tokio & gRPC stream phía server** (`shared.rs:167-201, 241-260`, `repeater.rs:1303`), nút `Compare` tự mở tab `Comparer` (`repeater.rs:1483`, `desktop.rs:764-767`), **`Hooks`** gộp header trùng tên + báo lỗi rõ khi `Host` xung đột + ẩn dropdown `Protocol` (`repeater.rs:220-270, 1885-1901`), `Move to new window` chạy đủ 4 loại tab và **tự nhập lại vào Repeater chính khi đóng cửa sổ rời** (`tool_window.rs:165-186, 224-227`), và `http.send` đã đo lại đúng `Content-Length` khi dùng đồng thời `Browser fingerprint` + vault placeholders (`crates/kage-daemon/src/fns/http.rs:232-240`).
   - **Đồng bộ Đa cửa sổ & Live History Events (`app/src/live.rs`, `desktop.rs`, `tools.rs`, `history/table.rs`, `settings.rs`)**: `history.annotate` phát event `"history-annotate"` (`crates/kage-daemon/src/fns/history.rs:872-877`); desktop stream cả `"history-rm"` và `"history-annotate"` qua `events_seq` chống replay cũ (`live.rs:398, 453-459, 593-618`, `desktop.rs:988-994`) và tự đồng bộ viewer/ô note trên mọi `HistoryPane` (`history/table.rs:919, 1280-1315`). `ToolWindow::forward` không còn giật focus cho `OpenBrowser`/`ToggleIntercept`/`RefreshLive` (`actions.rs:123-131`, `tool_window.rs:30-38`), đồng bộ `DefaultBrowser` sang cả `BrowserView` (`tools.rs:244-250`), đồng bộ `Intercept` giữa nhiều cửa sổ `Proxy` (`desktop.rs:751-761`), và `Reset preferences` đẩy state mới ra mọi view đang mở (`settings.rs:321-322`).
   - **Sửa dứt điểm các lỗi hạ tầng khác**: Intruder `offsets` chịu được literal `%s` (`crates/kage-daemon/src/fns/jobs.rs:298-300, 394-401, 1900-1923`), lọc WS History không còn rơi vào bão RPC `limit: 1` (`proxy.rs:2594-2603`), WS Repeater xử lý chuẩn upgrade bị từ chối HTTP 4xx/5xx và `poll_failed` không xóa nhầm lỗi send (`ws_repeater.rs:129-150, 349-368`), Intercept giữ nguyên `Content-Encoding` + body gốc khi chỉ sửa header (`crates/kage-proxy/src/intercept.rs:971-984`), `Organizer` có hàng đợi `pending_adds` cho bulk Send (`organizer.rs:91, 350-392`), `History` vô hiệu hóa `Send to Decoder` khi chọn >1 dòng (`history/table.rs:461-463`), `LineEnds` không còn gắn nhầm trên WS JSON (`message.rs:523, 899`), `Load full` hiện đúng khi Pretty/Protobuf phình quá 256 KiB (`message.rs:789, 1608-1609`), và `kage_settings.rs` nhảy đúng sang trang chứa lỗi parse (`kage_settings.rs:447-454`, `settings.rs:167-174`).
2. **Startup Launcher nâng cấp chuẩn UX native (`4f1b785`, `app/src/launcher.rs`, 1.005 LOC)**: Chuyển từ checkbox tự vẽ sang `base::RadioGroup` / `radio::RadioGroup` chuẩn (`launcher.rs:551, 739, 786`), thanh cuộn danh sách project (`recent_scroll`), tiêu đề overlay `"Step 1 of 2"` / `"Step 2 of 2"` (`shell.rs:198-200`), xóa type scale thừa (`theme.rs`), và mở đường cho UI testing với `gpui-kit` `test-support` (`app/Cargo.toml:30-31`).
3. **Các thế mạnh Daily-Driver cốt lõi vẫn giữ vững**: Bảng ảo hóa incremental append 200k dòng, HTTP History Triage 9 màu + Note SQLite + Multi-select, Identity Suite 6 sub-tab + Persona trên 5 tool, Intruder Byte-offset `§§` + JSON `Auto §` + Turbo Rhai, Proxy per-phase Intercept + Structured Match & Replace + Hooks/Taps, HAR & 5 định dạng API Spec, Command Palette (`⌘K`) 39–40 lệnh + dynamic search.

### 1.3. 3 nhóm khoảng trống lớn nhất CÒN LẠI (Desktop + CLI Contract)

1. **Desktop UI — "Backend đã xong, UI vẫn 0%" (84 / 199 RPC, 42,2%)**:
   - **Active Scanner (`scan.*` 0/8 + `job.start kind=scan`) & Issue Triage / Report Export (`issue.set`, `issue.add`, `issue.report` SARIF/HTML/MD/JSON):** Khoảng cách lớn nhất so với Burp Suite Pro; Dashboard chưa chạy được Active Scan, Issues vẫn read-only 100%.
   - **Global Search (`⌘⇧F`)** (dù `history.search` đã có) — thiếu tương đương Caido `Search` và Burp `Locator`.
   - **Core Utilities bị bỏ lại phía sau:** **Sequencer** vẫn 0 biểu đồ (vứt dữ liệu `char_level`/`bit_level`/FIPS từ `seq.analyze`), **Comparer** chưa có Side-by-Side Sync Scroll & tô màu Words diff, **Intruder** chỉ có 3 generator, thiếu Resource Pool (`pool.*`), Grep-Match/Extract và filter/context menu trên bảng Results.
   - **Hoàn thiện Identity / Vault / Browser / Networking:** **Secrets** thiếu Reveal (`secret.get`/`vault.reveal`) & Seal/Unseal, **Passkeys** (`passkey.*` 0/9) & **Captcha** (`captcha.*` 0/4) là 0% UI, **Browser CDP** còn 10/20 RPC, **Networking/mTLS** (`net.*` 0/13) read-only/raw text, **`.kpack` Export** (`pack.export`/`show`), **`rewrite.test`/`trace`**, **`scope.check`/`audit`**, **`graphql.recover`**, **`oast.ls`**, **`ws.close`**, **`audit.ls`**, và **Rhai Exec REPL / Script Jobs (`job.start kind=script`)**.
2. **CLI Contract & WebSocket Repeater (Client / Server) — Khoảng trống mới phát hiện trong lần audit 4 (chi tiết Mục 4)**:
   - **Live WS Injection (`kage ws send`) ĐÃ CÓ cả 2 chiều `--to server` & `--to client`** + 5 loại frame + placeholders, nhưng **chưa có `--from-seq` để repeat frame đã ghi, chưa có `--wait` đợi reply, chưa có `--file` binary raw, `close` luôn đóng cả 2 đầu**.
   - **New-Connection WS Repeater (`kage http ws`) đang bị ẩn và khập khiễng nghiêm trọng**: không có trong `kage --help` hay `SKILL.md`, không có alias `kage ws replay`/`connect`, **bị lỗi `domain.rs:171` cắt nát JSON payload theo dấu phẩy**, **bỏ rơi `binary` & `delay_ms` vốn đã có sẵn trong `ws_replay.rs`**, **không mở rộng placeholders dù khai báo `.takes_secrets()`**, thiếu `--persona`/`--timeout`/headers ngoài 5 tên cứng, và **chưa có Persistent WS Repeater Session (`ws.open`/`ws.connect`)** để giữ socket mở gửi nhiều lượt như Burp Reconnect.
   - **8 RPC bị Clap che khuất (`history.annotate`, `history.rm`, `history.get`, `history.match`, `history.message`, `history.body`, `history.request`, `session.emit`)**, 7 nhóm registry thiếu ở `kage --help`, `kage ls` thiếu `--body`/`--exclude-probes`/`--reveal`, `kage search` thiếu `--reveal`, `rewrite.add --phase ws_message` thiếu flag `--direction`, `icpt.on --websocket` thiếu flag `--ws-dir`, và cả CLI lẫn Desktop đều **UDS-only** (chưa nối `--control-tcp`).
3. **Khoảng trống UX nâng cao & kiến trúc nền tảng ở Desktop**:
   - **MessageView:** Inspector vẫn **chỉ đọc** (chưa sửa hai chiều, chưa giải mã JWT/XML/`Set-Cookie`), Hex chỉ đọc, chưa có tab **HTML Render**, chưa có Notes/Custom Actions rail.
   - **History:** Chưa lọc được `Highlight`/`Note` (cả daemon `history.ls` chưa có filter `hl`/`note`), chưa `⌘A` Select All, chưa xóa từng exchange lẻ, chưa `Remove from scope`, tìm tự do vẫn chỉ tìm `url`/`ct`, chưa Saved Filter Presets, chưa ẩn/sắp xếp cột, vẫn poll 1s cho exchange mới (`exchanges: false`).
   - **Repeater:** Chưa Tab Groups/Collections, chưa kéo thả tab, chưa **Follow Redirects**, chưa Send Group / Single-Packet Attack, chưa inline text diff, WS Repeater vẫn 1-shot text-only trên kết nối mới và thiếu `Cancel`/Hex/Pretty/Inspector.
   - **Nền tảng:** Desktop vẫn **macOS-only**, chưa remote daemon, chưa ẩn/sắp xếp tab, chưa custom hotkeys, chưa Environments (`{{env}}`), Hosted Wordlists, Plugin SDK, In-App AI / MCP Approval Queue; còn tồn đọng cụm lỗi nhỏ Mục 6.3 (3 bảng `Grid` thiếu `.sort_key`, 5 lỗi `httpx.rs`, Event Log UTC vs Local, `Typeset` không scale, v.v.).

---

## 2. Ma trận đối chiếu chi tiết theo 16 phân hệ (Kage Desktop vs Burp vs Caido)

> Ký hiệu trạng thái Kage Desktop: `✅ Có` · `🟡 Một phần` · `❌ Thiếu (Backend có)` · `⛔ Thiếu (Cả UI & Backend)`

### 2.1. Nền tảng, Kiến trúc, Cửa sổ & Remote Mode

| Tính năng | Burp Suite Pro | Caido | Kage Desktop (Thực tế) | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Cross-platform (macOS / Linux / Windows) | ✅ Đủ 3 OS | ✅ Đủ 3 OS + Web | ⛔ Chỉ macOS | `app/src/main.rs:1-18`, dùng trực tiếp `nix` & Unix `DirBuilderExt` (`daemon.rs:15`, `project.rs:4`, `transfer.rs:7`) |
| Client-Server / Remote Headless Instance (VPS/Docker) | 🟡 Burp Enterprise / headless CLI | ✅ Native `caido-cli` + Desktop/Web remote | ❌ Thiếu ở App & CLI | `kaged --control-tcp` chỉ bind **loopback** (`crates/kage-daemon/src/control.rs:70`, gRPC-Web + bearer token); cả `app/` (`connection.rs:114`, `live.rs:356`) lẫn `kage` CLI (`crates/kage/src/client.rs:96`) đều UDS-only |
| **Multi-window / Detach Tab thành cửa sổ riêng** | ✅ Detach mọi tool/tab | ✅ Nhiều cửa sổ/tab trình duyệt | ✅ **Hoàn thiện đồng bộ (12/14 tool)** | `tool_window.rs:30-228`, `tools.rs:28-41, 244-296`: tách được **12/14 tool** (trừ `Dashboard` & `Target`). Đã gắn `KageShell` + chuyển tiếp 31 action; **đã sửa không giật focus** với `OpenBrowser`/`ToggleIntercept`/`RefreshLive` (`actions.rs:123-131`), **đồng bộ `DefaultBrowser` (cả `BrowserView`), `Intercept`, `Reset preferences`**, và **tự nhập lại tab Repeater về cửa sổ chính khi đóng/thoát** (`tool_window.rs:165-186, 224-227`). *(Lưu ý nhỏ: tab ở Repeater rời chỉ ghi ra đĩa khi đóng cửa sổ/thoát sạch, không lưu giữa chừng nếu crash)* |
| Multi-instance mở song song nhiều project | ✅ | ✅ Multi-workspace/instance | ✅ Có | Session keyed `desktop:<pid>` (`daemon.rs:23-26`), mỗi instance quản lý PID lease riêng |
| Auto-reconnect & quản lý vòng đời daemon | — (monolith) | ✅ | ✅ Có | `connection.rs:137-162` backoff 1–15s, overlay `Daemon details` có Restart/Stop |

### 2.2. Launcher, Project & Workspace Management

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Temporary project vs Disk project | ✅ | ✅ | ✅ **Đã revamp UI (`4f1b785`)** | 2-step wizard với `base::RadioGroup`/`radio::RadioGroup` chuẩn (`launcher.rs:551, 739, 786`), tiêu đề `"Step 1 of 2"` / `"Step 2 of 2"` (`shell.rs:198-200`), `recent_scroll` (`launcher.rs:55, 558`), tự dọn temp dir khi tắt/crash (`daemon.rs:185-205`) |
| Save / Promote Temporary project ra đĩa | ✅ Save copy of project | ✅ | ⛔ Thiếu | Temp project vẫn bị xóa thẳng khi đổi project/thoát (`desktop.rs:648-662, 795-810`) |
| Recent projects: tìm kiếm, xóa khỏi list, đổi tên, xóa project | ✅ | ✅ | 🟡 Cơ bản | List tối đa 20 project (`preferences.rs:206`), cột `"Last opened"` vẫn tĩnh không sort được (`launcher.rs:548`), không filter/remove/rename |
| Export / Backup project archive (`.kpack` / `.burp`) | ✅ Auto-backup + Save copy | ✅ Export/Import project | ❌ Chỉ Import lúc mở | `pack.import` ở Launcher Step 2 (`launcher.rs:795`, `live.rs:480`); **`pack.export` & `pack.show` vẫn chưa có UI** |
| Read-only Linked Projects (`@project` / `links.toml`) | — | — | ❌ Thiếu | Backend & CLI (`kage link`, `--project`) hỗ trợ, desktop app chưa có UI |
| Hiển thị tên Project & chuyển nhanh Project | ✅ Title bar | ✅ Sidebar switcher | ✅ Có | Title bar `"{project} — Kage Proxy v{ver}"` (`shell.rs:243-247`), Status bar có Project Switcher (`shell.rs:1244-1253`) |

### 2.3. Shell, Điều hướng, Command Palette, Global Search & Phím tắt

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Ẩn / Hiện / Kéo thả sắp xếp lại / Pin Top Tabs | ✅ Hide/Reorder/Pin tabs | ✅ Customizable sidebar | ⛔ Thiếu | `widgets::tabs_with_menu` (`widgets.rs:123-152`, `shell.rs:1562-1595`) là `h_flex` tĩnh theo `Tool::ALL` |
| **Command Palette (`⌘K`)** | ✅ (2025+) | ✅ Rich palette | ✅ Mạnh | `actions.rs:406-550`: **39–40 lệnh tĩnh** kèm shortcut badges + dynamic search Hosts (≤500), Issues (≤500), Jobs, Repeater tabs (cửa sổ chính) |
| **Global Search xuyên suốt mọi tool** | ✅ `Locator` (2026) + Project Search | ✅ `Search` (HTTPQL toàn bộ traffic) | ❌ **Vẫn thiếu** | Chưa có Global Search (`⌘⇧F`) dù daemon có `history.search` (`crates/kage-daemon/src/fns/history.rs:1168`) |
| **Keyboard Shortcuts & Tùy chỉnh Hotkeys** | ✅ Settings › Hotkeys | ✅ Settings › Shortcuts | 🟡 `⌘1..9` + `⌘⌥I`, chưa tùy chỉnh | `actions.rs:59-69, 239-255`: `⌘1..9` khớp chính xác 9 tab đầu + `⌘⌥I` (`ToggleIntercept`); 5 tab cuối chưa có phím tắt và toàn bộ phím tắt vẫn hardcode |
| Event Log & All Issues Drawers | ✅ Dashboard / Popout | ✅ Logs / Findings | ✅ Có (2 lỗi cũ còn) | `shell.rs:539-1170`; Event Log vẫn thiếu Export/Context menu, vẫn lệch UTC ở bảng (`shell.rs:590`) vs Local ở detail (`:784`) và filter `e.kind` vẫn case-sensitive (`events.rs:102`) |
| Trạng thái Intercept ON/OFF & OAST trên Title bar / Status bar | ✅ Proxy tab đổi màu cam | ✅ Sidebar indicator | ✅ Có | Title bar pill `Intercept on · N held` (`shell.rs:469-493`); Status bar `Intercept: On/Off` (`:1254-1268`) & `OAST` badge (`:1269-1286`; lưu ý `oast_unseen` vẫn không nhận biết Collaborator mở ở cửa sổ rời, `desktop.rs:1008-1011`) |
| **Scope Pill tương tác nhanh trên Title bar** | — | ✅ Quick Scope Switcher | ✅ Có | `shell.rs:495-519`: bấm vào `Scope: Enforced / View only` gọi `app.show_scope(w, cx)` mở ngay `Target › Scope` |

### 2.4. Universal HTTP Message Editor, Viewer & Inspector (`message.rs`, `inspector.rs`, `pretty.rs`, `find.rs`, `highlight.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Pretty-print đa định dạng** | ✅ JSON, XML, HTML, JS, CSS, GraphQL, Multipart | ✅ JSON, XML, HTML, GraphQL, JS | ✅ Khá đầy đủ | `pretty.rs:20-47` (`PRETTY_MAX = 2 MiB`): JSON, GraphQL-in-JSON (giữ `extensions`), raw GraphQL, XML/HTML/SVG, JS (xử lý regex literal), CSS. Thiếu Multipart/Form/YAML/JWT; còn lỗi nhỏ ở JS minify sau license comment (`:427-430`) & `</script>` trong chuỗi (`:353-365`) |
| **Syntax Highlighting** | ✅ HTTP + nhiều ngôn ngữ body | ✅ CodeMirror / HTTP + body | 🟡 Khá tốt | `highlight.rs`: vẫn cắt `syntect` tại 32 KiB / dòng > 2 KiB (`:35-38`), chạy sync trên UI thread, `%s` false positives (`:319`), GraphQL-in-JSON tô màu kiểu JSON, chưa có lexer GraphQL/Protobuf |
| **HTTP Inspector Side Panel** | ✅ Right-hand Inspector **sửa hai chiều** + JWT + H2 | ✅ Selection Decode/Encode + Inspector | 🟡 **Vẫn chỉ đọc (trừ Selection)** | `inspector.rs` (237 LOC) + `message.rs:1375-1550`: Selection auto-decode + 6 nút convert + `Apply decoded` (đã sửa `forget_selection` hủy debounce tại `:635`); Attributes/Query/Body/Cookies/Headers chỉ đọc (chuỗi JSON còn ngoặc kép `:69`, >1 MiB JSON rỗng âm thầm `:160-171`, thiếu JWT/XML/`Set-Cookie`) |
| **HTML Render / Browser Preview** | ✅ Render tab (embedded browser) | ✅ View in Browser / Preview | ⛔ **Vẫn thiếu** | Chỉ có `Pretty`, `Raw`, `Hex` (`message.rs:82-88`) |
| **Hex Editor** | ✅ Sửa byte trực tiếp | 🟡 Hex viewer | 🟡 Read-only Hex preview | `message.rs:645-655, 1600-1603` vẫn chỉ xem preview, `HEX_MAX = 256 KiB` |
| **Toggle ký tự không in được (`\r\n`, `\t`, spaces)** | ✅ Nút `\n` trên toolbar | ✅ Whitespace toggle | ✅ **Đã sửa chuẩn HTTP-only** | Read-only dùng `visible_controls()`; Editable Raw gắn `LineEnds` (`␍␊`/`␊`) **chỉ khi `language == "http"`** (`message.rs:523, 899, 1611`) — không còn gắn nhầm trên WS JSON |
| **Auto-update Content-Length toggle** | ✅ Bật/tắt tùy ý | ✅ Bật/tắt tùy ý | ✅ **Hoạt động thật & lưu bền** | Repeater (`repeater.rs:755, 785`) & Intruder (`intruder.rs:434`) + `message.rs:1650` emit `Edited` để lưu bền; daemon `wire_raw` đo lại đúng cả khi có `Browser fingerprint` + vault placeholders (`crates/kage-daemon/src/fns/http.rs:232-240`). Chưa có toggle trên Intercept (`proxy.rs:801-805`), và `Snippet::Raw` vẫn bỏ qua toggle (`httpx.rs:235-237`) |
| **In-editor Right-Click Context Menu** | ✅ Menu sâu + `Ctrl+U`/`Ctrl+B` | ✅ Right-click Convert/Replay/Automate/cURL | ✅ Đầy đủ hơn | `message.rs:1350-1400`: `Convert selection` hoạt động cả trên read-only, Send to Repeater/Intruder/Decoder/Comparer, Copy as cURL/Python/Raw HTTP, Insert `{{oast}}`/`{{secret:}}`/`{{acct:}}`. Thiếu Send to Organizer/Sequencer/Authz/Scan/Scope |
| **Find & Replace** trong Editor + Regex | ✅ Search/Replace + highlight-all | ✅ CodeMirror Search & Replace | ✅ **Đã vá crash, regression, debounce & auto-scroll** | `find.rs` (`⌘F`): regex off-thread + highlight-all (`1/10000+`), `expand_at()` chặn panic (`:118-131`), `replace_one` dùng `cx.defer_in` giữ nhảy match kế tiếp (`:436-440`), regex debounce 150ms + `AtomicBool` cancel (`:67, 170-176, 303-319`), và literal `FindBar` / Reflections tự scroll tới match #1 (`:291-297`) |
| **Notes & Custom Actions Rail** | ✅ Notes + Bambda Custom Actions | ✅ Notes + Convert Workflows | ⛔ Thiếu | Chưa có trên `MessageView` (Notes nằm dưới bảng History & trong Organizer) |
| **Protobuf / gRPC / GraphQL structured viewer** | ✅ Extensions / GraphQL tab | ✅ Plugins / Pretty GraphQL | ✅ Khá tốt | `message.rs:714-750` hỗ trợ `grpc-web-text`, `grpc-encoding`, `capped(VIEW_MAX)`. Chưa chọn `.proto` schema |
| **Xem body lớn > 256 KiB ("Load full" / Save to file)** | ✅ Hỗ trợ lớn + Save body | ✅ Streaming / Download | ✅ **Đã sửa cả Pretty/Protobuf growth** | `view_text` trả `(String, bool)` (`cut`, `message.rs:789, 1608-1609`) nên `Load full` hiện đúng ngay cả khi body thô ≤256 KiB nhưng Pretty/Protobuf phình quá 256 KiB; `Save body…` stream không giới hạn (`shared.rs:265-320`) |

### 2.5. Proxy — Intercept (`app/src/proxy.rs`, `crates/kage-proxy/src/intercept.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Intercept On/Off + Forward / Drop / Forward+Response | ✅ | ✅ | ✅ **Đã đồng bộ đa cửa sổ** | Split buttons `Forward ⌄` & `Drop ⌄` (`proxy.rs:1866-1929`), `⌘⌥I` toàn cục không giật focus, đồng bộ bật/tắt giữa mọi cửa sổ `Proxy` (`desktop.rs:751-761`) |
| Multi-item Held Queue | 🟡 Queue tuần tự | ✅ Queue list | ✅ Có (9 cột) | `proxy.rs:63, 1456`; `Don't intercept this host` cập nhật đủ cả custom `response_rules` & `ws_rules` (`:1724-1742`) |
| Tách riêng rule Intercept Request / Response / WebSocket | ✅ 2 bảng rule độc lập | ✅ HTTPQL `req.*`/`resp.*` | ✅ Đã tách 3 phase | `Requests | Responses | WebSockets` (`proxy.rs:1951-2048`), nối `icpt.on` `response_rules`/`ws_rules` (còn thiếu matcher Status/Direction chuyên biệt ngoài Rhai) |
| Action Menu / Send to Tools khi đang giữ | ✅ `Action ⌄` + `⌘R`/`⌘I` | ✅ Send to Replay/Automate | ✅ Có (đúng phase) | `held_editor` đồng bộ `Part` theo phase (`proxy.rs:1492-1503`); thiếu Send to Organizer/Sequencer/Authz |
| **Auto-update Content-Length & Content-Encoding khi Intercept** | ✅ Bật/tắt tùy ý | ✅ Bật/tắt tùy ý | 🟡 **Đã sửa restore `Content-Encoding`, chưa có toggle CL** | `crates/kage-proxy/src/intercept.rs:971-984` (`forward_edit`) đã khôi phục body nén & `Content-Encoding` khi chỉ sửa header; `held_editor` vẫn chưa bật `set_length_toggle(true)` (`proxy.rs:801-805`) và `kage-engine/src/forward/{request,response}.rs` vẫn ghi đè CL trên wire |
| Pretty / Hex / Inspector / Find & WS Highlight lúc Intercept | ✅ | ✅ | ✅ Có (đã sửa `LineEnds` trên WS) | `message.rs:523, 812-818, 899` |
| Rhai filter dialog đa dòng & Open Built-in Browser | ✅ | ✅ | ✅ Có | `RhaiFilterEditor` modal + `Open browser` (`⌘⇧B`, không còn giật focus từ cửa sổ rời) |
| Comment & Highlight ngay khi đang Intercept | ✅ | 🟡 | ⛔ Thiếu | `HeldItem` chưa có trường comment/highlight |

### 2.6. Proxy — HTTP History & Filtering (`app/src/history/`, `live.rs`, `traffic.rs`, `transfer.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Bảng ảo hóa + Resize cột + Typed Sort** | ✅ | ✅ | ✅ Có | 12 cột (+`Col::Note`, `proxy.rs:72-84`), typed `Key::Int(row.t)`, đồng nhất `Params` & `params_only` |
| Ẩn/hiện cột, kéo thả đổi thứ tự cột, lưu độ rộng cột | ✅ Đầy đủ + Bambda cols | ✅ Đầy đủ | ⛔ Thiếu | `col_movable(false)` (`history/table.rs:908`), độ rộng cố định |
| **Color Highlighting & Row Comments / Notes** | ✅ 9 màu + `Notes` inline | 🟡 Findings/plugins | ✅ **Live sync đa cửa sổ & CLI/MCP** | Lưu SQLite (`history.annotate`), nay phát & nghe event `"history-annotate"` (`crates/kage-daemon/src/fns/history.rs:872-877`, `live.rs:611`, `desktop.rs:992`, `history/table.rs:1280-1315`) đồng bộ tức thời mọi `HistoryPane` mà không ghi đè note đang gõ. **Thiếu:** lọc theo Highlight/Note |
| **Multi-select & Bulk Actions** | ✅ Multi-select + `⌘A` | ✅ Multi-select + bulk | ✅ **Đã chặn bulk Decoder & sửa bulk Organizer** | `history/table.rs:454-588`: `Send to Decoder` vô hiệu hóa khi chọn >1 dòng (`:462-463`), `Send to Organizer` dùng hàng đợi `pending_adds` (`organizer.rs:91, 350-392`), xóa theo host/tất cả đồng bộ live qua event `"history-rm"` (`live.rs:607`, `desktop.rs:988`). **Thiếu:** `⌘A` Select All, xóa từng exchange lẻ, bulk Export HAR |
| **Query Language & Full-text Header/Body Search** | ✅ Search box (headers/body) + Bambda | ✅ **HTTPQL** (`req.raw`/`resp.raw`) | 🟡 Nửa vời | Structured terms (`host:`, `method:`, `status:`, `ext:`, `mime:`, `tag:`, `path:`, `url:`, `len:`), nhưng **text tự do vẫn chỉ tìm `url` & `ct`** (`history/filter.rs:402`) và chưa có `hl:`/`note:` |
| Saved Filter Presets | ✅ Bambda library | ✅ **Filter Presets** | ⛔ Thiếu | Chỉ lưu 1 `FilterSettings` toàn cục (`preferences.rs:197`) |
| **Context Menu giàu tính năng** | ✅ Đầy đủ | ✅ Đầy đủ | ✅ 15+ mục | Thiếu: `Remove from scope`, `Active Scan`, `View in Browser` |
| Protocol / TLS / IP / Edited / Rewrite Trace badges | ✅ `Edited`, `TLS`, `IP` | ✅ `TLS`, `Source`, `Metadata` | ❌ Thiếu | `Row` (`live.rs:98-116`) chưa có các cột này; `rewrite.trace` chưa nối |
| **Pagination & Hiệu năng history lớn** | ✅ Project DB | ✅ Server cursor paging | 🟡 Incremental Append (200k RAM) + live rm/annotate | Đã xử lý live event `"history-rm"` & `"history-annotate"` (`live.rs:453-459`), nhưng exchange mới vẫn poll 1s (`exchanges: false`) |
| Import / Export (HAR, OpenAPI, Swagger, Postman, GraphQL, WSDL) | ✅ Đầy đủ | ✅ HAR, CSV | ✅ Có | `transfer.rs`; `export.har` vẫn hardcode `scope: "all"`, `max: 100_000` |

### 2.7. Proxy — WebSockets History & WS Repeater (`websocket.rs`, `proxy.rs`, `ws_repeater.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Danh sách WebSocket connections + Messages table + Filters | ✅ | ✅ | ✅ **Đủ 4 filter + hết bão RPC `limit: 1`** | `ws_search` debounce 300ms, `proxy.rs:2598-2603` giữ `limit = WS_ROWS_PER_REQUEST (200)` khi `ws_filtered(cx)` bật, badge `Truncated`, `"Load 1000 more"` |
| Đóng kết nối WS đang sống (Close live socket) | ✅ | ✅ | 🟡 Chỉ trong WS Repeater | WS History vẫn chưa nối `ws.close`; WS Repeater đóng qua `ws.send type=close` (`ws_repeater.rs:71-79`) |
| **WS Repeater**: tạo mới từ `+`, hướng `To server`/`To client`, Reconnect | ✅ Tạo mới, `To server`/`To client`, Persistent Reconnect | ✅ WS Replay | 🟡 **Live socket có đủ `To server`/`To client` + 5 frame; New connection vẫn 1-shot text-only** | Live socket dùng `ws.send` có dropdown `To server` / `To client` (`ws_repeater.rs:43, 793`) & 5 loại frame (`:46-48`). Đã sửa báo lỗi chuẩn khi upgrade bị từ chối 4xx/5xx (`replay_outcome`, `:129-150`) và `poll_failed: Option<String>` không ghi đè lỗi send (`:194, 349-368`), hỗ trợ `Move to new window` giữ đủ URL/headers/màu/tên (`repeater.rs:1171-1187`). **Vẫn thiếu:** Persistent Reconnect (do backend `http.ws` là 1-shot text-only), chọn Persona, binary/delay trên kết nối mới, kiểm tra RFC 6455 close code phía UI |
| WS Binary Hex viewer / JSON Pretty-print / Inspector | ✅ | ✅ | ⛔ Thiếu | `ws_detail` & `ws_repeater` vẫn dùng `Editor` thường tô màu `"json"` cứng, không Hex/Pretty/Inspector/Context menu/Cancel |
| **Giới hạn tin nhắn WS & Socket cũ** | ✅ Không cắt cứng | ✅ Cursor paging | 🟡 `"Load 1000 more"` (WS History); `load_replay` cắt 200 | Danh sách socket vẫn phụ thuộc `Traffic.rows` (`s == 101`, `proxy.rs:2475-2484`); `ws_repeater.rs:656` vẫn cắt cứng `limit: 200` khi tải kết quả replay |

### 2.8. Proxy — Match & Replace, Tamper Hooks & Live Taps (`match_replace.rs`, `hooks.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Structured Match & Replace (Edit-in-place, Reorder, Literal/Regex, Header/Line/WS actions, Matchers) | ✅ Đầy đủ + preset | ✅ Groups + Scope + Workflows | ✅ Có | `match_replace.rs`; chưa có preset mẫu (UA/CORS/cache) |
| Dry-run Test & Rewrite Trace cho Match & Replace | ✅ Test regex | ✅ Test bench | ❌ Backend có, UI thiếu | `rewrite.test` (chỉ HTTP) & `rewrite.trace` vẫn chưa nối |
| Programmable Live Tamper Hooks (`hook.*` 5/5) & Live Taps (`tap.*` 3/3) | ✅ Bambda M&R + Passive BChecks | ✅ Workflows | ✅ Có (`Proxy › Hooks`) | `app/src/hooks.rs`; thiếu Before/After Diff cho `hook.test`, bảng hit riêng cho Taps, và thư viện snippet |

### 2.9. Target — Site Map, Scope & Discover (`sitemap.rs`, `shell.rs:1304-1505`, `discover.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Site Map Tree + Contents + Issues | ✅ 3-pane + Issue dots | ✅ Sitemap tree + scope | 🟡 2-pane tối giản | `MapNode.n`/`m` vẫn chưa render (`sitemap.rs:46-47`), chưa thêm `Col::Note` ở bảng Site Map (`:28-38`) |
| Site Map Context Menu & Filter bar | ✅ Đầy đủ | ✅ Scope/Delete/Filter | ⛔ Không menu / chỉ `In-scope only` | `sitemap.rs:291-338` |
| Scope Editor & Live URL Tester | ✅ Basic + Advanced + Load/Save | ✅ Named Scope Presets | 🟡 Cơ bản | `shell.rs:1336-1505`; chưa nối `scope.check` & `scope.audit` |
| **Crawler & Content Discovery (`Discover`)** | ✅ Crawl + Content Discovery | 🟡 Plugins / Automate | 🟡 Có Persona | `discover.rs:452-463, 521, 600`; thiếu Pause/Cancel ngay trong `Discover`, built-in wordlists, recursive scan, status/size filters |
| Import API Spec (OpenAPI/Swagger/Postman/GraphQL/WSDL) | ✅ API Scanning | 🟡 Plugins | ✅ Có (`transfer.rs`) | Menu `File` & `⌘K` (chưa đặt nút nhanh trên tab `Target`) |

### 2.10. Repeater / Replay (`repeater.rs`, `api_client.rs`, `ws_repeater.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Multi-tab + Rename + Color tag + Duplicate + Reorder + Close + Move to window** | ✅ Đủ + Drag reorder | ✅ Đủ + Drag reorder | ✅ **Đã hoàn thiện cả 4 loại tab** | `repeater.rs:1059-1187, 1600-1655`: Rename inline, 9 màu + dot, Duplicate (HTTP), `Move left`/`Move right` (chưa kéo thả), Close per-tab, `Move to new window` cho **tất cả 4 loại tab** (HTTP/WS/gRPC/GraphQL) + tự nhận lại về cửa sổ chính khi đóng |
| Tab Groups (Burp) / Collections (Caido) | ✅ Tab Groups | ✅ Replay Collections | ⛔ Thiếu | Chỉ danh sách phẳng + chấm màu |
| **Lưu bền vững (Persistence) các tab Repeater** | ✅ Project file | ✅ Project DB | ✅ **Đã sửa flush lúc quit & toggle CL/active** | `<data>/_desktop/repeater.json` (`repeater.rs:50-51, 1189-1253`): `Desktop::shutdown` gom tab từ cửa sổ rời rồi `flush()` (`desktop.rs:628-631`); đổi tab (`repeater.rs:889-895`) và toggle `Update Content-Length` (`message.rs:1650`, `repeater.rs:785`) đều ghi bền |
| **History Dropdown (`< ⌄ | > ⌄`)** | ✅ Dropdown + branch | ✅ Replay History list | ✅ **Đã sửa bug ghi đè `tab.source`** | `repeater.rs:1398-1422`: `go_to` gọi `fill_request` giữ nguyên `tab.source` cho `Browser fingerprint` (vẫn chưa bảo vệ nháp chưa lưu khi nhảy bước) |
| **Protocol (`H1/H2/H3`), Browser Fingerprint, Persona, Hooks, Timeout, Update CL, Cancel** | ✅ Đủ | ✅ Đủ | ✅ **Đã sửa Hooks, Cancel server-side & Fingerprint+Vault CL** | `repeater.rs:220-270, 1285-1364, 1882-1910`: `Hooks` gộp header trùng tên, báo lỗi rõ nếu `Host` xung đột và ẩn chọn Protocol; `Cancel` dùng `request_abortable` hủy cả Tokio task & gRPC future trên `kaged` (`shared.rs:167-201`, `service.rs:339-354`); `Browser fingerprint` + vault placeholders đo lại đúng CL (`http.rs:232-240`). **Vẫn thiếu:** **Follow Redirects** (cả backend chưa có), chọn named fingerprint profile |
| **Inline Response Diff & Reflections Highlight** | ✅ Inline Diff + Reflections (2026.12) | 🟡 Diff plugins | 🟡 **Compare đã tự mở tab Comparer; Reflections đã tự scroll** | `repeater.rs:1483` phát `ToolEvent::Show(Tool::Comparer)` mở thẳng tab Comparer; `find_text` trong `Reflections (N)` tự chọn & cuộn tới match #1 (`find.rs:291-297`). Vẫn thiếu inline text diff ngay tại Repeater & quét cookie/header/XML/multipart cho Reflections |
| Send Group (Sequence / Parallel / **Single-Packet Attack**) | ✅ Single-Packet Attack | 🟡 Plugins / Automate | ⛔ Thiếu | Chỉ gửi từng tab đơn |
| **gRPC & GraphQL Repeater tabs** | ✅ GraphQL + gRPC ext | 🟡 GraphQL + plugins | ✅ Ổn định (`api_client.rs`) | Hỗ trợ Persona (GraphQL), `Move to new window`, lưu bền form. Vẫn thiếu `graphql.recover`, `import: true`, `.pb` `descriptor_set`, `encoding`, schema browser, `⌘F`, Cancel, highlight `.proto`/SDL, và lỗi nhỏ raw JSON quotes ở `api_client.rs:673` |

### 2.11. Intruder / Automate (`app/src/intruder.rs`, `httpx.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| 4 Attack Types + Turbo Rhai + Update CL + Persona | ✅ (Turbo cần ext) | ✅ | ✅ Có | `intruder.rs:1626-1637` |
| **Payload Positions `§` ergonomics (`offsets` + `Auto §`)** | ✅ Byte-offset, `§§` rỗng, `Auto §` JSON/XML/multipart | ✅ Byte-offset | ✅ **Đã sửa bug literal `%s`** | `httpx.rs:58-151, 311-453` + `crates/kage-daemon/src/fns/jobs.rs:298-300, 394-401, 1900-1923` (`MAX_OFFSETS = 1024`): hỗ trợ `§§` rỗng, chuỗi trùng, JSON `Auto §`, và **không còn lỗi khi raw request có sẵn `%s`**! Còn thiếu `Auto §` cho XML/multipart/non-Cookie headers |
| **Payload Generators** | ✅ 18+ loại | ✅ Simple, File, Numbers, Null... | 🟡 **Vẫn chỉ 3 loại** | `Simple list`, `Numbers`, `Null payloads` (`intruder.rs:62`). Thiếu `file:`, `date:`, `chars:` (backend đã có) |
| Payload Processing Rules & Encoding | ✅ Per-position + Decode + Regex Skip | ✅ Preprocessors per-payload | 🟡 8 rule dùng chung toàn attack | `intruder.rs:339-344, 637-640` |
| Resource Pool / Concurrency / Throttle / 429 Backoff | ✅ Tab `Resource pool` | ✅ Concurrency/Delay/Retries | ❌ Vẫn thiếu trong Intruder | `intruder.rs:643-652` chưa truyền `pool`/`concurrency` |
| **Grep - Match / Grep - Extract / Redirections** | ✅ Đầy đủ | ✅ Filter / Extract | ❌ **Vẫn thiếu ở UI** | Backend có `--grep`/`--extract` (`jobs.rs:1402-1403`), UI chưa có tab Settings/Grep |
| **Results Workspace** (Filter, Baseline Diff, Context Menu, Export, Tab Rename/Close) | ✅ Đầy đủ | ✅ HTTPQL + Export + Replay | 🟡 Cơ bản | `intruder.rs:1663-1731`: vẫn cắt cứng 5.000 rows (`:822`), thiếu filter bar, context menu, Baseline Diff, Export, Rename/Close tab |

### 2.12. Dashboard, Active/Passive Scanner & Findings / Issue Triage (`dashboard.rs`, `shell.rs`)

> **Chưa có thay đổi tính năng từ `cd3b74d`:** Vẫn là **khoảng trống số 1** trên toàn bộ Kage Desktop.

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Dashboard Tasks + Live Audit + Live Capture | ✅ | 🟡 Findings + Workflows | ✅ Khung UI có sẵn | `dashboard.rs:399-416`; `Recent requests` 100 dòng vẫn tĩnh không click được (`:871-941`) |
| **Khởi chạy Active Vulnerability Scan từ UI** | ✅ `New scan` wizard | 🟡 Scanner plugin | ❌ **Hoàn toàn thiếu** | Backend đã có 48 active checks / 86 rules (`job.start kind=scan`, `scan.points`, `scan.probe`) |
| Bật/tắt & Cấu hình Live Tasks | ✅ | ✅ Toggle Passive Workflows | ⛔ Thiếu | 2 card Live không có nút Pause/Edit |
| **Issue Definitions / Rule Catalog** (86 rules + Alert Filters) | ✅ Target › Issue definitions | ✅ Workflow/Plugin rules | ❌ Backend có, UI thiếu | `scan.*` (0/8 RPC); Settings bắt gõ tay ID vào ô text (`kage_settings.rs:915-927`) |
| Audit Items table | ✅ Dashboard › Audit items | — | ⛔ Thiếu | Job detail chỉ hiện JSON thô (`dashboard.rs:943-974`) |
| **Issue / Finding Triage** (False Positive / Confirmed / Severity / Note / Manual Finding) | ✅ Đầy đủ | ✅ **Findings** | ❌ **Vẫn Read-only 100%** | `shell.rs:812-1170`; `issue.set` & `issue.add` chưa nối |
| **Export Vulnerability Report (SARIF / HTML / Markdown / JSON)** | ✅ HTML/XML Report Wizard | ✅ Export Findings | ❌ Backend có, UI thiếu | `issue.report` (`crates/kage-daemon/src/fns/report.rs:285`) chưa có nút Export |

### 2.13. Core Utilities: Decoder, Comparer, Sequencer, Collaborator, Logger, Organizer

| Tool | Burp Suite Pro | Caido | Kage Desktop | Khoảng trống cụ thể (`path:line`) |
|---|---|---|---|---|
| **Decoder / Convert** | Cascading + Smart Decode + Hex edit | **Convert Workflows** | 🟡 `decoder.rs`: Cascading + Smart Decode + Rhai | Vẫn chỉ lộ **25 / 105** ops (`decoder.rs:28-79`), thiếu `codec.unbake`, lưu workflow, sửa Hex, Copy/Send to Repeater *(bulk Send to Decoder đã được chặn an toàn ở `history/table.rs:462-463`)* |
| **Comparer** | Side-by-side Words/Bytes + Sync Scroll + Diff nav | Diff via plugins | 🟡 `comparer.rs`: Words & Bytes inline | Chưa có **Side-by-Side Sync Scroll**, Words diff không tô màu (`comparer.rs:279-285`), thiếu ignore whitespace/case/headers, `unit: "line"`, prev/next hunk |
| **Sequencer** | Entropy Chart + Char/Bit + FIPS 140-2 + Pause/Analyze + Export | — | 🟡 `sequencer.rs` (+Persona) | Vẫn **0 biểu đồ**, chỉ in 7 dòng summary (`:542-629`) và bỏ qua dữ liệu `char_level`/`bit_level`/FIPS từ `seq.analyze`; thiếu `header`/`pointer`/history extraction, Pause/Analyze-now, Export |
| **Collaborator (OAST)** | Multi-tab, custom count, DNS/HTTP/SMTP detail tabs, auto-poll | QuickSSRF / OAST plugins | 🟡 `collaborator.rs` | 1 client/project, chưa nối `oast.ls`, label `"desktop"`, detail raw text, thiếu Clear/Export |
| **Logger** | All-origin + Capture Filter + View Filter + Bambda + Export | **Search** (HTTPQL) | 🟡 `logger.rs` (+History Triage) | Ô search **vẫn bỏ qua `Tool`/`Origin`, `Tag` và `Note`** (`logger.rs:84-88`); thiếu `Audit log` (`audit.ls`), Capture Filter, nút Clear & Export bảng hiện tại |
| **Organizer** | Status + Notes + Edit req + Collections + Export | Replay Collections + Findings | ✅ `organizer.rs`: 7/7 RPC (+sửa bulk queue) | **Đã sửa race bulk Send** qua `pending_adds`/`flush_adds` (`organizer.rs:91, 350-392`); vẫn thiếu Tags/Color, search chỉ tìm tên collection (`:402-406`), không sửa req/resp, thiếu Export & Rename collection |

### 2.14. Identity, Sessions, Browser Profiles, Environments & Hosted Files

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Session Handling / Personas / Login Macros / Recorded Logins** | ✅ Session Handling + AI Recorded Logins | ✅ Auth plugins + Workflows | ✅ Khép vòng lặp 5 tool | `identity/personas.rs` (6/6) + `identity/recorder.rs` (3/3) + Persona trên 5 tool. Thiếu: edit-in-place persona, `extract`/`set_header` khi `persona.login`, khóa dropdown profile/account & URL khi đang ghi (`recorder.rs:474-507`) |
| **Authorization Matrix (Autorize / IDOR testing)** | 🟡 Extension Autorize | 🟡 Plugin Autorize | ✅ Batch matrix + Send to Authz | `identity/authz.rs`: thiếu chế độ live passive auto-replay trên Proxy, Pause/Resume/Restart, cột URL/Method & lọc verdict, 1-click Diff, cắt cứng 5.000 dòng, detail vẫn hiện `Status: 0` khi lỗi (`authz.rs:662`) |
| **Vault / Test Accounts / Secrets / OTP / Passkeys** | ⛔ Không có | ⛔ Không có | 🟡 Mask input, thiếu Reveal & Passkeys | Thiếu **Reveal secret** (`secret.get`/`vault.reveal`), `vault.seal`/`unseal`/`import`, `account.otp_set`, `otp.code`, và **9 RPC `passkey.*`**; `Secrets` & `Vault audit` thiếu `.sort_key` thời gian (`secrets.rs:114, 121, 274-314`) |
| **Disposable Mail & 2Captcha Assist** | ⛔ | ⛔ | 🟡 Mail cơ bản; Captcha 0/4 | `identity/mail.rs`: thiếu `mail.wait`, `all: true`, auto-poll, spinner `Check mail` dùng chung `action_task` (`:91, 496-539`). `captcha.*` (4 RPC) là 0% UI |
| **Browser Profiles (ShardX) nâng cao** | 🟡 Burp Browser | ⛔ | 🟡 `browser.rs` + `recorder.rs` (**10/20 RPC**) | **Đã đồng bộ `set_default_browser`** qua các cửa sổ (`browser.rs:366-371`). Vẫn thiếu **10/20 RPC**: `profile`, `cookies`, `set_cookies`, `storage`, `eval`, `shot`, `cdp`, `webauthn`, `engine_check`, `engine_install` |
| Environments (`{{env}}`) & Hosted Files / Wordlists | 🟡 Macro / Built-in lists | ✅ Native `Environments` & `Files` | 🟡 Chỉ có `{{acct:}}`/`{{secret:}}` | Chưa có biến môi trường nhẹ Dev/Staging/Prod hay quản lý Hosted Wordlists (DR-3) |

### 2.15. Extensibility, Automation, Workflows & AI Integration

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Plugin / Extension SDK & Marketplace | ✅ Montoya API + BApp Store | ✅ JS/WASM SDK + Plugin Store | ⛔ Thiếu | Chưa có cơ chế nạp UI plugin / extension store |
| Lightweight Scripting / Workflows | ✅ Bambdas + BChecks + Library | ✅ Workflows + Store | 🟡 `Proxy › Hooks` + Rhai rải rác | Thiếu tab `Scripts` tập trung, **Rhai Exec REPL**, **Script Jobs (`job.start kind=script`)**, **Snippet Library**, và **Custom Scan Checks** |
| AI Assistant tích hợp trực tiếp trong UI | ✅ Burp AI | ✅ Shift AI (BYOK LLM) | 🟡 Mạnh ở CLI/MCP ngoài, 0% In-App UI | `kage mcp` có 6 generic + 70 core / 199 all typed tools + elicitation `--approve`, nhưng Desktop UI chưa có Explainer/Rhai generator hay Approval Queue |

### 2.16. Settings, Networking, TLS/mTLS, CA & Appearance (`settings.rs`, `kage_settings.rs`, `theme.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Multi-Listener Manager (HTTP, SOCKS5/UDP, Reverse, QUIC/H3, DNS, WireGuard) | ✅ Nhiều listener | ✅ Multiple listeners | 🟡 Chỉ 1 ô `proxy.listen` | `kage_settings.rs:859`; cần restart `kaged` |
| CA Certificate Export & One-Click OS Keychain Trust | ✅ Export + Import | ✅ Download CA | ❌ Backend/CLI có `kage ca`, UI thiếu | Không có nút Download CA / Install & Trust Keychain |
| Client Certificates (mTLS) & PKCS#11 | ✅ Add/Edit/Remove | ✅ Upstream TLS/Auth | ❌ **Vẫn Read-only** | `kage_settings.rs:205-207, 890-900` chỉ đọc |
| Upstream Routes, Pass-Through, Invisible Proxy, Extra CAs | ✅ Bảng có cấu trúc | ✅ Bảng có cấu trúc | 🟡 Gõ raw text (**đã sửa đổi layer & giữ text khi lỗi**) | `kage_settings.rs:414-525` + `settings.rs:167-174`: lỗi parse tự chuyển tới đúng trang lỗi (`page_of`) và lỗi validate giữ nguyên text người dùng gõ; chưa nối `net.*` (0/13) |
| Theme & Font / Density | ✅ Dark/Light + Font + Scale | ✅ Dark/Light + CSS | ✅ Rất tốt (2 lỗi nhỏ còn) | Font phải gõ tay (`desktop.rs:378`); `Typeset` px cứng không scale theo `ui_size` (`theme.rs:46-78`, đã bỏ `TITLE1`/`DISPLAY`); chưa có "Follow System"; `Reset preferences` đã đồng bộ ra live views (`settings.rs:321-322`), nhưng `Layout & startup` vẫn trống startup settings (`settings.rs:492-510`) |

---

## 3. Danh mục "Backend đã sẵn sàng nhưng UI chưa nối" (84 / 199 Daemon RPCs)

> Tổng cộng `crates/kage-daemon/src/fns/` đăng ký **199 RPC trên 40 namespace** (195 đăng ký chuỗi trực tiếp + 4 qua helper: `codec.bake`, `codec.unbake`, `scan.enable`, `scan.disable`). Hiện `app/src/` (production code trên `HEAD 9847bf9`, loại trừ `#[cfg(test)]`, config key `"net.invisible"` tại `kage_settings.rs:874` và arg key `"diff"` tại `repeater.rs:212`) gọi **115 RPC (57,8%)**. Còn lại **84 RPC (42,2%)** chưa nối.

### 3.1. Bảng tổng quan độ phủ 40 Namespaces

| Mức độ | Số NS | Danh sách Namespaces (Wired / Total RPC) |
|---|---:|---|
| **FULLY WIRED (100%)** | **12** | `organizer` (7/7), `persona` (6/6), `hook` (5/5), `grpc` (4/4), `config` (3/3), `tap` (3/3), `export` (2/2), `http` (2/2), `import` (2/2), `intruder` (2/2), `compare` (1/1), `seq` (1/1) |
| **PARTIALLY WIRED** | **16** | `account` (11/12), `job` (8/9 — `job.start` dùng 4/6 kinds), `icpt` (8/10), `codec` (4/5), `ws` (4/5), `graphql` (3/4), `mail` (3/4), `history` (8/11), `rewrite` (4/6), `scope` (4/6), `oast` (2/3), `secret` (3/5), `browser` (10/20), `issue` (2/5), `vault` (2/6), `pack` (1/3) |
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

## 4. Audit CLI Contract & WebSocket Repeater (Client / Server)

> **Phạm vi:** Toàn bộ `crates/kage/src/` (**18 file · 6.054 LOC**), đối chiếu với `crates/kage-daemon/src/fns/` (**199 RPC**), `crates/kage-proxy/src/{ws_live,ws_replay,intercept}.rs`, `crates/kage-engine/src/websocket.rs`, và tài liệu hợp đồng `skills/kage/SKILL.md` / `README.md`.

### 4.1. Tổng quan Hợp đồng CLI & MCP (`crates/kage/src/`)

| Thành phần hợp đồng | Thực tế triển khai (`path:line`) | Đánh giá |
|---|---|---|
| **Kiến trúc Dispatch** | 20 top-level Clap subcommand (`crates/kage/src/main.rs:67-138`) + `Cmd::External` (`crates/kage/src/domain.rs:327-428`) tự sinh verb từ `kage_daemon::functions()` (`kage <group> <sub> [ARGS] [--opt V]`, tự đổi `_`→`-` & ` `), kèm top-level `kage send`→`http.send`, `kage diff`→`diff`, `kage account share`, và 4 aliases (`domain.rs:17-22`). | Rất chặt chẽ (1 source of truth từ `FnDesc`), nhưng bị **8 RPC shadowed bởi Clap** & **7 nhóm thiếu khỏi `--help`** (Mục 4.3). |
| **Output & Untrusted Data Contract** | `output.rs:18-158`: TTY → bảng canh cột / JSON pretty; non-TTY / `--json` → NDJSON (URL cắt 300 char + dòng `{"meta":…}` cuối); nội dung target bọc `<<<kage:untrusted …>>>`; lỗi ghi stderr 1 dòng + `{"error":{code,message,hint}}` lên stdout. | Rất mạnh cho agent/automation; thiếu hiển thị `hl`/`note` ở `LS_COLUMNS` bảng TTY (`verbs.rs:35-42`). |
| **Exit Codes & Safety** | 10 mã thoát cố định (`0` ok, `1` runtime, `2` usage, `3` not found, `4` daemon/refused/scope_blocked, **`5` pending**, `6` script, `7` budget, `8` cancelled, `9` vault sealed), `--idempotency-key` (`KAGE_IDEMPOTENCY_KEY`), `kage://` handles & read-only linked projects (`--project`, `main.rs:212-220, 279-300`). | Đạt chuẩn production CI/Agent. |
| **Scripting, CI Plans & MCP** | `kage exec` (Rhai stateful theo session, spill >16 KiB thành `kage://out/<n>`), `kage ref [--dump|--schema|--defs]`, `kage watch [--lines|--since|--exchanges]`, `kage plan run|check FILE.yaml` (`plan.rs:1-120`), `kage mcp` (6 generic tools + **70 core** / **199 all** typed tools, `kage://` resources, MCP Tasks cho `job_start`/`restart`/`resume`, elicitation `--approve`, `mcp/tools.rs:24-40, 145-165`). | Rất mạnh; `mcp/mod.rs:51-52` help quên liệt kê `codec` trong `core` (thực tế `CORE` có 14 NS gồm `codec`). |
| **Transport & Platform** | `crates/kage/src/client.rs:96` nối **UDS-only** (`kage_rpc::uds::connect`); `kage run` Linux-only (`local.rs:12-13, 41-54`); `kage fp` chỉ có khi build `--features browser-fingerprint` (`crates/kage/Cargo.toml:16`). | Chưa hỗ trợ nối daemon từ xa qua TCP/gRPC-Web (`--control-tcp` của `kaged` cũng chỉ bind loopback, `control.rs:70`). |

### 4.2. Đánh giá chuyên sâu: CLI & Backend có Repeater trên WebSocket Traffic (Client / Server) chưa?

> **Trả lời ngắn gọn:** **CÓ một nửa — và còn hụt nửa quan trọng nhất của WebSocket Repeater.**
> - Với **Live Proxied WebSocket** (kết nối trình duyệt/client đang đi qua Kage Proxy): CLI **ĐÃ CÓ** bơm frame **cả 2 chiều** (`--to server` lẫn `--to client`) qua `kage ws send`, đủ 5 loại frame (`text`, `binary`, `ping`, `pong`, `close`) và mở rộng vault/OAST placeholders.
> - Với **New-Connection / Reconnect WebSocket Repeater** (tự mở kết nối mới tới server): Backend/CLI **CHỈ CÓ bản 1-shot text-only sơ khai** nằm ẩn ở `kage http ws` (không có alias `kage ws replay`/`connect`, không có trong `--help`/`SKILL.md`), **bị lỗi parse JSON trên CLI**, **bỏ rơi `binary`/`delay_ms` của engine**, **không mở rộng placeholders**, **không hỗ trợ Persona**, và **không có persistent WS session** để giữ kết nối mở gửi lặp nhiều lượt như Burp Suite Pro.

| Khả năng WebSocket Repeater & Manipulation | Burp Suite Pro | Proxy / Engine | Daemon RPC | CLI `kage` | Desktop UI (`ws_repeater.rs` / `proxy.rs`) | Bằng chứng & Lỗ hổng cụ thể |
|---|---|---|---|---|---|---|
| **1. Liệt kê live WS & đọc WS History** | ✅ WS History | ✅ `ws_live.rs` + SQLite | ✅ `ws.ls`, `ws.messages`, `ws.message` | ✅ `kage ws ls`, `ws messages ID [--dir c2s\|s2c --type --regex --filter]`, `ws message ID SEQ` | ✅ Proxy › WebSockets | `crates/kage-daemon/src/fns/ws.rs:151-290`; `ws.messages` cắt 4 KiB (`clipped=true`), `ws.message` đọc đủ 1 MiB. |
| **2. Inject vào Live WS — Client → Server (`c2s`)** | ✅ `Direction: To server` | ✅ `WsInject::Message { to_server: true }` (`crates/kage-engine/src/websocket.rs:687-701`) | ✅ `ws.send` (`to="server"` mặc định, `ws.rs:292-370`) | ✅ `kage ws send ID MSG [--to server] [--type text\|binary\|ping\|pong\|close]` | ✅ `To server` dropdown (`ws_repeater.rs:43, 551-612`) | Kiểm tra egress DR-1 (`ws.rs:356-361`), trừ budget, mở rộng `{{secret:}}`/`{{acct:}}`/`{{oast}}`/`{{mail:}}`, ghi vào SQLite (`add_injected`), cố ý bỏ qua rewrite/hooks/intercept (`crates/kage-proxy/src/rewrite/flow.rs:995`, `crates/kage-engine/src/websocket.rs:553`). |
| **3. Inject vào Live WS — Server → Client (`s2c`)** | ✅ `Direction: To client` | ✅ `WsInject::Message { to_server: false }` (`crates/kage-engine/src/websocket.rs:735-737`) | ✅ `ws.send` (`to="client"`, `ws.rs:311-315`) | ✅ **`kage ws send ID MSG --to client`** | ✅ **`To client` dropdown** (`ws_repeater.rs:43, 64`) | **Đã hỗ trợ bơm frame ngược về browser/client!** Hỗ trợ cả `text`, `binary` (base64), `ping`, `pong`. *(Giới hạn: `type=close` bỏ qua `--to` và đóng cả 2 đầu, không half-close 1 phía, `crates/kage-engine/src/websocket.rs:705-731`)*. |
| **4. Repeat/Replay 1 frame đã ghi theo `seq` + đợi reply** | ✅ Send message to Repeater + live stream | 🟡 Ghi SQLite | ❌ Thiếu `--from-seq` & `--wait` trên `ws.send` | ❌ Phải tự gọi 2 bước `ws message` → `ws send` → poll `ws messages` | ✅ Nút `Send to Repeater` từ WS History + auto-poll | `ws.send` là fire-and-forget (trả `{sent, to, type, x}` ngay, không đợi phản hồi từ server/client); binary bắt buộc truyền chuỗi base64 (không đọc được file binary raw vì `domain.rs:103-115` dùng `read_to_string`). |
| **5. New-Connection WS Repeater (Scripted 1-shot)** | ✅ New WS tab | ✅ `ws_replay.rs` (hỗ trợ `binary` & `delay_ms` ở `:52-58`) | 🟡 `http.ws` (`http.rs:922-993`) | 🟡 **`kage http ws URL`** *(ẩn khỏi `--help` & `SKILL.md`!)* | 🟡 `WsRepeater` tab `+` / `New connection` (`ws_repeater.rs:88-104, 614-650`) | **6 lỗ hổng lớn:** (1) `http.rs:964` hardcode `binary: false, delay_ms: 0` vứt bỏ năng lực của `ws_replay.rs`; (2) khai báo `.takes_secrets()` (`http.rs:924`) nhưng **KHÔNG hề expand placeholders**; (3) **không hỗ trợ `--persona`**, `--timeout` (cứng 60s), `--mode fingerprint`, `--hooks`, Ping/Pong/Close; (4) `--from` chỉ chép 5 header cứng (`origin`, `cookie`, `authorization`, `sec-websocket-protocol`, `user-agent`, `:951`); (5) **CLI lỗi cắt JSON theo dấu `,`** trên `--messages '{"a":1,"b":2}'` (`domain.rs:171`); (6) không có alias `kage ws replay`/`connect`. |
| **6. Persistent / Reconnectable WS Repeater** | ✅ Connect / Disconnect / Reconnect giữ socket sống gửi nhiều lượt | ❌ `ws_replay.rs` luôn đóng sau `idle_ms` (`:404-406`) | ❌ Thiếu `ws.open` / `ws.connect` | ❌ Thiếu | ❌ Chỉ 1-shot `http.ws` | Không có RPC mở kết nối WS bền (standalone repeater-owned) đăng ký vào `ws_live` để gửi tương tác nhiều lượt bằng `ws.send` rồi đóng bằng `ws.close`. |
| **7. WS Intercept (cả `c2s` & `s2c`)** | ✅ Intercept C→S & S→C độc lập | ✅ `intercept.rs` (`InterceptPhase::Ws`) | ✅ `icpt.on --websocket` + `icpt.fwd --body [--body-base64]` + `icpt.drop` | ✅ `kage icpt on --websocket [--filter 'f.ws_from_client']` | ✅ Proxy › Intercept › WebSockets | Giữ/sửa/drop được cả 2 chiều `c2s` & `s2c`; tuy nhiên `icpt.on` & `ws_rules` **thiếu flag `--ws-dir c2s\|s2c`** (bắt buộc viết Rhai `--filter 'f.ws_from_client'` hoặc `'!f.ws_from_client'`, `icpt.rs:128-130, 455-469`). |
| **8. WS Match & Replace và Tamper Hooks (`c2s` / `s2c`)** | ✅ WS Match & Replace (C→S, S→C, Both) | ✅ `kage-rewrite` (`direction`) + `kage-hook` (`msg.direction`) | 🟡 `rewrite.add --phase ws_message` + `hook.add --phase ws_message` | 🟡 `rewrite add` thiếu `--direction`; `hook add` & `hook test` đủ | ✅ `match_replace.rs` + `hooks.rs` | `kage-rewrite` có `matchers.direction` (`c2s`/`s2c`), nhưng CLI `MATCH_OPTS` (`rewrite.rs:34-55`) **thiếu `--direction`** (phải truyền raw `--rule` JSON) và `rewrite.test` từ chối `ws_message` (`rewrite.rs:831`). `hook.add`/`hook.test` hỗ trợ đầy đủ `ws_message` (`--seq`, `--message`, `--from-server`, `rewrite.rs:994-998`). |
| **9. Đóng Live WS (`ws.close`)** | ✅ | ✅ `WsInject::Close` | ✅ `ws.close` (`ws.rs:373-390`) | ✅ `kage ws close ID [--code 1000 --reason R]` | 🟡 Chỉ trong WS Repeater (`ws.send type=close`), chưa có ở WS History | Kiểm tra chặt mã đóng RFC 6455 (`1000..=1003 \| 1007..=1014 \| 3000..=4999`) và lý do ≤123 byte. |
| **10. WebSocket Fuzzing / Intruder** | 🟡 Extension (Turbo WS / Hackvertor) | ⛔ Không có job kind riêng | 🟡 Chỉ tự viết Rhai (`job.start kind=script`) | 🟡 `kage job start script --source @ws_fuzz.rhai` | ⛔ Không có UI | `job.start` (`jobs.rs:1384-1388`) chỉ có 6 kind HTTP (`intruder`, `scan`, `crawl`, `script`, `authz`, `sequencer`); chưa có WS Intruder native. |

### 4.3. Tổng hợp các lỗ hổng & độ lệch trong CLI Contract (`crates/kage/src/`)

1. **[HIGH — SHADOWED VERBS] 8 Daemon RPC bị Clap top-level subcommand che khuất, KHÔNG gọi được bằng `kage <group> <verb>`**:
   - `crates/kage/src/main.rs:100` gắn `#[command(visible_alias = "history")]` lên `Cmd::Ls` → mọi lệnh bắt đầu bằng `kage history ...` đều bị Clap bắt vào `LsArgs` thay vì `Cmd::External`, làm **7 RPC không gọi được qua verb** (bắt buộc dùng `kage call` hoặc `kage exec`): `history.annotate`, `history.rm`, `history.get`, `history.match`, `history.message`, `history.body`, `history.request`. Đặc biệt `history.annotate` & `history.rm` (vừa thêm ở `7b923db` và có live event ở `9847bf9`) hoàn toàn không có CLI verb trực tiếp!
   - `crates/kage/src/verbs.rs:45-71` (`SessionCmd`) chỉ có `Open`/`Ls`/`Info`/`Close`/`Set`, **thiếu `Emit`** → che khuất **`session.emit`** (chỉ gọi được qua `kage call session.emit`).
2. **[HIGH — ARRAY COERCION BUG] `domain.rs:166-177` cắt nát chuỗi JSON/regex có dấu `,` trên các option kiểu `array`**:
   - Khi giá trị không bắt đầu bằng `[` và không chứa `: `, dấu cách hoặc `;`, `coerce()` gọi `text.split(',')`. Hệ quả: `kage http ws wss://t/ws --messages '{"op":"sub","id":1}'` bị cắt thành **2 frame hỏng** `["{\"op\":\"sub\"", "\"id\":1}"]`! Tương tự với `--grep`/`--extract` chứa quantifier regex `{1,5}` không có khoảng trắng!
3. **[HIGH — HIDDEN / UNDOCUMENTED GROUPS] 7 nhóm registry hoạt động nhưng thiếu khỏi `kage --help` (`crates/kage/src/main.rs:35-37`)**:
   - Thiếu: **`http`**, **`codec`**, **`compare`**, **`intruder`**, **`organizer`**, **`out`**, **`pool`**. Trong đó `http` chứa `kage http ws` (duy nhất để mở kết nối WS mới từ CLI) cũng không xuất hiện trong `skills/kage/SKILL.md` hay `README.md`.
   - Tương tự, `kage mcp --help` (`crates/kage/src/mcp/mod.rs:51-52`) liệt kê thiếu `codec` trong danh sách namespace của `--tools core` (thực tế `CORE` ở `mcp/tools.rs:24-27` gồm 14 namespace = **70 typed tools**).
4. **[MEDIUM — FLAG DRIFT] Clap wrappers bị rơi mất option của Daemon RPC**:
   - `kage ls` (`verbs.rs:135-175`) thiếu **`--body`**, **`--exclude-probes`**, **`--reveal`** so với `history.ls` (`crates/kage-daemon/src/fns/history.rs:779-797`); bảng TTY `LS_COLUMNS` (`verbs.rs:35-42`) không hiện cột `hl`/`note`; và cả backend `history.ls` chưa có filter theo `hl`/`note`.
   - `kage search` (`verbs.rs:226-248`) thiếu **`--reveal`** so với `history.search` (`history.rs:1185`).
   - `kage rewrite add --phase ws_message` thiếu **`--direction c2s|s2c`** trong `MATCH_OPTS` (`rewrite.rs:34-55`) dù engine hỗ trợ.
   - `kage icpt on --websocket` thiếu **`--ws-dir c2s|s2c`** (phải gõ Rhai `--filter 'f.ws_from_client'`).
5. **[MEDIUM — REMOTE & BINARY LIMITATIONS]**:
   - `crates/kage/src/client.rs:96` chỉ nối UDS local, chưa hỗ trợ nối remote daemon (và `kaged --control-tcp` giới hạn loopback).
   - `domain.rs:103-115` (`@FILE`) dùng `std::fs::read_to_string`, nên các lệnh cần binary payload (`ws.send --binary`, `icpt.fwd --body-base64`, `grpc.decode`) không đọc trực tiếp file nhị phân (phải tự base64 bên ngoài).

---

## 5. Đối chiếu tiến độ thực tế so với Spec nội bộ (`docs/design/00..09`)

| Tài liệu Spec | Khối lớn ĐÃ làm trong `app/src/` (`HEAD 9847bf9`) | Khối lớn trong Spec VẪN CHƯA có (0% hoặc mới stub) |
|---|---|---|
| `01-shell-and-navigation.md` | Title bar (Project + Intercept pill + Scope pill bấm được), Launcher wizard (radio groups + `Step 1/2 of 2`), Top Tab Bar (14 tab, `⌘1..9` + `⌘⌥I`), **Detachable Windows (12/14 tool đồng bộ `DefaultBrowser`/`Intercept`/Repeater tabs & không giật focus)**, Status bar, Event Log & All Issues drawers, Command Palette động, Inspector rail (read-only) & Context Menu | Pin/hide/reorder tabs, **Editable Inspector / Notes / Custom Actions rail**, **Global Search (`⌘⇧F`)**, đồng bộ `oast_unseen` khi Collaborator ở cửa sổ rời |
| `02-dashboard-and-scanner.md` | Dashboard Tasks sidebar, Live Audit/Capture cards, Job Pause/Resume/Cancel/Restart, Read-only Issue Advisory | **New Scan & Crawl Wizard (`job.start kind=scan`)**, Live Task config modal, `Audit items` sub-tab, **Issue Triage (`issue.set`/`add`)**, **Report Export Wizard (`issue.report`)** |
| `03-target-sitemap-scope.md` | 2-pane Site Map, Scope include/exclude + `scope.enforce`, Target › Issues, `Import API Definition…` (`import.spec`), Discover chọn Persona | `Crawl paths view`, 3-pane Site Map + branch context menus, **86-rule Issue Definitions catalog (`scan.rules`)**, Alert Filters UI (`scan.filter_*`), Live `Scope Check` & `Scope Audit` |
| `04-proxy-and-traffic.md` | Per-phase Intercept (`Req`/`Resp`/`WS`, đúng `Part`, skip-host, **restore `Content-Encoding`**), **History Triage + live events `history-rm`/`history-annotate`** (9 màu, Notes, Multi-select, Bulk Scope/Delete/Authz, Incremental Append 200k), WS History (4 filter debounced + hết bão RPC + `Load 1000 more` + `Truncated`), Structured Match & Replace, HAR Import/Export, Proxy › Hooks | Rewrite Trace pill (`rewrite.trace`), Match & Replace dry-run (`rewrite.test`), Proxy Settings sub-tab (multi-listeners/QUIC/DNS/mTLS/CA trust), lọc History theo Highlight/Note, `⌘A` & xóa từng exchange lẻ |
| `05-intruder.md` | Classic 4 attacks + Turbo Rhai + **Byte-offset `§§` (`offsets`, an toàn với `%s`)** + JSON `Auto §` + Persona + `Update Content-Length` | Generators (`file:`, `date:`, `chars:`), **Resource Pool (`pool.*`)**, **Grep-Match & Grep-Extract**, Baseline Diff, Result filter & table context menu, XML/multipart `Auto §` |
| `06-repeater-and-inspector.md` | HTTP, Blank WS tab (URL/headers, `To server`/`To client` cho live), gRPC & GraphQL (+Persona), **Saved tabs (`repeater.json`, flush lúc quit & adopt từ cửa sổ rời)**, Rename/Color/Duplicate/Reorder/`Move to new window` (cả 4 loại tab), History dropdown (giữ `tab.source`), Send options (`H1/H2/H3`/Fingerprint+Vault CL/Persona/Hooks/Timeout/Update CL), **Server-side Cancel**, Diff badge (+`Compare` tự mở tab) & Reflections (+tự scroll), Inspector (read-only), **Find & Replace an toàn + debounce/cancel** | **Tab Groups/Collections**, Drag-reorder, `Send Group` (sequence/single-packet), **Follow Redirects**, **Persistent WS Reconnect**, Inline Diff view, **Editable Inspector / Notes / Custom Actions** |
| `07-core-utilities.md` | Collaborator, Sequencer (+Persona), Decoder + Smart Decode + Rhai, Comparer cơ bản, Logger (+History Triage), Organizer (+bulk queue) | **Sequencer Entropy & FIPS Charts**, Decoder `Unbake` & full 105 ops, **Side-by-Side synchronized Diff**, Logger `Audit log` (`audit.ls`) & tìm theo Tool/Tag/Note |
| `08-kage-power-tabs.md` | `Browser` (+sync default profile), `Identity` (6 sub-tab + Send to Authz + mask/unfence/adopt), `Proxy › Hooks`, `gRPC`/`GraphQL` trong Repeater | **`Scripts` top-level tab** (`Rhai Exec REPL`, `Script Jobs`, `Snippet Library`, `Custom Scan Checks`), `graphql.recover` + schema browser, **Passkeys (`passkey.*`)**, **Vault Seal/Unseal/Reveal**, Browser CDP/Cookies/WebAuthn/Shot, `Captcha` UI |
| `09-settings-modals-shortcuts.md` | 9 trang Settings (`Global`/`Project` auto-save + nhảy đúng trang khi lỗi parse + giữ edits khi lỗi validate + `Reset preferences` sync live views), Detachable windows, Command Palette, `⌘1..9` + `⌘⌥I` | Multi-listeners/QUIC/DNS/WireGuard/mTLS/PKCS#11 UI (`net.*`), CA Keychain Trust UI, **MCP/Agent Approval Queue**, **Custom Hotkeys**, **`.kpack` Export (`pack.export`)** & Linked Projects |

---

## 6. Danh sách lỗi cụ thể, giới hạn cứng & điểm nghẽn (Đã kiểm chứng trên `HEAD 9847bf9`)

### 6.1. Toàn bộ cụm bug P0 Crash/High/Medium từ lần 3 (`52010ad`) ĐÃ ĐƯỢC SỬA trong `4f1b785..9847bf9`

- ✅ **[CRITICAL — ĐÃ SỬA]** Panic trong `FindBar::replace_one` khi text co ngắn → `expand_at()` kiểm tra bounds & UTF-8 boundary + match range (`app/src/find.rs:118-131, 426-429`).
- ✅ **[HIGH — ĐÃ SỬA]** Hồi quy `watch_target` làm mất chọn match kế tiếp của `replace_one`, regex không debounce/cancel, và literal `FindBar` / Reflections không scroll tới match #1 → `cx.defer_in` (`find.rs:436-440`), `query_debounce` 150ms + `stop: Arc<AtomicBool>` (`:65-67, 91, 170-176, 303-319`), `set_selected_range` (`:291-297`).
- ✅ **[HIGH — ĐÃ SỬA]** Sai `Content-Length` khi Repeater gửi `Browser fingerprint` + vault placeholders → `wire_raw(&r, &e)` trong `build_draft` (`crates/kage-daemon/src/fns/http.rs:232-240`).
- ✅ **[HIGH — ĐÃ SỬA]** `Repeater::go_to` ghi đè `tab.source` làm hỏng `Browser fingerprint` → tách `fill_request` giữ nguyên `tab.source` (`app/src/repeater.rs:993-1039, 1418`).
- ✅ **[HIGH — ĐÃ SỬA]** Mất dữ liệu Repeater lúc thoát app trong cửa sổ debounce 1s, và không lưu khi đổi tab / toggle `Update Content-Length` / đóng cửa sổ rời → `Desktop::shutdown` gọi `close_detached` (adopt tab) + `flush_repeater` (`desktop.rs:628-631`, `tool_window.rs:165-186, 224-227`), `activate` & `Edited` gọi `changed()` (`repeater.rs:785, 892`, `message.rs:1650`).
- ✅ **[HIGH — ĐÃ SỬA]** Intruder `offsets` hỏng nếu raw request có sẵn literal `%s` → theo dõi chỉ mục `fixed` và khôi phục `%s` vào combos / bỏ khỏi `words` (`crates/kage-daemon/src/fns/jobs.rs:298-300, 394-401, 1900-1923`).
- ✅ **[HIGH — ĐÃ SỬA]** Lọc WS History rơi vào bão RPC `limit: 1` → giữ `WS_ROWS_PER_REQUEST` khi `ws_filtered(cx)` bật (`app/src/proxy.rs:2598-2603`).
- ✅ **[HIGH — ĐÃ SỬA]** Desktop bỏ qua `"history-rm"` và thiếu event `"history-annotate"` → phát event ở `crates/kage-daemon/src/fns/history.rs:872-877`, tiêu thụ qua `events_seq` trong `app/src/live.rs:398, 453-459, 593-618`, cập nhật `Traffic` (`desktop.rs:988-994`) & `sync_selection`/`note_refill` mọi `HistoryPane` (`history/table.rs:919, 1280-1315`).
- ✅ **[HIGH — ĐÃ SỬA]** Lệch trạng thái giữa cửa sổ chính và cửa sổ rời → `ToolEntity::default_browser` cập nhật cả `BrowserView` (`tools.rs:244-250`, `browser.rs:366-371`), đồng bộ `Intercept` giữa các cửa sổ `Proxy` (`desktop.rs:751-761`, `tools.rs:254-265`), `ToolWindow::forward` không giật focus với `OpenBrowser`/`ToggleIntercept`/`RefreshLive` (`actions.rs:123-131`, `tool_window.rs:30-38`), `Reset preferences` đồng bộ live views (`settings.rs:321-322`).
- ✅ **[MEDIUM — ĐÃ SỬA]** Repeater `Hooks` (`hook_headers`, `hooks_host_conflict`, ẩn Protocol, `repeater.rs:220-270, 1885-1901`), nút `Compare` tự mở tab Comparer (`repeater.rs:1483`, `desktop.rs:764-767`), `Cancel` hủy thật task/RPC (`shared.rs:167-201, 241-260`, `repeater.rs:1303`), `Move to new window` đủ 4 loại tab (`repeater.rs:1171-1187`), WS Repeater `replay_outcome` & `poll_failed: Option<String>` (`ws_repeater.rs:129-150, 349-368`), bulk `Send to Organizer` queue (`organizer.rs:91, 350-392`), vô hiệu hóa bulk `Send to Decoder` (`history/table.rs:462-463`), Intercept `forward_edit` giữ `Content-Encoding` (`crates/kage-proxy/src/intercept.rs:971-984`), `LineEnds` chỉ gắn cho HTTP (`message.rs:523, 899`), `forget_selection` hủy debounce (`message.rs:635`), `Load full` cho Pretty/Protobuf growth (`message.rs:789, 1608-1609`), và `kage_settings.rs` nhảy đúng `page_of` + giữ edits khi lỗi (`kage_settings.rs:447-454, 517-520`).

### 6.2. Bug & lỗ hổng mới phát hiện trong CLI & Daemon WS Contract (`HEAD 9847bf9`)

1. **[HIGH — CLI DATA CORRUPTION] `domain.rs:166-177` cắt nát JSON / regex có dấu `,` trên tham số kiểu `array`**: `kage http ws wss://t/ws --messages '{"op":"sub","id":1}'` bị tách thành 2 frame sai cú pháp (cũng ảnh hưởng `--grep`/`--extract` có `{m,n}`).
2. **[HIGH — CONTRACT BUG] `http.ws` khai báo `.takes_secrets()` (`crates/kage-daemon/src/fns/http.rs:924`) nhưng KHÔNG mở rộng placeholders**: `{{secret:}}`, `{{acct:}}`, `{{oast}}`, `{{mail:}}` được gửi nguyên văn ra wire trong cả `set_header` và `messages` (trái với `ws.send` tại `ws.rs:344-347` và `http.send`).
3. **[HIGH — CLI SHADOWING] 8 Daemon RPC không gọi được bằng `kage <group> <verb>`**: `history` bị `visible_alias = "history"` trên `Cmd::Ls` che mất **7 RPC** (`history.annotate`, `history.rm`, `history.get`, `history.match`, `history.message`, `history.body`, `history.request`, `crates/kage/src/main.rs:100`), và `Cmd::Session` thiếu `Emit` che mất **`session.emit`** (`crates/kage/src/verbs.rs:45-71`).
4. **[MEDIUM — ENGINE/RPC MISMATCH] `http.ws` (`http.rs:964`) hardcode `binary: false, delay_ms: 0`**, bỏ phí khả năng gửi binary frame và delay giữa các frame vốn đã cài sẵn trong `crates/kage-proxy/src/ws_replay.rs:52-58`; `--from` chỉ chép 5 header cứng (`http.rs:951`); chưa có `persona`, `timeout`, hay persistent WS session (`ws.open`/`ws.connect`).
5. **[MEDIUM — CLI DRIFT]**:
   - `kage --help` (`crates/kage/src/main.rs:35-37`) thiếu 7 nhóm hoạt động (`http`, `codec`, `compare`, `intruder`, `organizer`, `out`, `pool`); không có alias `kage ws replay`/`connect`.
   - `kage ls` (`verbs.rs:135-175`) thiếu `--body`, `--exclude-probes`, `--reveal`; `kage search` (`:226-248`) thiếu `--reveal`; `kage mcp --help` (`mcp/mod.rs:51-52`) liệt kê thiếu `codec` trong `core`.
   - `kage rewrite add --phase ws_message` thiếu flag `--direction` trong `MATCH_OPTS` (`rewrite.rs:34-55`) và `rewrite.test` từ chối `ws_message` (`:831`); `kage icpt on --websocket` thiếu flag `--ws-dir`.
   - `kage` CLI (`client.rs:96`) UDS-only; `@FILE` (`domain.rs:103-115`) không đọc được file binary raw.

### 6.3. Bug & điểm nghẽn cũ ở Desktop App VẪN CHƯA SỬA

1. **3 bảng `Grid` vẫn thiếu typed sort thời gian**: `WS Repeater` `Time` (`app/src/ws_repeater.rs:240, 441-453`), `Identity › Secrets` `Updated` (`app/src/identity/secrets.rs:114, 274-283`) và `Vault audit` `Time` (`secrets.rs:121, 304-314`).
2. **5 lỗi cũ trong `app/src/httpx.rs`**: `target_url` nối thiếu `/` trên target tương đối (`:295-302`), `split()` hỏng trên mixed line endings `\r\n\n`/`\n\r\n` (`:16-27`), `Snippet::Raw` bỏ qua `update_length` (`:235-237`), `Snippet::Python` ghi đè header trùng & lỗi `UnicodeEncodeError` với body non-Latin1 (`:262-279`), `Snippet::Curl` xuất `-H 'Name: '` thay vì `-H 'Name;'` (`:249-253`).
3. **Shell, Event Log, Settings, Dashboard, Theme, Logger**:
   - Event Log vẫn lệch giờ UTC ở bảng (`app/src/shell.rs:590`) vs Local ở detail (`:784`) và filter `e.kind` vẫn case-sensitive (`app/src/events.rs:102`).
   - `Typeset` constants vẫn dùng px cố định không scale theo `ui_size` (`app/src/theme.rs:46-78`).
   - `Dashboard › Live capture › Recent requests` vẫn là 100 dòng tĩnh không click được (`app/src/dashboard.rs:871-941`).
   - `Logger` search vẫn bỏ qua `Tool`/`Origin`, `Tag` và cả `Note` (`app/src/logger.rs:84-88`).
   - `Layout & startup` vẫn không có cài đặt startup nào (`app/src/settings.rs:492-510`); `oast_unseen` bỏ qua Collaborator ở cửa sổ rời (`app/src/desktop.rs:1008-1011`).
4. **Identity, WS Repeater, MessageView, Find & API Client nhỏ còn sót**:
   - `identity/recorder.rs:474-507` vẫn để mở dropdown profile/account & ô URL khi đang ghi; `identity/mail.rs:91, 496-539` dùng chung `action_task` làm quay spinner nhầm nút; `identity/authz.rs:662` vẫn hiện `Status: 0` trên dòng lỗi.
   - `ws_repeater.rs:312, 511` vẫn trùng slot `self.load` và cắt cứng `limit: 200` ở `load_replay` (`:656`).
   - `message.rs:358-360` vẫn báo sai tổng byte khi Pretty-print body bị cắt ở 1 MiB; `api_client.rs:673` in raw JSON quotes (`"Introspection: \"post-json\""`); `pretty.rs:353-365, 427-430` còn lỗi `</script>` trong chuỗi & JS minify sau license comment.
   - Rất nhỏ ở `find.rs`: gõ regex (`:170-176`) chưa set `bar.stop.store(true, Relaxed)` ngay (đợi 150ms tới khi `search` chạy), và `replace_all` regex (`:455-460`) chưa `defer_in` nên highlight cũ trễ 150ms mới xóa.

---

## 7. Lộ trình đề xuất ưu tiên (Prioritized Roadmap — Cập nhật sau `9847bf9`)

### P0 — Vá hợp đồng CLI / WebSocket Repeater & dọn sạch lỗi tồn đọng Desktop (3–5 ngày)
> Mục tiêu: Đóng nốt cụm lỗi vặt Desktop (Mục 6.3) và vá toàn bộ lỗ hổng CLI Contract + WebSocket Repeater (Mục 4 & 6.2) trước khi xây các module UI lớn.

1. **Vá hợp đồng CLI & WebSocket Repeater (Mục 4.2 & 6.2):**
   - `crates/kage/src/domain.rs:166-177`: không cắt `,` nếu chuỗi là JSON object `{...}` (hoặc hỗ trợ lặp `--messages` an toàn hơn); thêm `@raw:FILE` hoặc đọc binary trực tiếp cho option base64/binary.
   - `crates/kage/src/main.rs` & `verbs.rs`: gỡ shadow `history.*` (tách `kage history <verb>` hoặc thêm `kage annotate`/`kage rm` + `kage session emit`), bổ sung 7 nhóm thiếu vào `after_help`, thêm `--body`/`--exclude-probes`/`--reveal` vào `kage ls` và `--reveal` vào `kage search`, sửa `mcp/mod.rs` help thêm `codec`.
   - `crates/kage-daemon/src/fns/http.rs` (`http.ws`) & `ws.rs`:
     - Mở rộng `http.ws`: expand placeholders (`{{secret:}}`/`{{acct:}}`/`{{oast}}`/`{{mail:}}`), nối `binary` & `delay_ms` xuống `ws_replay.rs`, thêm `persona` & `timeout`, giữ đủ custom headers khi `--from`, thêm alias CLI **`kage ws replay`** / **`kage ws connect`** và tài liệu hóa trong `SKILL.md`.
     - Nâng cấp `ws.send`: thêm `--from-seq N` (repeat trực tiếp frame đã ghi theo hướng chọn) và `--wait MS` (đợi/trả về frame reply).
     - Bổ sung **Persistent WS Repeater (`ws.open` / `ws.connect`)**: mở kết nối WS mới và đăng ký vào `ws_live` để cả CLI (`ws.send` nhiều lượt) lẫn Desktop UI (`Connect`/`Disconnect`/`Reconnect`) tương tác bền như Burp Suite Pro.
   - `crates/kage-daemon/src/fns/rewrite.rs` & `icpt.rs`: thêm `--direction c2s|s2c` cho `rewrite.add --phase ws_message` và `--ws-dir c2s|s2c` cho `icpt.on --websocket`.
2. **Dọn nốt cụm bug vặt Desktop (Mục 6.3):**
   - Thêm `.sort_key` cho 3 bảng `Grid` (`ws_repeater`, `secrets`, `vault audit`), sửa 5 lỗi `httpx.rs`, sửa Event Log UTC/Local & `e.kind`, sửa `Logger` tìm được `Tool`/`Tag`/`Note`, sửa `Typeset` scale theo `ui_size`, sửa `oast_unseen` với Collaborator cửa sổ rời, khóa form `recorder.rs` khi đang ghi, tách `action_task` ở `mail.rs`, sửa `authz.rs` `Status: 0`, tách `self.load` & gỡ cắt 200 ở `ws_repeater.rs`, và sửa `api_client.rs:673`.

### P1 — Mở khóa cụm Backend giá trị cao nhất còn lại trên Desktop (2–4 tuần)
> Mục tiêu: Đưa độ phủ RPC Desktop từ **57,8% lên >85%**, xóa bỏ khoảng cách lớn nhất so với Burp Suite Pro & Caido.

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
   - `rewrite.test` (mở rộng hỗ trợ `ws_message`) & `rewrite.trace`, `scope.check` & `scope.audit`, `graphql.recover` + schema tree, `oast.ls`, `ws.close` trong WS History, `codec.unbake` + mở rộng đủ 105 ops trong Decoder, `pack.export`/`show`, `audit.ls` trong Logger.

### P2 — Ergonomics & Scale ngang Burp Pro & Caido (1–2 tháng)
> Mục tiêu: Đạt chuẩn công cụ chuyên nghiệp cho pentest quy mô lớn & tùy biến sâu.

1. **Bidirectional Editable Inspector + HTML Render Preview + Hex Editor**:
   - Sửa trực tiếp Headers/Query/Body Params/Cookies/JWT trong Inspector rail (tự serialize lại request), thêm tab **Render** (HTML preview) và Hex editor sửa byte trực tiếp trong `MessageView`.
2. **HTTPQL-style Full-Text Query Bar, Lọc Highlight/Note & Saved Filter Presets**:
   - Thêm filter `hl:`/`note:` ở cả daemon `history.ls`, CLI `kage ls` và Desktop UI; mở rộng query bar tìm `req.headers`, `req.body`, `resp.headers`, `resp.body`, `origin:`, `tls:`, `protocol:` kèm autocomplete, **Saved Filter Presets**, `⌘A` Select All, xóa từng exchange lẻ, và `Remove from scope`.
3. **True Streaming Push cho Traffic & WebSocket lớn**:
   - Bật streaming push exchange từ `kaged` thay vì poll 1s (`exchanges: false`), tách danh sách WS live socket khỏi `Traffic.rows`, và thêm toggle `Update Content-Length` cho `Intercept` xuống tận wire.
4. **Top-level `Scripts` Workbench (vượt Burp Bambdas & Caido Workflows)**:
   - Gom `Tamper Hooks` + `Live Taps` + bổ sung **Rhai Exec REPL** (`kage exec` + `kage ref`), **Script Jobs** (`job.start kind=script`), **Snippet Library**, và **Custom Scan Checks**.
5. **Repeater Tab Groups / Collections + Single-Packet Attack + Follow Redirects + Persistent WS Repeater UI**:
   - Nhóm tab theo thư mục/màu, kéo thả sắp xếp tab, `Send Group` (sequence, parallel, HTTP/2–3 single-packet race condition), Follow Redirects, và giao diện `Connect`/`Disconnect`/`Reconnect` + Hex/Pretty/Inspector/Cancel cho WS Repeater (nối `ws.open`).
6. **Environments (`{{env}}`) & Hosted Wordlists**:
   - Biến môi trường nhẹ Dev/Staging/Prod + trình quản lý Wordlists nằm trong ranh giới confinement (DR-3).
7. **Networking, CA Trust, Browser CDP & 3-Pane Site Map**:
   - Multi-Listeners UI (HTTP, SOCKS5/UDP, Reverse, QUIC/H3, DNS), **One-click CA Keychain Trust/Export**, CRUD mTLS/PKCS#11 (`net.*` 13 RPC), **Browser CDP Inspector** (`browser.*` 10 RPC còn lại), và **3-Pane Site Map** có branch context menu & issue badges.

### P3 — Hệ sinh thái, Đa nền tảng & AI (Dài hạn)
> Mục tiêu: Cạnh tranh trực diện với Caido Remote/Plugins/Shift AI và Burp Enterprise/BApp/Burp AI.

1. **Remote Daemon Connection (CLI + Desktop)**: Hỗ trợ cả `kage` CLI và `kage-desktop` kết nối tới `kaged` từ xa qua gRPC/TLS hoặc SSH tunnel (mở rộng cơ chế `--control-tcp` hiện mới chỉ bind loopback).
2. **Cross-platform Linux & Windows cho Desktop**: Gỡ ràng buộc `#[cfg(target_os = "macos")]` và các API Unix-only.
3. **Tab Customization & Custom Hotkeys**: Ẩn/hiện/kéo thả/pin tab và trình cấu hình phím tắt tùy biến.
4. **In-App AI Copilot & MCP Agent Approval UI**: `Explain selection`, `Generate Rhai Filter / Hook / Payload`, `Edit Request with AI` trong Repeater, và giao diện duyệt yêu cầu từ coding agent (`kage mcp --approve`).
5. **Plugin / Extension SDK & Community Hub**: Đóng gói và chia sẻ Rhai recipes, Tamper hooks, Custom scan checks và Custom Actions.
