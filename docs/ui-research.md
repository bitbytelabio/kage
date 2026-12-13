# Kage Desktop UI & CLI Contract Research & Gap Audit (vs. Burp Suite Pro & Caido)

> **Phạm vi audit (Re-audit lần 5):** Toàn bộ source code `kage-desktop` (`app/src/`, **59 file committed, 47.707 LOC**; +1 sửa đổi staged nhỏ 5 LOC tại `app/src/intruder.rs`), workspace mới **`crates/kage-query/`** (**4 file, 1.286 LOC** + `query.pest`), và toàn bộ **CLI / MCP / Daemon Contract** (`crates/kage/src/`, **18 file, 6.455 LOC**; `crates/kage-daemon/src/cli.rs` & `fns/`, **36 file, 24.476 LOC, 204 RPC / 40 namespaces**), đối chiếu với `crates/kage-proxy/`, `crates/kage-engine/`, `crates/kage-scan/` (**52 active checks / 91 active rules + 19 passive scripts / 111 passive rules**), `docs/design/`, `skills/kage/SKILL.md`, cùng bộ tính năng thực tế của **Burp Suite Professional (2025–2026)** và **Caido (2025–2026)** trên **`HEAD c60f481`**.
>
> **Tiến độ qua 5 mốc audit:**
> - **Lần 1 (`cd3b74d`):** 42 file · ~25.174 LOC · 66 / 197 RPC (33,5%) · 13 tab (+`Identity` WIP)
> - **Lần 2 (`e0f228d`, +2 commit):** 57 file · 38.427 LOC · 113 / 197 RPC (57,4%) · 14 tab (11/14 detachable)
> - **Lần 3 (`52010ad`, +14 commit):** 57 file · 42.969 LOC · 115 / 199 RPC (57,8%) · 14 tab (12/14 detachable) · phát hiện 10 cụm bug hồi quy Crash/High/Medium
> - **Lần 4 (`9847bf9`, +2 commit):** 57 file · 43.864 LOC · 115 / 199 RPC (57,8%) · đóng sạch cụm bug P0 lần 3, revamp Startup Wizard, live events `history-rm`/`history-annotate`, mở rộng audit CLI Contract & WS Repeater
> - **Lần 5 (`HEAD c60f481`, +7 commit `b5b6310..c60f481`):** **59 file · 47.707 LOC** (+5.441/-1.598 LOC trong `app/src/`; +14.392/-2.289 LOC qua 120 file toàn repo) · **127 / 204 RPC (62,3%)** (**14 Full · 16 Partial · 3 Unexposed(cfg) · 7 Unexposed(0%)**) · **5 / 7 `job.start` kinds** · bổ sung **`kage-query`** dùng chung + **`"All history"`** + **push feed (`rows: true`)**, **`Target › Issue definitions`** (`6/10 scan.*`), **Persistent Owned WebSockets (`ws.open`)** + **WebSocket Intruder (`ws_intruder` + `ws_transcript.rs`)** + **Frame Viewer (`MessageView` `frame_mode`)**, **Inline Response Diff (`diff`)** + **Reflections mở rộng**, **Intercept `keep_length`/`reencode`/`icpt.annotate`/`--ws-dir`**, **Match & Replace `rewrite.test` + `rewrite.trace`**, **PortSwigger URL Bypass & XSS Cheat Sheet + Browser-traced DOM checks**, và đóng gần như toàn bộ cụm lỗi CLI Contract lần 4 (hết shadow `history.*`/`session.emit`, `--remote`/`--token-file`, `@b64:FILE`, sửa cắt dấu `,`, dynamic `after_help`, `ws replay`/`connect`).
>
> **Nguyên tắc:** 100% bám theo code thực tế trên `HEAD c60f481`, không tính tính năng mới chỉ nằm trên tài liệu thiết kế (`docs/design/`). Mọi nhận định đều gắn tham chiếu `path:line` đã kiểm chứng.

---

## 1. Tóm tắt điều hành (Executive Summary)

### 1.1. Bức tranh hiện tại & tiến độ qua 5 mốc audit

| Chỉ số | Lần 1 (`cd3b74d`) | Lần 2 (`e0f228d`) | Lần 3 (`52010ad`) | Lần 4 (`9847bf9`) | Hiện tại (`HEAD c60f481`) | Ghi chú |
|---|---:|---:|---:|---:|---:|---|
| **UI Framework & Nền tảng** | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, **macOS-only** | `app/src/main.rs:1-18` chặn Linux/Windows; thêm dep `kage-query` (`app/Cargo.toml`) |
| **Quy mô `app/src/`** | 42 file · ~25.174 LOC | 57 file · 38.427 LOC | 57 file · 42.969 LOC | 57 file · 43.864 LOC | **59 file · 47.707 LOC** | +2 file mới: `issue_defs.rs` (632), `ws_transcript.rs` (266) (+5 LOC staged ở `intruder.rs`) |
| **Top-level Tool Tabs** | 13 (+`Identity` WIP) | 14 (11/14 rời) | 14 (12/14 rời) | 14 (12/14 rời) | **14 tab (12/14 rời)** | `Target` thêm sub-tab thứ 4 **`Issue definitions`** (`shell.rs:1306-1323`); mở app không mở sẵn drawer (`desktop.rs:548`) |
| **Độ phủ Daemon RPC (Desktop)** | **66 / 197 (33,5%)** | **113 / 197 (57,4%)** | **115 / 199 (57,8%)** | **115 / 199 (57,8%)** | **127 / 204 (62,3%)** | +13 RPC mới nối, `-1` (`http.ws` thay bằng `ws.open`); còn **77 / 204 (37,7%)** chưa nối |
| **Độ phủ Namespace (40)** | 6F · 11P · 23U | 12F · 16P · 12U | 12F · 16P · 12U | 12F · 16P · 12U | **14 Full · 16 Partial · 10 Unexposed** | `diff`, `rewrite`, `ws` đạt 100%; `scan` lên 6/10; `http` 1/2; 3/10 Unexposed chỉnh qua `config.set` |
| **`job.start` Kinds từ UI** | 3 / 6 | 4 / 6 | 4 / 6 | 4 / 6 | **5 / 7** (`crawl`, `intruder`, `ws_intruder`, `sequencer`, `authz`) | Backend thêm `ws_intruder`; UI vẫn còn thiếu **`scan`** và **`script`** |
| **Scanner Engine (`kage-scan`)** | 48 active / 86 rules | 48 / 86 | 48 / 86 | 48 / 86 | **52 active (91 rules) + 19 passive (111 rules)** | 163 mục trong `scan.rules`; thêm browser-traced DOM XSS/redirect/postMessage, dangling-markup, PP gadgets, PortSwigger URL & XSS cheat sheets |
| **CLI & MCP Contract (`crates/kage/`)** | *(chưa audit)* | *(chưa audit)* | *(chưa audit)* | 18 file · 6.054 LOC · 199 RPC | **18 file · 6.455 LOC · 204 RPC** | **0 RPC bị shadow**; dynamic `after_help`; `--remote`/`--token-file`; MCP **75 core (+6=81) / 204 all (+6=210)**; còn 8 độ lệch nhỏ (Mục 4.7) |

### 1.2. Các bước nhảy vọt lớn ở `b5b6310..c60f481` (7 commit, +14.392 / -2.289 LOC)

1. **Shared Query Language (`kage-query`), `"All history"` & Real-Time Push Feed (`e8fc7cc`, `b5b6310`)**:
   - Ra mắt crate **`crates/kage-query/`** (4 file, 1.286 LOC + `query.pest`) dùng chung hoàn toàn giữa `kaged` (`history.ls --q`, `history.query`), CLI (`kage ls --q`) và Desktop (`Proxy › HTTP history` & `Logger`): hỗ trợ boolean `AND`/`OR`/`NOT`/`-term`/`( )`, **18 metadata keys** (`host:`, `method:`, `status:`, `ext:`, `mime:`, `class:`, `tag:`, `tool:`/`origin:`, `path:`, `url:`, `query:`, `len:`, `id:`, `parent:`, `hl:red|any|none`, `note:text|any|none`, `params:yes`, `edited:yes`), và **9 header/body deep keys** (`req:`, `resp:`, `body:`, `header:`, `reqbody:`, `respbody:`, `reqheader:`, `respheader:`, `any:`) có `/regex/` (`crates/kage-query/src/lib.rs:484-497, 637-686`).
   - Đánh giá 3 trạng thái (`Tri::Yes/No/Unknown`) giúp Desktop tự gửi batch `history.query` lên `kaged` cho điều kiện header/body (`app/src/history/table.rs:1379-1452`), đồng thời thêm chế độ **`All history`** trong `Proxy › HTTP history` (`proxy.rs:2607`, `history/table.rs:2294-2332`) truy vấn phân trang toàn bộ DB `kaged` vượt giới hạn 200k dòng RAM.
   - Chuyển sang **True Streaming Push** cho exchange mới: `WatchReq { rows: true }` (`app/src/live.rs:462, 493-499`) đẩy trực tiếp các dòng mới xuống Desktop; polling fallback giảm từ 1s xuống `HISTORY_RECONCILE = 30s` (`live.rs:31`).
   - Thêm cột **`Edited` (`✎`)** + thanh xổ **`Rewrite trace (n)`** nối `rewrite.trace` (`history/table.rs:107-184, 1943-1996, 2419-2450`) và nâng cấp History Detail Pane có thanh Note + Req/Resp co giãn (`history/table.rs:2454-2487`).
2. **WebSocket Suite 2.0: Persistent Owned Sockets, Frame Viewer & WebSocket Intruder (`e8fc7cc`)**:
   - Backend bổ sung **`ws.open`** (`crates/kage-daemon/src/fns/ws.rs:347+`, `crates/kage-proxy/src/ws_client.rs`, 348 LOC) mở socket WS bền do `kaged` quản lý (tối đa 32/session), hỗ trợ `--from`, `--set-header`, `--persona`, `--hooks`, `--fingerprint`, `--timeout`, tự ghi nhận 2 chiều như proxied WS; nâng cấp **`ws.send`** thêm `--from-seq` & `--wait MS` (tối đa 30s), **`ws.close`** thêm `--to server|client`, và **`ws.ls`** thêm `--all`/`--live`/`--url`/`--limit`/`--cursor`.
   - **`WsRepeater` (`app/src/ws_repeater.rs`, 1.169 LOC)** đại tu toàn diện: có **`Connect` / `Disconnect` / `Reconnect` / `Cancel`** (`:600-679, 896-934`), cột `Conn` (`proxied` / `#1`, `#2`), chọn `Persona` / `Hooks` / `Browser fingerprint`, trang `PAGE = 1000` tự phân trang, sửa `.sort_key(5, m.ts)` (`:546`) & tách slot `load`/`select_load` (`:213-215`), và cả editor lẫn viewer dùng **`MessageView` `frame_mode`** (`message.rs:616-672`, `inspector.rs:181-206`) → có đầy đủ Pretty JSON / Raw / Hex (decode binary base64) / Inspector JSON / Find & Replace!
   - **WS History (`app/src/proxy.rs`)** chuyển sang `ws.ls --all` phân trang (`WS_SOCKETS_PER_PAGE = 200`, độc lập hoàn toàn khỏi `Traffic.rows`), thêm `Close connection` (`ws.close`, `:2960`), trang 1.000 message, và `MessageView` `frame_mode` (`:923`).
   - **WebSocket Intruder (`job.start kind=ws_intruder`)** + **`WsTranscript` (`app/src/ws_transcript.rs`, 266 LOC)**: tab Intruder thêm chế độ thứ 3 `WebSocket` (`intruder.rs:40, 808-910`) với `plain_positions` `§§`, `Auto §` JSON frame, handshake headers, prelude frames, `idle_ms`, và xem toàn bộ transcript frame của từng kết quả.
3. **Target › Issue Definitions, Scanner Engine 52 Checks & PortSwigger Cheat Sheets (`e8fc7cc`, `9a8c368`, `553f9d2`, `c60f481`)**:
   - Ra mắt **`app/src/issue_defs.rs` (632 LOC)** gắn vào `Target › Issue definitions` (`shell.rs:1310-1322`), Command Palette (`actions.rs:460-464`) và `Settings › Scanner` (`kage_settings.rs:945-950`), nối trọn **6 RPC**: `scan.rules`, `scan.enable`, `scan.disable`, `scan.filter_ls`, `scan.filter_add`, `scan.filter_rm`.
   - Engine `kage-scan` mở rộng lên **52 active checks** (45 `Exchange` + 7 `Host`) phủ **91 active rules** (thêm browser-traced `dom-xss`, `dom-redirect`, `postmessage` gọi `browser.trace` và `dangling-markup`) + **19 passive scripts** phủ **111 passive rules** (thêm `dom.prototype_pollution_gadget` phát hiện thư viện gadget từ XSS cheat sheet).
   - Nhúng **PortSwigger URL Validation Bypass Cheat Sheet** (`scan.url_bypass`, generator `url:LIST[:TAG[:ATTACKER[:ALLOWED]]]`) và **PortSwigger XSS Cheat Sheet** (`scan.xss_cheatsheet`, generator `xss:CATEGORY[:BROWSER[:INTERACTION]]`), đã nối thẳng vào menu Payload Types của Desktop Intruder (**5 loại**, `intruder.rs:69-112`) và nối vào các active checks (`redirect`, `ssrf`, `cors`, `xss`, `csti`).
4. **Repeater Inline Diff & Reflections, Intercept Full Fidelity, Match & Replace Dry-Run (`e8fc7cc`)**:
   - **Repeater (`app/src/repeater.rs`, 2.600 LOC):** thêm toggle **`Diff`** nội tuyến gọi RPC `diff` (`side: "res", text_diff: "line"`, vẽ bằng `comparer::diff_lines`, `:1550-1600, 1993-2025, 2196-2212`) và mở rộng `reflection_values` (`:309+`) sang cả **cookie, custom header, path, multipart, XML** kèm nhãn nguồn (`{label} — {count}× ({source})`).
   - **Intercept (`app/src/proxy.rs`, `crates/kage-proxy/src/intercept.rs`, `crates/kage-engine/src/forward/`):** nối trọn vẹn **`Update Content-Length` (`keep_length`)** và **`Re-encode (<coding>)` (`reencode`)** từ editor xuống tận wire (`proxy.rs:447, 948, 1754-1757`, `icpt.rs:651`, `intercept.rs:1112-1123`, `forward/request.rs:184-242`, `forward/response.rs:128`), thêm **Highlight & Note khi đang giữ (`icpt.annotate`)** (`proxy.rs:742-799, 2007-2018`), và dropdown **WS Direction (`Both`/`To server`/`To client`, `--ws-dir`)** (`proxy.rs:64, 2300-2319`).
   - **Match & Replace (`app/src/match_replace.rs`, 1.557 LOC):** thêm **Test panel (`rewrite.test`)** chạy dry-run cho cả HTTP lẫn `ws_message` (`:550-625`), thêm picker `Scope` (`in`/`out`) và WS `Direction` (`c2s`/`s2c`).
   - **MessageView (`app/src/message.rs`):** căn phải nhóm nút toolbar để tự xuống dòng gọn thay vì đè lên nhau (`:1799-1806`).
5. **Vá gần như toàn bộ cụm lỗi CLI Contract lần 4 (`e8fc7cc`)**:
   - Gỡ `visible_alias = "history"` trên `Cmd::Ls` và thêm `SessionCmd::Emit` → **0 / 204 RPC bị Clap che khuất** (`main.rs:474-492`).
   - `domain::after_help()` sinh động toàn bộ 39 nhóm + `send`/`diff` từ registry (`domain.rs:86-94`, `main.rs:180`); `mcp/mod.rs:51-53` đã liệt kê đủ `codec`.
   - Bổ sung **`--remote HOST:PORT` + `--token-file PATH`** (`KAGE_REMOTE`, `KAGE_REMOTE_TOKEN`, `KAGE_REMOTE_TOKEN_FILE`) qua gRPC TCP + Bearer token (`main.rs:59-69`, `client.rs:110-195`).
   - Sửa `domain::coerce()` với `is_word_list()` (giữ nguyên JSON & regex `{m,n}`), thêm **`@b64:FILE`** (`domain.rs:143-172`), thêm alias **`kage ws replay`** & **`kage ws connect`** (`domain.rs:22-23`), sửa **`http.ws`** expand placeholders + nối `binary`/`delay_ms`/`persona`/`timeout` + chép đủ headers (`http.rs:922-1079`), và nâng cấp **`kage ls`** (`--q`, `--hl`, `--note`, `--body`, `--exclude-probes`, `--reveal`, cột `HL`/`NOTE`) & **`kage search`** (`--reveal`).

### 1.3. 3 nhóm khoảng trống lớn nhất CÒN LẠI (Desktop + CLI Contract)

1. **Desktop UI — Cụm Backend giá trị cao vẫn chưa nối (77 / 204 RPC, 37,7%)**:
   - **Active Scan Launcher (`job.start kind=scan`, `scan.points`, `scan.probe`) & Issue Triage / Report Export (`issue.set`, `issue.add`, `issue.report` SARIF/HTML/MD/JSON):** Dù `Target › Issue definitions` đã lên sóng (6/10 `scan.*`), Dashboard vẫn **chưa khởi chạy được Active Scan**, và mọi danh sách Issues vẫn **read-only 100%** không triage/export được.
   - **Global Search (`⌘⇧F`)** xuyên tool (`history.search` đã có; `All history` hiện mới chỉ nằm trong `Proxy › HTTP history`, chưa bao trùm Logger/Organizer/Issues/Notes).
   - **Core Utilities bị bỏ lại:** **Sequencer** vẫn 0 biểu đồ (vứt dữ liệu `char_level`/`bit_level`/FIPS từ `seq.analyze`), **Comparer** chưa có Side-by-Side Sync Scroll & Words diff chưa tô màu, **Intruder** dù đã có `ws_intruder` & `url:`/`xss:` nhưng vẫn thiếu `file:`/`date:`/`chars:`, **Resource Pool (`pool.*`)**, **Grep-Match/Extract**, filter/context menu/Baseline Diff/Export trên bảng Results (cắt cứng 5.000 dòng).
   - **Identity / Vault / Browser / Networking / Scripting:** **Secrets** thiếu Reveal (`secret.get`/`vault.reveal`) & Seal/Unseal/FUJIN import, **Passkeys** (`passkey.*` 0/9) & **Captcha** (`captcha.*` 0/4) là 0% UI, **Browser CDP** còn 10/20 RPC, **Networking/mTLS** (`net.*` 0/13) chỉ đọc/raw text, **`.kpack` Export** (`pack.export`/`show`), **`scope.check`/`audit`**, **`graphql.recover`**, **`oast.ls`**, **`codec.unbake`**, **`audit.ls`**, và **Rhai Exec REPL / Script Jobs (`job.start kind=script`)**.
2. **CLI & Daemon Contract — 8 độ lệch / edge case mới & còn sót (chi tiết Mục 4.7)**:
   - **`SKILL.md` lệch contract thực tế:** `SKILL.md:65` ghi `kage history rm ID` trong khi `history.rm` **không nhận positional `ID`** (chỉ nhận `--hosts` / `--all`, gọi sẽ fail exit 2); `SKILL.md:79` vẫn ghi `"48 checks over 86 rules"` thay vì **52 checks / 91 rules**.
   - **`rewrite.test` khai báo nhầm `Effect::Mutates`** (`crates/kage-daemon/src/fns/rewrite.rs:895`) trong khi là dry-run read-only (trái với `hook.test` là `Effect::Reads` + `.escalates("reveal", Effect::Mutates)`), khiến `--project` read-only từ chối và `kage mcp --approve mutates` hỏi duyệt oan.
   - **Trailing global flags bị rơi ở `domain::globals()` (`crates/kage/src/domain.rs:517-585`):** `--remote`, `--token-file`, `--project` đặt sau external verb bị báo lỗi `has no option`.
   - **Độ lệch `--remote` / `--project`:** `kage plan` (`plan.rs:168-191`) và `kage show --proto` (`verbs.rs:824-827`) vẫn resolve path local khi chạy `--remote`; `kage oast listen` không nằm trong `local_only()` / `read_only_ok()`.
   - **Edge cases ở `domain::coerce()` (`domain.rs:159-245`):** truyền 1 JSON object cho `kage ws replay --messages '{"data":"AA==","binary":true}'` bị gói thành chuỗi text thay vì map (phải bọc `[...]`), và `is_word_list()` tách nhầm header không khoảng trắng chứa dấu `,` (`--set-header 'Accept-Encoding:gzip,br'`).
   - **`kage ls` thiếu `--q-opts` / `--count=false`** so với `history.ls`; **`kaged --control-tcp` vẫn chỉ bind loopback** (`control.rs:70`) và **`kage-desktop` vẫn UDS-only** (`app/src/connection.rs:114`).
3. **Khoảng trống UX nâng cao & kiến trúc nền tảng ở Desktop**:
   - **MessageView:** Inspector vẫn **chỉ đọc** (trừ Selection), Hex chỉ đọc, chưa có tab **HTML Render**, chưa có Notes/Custom Actions rail.
   - **History:** Chưa có `⌘A` Select All, chưa xóa từng exchange lẻ (cả `history.rm` backend cũng chưa nhận `ids`), chưa `Remove from scope`, chưa Saved Filter Presets, chưa ẩn/sắp xếp cột.
   - **Repeater:** Chưa Tab Groups/Collections, chưa kéo thả tab, chưa **Follow Redirects** (cả backend chưa có), chưa Send Group / Single-Packet Attack.
   - **Nền tảng:** Desktop vẫn **macOS-only**, chưa nối remote daemon, chưa tùy biến tab/hotkeys, chưa Environments (`{{env}}`), Hosted Wordlists, Plugin SDK, In-App AI / MCP Approval Queue; còn cụm lỗi nhỏ Mục 6.3 (`Secrets`/`Vault audit` thiếu `.sort_key`, 5 lỗi `httpx.rs`, Event Log UTC vs Local, `Typeset` không scale, v.v.).

---

## 2. Ma trận đối chiếu chi tiết theo 16 phân hệ (Kage Desktop vs Burp vs Caido)

> Ký hiệu trạng thái Kage Desktop: `✅ Có` · `🟡 Một phần` · `❌ Thiếu (Backend có)` · `⛔ Thiếu (Cả UI & Backend)`

### 2.1. Nền tảng, Kiến trúc, Cửa sổ & Remote Mode

| Tính năng | Burp Suite Pro | Caido | Kage Desktop (Thực tế) | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Cross-platform (macOS / Linux / Windows) | ✅ Đủ 3 OS | ✅ Đủ 3 OS + Web | ⛔ Chỉ macOS | `app/src/main.rs:1-18`, dùng trực tiếp `nix` & Unix `DirBuilderExt` (`daemon.rs:15`, `project.rs:4`, `transfer.rs:7`) |
| Client-Server / Remote Headless Instance | 🟡 Burp Enterprise / CLI | ✅ Native `caido-cli` + Desktop/Web remote | 🟡 **CLI có `--remote`; Desktop vẫn UDS-only** | `kage` CLI đã hỗ trợ `--remote HOST:PORT --token-file` (`crates/kage/src/client.rs:110-195`, qua SSH tunnel vì `kaged --control-tcp` vẫn chỉ bind loopback, `control.rs:68-70`); `app/src/connection.rs:114` vẫn UDS-only |
| **Multi-window / Detach Tab** | ✅ Detach mọi tool/tab | ✅ Nhiều cửa sổ/tab trình duyệt | ✅ **Hoàn thiện đồng bộ (12/14 tool)** | `tool_window.rs:30-228`, `tools.rs:28-41, 244-296`: tách được 12/14 tool (trừ `Dashboard` & `Target`), đồng bộ `DefaultBrowser`/`Intercept`/Repeater tabs & không giật focus |
| Multi-instance mở song song nhiều project | ✅ | ✅ Multi-workspace | ✅ Có | Session keyed `desktop:<pid>` (`daemon.rs:23-26`), mỗi instance quản lý PID lease riêng |
| Auto-reconnect & quản lý vòng đời daemon | — (monolith) | ✅ | ✅ Có | `connection.rs:137-162` backoff 1–15s, overlay `Daemon details` có Restart/Stop |

### 2.2. Launcher, Project & Workspace Management

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Temporary project vs Disk project | ✅ | ✅ | ✅ Có | 2-step wizard với `RadioGroup` (`launcher.rs:551, 739, 786`), `"Step 1/2 of 2"` (`shell.rs:198-200`), tự dọn temp dir khi tắt/crash |
| Save / Promote Temporary project ra đĩa | ✅ Save copy of project | ✅ | ⛔ Thiếu | Temp project bị xóa thẳng khi đổi project/thoát (`desktop.rs:648-662`) |
| Recent projects: tìm kiếm, xóa khỏi list, đổi tên, xóa | ✅ | ✅ | 🟡 Cơ bản | Tối đa 20 project (`preferences.rs:206`), cột `"Last opened"` tĩnh không sort được (`launcher.rs:548`), không filter/remove/rename |
| Export / Backup project archive (`.kpack` / `.burp`) | ✅ Auto-backup + Save copy | ✅ Export/Import | ❌ Chỉ Import lúc mở | `pack.import` ở Launcher Step 2 (`launcher.rs:795`); **`pack.export` & `pack.show` chưa có UI** |
| Read-only Linked Projects (`@project` / `links.toml`) | — | — | ❌ Thiếu | Backend & CLI (`kage link`, `--project`) hỗ trợ, desktop app chưa có UI |
| Hiển thị tên Project & chuyển nhanh Project | ✅ Title bar | ✅ Sidebar switcher | ✅ Có | Title bar `"{project} — Kage Proxy v{ver}"` (`shell.rs:243-247`), Status bar có Project Switcher |

### 2.3. Shell, Điều hướng, Command Palette, Global Search & Phím tắt

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Ẩn / Hiện / Kéo thả sắp xếp lại / Pin Top Tabs | ✅ Hide/Reorder/Pin tabs | ✅ Customizable sidebar | ⛔ Thiếu | `widgets::tabs_with_menu` (`widgets.rs:123-152`, `shell.rs:1562-1595`) là `h_flex` tĩnh theo `Tool::ALL` |
| **Command Palette (`⌘K`)** | ✅ (2025+) | ✅ Rich palette | ✅ Mạnh | `actions.rs:419-535`: **40–41 lệnh tĩnh** (+`"Issue definitions"`, `:460-464`) kèm shortcut badges + dynamic search Hosts (≤500), Issues (≤500), Jobs, Repeater tabs |
| **Global Search xuyên suốt mọi tool** | ✅ `Locator` (2026) + Project Search | ✅ `Search` (HTTPQL toàn bộ traffic) | 🟡 **Mới có `All history` trong Proxy** | `Proxy › HTTP history` có nút `All history` gọi `history.ls --q` (`proxy.rs:2607`, `history/table.rs:2294-2332`), nhưng **vẫn chưa có Global Search (`⌘⇧F`)** nối `history.search` xuyên Logger/Organizer/Issues/Notes |
| **Keyboard Shortcuts & Tùy chỉnh Hotkeys** | ✅ Settings › Hotkeys | ✅ Settings › Shortcuts | 🟡 `⌘1..9` + `⌘⌥I`, chưa tùy chỉnh | `actions.rs:59-69, 239-255`: 5 tab cuối chưa có phím tắt và toàn bộ phím tắt vẫn hardcode |
| Event Log & All Issues Drawers | ✅ Dashboard / Popout | ✅ Logs / Findings | ✅ Có (mở sạch hơn, 2 lỗi nhỏ còn) | Khởi động không mở sẵn drawer (`desktop.rs:548`); Event Log vẫn thiếu Export/Context menu, vẫn lệch UTC ở bảng (`shell.rs:590`) vs Local ở detail (`:784`) và `e.kind` case-sensitive (`events.rs:102`) |
| Trạng thái Intercept ON/OFF, Scope Pill & OAST badge | ✅ | ✅ | ✅ Có | Title bar pill `Intercept on · N held` & Scope pill bấm được (`shell.rs:469-519`); `oast_unseen` vẫn không nhận biết Collaborator ở cửa sổ rời (`desktop.rs:1019-1021`) |

### 2.4. Universal HTTP & Frame Message Editor, Viewer & Inspector (`message.rs`, `inspector.rs`, `pretty.rs`, `find.rs`, `highlight.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Pretty-print đa định dạng** | ✅ JSON, XML, HTML, JS, CSS, GraphQL, Multipart | ✅ JSON, XML, HTML, GraphQL, JS | ✅ Khá đầy đủ | `pretty.rs:20-47` (`PRETTY_MAX = 2 MiB`): JSON, GraphQL-in-JSON, raw GraphQL, XML/HTML/SVG, JS, CSS. Thiếu Multipart/Form/YAML/JWT; còn lỗi nhỏ ở JS minify sau license comment (`:427-430`) & `</script>` trong chuỗi (`:353-365`) |
| **Syntax Highlighting** | ✅ HTTP + nhiều ngôn ngữ body | ✅ CodeMirror / HTTP + body | 🟡 Khá tốt | `highlight.rs`: cắt `syntect` tại 32 KiB / dòng > 2 KiB (`:35-38`), sync trên UI thread, `%s` false positives (`:319`), chưa có lexer GraphQL/Protobuf |
| **HTTP & WebSocket Frame Inspector Side Panel** | ✅ Right-hand Inspector **sửa hai chiều** + JWT + H2 | ✅ Selection Decode/Encode + Inspector | 🟡 **Thêm WS Frame Inspector; vẫn chỉ đọc (trừ Selection)** | `inspector.rs:181-206` thêm **`frame_facts`** (Type, Size, JSON valid + flatten JSON fields cho WS frames!). Selection auto-decode + 6 nút convert + `Apply decoded`; HTTP/Frame fields vẫn chỉ đọc (chuỗi JSON còn ngoặc kép `:69`, >1 MiB JSON rỗng âm thầm `:160-171`, thiếu JWT/XML/`Set-Cookie`) |
| **WebSocket Frame Mode (`Pretty` / `Raw` / `Hex` / `Find` / `Inspector`)** | ✅ WS Viewer | ✅ WS Replay viewer | ✅ **Mới bổ sung đầy đủ (`e8fc7cc`)** | `message.rs:616-672` (`set_frame_mode`, `set_frame_binary`, `show_frame`): dùng chung trong WS History, WS Repeater, Intercept WS & WS Intruder `WsTranscript`; Hex decode đúng bytes của binary frame base64 |
| **HTML Render / Browser Preview** | ✅ Render tab | ✅ View in Browser / Preview | ⛔ **Vẫn thiếu** | Chỉ có `Pretty`, `Raw`, `Hex` (`message.rs:82-88`) |
| **Hex Editor** | ✅ Sửa byte trực tiếp | 🟡 Hex viewer | 🟡 Read-only Hex preview | `HEX_MAX = 256 KiB` (`message.rs:105, 333`), chỉ xem preview |
| **Toggle ký tự không in được & Layout Toolbar** | ✅ | ✅ | ✅ **Đã căn phải & tự wrap toolbar (`c60f481`)** | `LineEnds` HTTP-only (`message.rs:523, 899`); nhóm control bên phải chế độ xem dùng `flex_wrap().justify_end()` tránh đè chữ (`message.rs:1799-1806`) |
| **Auto-update Content-Length & Re-encode toggles** | ✅ Bật/tắt tùy ý | ✅ Bật/tắt tùy ý | ✅ **Đủ ở cả Repeater, Intruder & Intercept** | Repeater, Intruder, và nay **cả Intercept** (`proxy.rs:948, 1754-1757`, `message.rs:601`) có cả `Update Content-Length` và `Re-encode (<coding>)` xuống tận wire; chỉ `Snippet::Raw` vẫn bỏ qua toggle (`httpx.rs:235-237`) |
| **In-editor Right-Click Context Menu & Find/Replace** | ✅ Đầy đủ | ✅ Đầy đủ | ✅ Đầy đủ & an toàn | `message.rs:1520-1620`: ẩn item HTTP-only khi ở `frame_mode`; `find.rs` thêm `set_regex_query` (`:254-268`), an toàn bounds/UTF-8, regex off-thread + debounce 150ms + cancel. Thiếu Send to Organizer/Sequencer/Authz/Scan/Scope từ context menu editor |
| **Notes & Custom Actions Rail** | ✅ Notes + Bambda Custom Actions | ✅ Notes + Convert Workflows | ⛔ Thiếu | Chưa có trên `MessageView` (Notes nằm ở History detail strip, Intercept & Organizer) |
| **Protobuf / gRPC & Body lớn (>256 KiB)** | ✅ | ✅ | ✅ Tốt | `grpc-web-text`, `grpc-encoding`, `Load full` + `Save body…` stream; chưa chọn `.proto` schema |

### 2.5. Proxy — Intercept (`app/src/proxy.rs`, `crates/kage-proxy/src/intercept.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Intercept On/Off + Forward / Drop / Forward+Response | ✅ | ✅ | ✅ Đồng bộ đa cửa sổ | Split buttons `Forward ⌄` & `Drop ⌄`, `⌘⌥I` không giật focus |
| Multi-item Held Queue | 🟡 Queue tuần tự | ✅ Queue list | ✅ Có (9 cột) | `Don't intercept this host` cập nhật đủ `response_rules` & `ws_rules` |
| Tách riêng rule Request / Response / WebSocket + WS Direction | ✅ 2 bảng rule độc lập | ✅ HTTPQL `req.*`/`resp.*` | ✅ **3 phase + WS Direction (`Both`/`c2s`/`s2c`)** | `proxy.rs:64, 223-224, 1559-1570, 2300-2319`: thêm dropdown `WS_HOLD_DIRS` nối `--ws-dir` của `icpt.on` (còn thiếu matcher Status chuyên biệt ngoài Rhai cho Response) |
| Action Menu / Send to Tools khi đang giữ | ✅ `Action ⌄` + `⌘R`/`⌘I` | ✅ Send to Replay/Automate | ✅ Có (đúng phase) | Thiếu Send to Organizer/Sequencer/Authz |
| **Auto-update Content-Length & Re-encode Content-Encoding khi Intercept** | ✅ Bật/tắt tùy ý | ✅ Bật/tắt tùy ý | ✅ **Hoàn chỉnh end-to-end (`e8fc7cc`)** | `proxy.rs:447, 948, 1754-1757, 1800` + `icpt.rs:651` (`keep_length`, `reencode`) + `intercept.rs:1112-1123` + `forward/request.rs:184-242` + `forward/response.rs:128`: giữ nguyên `Content-Length` người dùng gõ và nén lại body theo `Content-Encoding` gốc khi bật |
| Pretty / Hex / Inspector / Find & WS Frame Mode lúc Intercept | ✅ | ✅ | ✅ **Đủ cả WS Frame Mode** | `held_editor` bật `set_frame_mode(item.phase == "ws")` (`proxy.rs:1751`) |
| **Comment & Highlight ngay khi đang Intercept** | ✅ | 🟡 | ✅ **Mới bổ sung (`icpt.annotate`)** | `proxy.rs:103, 595, 742-799, 2007-2018`: menu Highlight 9 màu + Edit note trên held Request/Response, lưu kèm exchange khi forward |

### 2.6. Proxy — HTTP History & Filtering (`app/src/history/`, `crates/kage-query/`, `live.rs`, `traffic.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Bảng ảo hóa + Resize cột + Typed Sort** | ✅ | ✅ | ✅ Có (**13 cột**, thêm `Edited`) | `history/table.rs:79-184`, `proxy.rs:75`: thêm `Col::Edited` (`✎`) cùng `Col::Note`, typed sort keys, detail pane có thanh Note + Req/Resp co giãn (`:2454-2487`) |
| Ẩn/hiện cột, kéo thả đổi thứ tự cột, lưu độ rộng cột | ✅ Đầy đủ + Bambda cols | ✅ Đầy đủ | ⛔ Thiếu | `col_movable(false)`, độ rộng cố định |
| **Color Highlighting & Row Comments / Notes + Lọc `hl:` / `note:`** | ✅ 9 màu + Notes + lọc | 🟡 Findings/plugins | ✅ **Live sync + ĐÃ lọc được `hl:`/`note:`** | `kage-query` hỗ trợ `hl:red|any|none`, `note:text|any|none` và bare word tìm cả `note` (`crates/kage-query/src/lib.rs:386, 662-673`); đồng bộ tức thời mọi cửa sổ qua `"history-annotate"` |
| **Multi-select & Bulk Actions** | ✅ Multi-select + `⌘A` | ✅ Multi-select + bulk | ✅ Tốt (còn thiếu 3 điểm) | `history/table.rs:529-693`: bulk Send (chặn bulk Decoder), Highlight, Scope, Delete hosts/all. **Vẫn thiếu:** `⌘A` Select All, xóa từng exchange lẻ (`history.rm` backend cũng chưa có `ids`), bulk Export HAR |
| **Query Language & Full-text Header/Body Search** | ✅ Search box (headers/body) + Bambda | ✅ **HTTPQL** (`req.raw`/`resp.raw`) | ✅ **Đột phá: Shared `kage-query` + `history.query` + `All history`** | `crates/kage-query/` + `history/filter.rs` + `history/table.rs:1379-1452`: full boolean `AND`/`OR`/`NOT`/`()`, 18 metadata keys + 9 header/body keys (`req:`, `resp:`, `body:`, `header:`, `reqbody:`, `respbody:`, `reqheader:`, `respheader:`, `any:`) có `/regex/`, checkbox `deep` & nút **`All history`** (`proxy.rs:2607`) truy vấn toàn DB `kaged` |
| Saved Filter Presets | ✅ Bambda library | ✅ **Filter Presets** | ⛔ Thiếu | Vẫn chỉ lưu 1 `FilterSettings` toàn cục (`preferences.rs:197`) |
| **Context Menu giàu tính năng** | ✅ Đầy đủ | ✅ Đầy đủ | ✅ 15+ mục | Vẫn thiếu: `Remove from scope`, `Active Scan`, `View in Browser` |
| **Edited / Rewrite Trace** & Protocol / TLS / IP badges | ✅ `Edited`, `TLS`, `IP` | ✅ `TLS`, `Source`, `Metadata` | 🟡 **Đã có `Edited` + `Rewrite trace (n)`** | `Col::Edited` (`rw: bool`, `live.rs:115`) + bảng xổ `Rewrite trace (n)` nối `rewrite.trace` (`history/table.rs:1943-1996, 2419-2450`); vẫn thiếu cột `Protocol`, `TLS`, `IP` |
| **Streaming Push & Hiệu năng history lớn** | ✅ Project DB | ✅ Server cursor paging | ✅ **Push `rows: true` + `All history` paging** | `live.rs:31, 462, 493-499` đẩy exchange mới tức thời (reconcile 30s), giữ 200k dòng RAM + `All history` phân trang trực tiếp từ SQLite qua `history.ls --q` |
| Import / Export (HAR & 5 API Spec formats) | ✅ Đầy đủ | ✅ HAR, CSV | ✅ Có | `transfer.rs`; `export.har` vẫn hardcode `scope: "all"`, `max: 100_000` |

### 2.7. Proxy — WebSockets History & WS Repeater (`websocket.rs`, `proxy.rs`, `ws_repeater.rs`, `ws_transcript.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Danh sách WebSocket connections + Messages table + Filters | ✅ | ✅ | ✅ **Độc lập `Traffic.rows` via `ws.ls --all` paging** | `proxy.rs:56-58, 2807-2880`: phân trang 200 socket/page + 1.000 message/page (`WS_ROWS_PER_REQUEST = 1000`), đủ 4 filter debounced, thông báo `meta` dropped messages/bytes |
| **Đóng kết nối WS đang sống (`ws.close`)** | ✅ | ✅ | ✅ **Có cả ở WS History & WS Repeater** | WS History menu `Close connection` (`proxy.rs:820, 2960`) và WS Repeater nút `Disconnect` (`ws_repeater.rs:651, 899`) |
| **WS Repeater**: tạo mới từ `+`, `To server`/`To client`, **Persistent Connect / Disconnect / Reconnect** | ✅ Đầy đủ | ✅ WS Replay | ✅ **Đạt chuẩn Burp Pro (`ws.open`/`ws.send`/`ws.close`)** | `ws_repeater.rs:600-980`: mở socket bền `ws.open`, `Connect`/`Disconnect`/`Reconnect`/`Cancel` (abortable), `To server`/`To client` (khóa `To client` kèm tooltip trên owned socket), 5 loại frame, chọn `Persona`/`Hooks`/`Browser fingerprint`, cột `Conn` (`proxied`/`#1`/`#2`), lưu bền `WsForm`. *(Lưu ý nhỏ: tab tạo từ `from` không cho sửa handshake headers trước khi Reconnect, `:132-142`; close code chỉ kiểm tra số `u16` phía UI, daemon kiểm tra RFC 6455)* |
| **WS Binary Hex viewer / JSON Pretty-print / Inspector / Find** | ✅ | ✅ | ✅ **Mới bổ sung đầy đủ (`frame_mode`)** | Cả WS History (`proxy.rs:923`), WS Repeater (`ws_repeater.rs:265-276`), Intercept WS (`proxy.rs:1751`) và WS Intruder (`ws_transcript.rs:67-69`) đều dùng `MessageView` `frame_mode` (Pretty JSON, Raw, Hex giải mã binary base64, Inspector JSON, `⌘F`) |
| **Giới hạn tin nhắn WS & Socket cũ** | ✅ Không cắt cứng | ✅ Cursor paging | ✅ **Đã nâng lên 1.000/page & scroll-paging** | `WS_ROWS_PER_REQUEST = 1000` (`proxy.rs:56`), `PAGE = 1000` tự load tiếp ở `ws_repeater.rs:79, 506-508` & `ws_transcript.rs:26, 125` |

### 2.8. Proxy — Match & Replace, Tamper Hooks & Live Taps (`match_replace.rs`, `hooks.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Structured Match & Replace + Scope + WS Direction | ✅ Đầy đủ + preset | ✅ Groups + Scope + Workflows | ✅ **Thêm `Scope` (`in`/`out`) & WS `Direction` (`c2s`/`s2c`)** | `match_replace.rs:104, 1079-1115`: đầy đủ 6/6 `rewrite.*` RPC; chưa có preset mẫu (UA/CORS/cache) |
| **Dry-run Test & Rewrite Trace cho Match & Replace** | ✅ Test regex | ✅ Test bench | ✅ **Đã nối cả `rewrite.test` (HTTP & WS) & `rewrite.trace`** | `match_replace.rs:550-625` (Test panel chạy cả HTTP & `ws_message` với `--seq` hoặc message gõ tay + `from_server`) và `history/table.rs:1943-1996, 2419-2450` (`Rewrite trace (n)`) |
| Programmable Live Tamper Hooks (`hook.*` 5/5) & Live Taps (`tap.*` 3/3) | ✅ Bambda M&R + Passive BChecks | ✅ Workflows | ✅ Có (`Proxy › Hooks`) | `app/src/hooks.rs`; thiếu Before/After Diff cho `hook.test`, bảng hit riêng cho Taps, và thư viện snippet |

### 2.9. Target — Site Map, Scope, Discover & Issue Definitions (`sitemap.rs`, `shell.rs`, `discover.rs`, `issue_defs.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Site Map Tree + Contents + Issues | ✅ 3-pane + Issue dots | ✅ Sitemap tree + scope | 🟡 2-pane tối giản | `MapNode.n`/`m` vẫn chưa render (`sitemap.rs:46-47`), chưa có `Col::Note` & `Col::Edited` ở bảng Site Map (`:28-38`) |
| Site Map Context Menu & Filter bar | ✅ Đầy đủ | ✅ Scope/Delete/Filter | ⛔ Không menu / chỉ `In-scope only` | `sitemap.rs:291-338` |
| Scope Editor & Live URL Tester | ✅ Basic + Advanced + Load/Save | ✅ Named Scope Presets | 🟡 Cơ bản | `shell.rs:1336-1505`; chưa nối `scope.check` & `scope.audit` |
| **Issue Definitions / Rule Catalog & Alert Filters** | ✅ Target › Issue definitions | ✅ Workflow/Plugin rules | ✅ **Mới ra mắt (`issue_defs.rs`, 632 LOC)** | `Target › Issue definitions` (`shell.rs:1310-1322`, `actions.rs:460-464`, `kage_settings.rs:945`): lọc theo ID/Name/CWE, Kind, Severity, Enabled; bật/tắt rule (`scan.enable`/`disable`), xem Background/Remediation/References/Scope/Files rules, CRUD Alert Filters (`scan.filter_*`) |
| **Crawler & Content Discovery (`Discover`)** | ✅ Crawl + Content Discovery | 🟡 Plugins / Automate | 🟡 Có Persona | `discover.rs`; thiếu Pause/Cancel ngay trong `Discover`, built-in wordlists, recursive scan, status/size filters |
| Import API Spec (OpenAPI/Swagger/Postman/GraphQL/WSDL) | ✅ API Scanning | 🟡 Plugins | ✅ Có (`transfer.rs`) | Menu `File` & `⌘K` (chưa đặt nút nhanh trên tab `Target`) |

### 2.10. Repeater / Replay (`repeater.rs`, `api_client.rs`, `ws_repeater.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Multi-tab + Rename + Color + Duplicate + Reorder + Close + Move to window | ✅ Đủ + Drag reorder | ✅ Đủ + Drag reorder | ✅ Đủ 4 loại tab (chưa kéo thả) | `repeater.rs`: Rename inline, 9 màu, Duplicate (HTTP), `Move left`/`right`, Close, `Move to new window` + tự nhận lại khi đóng |
| Tab Groups (Burp) / Collections (Caido) | ✅ Tab Groups | ✅ Replay Collections | ⛔ Thiếu | Chỉ danh sách phẳng + chấm màu |
| Lưu bền vững (Persistence) & History Dropdown (`< ⌄ \| > ⌄`) | ✅ | ✅ | ✅ Đầy đủ | `<data>/_desktop/repeater.json` lưu cả `WsForm` mới (`persona`/`hooks`/`fingerprint`/`from`); `go_to` giữ `tab.source` |
| Protocol (`H1/H2/H3`), Browser Fingerprint, Persona, Hooks, Timeout, Update CL, Cancel | ✅ Đủ | ✅ Đủ | ✅ Rất mạnh (thiếu Follow Redirects) | Cancel hủy server-side; **vẫn thiếu Follow Redirects** (cả backend chưa có), chọn named fingerprint profile |
| **Inline Response Diff & Reflections Highlight** | ✅ Inline Diff + Reflections (2026.12) | 🟡 Diff plugins | ✅ **Đạt chuẩn Burp Pro (`e8fc7cc`)** | Toggle **`Diff`** nội tuyến gọi RPC `diff` vẽ `comparer::diff_lines` (`repeater.rs:1550-1600, 1993-2025, 2196-2212`); **`Reflections (N)`** quét đủ **query, JSON, form, cookie, custom header, path, multipart, XML** kèm nhãn nguồn & auto-scroll (`:309+, 2230-2252`) |
| Send Group (Sequence / Parallel / **Single-Packet Attack**) | ✅ Single-Packet Attack | 🟡 Plugins / Automate | ⛔ Thiếu | Chỉ gửi từng tab đơn |
| **gRPC & GraphQL Repeater tabs** | ✅ GraphQL + gRPC ext | 🟡 GraphQL + plugins | ✅ Ổn định (`api_client.rs`) | Vẫn thiếu `graphql.recover`, `import: true`, `.pb` `descriptor_set`, `encoding`, schema browser, `⌘F`, Cancel, highlight `.proto`/SDL, và lỗi nhỏ raw JSON quotes ở `api_client.rs:673` |

### 2.11. Intruder / Automate (`app/src/intruder.rs`, `ws_transcript.rs`, `httpx.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Attack Modes (Classic 4 attacks, Turbo Rhai, WebSocket)** | ✅ Classic (Turbo/WS cần ext) | ✅ Automate | ✅ **3 mode: Classic + Turbo Rhai + WebSocket (`ws_intruder`)** | `intruder.rs:40, 808-910` + `ws_transcript.rs` (266 LOC): fuzz frame WS với `plain_positions`, prelude frames, idle wait, `Auto §` JSON frame, và bảng transcript kết quả! |
| Payload Positions `§` ergonomics (`offsets` + `Auto §`) | ✅ Byte-offset, `§§`, `Auto §` | ✅ Byte-offset | ✅ Mạnh (cả HTTP & WS JSON) | `httpx.rs:351-373` (`plain_positions`), an toàn với literal `%s`; còn thiếu `Auto §` cho XML/multipart/non-Cookie headers |
| **Payload Generators** | ✅ 18+ loại | ✅ Simple, File, Numbers, Null… | 🟡 **Nâng từ 3 → 5 loại (thêm PortSwigger URL & XSS!)** | `Simple list`, `Numbers`, `Null payloads`, **`URL bypass`** (`url:` 6 lists + 3 tags), **`XSS cheat sheet`** (`xss:` 21 categories + 4 browsers + `no interaction`) (`intruder.rs:69-112`). **Vẫn thiếu** `file:`, `date:`, `chars:` (backend đã có) |
| Payload Processing Rules & Encoding | ✅ Per-position + Decode + Regex Skip | ✅ Preprocessors | 🟡 8 rule dùng chung toàn attack | Chưa per-position |
| Resource Pool / Concurrency / Throttle / 429 Backoff | ✅ Tab `Resource pool` | ✅ Concurrency/Delay/Retries | ❌ Vẫn thiếu trong Intruder | `intruder.rs` chưa truyền `pool`/`concurrency` |
| **Grep - Match / Grep - Extract / Redirections** | ✅ Đầy đủ | ✅ Filter / Extract | ❌ **Vẫn thiếu ở UI** | Backend có `--grep`/`--extract` (`jobs.rs`), UI chưa có tab Settings/Grep |
| **Results Workspace** (Filter, Baseline Diff, Context Menu, Export, Tab Rename/Close) | ✅ Đầy đủ | ✅ HTTPQL + Export + Replay | 🟡 Cơ bản (WS có `WsTranscript`) | Vẫn cắt cứng 5.000 rows (`intruder.rs:1073`), thiếu filter bar, context menu, Baseline Diff, Export, Rename/Close tab |

### 2.12. Dashboard, Active/Passive Scanner & Findings / Issue Triage (`dashboard.rs`, `shell.rs`, `issue_defs.rs`)

> **Tiến triển một phần (`Target › Issue definitions` đã lên sóng), nhưng Active Scan Launcher & Issue Triage/Export vẫn là khoảng trống số 1 trên Kage Desktop.**

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Dashboard Tasks + Live Audit + Live Capture | ✅ | 🟡 Findings + Workflows | ✅ Khung UI có sẵn | `dashboard.rs`; `Recent requests` 100 dòng vẫn tĩnh không click được (`:871-941`) |
| **Khởi chạy Active Vulnerability Scan từ UI** | ✅ `New scan` wizard | 🟡 Scanner plugin | ❌ **Hoàn toàn thiếu** | Backend nay đã có **52 active checks / 91 active rules** (gồm browser-traced DOM XSS/redirect/postMessage & PortSwigger cheat sheets), nhưng `job.start kind=scan`, `scan.points`, `scan.probe` vẫn 0% UI |
| Bật/tắt & Cấu hình Live Tasks | ✅ | ✅ Toggle Passive Workflows | ⛔ Thiếu | 2 card Live không có nút Pause/Edit |
| **Issue Definitions / Rule Catalog & Alert Filters** | ✅ Target › Issue definitions | ✅ Workflow/Plugin rules | ✅ **Đã có (`Target › Issue definitions`)** | `app/src/issue_defs.rs` (632 LOC) nối 6/10 `scan.*` RPC, có nút mở thẳng từ `Settings › Scanner` (`kage_settings.rs:945`) |
| Audit Items table | ✅ Dashboard › Audit items | — | ⛔ Thiếu | Job detail vẫn chỉ hiện JSON thô (`dashboard.rs:943-974`) |
| **Issue / Finding Triage** (False Positive / Confirmed / Severity / Note / Manual Finding) | ✅ Đầy đủ | ✅ **Findings** | ❌ **Vẫn Read-only 100%** | `shell.rs:812-1170`; `issue.set` & `issue.add` chưa nối |
| **Export Vulnerability Report (SARIF / HTML / Markdown / JSON)** | ✅ HTML/XML Report Wizard | ✅ Export Findings | ❌ Backend có, UI thiếu | `issue.report` (`crates/kage-daemon/src/fns/report.rs:285`) chưa có nút Export |

### 2.13. Core Utilities: Decoder, Comparer, Sequencer, Collaborator, Logger, Organizer

| Tool | Burp Suite Pro | Caido | Kage Desktop | Khoảng trống cụ thể (`path:line`) |
|---|---|---|---|---|
| **Decoder / Convert** | Cascading + Smart Decode + Hex edit | **Convert Workflows** | 🟡 `decoder.rs`: Cascading + Smart Decode + Rhai | Vẫn chỉ lộ **25 / 105** ops (`decoder.rs:28-79`), thiếu `codec.unbake`, lưu workflow, sửa Hex, Copy/Send to Repeater |
| **Comparer** | Side-by-side Words/Bytes + Sync Scroll + Diff nav | Diff via plugins | 🟡 `comparer.rs`: Words & Bytes inline (chia sẻ `diff_lines` sang Repeater) | Đã tách `diff_lines()` (`comparer.rs:306-338`) dùng chung với Repeater, nhưng vẫn thiếu **Side-by-Side Sync Scroll**, Words diff không tô màu (`:278-283`), thiếu ignore whitespace/case/headers, `unit: "line"`, prev/next hunk |
| **Sequencer** | Entropy Chart + Char/Bit + FIPS 140-2 + Pause/Analyze + Export | — | 🟡 `sequencer.rs` (+Persona) | Vẫn **0 biểu đồ**, chỉ in 7 dòng summary (`:542-629`) và vứt dữ liệu `char_level`/`bit_level`/FIPS từ `seq.analyze`; thiếu `header`/`pointer`/history extraction, Pause/Analyze-now, Export |
| **Collaborator (OAST)** | Multi-tab, custom count, DNS/HTTP/SMTP detail tabs, auto-poll | QuickSSRF / OAST plugins | 🟡 `collaborator.rs` | 1 client/project, chưa nối `oast.ls`, label `"desktop"`, detail raw text, thiếu Clear/Export |
| **Logger** | All-origin + Capture Filter + View Filter + Bambda + Export | **Search** (HTTPQL) | 🟡 **`logger.rs` ĐÃ dùng `kage-query` + thêm `Col::Edited`** | **Đã sửa tìm theo Tool/Tag/Note & full query `host:`/`status:`/`resp:`/`hl:`/`note:`** (`logger.rs:35, 63-67, 99`); vẫn thiếu nút `All history`, `Audit log` (`audit.ls`), Capture Filter, nút Clear & Export bảng hiện tại |
| **Organizer** | Status + Notes + Edit req + Collections + Export | Replay Collections + Findings | ✅ `organizer.rs`: 7/7 RPC | Vẫn thiếu Tags/Color, search chỉ tìm tên collection (`:402-406`), không sửa req/resp, thiếu Export & Rename collection |

### 2.14. Identity, Sessions, Browser Profiles, Environments & Hosted Files

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Session Handling / Personas / Login Macros / Recorded Logins | ✅ | ✅ Auth plugins + Workflows | ✅ Khép vòng lặp 6 tool (+WS Repeater!) | `identity/personas.rs` (6/6) + `identity/recorder.rs` (3/3) + Persona nay có trên **6 tool** (Repeater HTTP/GQL/WS, Intruder, Discover, Sequencer). Thiếu edit-in-place persona, `extract`/`set_header` khi `persona.login`, khóa form khi đang ghi (`recorder.rs:474-507`) |
| Authorization Matrix (Autorize / IDOR testing) | 🟡 Extension Autorize | 🟡 Plugin Autorize | ✅ Batch matrix + Send to Authz | Thiếu chế độ live passive auto-replay trên Proxy, Pause/Resume/Restart, cột URL/Method & lọc verdict, 1-click Diff, cắt cứng 5.000 dòng, detail hiện `Status: 0` khi lỗi (`authz.rs:662`) |
| Vault / Test Accounts / Secrets / OTP / Passkeys | ⛔ Không có | ⛔ Không có | 🟡 Mask input, thiếu Reveal & Passkeys | Thiếu **Reveal secret** (`secret.get`/`vault.reveal`), `vault.seal`/`unseal`/`import`, `account.otp_set`, `otp.code`, và **9 RPC `passkey.*`**; `Secrets` & `Vault audit` vẫn thiếu `.sort_key` thời gian (`secrets.rs:274, 304`) |
| Disposable Mail & 2Captcha Assist | ⛔ | ⛔ | 🟡 Mail cơ bản; Captcha 0/4 | `identity/mail.rs`: thiếu `mail.wait`, `all: true`, auto-poll, spinner `action_task` dùng chung (`:91, 496`). `captcha.*` (4 RPC) là 0% UI |
| Browser Profiles (ShardX) nâng cao | 🟡 Burp Browser | ⛔ | 🟡 `browser.rs` + `recorder.rs` (**10/20 RPC**) | Vẫn thiếu **10/20 RPC**: `profile`, `cookies`, `set_cookies`, `storage`, `eval`, `shot`, `cdp`, `webauthn`, `engine_check`, `engine_install` |
| Environments (`{{env}}`) & Hosted Files / Wordlists | 🟡 Macro / Built-in lists | ✅ Native `Environments` & `Files` | 🟡 Chỉ có `{{acct:}}`/`{{secret:}}` | Chưa có biến môi trường nhẹ Dev/Staging/Prod hay quản lý Hosted Wordlists (DR-3) |

### 2.15. Extensibility, Automation, Workflows & AI Integration

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Plugin / Extension SDK & Marketplace | ✅ Montoya API + BApp Store | ✅ JS/WASM SDK + Plugin Store | ⛔ Thiếu | Chưa có cơ chế nạp UI plugin / extension store |
| Lightweight Scripting / Workflows | ✅ Bambdas + BChecks + Library | ✅ Workflows + Store | 🟡 `Proxy › Hooks` + Rhai rải rác | Thiếu tab `Scripts` tập trung, **Rhai Exec REPL**, **Script Jobs (`job.start kind=script`)**, **Snippet Library**, và **Custom Scan Checks** |
| AI Assistant tích hợp trực tiếp trong UI | ✅ Burp AI | ✅ Shift AI (BYOK LLM) | 🟡 Mạnh ở CLI/MCP ngoài, 0% In-App UI | `kage mcp` có 6 generic + 75 core / 204 all typed tools + elicitation `--approve`, nhưng Desktop UI chưa có Explainer/Rhai generator hay Approval Queue |

### 2.16. Settings, Networking, TLS/mTLS, CA & Appearance (`settings.rs`, `kage_settings.rs`, `theme.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Multi-Listener Manager (HTTP, SOCKS5/UDP, Reverse, QUIC/H3, DNS, WireGuard) | ✅ Nhiều listener | ✅ Multiple listeners | 🟡 Chỉ 1 ô `proxy.listen` | `kage_settings.rs:859`; cần restart `kaged` |
| CA Certificate Export & One-Click OS Keychain Trust | ✅ Export + Import | ✅ Download CA | ❌ Backend/CLI có `kage ca`, UI thiếu | Không có nút Download CA / Install & Trust Keychain |
| Client Certificates (mTLS) & PKCS#11 | ✅ Add/Edit/Remove | ✅ Upstream TLS/Auth | ❌ **Vẫn Read-only** | `kage_settings.rs:890-908` chỉ đọc |
| Upstream Routes, Pass-Through, Invisible Proxy, Extra CAs | ✅ Bảng có cấu trúc | ✅ Bảng có cấu trúc | 🟡 Gõ raw text | Chưa nối `net.*` (0/13); `Settings › Scanner` nay đã thay ô text rule ID bằng nút `"Open Issue definitions"` (`kage_settings.rs:945`) |
| Theme & Font / Density | ✅ Dark/Light + Font + Scale | ✅ Dark/Light + CSS | ✅ Rất tốt (2 lỗi nhỏ còn) | Font phải gõ tay; `Typeset` px cứng không scale theo `ui_size` (`theme.rs:46-78`); chưa có "Follow System"; `Layout & startup` vẫn trống startup settings (`settings.rs:492-510`) |

---

## 3. Danh mục "Backend đã sẵn sàng nhưng UI chưa nối" (77 / 204 Daemon RPCs)

> Tổng cộng `crates/kage-daemon/src/fns/` đăng ký **204 RPC trên 40 namespace** (+5 RPC từ lần 4: `history.query`, `icpt.annotate`, `ws.open`, `scan.url_bypass`, `scan.xss_cheatsheet`; 200 đăng ký chuỗi trực tiếp + 4 qua helper: `codec.bake`, `codec.unbake`, `scan.enable`, `scan.disable`). Hiện `app/src/` (production code trên `HEAD c60f481`, loại trừ `#[cfg(test)]` và config key `"net.invisible"` tại `kage_settings.rs:874`) gọi **127 RPC (62,3%)**. Còn lại **77 RPC (37,7%)** chưa nối.

### 3.1. Bảng tổng quan độ phủ 40 Namespaces

| Mức độ | Số NS | Danh sách Namespaces (Wired / Total RPC) |
|---|---:|---|
| **FULLY WIRED (100%)** | **14** | `organizer` (7/7), `persona` (6/6), **`rewrite` (6/6)**, **`ws` (6/6)**, `hook` (5/5), `grpc` (4/4), `config` (3/3), `tap` (3/3), `export` (2/2), `import` (2/2), `intruder` (2/2), `compare` (1/1), **`diff` (1/1)**, `seq` (1/1) |
| **PARTIALLY WIRED** | **16** | `account` (11/12), `job` (8/9 — `job.start` dùng **5/7 kinds**), `icpt` (9/11), `codec` (4/5), `history` (9/12), `graphql` (3/4), `mail` (3/4), `scope` (4/6), `oast` (2/3), **`scan` (6/10)**, `secret` (3/5), `browser` (10/20), **`http` (1/2)** *(UI chuyển sang `ws.open`)*, `issue` (2/5), `vault` (2/6), `pack` (1/3) |
| **UNEXPOSED (chỉnh gián tiếp qua `config.set`)** | **3** | `net` (0/13), `captcha` (0/4), `pool` (0/3) |
| **COMPLETELY UNEXPOSED (0%)** | **7** | `passkey` (0/9), `session` (0/4), `audit` (0/1), `authz` (0/1 — *UI dùng async `job.start kind=authz`*), `daemon` (0/1), `otp` (0/1), `out` (0/1) |

### 3.2. Danh sách đầy đủ 77 RPC chưa nối phân theo nhóm ưu tiên ROI

1. **Active Scanner Launcher, Issue Triage & Reporting (`7 RPC` + `job.start kind=scan`) — ROI #1**:
   - `scan.points`, `scan.probe`, `scan.url_bypass`, `scan.xss_cheatsheet` *(lưu ý: `url:`/`xss:` đã dùng gián tiếp qua `job.start kind=intruder`, chưa có trình duyệt cheat-sheet trực tiếp)*, `issue.add`, `issue.set`, `issue.report` (SARIF/HTML/MD/JSON).
2. **Quick-Win Polish cho các tab hiện có (`12 RPC`)**:
   - `history.search` → Global Search (`⌘⇧F`) xuyên tool; (`history.body`, `history.request` đọc từng phần nhẹ).
   - `scope.check`, `scope.audit` → Live URL tester & Scope Audit trong `Target › Scope`.
   - `graphql.recover` → Khôi phục schema GraphQL qua field suggestions khi introspection tắt.
   - `oast.ls` → Danh sách OAST probes trong Collaborator.
   - `codec.unbake` → Đảo ngược recipe trong Decoder.
   - `pack.export`, `pack.show` → Export/Inspect `.kpack` từ menu `File`.
   - `icpt.show`, `icpt.sources` → Trạng thái & danh sách nguồn Intercept chuẩn xác.
   - *(Ghi chú: `http.ws` là 1-shot scripted WS, chủ ý thay bằng `ws.open` persistent trên Desktop UI.)*
3. **Hoàn thiện Identity, Vault, Passkeys, Mail & Captcha (`23 RPC`)**:
   - `passkey.*` (**9 RPC**: `new`, `ls`, `register`, `sign`, `set`, `export`, `import`, `forge`, `rm`).
   - `vault.seal`, `vault.unseal`, `vault.reveal`, `vault.import`, `secret.get`, `secret.forget_derived` (**6 RPC** — mở khóa reveal secret, seal/unseal & nhập FUJIN CSV).
   - `captcha.detect`, `captcha.solve`, `captcha.report`, `captcha.usage` (**4 RPC**).
   - `account.otp_set`, `otp.code`, `mail.wait`, `authz.matrix` (**4 RPC**).
4. **Networking, mTLS & Resource Pools (`16 RPC`)**:
   - `net.*` (**13 RPC**: `show`, `cert_add`, `cert_rm`, `ca_add`, `ca_rm`, `route_add`, `route_rm`, `pass_add`, `pass_rm`, `verify`, `invisible`, `local_open`, `local_close`).
   - `pool.ls`, `pool.set`, `pool.rm` (**3 RPC**) → chọn Resource Pool ngay trong Intruder & Scanner.
5. **Browser CDP Inspection (`10 RPC`)**:
   - `browser.profile`, `browser.cookies`, `browser.set_cookies`, `browser.storage`, `browser.eval`, `browser.shot`, `browser.cdp`, `browser.webauthn`, `browser.engine_check`, `browser.engine_install`.
6. **Scripting Jobs, Observability & Audit (`9 RPC` + `job.start kind=script`)**:
   - `audit.ls`, `session.ls`/`info`/`set`/`emit`, `daemon.status`, `out.read`, `job.wait`, `http.ws` (+ `job.start kind=script`).

---

## 4. Bộ Hợp đồng CLI, MCP & Daemon Đầy Đủ (Complete CLI & MCP Contracts Audit)

> **Phạm vi:** Toàn bộ `crates/kage/src/` (**18 file · 6.455 LOC**), `crates/kage-daemon/src/cli.rs` (**233 LOC**) & `fns/` (**204 RPC / 40 namespaces**), `crates/kage-query/` (**1.286 LOC**), `crates/kage-rpc/src/error.rs`, `crates/kage-view/src/handle.rs`, `skills/kage/SKILL.md` và `README.md`.

### 4.1. Global Flags, Environment Variables, Transport & Security Boundaries

#### A. 8 Global Flags của `kage` (`crates/kage/src/main.rs:36-72`)

| Flag | Env var mặc định | Hành vi & Hợp đồng | Trailing sau External verb? (`domain.rs:518-585`) |
|---|---|---|---|
| `--data PATH` | `KAGE_DATA` | Thư mục project (`--data` → `KAGE_DATA` → tìm ngược `kage-data/{_kaged,_index}` tối đa tới `$HOME` → tạo `./kage-data` mode `0700`, `client.rs:26-60`). Bỏ qua khi dùng `--remote`. | ✅ Có (nhường nếu RPC khai báo `data`: `codec.decode`, `codec.script`, `pack.import`) |
| `--session KEY` | `KAGE_SESSION` → `PI_SESSION_ID` | Khóa session: `--session` → `KAGE_SESSION` → `omp:$PI_SESSION_ID` → `tty:<ppid>` (`client.rs:63-77`). | ✅ Có (nhường nếu RPC khai báo `session`: `audit.ls`) |
| `--json` | *(non-TTY mặc định)* | Ép xuất JSON 1 dòng / NDJSON (`output.rs:18-26`). Xung đột với `--text`. | ✅ Có |
| `--text` | *(TTY mặc định)* | Ép xuất bảng / JSON pretty cho người đọc (`output.rs:18-26`). | ✅ Có (nhường nếu RPC khai báo `text`: `history.ls`, `history.search`, `session.emit`) |
| `--project LINK` | — | Đọc project đã liên kết (`<data>/links.toml`) qua `kaged` riêng của project đó ở **read-only session (`#ro`)** (`main.rs:290-298`, `client.rs:225-235`). Không ghép với trailing `--data` (`main.rs:437-450`). | ❌ **KHÔNG** (`domain::globals` chưa tách — phải đặt trước verb!) |
| `--idempotency-key KEY` | `KAGE_IDEMPOTENCY_KEY` | Retry-safe 24h cho các lời gọi `Sends`/`Mutates` có cùng key + arguments (`main.rs:53-56, 188-195`). | ✅ Có |
| `--remote HOST:PORT` | `KAGE_REMOTE` | Kết nối tới `kaged --control-tcp` qua gRPC TCP + `Authorization: Bearer <token>` (không tự spawn, không tự restart khi lệch protocol, `client.rs:161-195`). Từ máy khác tunnel bằng `ssh -L PORT:127.0.0.1:PORT host`. | ❌ **KHÔNG** (`domain::globals` chưa tách — phải đặt trước verb!) |
| `--token-file PATH` | `KAGE_REMOTE_TOKEN_FILE` / `KAGE_REMOTE_TOKEN` | File chứa control token (`<data>/_kaged/control.token`, `0600`) cho `--remote` (`main.rs:61-69, 246-268`). | ❌ **KHÔNG** (`domain::globals` chưa tách — phải đặt trước verb!) |

- **Các biến môi trường khác (`crates/kage/src/` & `kaged`):** `KAGED` (override đường dẫn binary `kaged` khi chạy `kage proxy`, `verbs.rs:372`), `KAGED_LOG` (log filter của `kaged`, `cli.rs:136`), `KAGE_MCP_TOOLS` & `KAGE_MCP_APPROVE` (`mcp/mod.rs:54-59`), `INTERACTSH_SERVER` & `INTERACTSH_TOKEN` (`oast.rs:13-17`), `SSL_CERT_FILE` (`local.rs:339`), `HOME` (`client.rs:43`, `skill.rs:48`).

#### B. Transport, Confinement & Read-Only / Local-Only Boundaries

- **Local UDS (`client.rs:147-158, 239-285`):** Mặc định kết nối qua Unix Domain Socket (`<data>/_kaged/kaged.sock`), tự spawn managed `kaged` (idle exit mặc định 15m, lease TTL 2h), tự restart managed `kaged` rảnh khi lệch `PROTOCOL` (từ chối exit 4 nếu user-run hoặc có active work của session khác). Giới hạn message gRPC: **64 MiB** (`client.rs:142-143`).
- **Remote TCP (`--remote`, `main.rs:220-243`):** Từ chối (exit 2 `usage`) 11 thao tác `local_only`: `--project`, `proxy`, `run`, `__netns-run`, `ca`, `fp`, `link`, `env`, `daemon ls`, `daemon stop`, `show --raw --local`, `account share`. *(Lưu ý: `oast listen` & `plan` chưa nằm trong danh sách này — xem Mục 4.7.)*
- **Linked Project Read-Only (`--project`, `main.rs:356-377`, `fns/mod.rs:79-114`):** Chỉ cho phép `ls`, `show`, `search`, `map`, `call`, `exec`, `watch`, `ref`, `mcp`, `session info|ls`, `scope show|check|audit`, `daemon status`, và external reads (chặn `account share`). Phía daemon `call_guard()` từ chối mọi RPC `Effect != Reads` **và** mọi lời gọi thuộc `REVEALS` (`account.reveal`, `account.totp`, `account.hotp`, `vault.reveal`, `passkey.export`, `pack.export`, `export.har`, `export.snippet`, `secret.forget_derived`, hoặc có cờ `reveal`/`include_secrets`, hoặc `seq.analyze` đọc traffic). Ngoài ra `vault.reveal=never` trên session chặn mọi reveal với `error[reveal_denied]` (exit 4).
- **Hợp đồng `kaged` CLI (`crates/kage-daemon/src/cli.rs:18-129`):**
  - Core: `--data DIR` (`KAGE_DATA`), `--managed`, `--idle-exit 15m`, `--lease-ttl 2h`, `--control-tcp 127.0.0.1:PORT` (**bắt buộc loopback**, `control.rs:68-70`), `--control-origin ORIGIN` (repeatable cho gRPC-Web), `--hook-rpc unix:///ABS.sock` + `--hook-rpc-timeout 2s` (`1s..10s`), `--pkcs11-module PATH` (repeatable).
  - Listeners: `--listen ADDR`, `--upstream URL`, `--socks5 ADDR` (`--socks5-udp`), `--transparent ADDR` (Linux/macOS), `--transparent-udp ADDR` (Linux), `--upstream-h3 off|auto|only`, `--quic-reverse LISTEN=URL`, `--reverse LISTEN=URL` (repeatable), `--tcp-reverse LISTEN=HOST:PORT` (repeatable), `--tun NAME[=CIDR]` (Linux/macOS, root), `--dns LISTEN[=UPSTREAM]`, `--wireguard ADDR` (`--wireguard-endpoint`).

---

### 4.2. Hợp đồng Top-Level Clap Subcommands & Built-in Verbs (`main.rs:74-169`, `verbs.rs`)

| Lệnh Top-level | Subcommands / Flags chính | Cần `kaged`? | `--remote` | `--project` (RO) | Ánh xạ gRPC / RPC & Ghi chú |
|---|---|---:|---:|---:|---|
| `kage session` | `open [--parent --name --scope --ro -q]`, `ls`, `info`, `close [H]`, `set K=V`, **`emit KIND TEXT`** | ✅ | ✅ | `info`, `ls` | `open`/`close` qua gRPC `OpenSession`/`CloseSession`; 4 lệnh còn lại gọi `session.{ls,info,set,emit}` (`verbs.rs:47-80, 611-696`) |
| `kage exec` | `-e CODE \| FILE \| -` `[--timeout 30..120 --max-ops 1M..50M --reset]` | ✅ | ✅ | ✅ (reads) | gRPC streaming `Exec`; Rhai stateful theo session; kết quả >16 KiB spill sang `kage://out/<n>` (`verbs.rs:83-98, 698-736`) |
| `kage call` | `<FUNC> [JSON_ARGS]` | ✅ | ✅ | ✅ (reads) | Gọi thẳng bất kỳ 1/204 RPC bằng tên chấm (`verbs.rs:466-475`); `{pending:true}` → exit 5 |
| `kage ref` | `[QUERY…] [--limit 20] [--dump] [--defs DIR] [--schema]` | ❌ Local | ✅ | ✅ | Đọc trực tiếp từ registry biên dịch sẵn (`verbs.rs:101-116, 395-428`) |
| `kage watch` | `[--types a,b] [--lines] [--scope in\|all] [--since N] [--exchanges]` | ✅ *(không spawn sau khi rớt)* | ✅ (backoff 0.5–5s) | ✅ | Stream `KAGE-READY` + `KAGE-EVENT <kind> … seq=N` hoặc NDJSON (`verbs.rs:119-135, 875-948`) |
| `kage env` | `[--shell sh\|fish]` | ✅ | ❌ Local | ❌ | Xuất `KAGE_DATA`, `KAGE_SESSION`, `HTTP(S)_PROXY` (gắn tag `http://k:<tag>@addr`), `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` (`verbs.rs:742-777`) |
| `kage mcp` | `[--tools core\|all\|none\|ns,…] [--approve auto\|none\|sends\|mutates] [--no-events]` | ✅ (on-demand) | ✅ | ✅ (RO) | MCP Server qua stdio (chi tiết Mục 4.5) |
| `kage link` | `add PATH --as NAME`, `ls`, `rm NAME` | ❌ Local | ❌ Local | ❌ | Quản lý `<data>/links.toml` (`0600`, `links.rs:59-133`) |
| `kage skill` | `install [--target omp\|claude\|agents --dir DIR]`, `show` | ❌ Local | ✅ | ❌ | Cài `SKILL.md`, `references/api.md`, `references/examples/*.rhai` (`skill.rs:12-74`) |
| `kage ls` | `--host --method --status --path --origin --tag --since --until --regex --in --query --limit --cursor --scope --body --exclude-probes --reveal --hl --note --q` | ✅ | ✅ | ✅ | Wrapper `history.ls`; bảng TTY 8 cột (`ID METHOD STATUS LEN URL TAG HL NOTE`, `verbs.rs:35-44, 144-202`) |
| `kage show` | `<ID\|HANDLE> [--part --grep -C --range --max --headers --reveal --encoded --plain --proto --message --raw --local -o]` | ✅ | ✅ *(trừ `--raw --local`)* | ✅ | Hỗ trợ `kage://@proj/ex/…`, `kage://out/…` (`out.read`), `history.show` (fenced `<<<kage:untrusted>>>`), và `--raw` gRPC `ReadBlob` (`verbs.rs:205-257, 779-873`) |
| `kage search` | `[TEXT] [--in --regex --since --until --limit --cursor --scope --reveal]` | ✅ | ✅ | ✅ | Wrapper `history.search` (`verbs.rs:260-285, 508-534`) |
| `kage map` | `[--host --prefix --scope]` | ✅ | ✅ | ✅ | Wrapper `history.map` (`verbs.rs:288-295, 535-556`) |
| `kage scope` | `show`, `add RULE [--exclude]`, `rm RULE [--exclude]`, `check URL`, `enforce on\|off`, `audit [--limit 20]` | ✅ | ✅ | `show`, `check`, `audit` | Wrapper đủ 6/6 `scope.*` RPC (`verbs.rs:298-325, 557-587`) |
| `kage daemon` | `status`, `stop [--force]`, `ls` | `status`/`stop` *(không spawn)* | `status` | `status` | `ls` đọc user index local; `stop` chặn nếu có active work của session khác trừ `--force` (`verbs.rs:328-338, 950-1027`) |
| `kage proxy` | `[KAGED_FLAGS…]` | `exec kaged` | ❌ Local | ❌ | `exec` foreground user-run `kaged --data <dir> …`; exit 4 nếu lock đang bị giữ (`verbs.rs:342-392`) |
| `kage ca` | `[status \| trust [--keychain] \| untrust [--keychain]]` | ❌ Local | ❌ Local | ❌ | Quản lý per-user CA & OS trust store (Linux NSS DB; macOS login Keychain bắt buộc `--keychain`, `main.rs:155-169, 380-433`) |
| `kage fp` | `serve [--listen --out]`, `send --profile P [--http 1.1\|2\|3 --insecure] URL`, `profiles` | ❌ Local | ❌ Local | ❌ | Chỉ biên dịch khi bật feature `browser-fingerprint` (`crates/kage/Cargo.toml:16`, `fp.rs:21-68`) |
| `kage plan` | `run FILE.yaml`, `check FILE.yaml` | `run` ✅ / `check` ❌ | 🟡 *(xem 4.7)* | ❌ | Chạy CI plan YAML: `scope`, `personas`, `import`, `jobs` (7 kinds), `report`, `fail_on`, `timeout` (`plan.rs:31-372`) |
| `kage run` | `[--tag T] -- CMD…` *(+ hidden `__netns-run`)* | ✅ | ❌ Local | ❌ | Linux-only (`unshare` user+net+mnt ns + TUN `kage0` + `net.local_open`/`local_close`, `local.rs:11-114`) |
| *(Special external)* | **`kage send [ID] [OPTS]`**, **`kage diff A B`**, **`kage oast listen [OPTS]`**, **`kage account share NAME --to LINK`** | `oast listen` ❌; còn lại ✅ | `send`, `diff` ✅; `share` ❌ | `diff` ✅ | Top-level shortcuts (`domain.rs:397-434, 589-650`; `main.rs:301-308`; `oast.rs:10-37`) |

---

### 4.3. Hợp đồng Registry-Driven Dispatch (`Cmd::External`) & Danh mục Đầy đủ 40 Namespaces (204 RPCs)

#### A. Quy tắc Dispatch, Alias & Coercion (`crates/kage/src/domain.rs`)
- **Dispatch động:** `kage <group> <sub> [ARGS] [--opt V]` ánh xạ sang `<group>.<sub>` từ `kage_daemon::functions()`, khớp dài nhất tối đa **3 từ** (`account otp add` → `account.otp_add`, `domain.rs:448-480`), tự đổi `_` ↔ `-` trên tên flag, hỗ trợ `--flag=val`, `--no-<bool>` phủ định cờ bool (`:283-286`), lặp nhiều lần cờ kiểu `array` để nối mảng (`:325-332`), và gợi ý sửa chính tả khi sai verb/flag.
- **6 Alias chính thức (`domain.rs:17-24`):** `account show` → `account.get`, `secret show` → `secret.get`, `authz run` → `authz.matrix`, `captcha balance` → `captcha.usage`, **`ws replay` → `http.ws`**, **`ws connect` → `ws.open`** (hiện trong `kage <group> --help`).
- **Quy tắc đọc & ép kiểu giá trị (`domain.rs:128-256`):**
  - `@FILE` / `@-` đọc văn bản từ file / stdin (`read_at`).
  - **`@b64:FILE` / `@b64:-`** đọc byte nhị phân rồi encode base64 cho tham số kiểu `string` (`read_b64`, từ chối các kiểu khác).
  - `path`: biến thành đường dẫn tuyệt đối theo CWD local (khi dùng `--remote`, giữ nguyên chuỗi để `kaged` remote tự đọc).
  - `file_or_text`: nếu là file local thì gửi đường dẫn canonical (hoặc đọc nội dung gửi đi khi dùng `--remote`), ngược lại gửi nguyên văn.
  - `array`: bắt đầu bằng `[` → parse JSON array; bắt đầu bằng `@` → tách theo dòng không rỗng; khớp `is_word_list()` (`[A-Za-z0-9_.:/@%#~=-,]`) → tách theo dấu `,`; còn lại → bọc thành mảng 1 phần tử `[text]` (giữ nguyên JSON object, regex `{m,n}`, header chứa khoảng trắng).
  - Kiểu khác (`map`/`any`): nếu `ty != "string"` và bắt đầu bằng `{` hoặc `[` → parse JSON.

#### B. Bảng tra cứu đầy đủ 40 Namespaces / 204 RPCs (`HEAD c60f481`)

> Tổng phân bổ `Effect`: **80 `Reads` · 98 `Mutates` · 26 `Sends`**. Các RPC có `.takes_secrets()` (13 RPC mở rộng placeholders `{{secret:}}`, `{{acct:}}`, `{{mail:}}`, `{{oast}}` ở send time): `graphql.{fingerprint,introspect,query,recover}`, `grpc.call`, `http.{send,ws}`, `icpt.fwd`, `persona.{login,refresh}`, `scan.probe`, `ws.{open,send}`.

| # | Namespace (CLI Group) | Tổng RPC | MCP `core` | Effect (`R/M/S`) | Toàn bộ Verbs (`kage <group> <verb>`) | Desktop UI |
|---:|---|---:|:---:|:---:|---|---:|
| 1 | `account` | 12 | — | `2/10/0` | `get` *(alias `show`)*, `hotp`, `ls`, `new`, `otp add`, `otp set`, `recovery add`, `recovery next`, `reveal`, `rm`, `set`, `totp` *(+ local `share`)* | 11/12 |
| 2 | `audit` | 1 | ✅ | `1/0/0` | `ls` | 0/1 |
| 3 | `authz` | 1 | — | `0/0/1` | `matrix` *(alias `run`)* | 0/1 *(job)* |
| 4 | `browser` | 20 | — | `7/9/4` | `cdp`, `cookies`, `engine check`, `engine install`, `eval`, `ls`, `new`, `open`, `profile`, `record show`, `record start`, `record stop`, `rm`, `set cookies`, `shot`, `start`, `stop`, `storage`, `templates`, `webauthn` | 10/20 |
| 5 | `captcha` | 4 | — | `2/0/2` | `detect`, `report`, `solve`, `usage` *(alias `balance`)* | 0/4 *(cfg)* |
| 6 | `codec` | 5 | ✅ | `5/0/0` | `bake`, `decode`, `script`, `script examples`, `unbake` | 4/5 |
| 7 | `compare` | 1 | — | `1/0/0` | `text` | 1/1 |
| 8 | `config` | 3 | — | `1/2/0` | `set`, `show`, `unset` | 3/3 |
| 9 | `daemon` | 1 | — | `1/0/0` | `status` *(Clap `daemon` thêm `stop`, `ls`)* | 0/1 |
| 10 | `diff` *(bare)* | 1 | ✅ | `1/0/0` | `kage diff A B` | 1/1 |
| 11 | `export` | 2 | ✅ | `0/2/0` | `har`, `snippet` | 2/2 |
| 12 | `graphql` | 4 | — | `0/0/4` | `fingerprint`, `introspect`, `query`, `recover` | 3/4 |
| 13 | `grpc` | 4 | — | `1/0/3` | `call`, `decode`, `describe`, `ls` | 4/4 |
| 14 | `history` | 12 | ✅ | `10/2/0` | `annotate`, `body`, `get`, `ls`, `map`, `match`, `message`, `query`, `request`, `rm`, `search`, `show` | 9/12 |
| 15 | `hook` | 5 | — | `2/3/0` | `add`, `ls`, `rm`, `set`, `test` | 5/5 |
| 16 | `http` | 2 | ✅ | `0/0/2` | `send` *(shortcut `kage send`)*, `ws` *(alias `ws replay`)* | 1/2 |
| 17 | `icpt` | 11 | ✅ | `4/5/2` | `annotate`, `drop`, `drop all`, `fwd`, `fwd all`, `get`, `ls`, `off`, `on`, `show`, `sources` | 9/11 |
| 18 | `import` | 2 | ✅ | `0/2/0` | `har`, `spec` | 2/2 |
| 19 | `intruder` | 2 | — | `2/0/0` | `check`, `examples` | 2/2 |
| 20 | `issue` | 5 | ✅ | `2/3/0` | `add`, `ls`, `report`, `set`, `show` | 2/5 |
| 21 | `job` | 9 | ✅ | `4/2/3` | `cancel`, `ls`, `pause`, `restart`, `resume`, `rows`, `show`, `start` *(7 kinds)*, `wait` | 8/9 |
| 22 | `mail` | 4 | — | `2/2/0` | `ls`, `new`, `read`, `wait` | 3/4 |
| 23 | `net` | 13 | — | `1/12/0` | `ca add`, `ca rm`, `cert add`, `cert rm`, `invisible`, `local close`, `local open`, `pass add`, `pass rm`, `route add`, `route rm`, `show`, `verify` | 0/13 *(cfg)* |
| 24 | `oast` | 3 | ✅ | `1/2/0` | `ls`, `new`, `poll` *(+ standalone `oast listen`)* | 2/3 |
| 25 | `organizer` | 7 | — | `2/5/0` | `add`, `collection add`, `collection rm`, `collections`, `ls`, `rm`, `set` | 7/7 |
| 26 | `otp` | 1 | — | `1/0/0` | `code` | 0/1 |
| 27 | `out` | 1 | — | `1/0/0` | `read` | 0/1 |
| 28 | `pack` | 3 | — | `1/2/0` | `export`, `import`, `show` | 1/3 |
| 29 | `passkey` | 9 | — | `1/8/0` | `export`, `forge`, `import`, `ls`, `new`, `register`, `rm`, `set`, `sign` | 0/9 |
| 30 | `persona` | 6 | — | `2/2/2` | `login`, `ls`, `refresh`, `rm`, `set`, `show` | 6/6 |
| 31 | `pool` | 3 | — | `1/2/0` | `ls`, `rm`, `set` | 0/3 *(cfg)* |
| 32 | `rewrite` | 6 | — | `2/4/0` | `add`, `ls`, `rm`, `set`, `test` *(⚠️ `Mutates`)*, `trace` | 6/6 |
| 33 | `scan` | 10 | ✅ | `5/4/1` | `disable`, `enable`, `filter add`, `filter ls`, `filter rm`, `points`, `probe`, `rules`, `url bypass`, `xss cheatsheet` | 6/10 |
| 34 | `scope` | 6 | ✅ | `3/3/0` | `add`, `audit`, `check`, `enforce`, `rm`, `show` | 4/6 |
| 35 | `secret` | 5 | — | `2/3/0` | `forget derived`, `get` *(alias `show`)*, `ls`, `rm`, `set` | 3/5 |
| 36 | `seq` | 1 | — | `1/0/0` | `analyze` | 1/1 |
| 37 | `session` | 4 | — | `2/2/0` | `emit`, `info`, `ls`, `set` *(Clap `session` thêm `open`, `close`)* | 0/4 |
| 38 | `tap` | 3 | — | `1/2/0` | `add`, `ls`, `rm` | 3/3 |
| 39 | `vault` | 6 | — | `2/4/0` | `audit`, `import`, `reveal`, `seal`, `status`, `unseal` | 2/6 |
| 40 | `ws` | 6 | ✅ | `3/1/2` | `close`, `ls`, `message`, `messages`, `open` *(alias `connect`)*, `send` *(+ alias `replay`→`http.ws`)* | 6/6 |

---

### 4.4. Hợp đồng Output, Exit Codes, Handles, `kage-query`, `watch` & `plan`

- **Output & Untrusted Data Contract (`crates/kage/src/output.rs:18-158`):**
  - TTY / `--text`: bảng canh cột (cắt URL 100 char, cột khác 60 char, dòng cuối `-- k=v …`) hoặc JSON pretty; text tự wrap theo `WRAP_WIDTH`.
  - Non-TTY / `--json`: NDJSON 1 dòng/mục (URL trong list row cắt 300 char, JSON đơn không bao giờ hard-wrap) kết thúc bằng dòng `{"meta":{…}}`.
  - Target data trong `kage show` luôn bọc hàng rào `<<<kage:untrusted …>>>` (mặc định 2 KiB/phía, max 64 KiB, kèm gợi ý `next: --range A:`); giá trị vault in dạng mask `‹password len=N sha256:…›`.
  - Lỗi: luôn in 1 dòng `kage: error[<code>]: <msg> (hint: <hint>)` ra `stderr` (cắt 2.000 char), cộng thêm `{"error":{"code","message","hint"}}` lên `stdout` khi ở chế độ JSON.
- **10 Exit Codes cố định (`crates/kage-rpc/src/error.rs:10-27`):**

| Code | Const | Ý nghĩa hợp đồng |
|---:|---|---|
| `0` | `OK` | Thành công (hoặc CI plan pass) |
| `1` | `RUNTIME` | Lỗi thực thi / I/O / CI plan có finding ≥ `fail_on` hoặc job fail |
| `2` | `USAGE` | Sai cú pháp, thiếu tham số, sai YAML plan, lệnh local-only dùng với `--remote` |
| `3` | `NOT_FOUND` | Không tìm thấy exchange / session / link / rule / item |
| `4` | `DAEMON` | `kaged` không chạy, lệch protocol, bận, bị từ chối (`scope_blocked`, `read_only`, `reveal_denied`) |
| `5` | `PENDING` | **Không phải lỗi:** tác vụ đang chạy (`{pending: true}` từ `job.wait`, `oast.poll`, `mail.wait` — chờ tiếp) |
| `6` | `SCRIPT` | Lỗi biên dịch hoặc runtime của script Rhai (`exec`, hook, filter, intruder) |
| `7` | `BUDGET` | Hết ngân sách (`budget.requests`, `max_ops`, `timeout` của `exec`, `captcha.cap`) |
| `8` | `CANCELLED` | Bị hủy hoặc quá hạn (`plan` deadline) |
| `9` | `SEALED` | Vault đang bị khóa (`vault.seal`), cần `vault.unseal` |

- **10 `kage://` Handle Kinds (`crates/kage-view/src/handle.rs`):** `ex` (Exchange), `ic` (Intercept), `job` (Job), `oast` (OAST probe), `mail` (Mailbox/Msg), `acct` (Account), `iss` (Issue), `profile` (Browser profile), `s` (Session), `out` (Spilled `exec` output >16 KiB). Hỗ trợ cú pháp read-only liên kết dự án `kage://@<link>/<kind>/<id>`.
- **Shared Query Language (`crates/kage-query/src/lib.rs`):**
  - Toán tử: `AND` (hoặc dấu cách), `OR`, `NOT` / `-term`, `( )`, dấu `,` là OR giữa các giá trị (`method:GET,POST`), giá trị có dấu cách/ngoặc bọc `"..."`.
  - **18 metadata keys:** `host:`, `method:`, `status:` (`404`/`4xx`/`400-499`), `ext:`, `mime:`, `class:` (`html`/`script`/`json`/`xml`/`css`/`image`/`font`/`binary`/`other`), `tag:`, `tool:`/`origin:`, `path:`, `url:`, `query:`, `len:` (`>`/`>=`/`<`/`<=`/`A-B`/`N`), `id:`, `parent:`, `hl:` (`<color>`/`any`/`none`), `note:` (`<text>`/`any`/`none`), `params:` (`yes`/`no`), `edited:` (`yes`/`no`). Bare word khớp `url`, `method`, `content_type`, `tag`, `note`, `origin`.
  - **9 deep keys (headers/bodies, hỗ trợ `/regex/`):** `req:`, `resp:`, `body:`, `header:`, `reqbody:`, `respbody:`, `reqheader:`, `respheader:`, `any:`.
- **Event Stream (`kage watch`, `crates/kage-daemon/src/events.rs`):** Phát **23 loại event đặt tên** (`browser`, `browser-record`, `captcha`, `daemon-exit`, `held`, `history-annotate`, `history-rm`, `issue`, `job-done`, `job-paused`, `job-progress`, `job-resumed`, `mail`, `net-warning`, `oast`, `passkey`, `pool-backoff`, `scope-edit`, `scope-hidden`, `scope-out`, `session`, `tap`, `vault-reveal`) + 2 loại luồng traffic (`exchanges` cho push `rows: true`, `batch` cho `--exchanges`), mỗi persisted event gắn `seq=N` để resume qua `--since N`.
- **CI Plan Contract (`kage plan run|check FILE.yaml`, `crates/kage/src/plan.rs`):** Chạy tuần tự `scope` → `personas` → `import` (`spec`/`har`) → `jobs` (đủ **7 kinds**: `crawl`, `scan`, `intruder`, `ws_intruder`, `sequencer`, `script`, `authz`, chờ từng job) → `report` → kiểm tra `issue.ls` ở `state: "open"`, `scope: "in"`, `severity >= fail_on` (`info|low|medium|high|critical|none`, default `high`), deadline mặc định `60m` (quá hạn tự `job.cancel` và thoát mã `8`). `plan check` kiểm tra offline không cần `kaged`.

---

### 4.5. Hợp đồng MCP Server (`kage mcp`, `crates/kage/src/mcp/`)

| Thành phần MCP | Chi tiết hợp đồng đã kiểm chứng (`path:line`) |
|---|---|
| **Protocol & Transport** | Stdio (`rmcp`), hỗ trợ **MCP `2026-07-28`** (`server/discover`, per-request `_meta`, multi round-trip `input_required`, `subscriptions/listen`, Tasks extension) và các bản **2025** qua `initialize`; session mặc định `mcp:<pid>`; cache TTL danh sách tool/resource = 1h (`mcp/mod.rs:1-46, 204-268`). |
| **Tools (`--tools`)** | **6 Generic Tools** cố định (`session_open`, `session_list`, `session_close`, `exec`, `ref`, `call`) + Typed Tools (`<ns>_<fn>`) kèm JSON Schema đóng (`additionalProperties: false` cho generic) và `ToolAnnotations` (`read_only`, `destructive`, `idempotent`, `open_world`): **`core`** (14 NS = **75 typed + 6 = 81 tools**), **`all`** (**204 typed + 6 = 210 tools**), **`none`** (6 tools), hoặc danh sách namespace cách nhau dấu phẩy (`mcp/tools.rs:24-40, 145-206`). Tự thêm tham số `session` (trừ RPC có sẵn như `audit.ls`) và `idempotency_key` (với `Effect != Reads`). |
| **Resources & Templates** | **5 static resources:** `kage://events` (hỗ trợ `?since=N`, tối đa 200 event/lần, `{events, next, more}`), `kage://issues`, `kage://jobs`, `kage://map`, `kage://session`. **3 templates:** `kage://ex/{id}`, `kage://iss/{id}`, `kage://job/{id}` (`mcp/resources.rs:27-97`). |
| **Subscriptions & Redaction** | Subscribable: `kage://events`, `kage://jobs`, `kage://issues`, `kage://job/{id}`, `kage://iss/{id}` (`subscriptions/listen` 2026-07-28 + legacy `resources/subscribe` & log notifications). **Bắt buộc redact mọi credential** (`authorization`, `cookie`, `set-cookie`, `password`, `token`, `secret`, `api_key`) trong cả JSON data lẫn free text trước khi gửi notification (`mcp/events.rs:24-85`). |
| **Approval Elicitation Gate (`--approve`)** | 4 chế độ: `auto` (mặc định: hỏi `Sends` nếu client có elicitation capability), `none`, `sends`, `mutates` (`exec` tính như `Sends`). Gắn chữ ký **SHA-256 canonical JSON** lên `(tool_name, full_args)` chống tráo tham số giữa các vòng `input_required`, single-use nonce, TTL 600s, tối đa 256 pending prompts (`mcp/approve.rs:19-230`). Chống chiếm session lạ: gọi với `session` không do client này mở luôn bị nâng lên `Effect::Sends` + buộc duyệt (trừ `--approve none`) và `check_session_override()` cấm âm thầm mở session mới bỏ qua `session_open` (`mcp/tools.rs:236-261, 336-342`). |
| **MCP Tasks** | `job_start`, `job_restart`, `job_resume` trả về `CreateTaskResult` (task ID = job ID, gợi ý poll 2s) khi client hỗ trợ Tasks; `tasks/get` map `running`/`paused`→`Working`, `done`/`partial`→`Completed` (`isError` với `partial`), `failed`/`interrupted`→`Failed`, `cancelled`→`Cancelled`; `tasks/cancel` đi qua gate duyệt (`mcp/tasks.rs:14-133`). |

---

### 4.6. Ma trận WebSocket Repeater & Manipulation (Client / Server) — Cập nhật `HEAD c60f481`

> **Kết luận sau `e8fc7cc`:** Kage nay đã **đạt chuẩn WebSocket Repeater đầy đủ** trên cả 3 lớp Engine/Daemon, CLI và Desktop UI — bao gồm cả bơm 2 chiều vào Live Proxied WS, mở kết nối Persistent Owned WS (`ws.open`), 1-shot Scripted WS (`ws replay`), Frame Viewer/Inspector/Hex, Intercept/Rewrite/Hooks theo hướng `c2s`/`s2c`, và **WebSocket Intruder (`ws_intruder`)**.

| Khả năng WebSocket | Burp Suite Pro | Proxy / Engine | Daemon RPC | CLI `kage` | Desktop UI | Bằng chứng & Lưu ý còn lại |
|---|---|---|---|---|---|---|
| **1. Liệt kê live & recorded WS + đọc WS History** | ✅ | ✅ `ws_live.rs` + SQLite | ✅ `ws.ls [--all --live --url --limit --cursor]`, `ws.messages` (1000/page), `ws.message` | ✅ `kage ws ls [--all]`, `ws messages`, `ws message` | ✅ Proxy › WebSockets (200 sockets/page, 1000 msgs/page, Frame Viewer) | `crates/kage-daemon/src/fns/ws.rs:25, 420-585`; `ws.messages` cắt 4 KiB (`clipped=true`), `ws.message` đọc đủ 1 MiB. |
| **2. Inject Live WS — Client → Server (`c2s`)** | ✅ `To server` | ✅ `WsInject::Message { to_server: true }` | ✅ `ws.send` (`to="server"`) | ✅ `kage ws send ID MSG [--binary] [--type]` (`@b64:FILE`) | ✅ `To server` + 5 loại frame | Kiểm tra egress DR-1, trừ budget, mở rộng placeholders, ghi SQLite (`add_injected`). |
| **3. Inject Live WS — Server → Client (`s2c`)** | ✅ `To client` | ✅ `WsInject::Message { to_server: false }` | ✅ `ws.send` (`to="client"`) | ✅ `kage ws send ID MSG --to client` | ✅ `To client` (khóa trên owned socket) | Hỗ trợ `text`, `binary`, `ping`, `pong`, và nay cả **`close --to client\|server`**. |
| **4. Repeat frame theo `seq` + đợi reply** | ✅ Send to Repeater | ✅ SQLite | ✅ **`ws.send --from-seq N --wait MS`** (≤30s) | ✅ `kage ws send ID --from-seq N --wait 2000` | ✅ `Send to Repeater` + auto-poll | Đã đóng hoàn toàn lỗ hổng fire-and-forget lần 4 (`ws.rs:31, 600-750`). |
| **5. Scripted 1-shot WS Replay** | ✅ New WS tab | ✅ `ws_replay.rs` | ✅ **`http.ws`** (placeholders, `binary`, `delay_ms`, `persona`, `timeout`, đủ headers `--from`) | ✅ **`kage ws replay URL`** *(alias `http.ws`, có trong `ws --help` & `SKILL.md`)* | *(dùng `ws.open` persistent thay thế)* | Đã vá toàn bộ 6 lỗ hổng lần 4 (`http.rs:922-1079`). *(Lưu ý nhỏ: truyền 1 map `{data,binary,delay_ms}` trên CLI phải bọc `[...]` — xem Mục 4.7 #6.)* |
| **6. Persistent / Reconnectable WS Repeater** | ✅ Connect / Disconnect / Reconnect | ✅ **`ws_client.rs`** (348 LOC) | ✅ **`ws.open`** (`--from`, `--set-header`, `--persona`, `--hooks`, `--fingerprint`, `--timeout`; ≤32/session) | ✅ **`kage ws open`** *(alias `kage ws connect`)* + `ws send --wait` + `ws close` | ✅ **`WsRepeater` (`Connect`/`Disconnect`/`Reconnect`/`Cancel`)** | Đóng hoàn toàn khoảng trống lớn nhất của WS Repeater lần 4! Tab `from` chưa cho sửa headers trước khi reconnect (`ws_repeater.rs:132-142`). |
| **7. WS Intercept (`c2s` & `s2c`)** | ✅ | ✅ `intercept.rs` | ✅ `icpt.on --websocket --ws-dir c2s\|s2c` | ✅ `kage icpt on --websocket --ws-dir c2s\|s2c` | ✅ Proxy › Intercept › WebSockets (`Both`/`To server`/`To client`) | Đã đóng lỗ hổng thiếu `--ws-dir` (`proxy.rs:64, 2300-2319`). |
| **8. WS Match & Replace + Dry-Run & Hooks** | ✅ | ✅ `kage-rewrite` + `kage-hook` | ✅ `rewrite.add --phase ws_message --direction --scope`, **`rewrite.test`** WS, `hook.add`/`test` | ✅ Đủ `--direction` & `--scope` trong `MATCH_OPTS` | ✅ `match_replace.rs` (Test panel cả WS) + `hooks.rs` | Đã đóng lỗ hổng `MATCH_OPTS` & `rewrite.test` WS (`rewrite.rs:34-55, 895+`). *(Lưu ý: `rewrite.test` bị gắn `Effect::Mutates` — Mục 4.7 #2.)* |
| **9. Đóng Live WS (`ws.close`)** | ✅ | ✅ `WsInject::Close` | ✅ `ws.close [--code --reason --to server\|client]` | ✅ `kage ws close ID [--to server\|client]` | ✅ WS History `Close connection` & WS Repeater `Disconnect` | Hỗ trợ đóng 1 phía (`server`/`client`) hoặc cả 2 phía; kiểm tra chặt RFC 6455. |
| **10. WebSocket Fuzzing / Intruder** | 🟡 Extension | ✅ `ws_replay.rs` | ✅ **`job.start kind=ws_intruder`** (`jobs.rs:1668-1726`) | ✅ `kage job start ws_intruder --url U --message …` | ✅ **Intruder tab `WebSocket` + `WsTranscript`** | Vượt Burp Pro mặc định (vốn cần extension cho WS fuzzing)! |

---

### 4.7. 8 Lỗi, Độ lệch & Edge Case CÒN TỒN ĐỌNG trong CLI & Daemon Contract (`HEAD c60f481`)

1. **[HIGH — DOC/CONTRACT MISMATCH] `skills/kage/SKILL.md` sai cú pháp lệnh thật & lỗi thời số liệu scanner**:
   - `skills/kage/SKILL.md:65` hướng dẫn agent chạy **`kage history rm ID`**, nhưng `history.rm` (`crates/kage-daemon/src/fns/history.rs:1322-1333`) **không nhận positional `ID`** — chỉ nhận `--hosts` (array) hoặc `--all` (bool)! Agent làm theo `SKILL.md` sẽ lỗi ngay `usage` (exit 2: `history.rm takes no more arguments`).
   - `skills/kage/SKILL.md:79` vẫn ghi `"48 checks over 86 rules"` thay vì thực tế **`52 checks over 91 active rules`** (+ 111 passive rules = 163 mục `scan.rules`).
2. **[HIGH — EFFECT CLASSIFICATION BUG] `rewrite.test` bị khai báo `Effect::Mutates` thay vì `Effect::Reads`**:
   - `crates/kage-daemon/src/fns/rewrite.rs:895` đăng ký `FnDesc::new("rewrite.test", Effect::Mutates)` dù chính doc khẳng định `"Nothing is sent or stored"`, trái ngược với `hook.test` ngay bên dưới (`rewrite.rs:1086-1099`: `Effect::Reads` + `.escalates("reveal", Effect::Mutates)`). Hệ quả: không chạy được dry-run `rewrite.test` trên `--project` read-only và gây prompt duyệt oan dưới `kage mcp --approve mutates`.
3. **[MEDIUM — TRAILING GLOBAL FLAGS DROPPED] `domain::globals()` bỏ sót `--remote`, `--token-file`, `--project`**:
   - `crates/kage/src/domain.rs:518-585` chỉ tách 5 global flags sau external verb (`--json`, `--text`, `--data`, `--session`, `--idempotency-key`). Nếu đặt `--remote`, `--token-file` hoặc `--project` sau tên nhóm (ví dụ `kage ws ls --remote 127.0.0.1:9999`), `domain::bind()` từ chối với lỗi `ws.ls has no option --remote`.
4. **[MEDIUM — REMOTE PATH RESOLUTION DRIFT] `kage plan` và `kage show --proto` resolve path cục bộ khi dùng `--remote`**:
   - `crates/kage/src/plan.rs:168-191` (`resolve_paths`) luôn nối các đường dẫn tương đối (`spec`, `har`, `out`) với thư mục file plan trên máy local (và `plan` không nằm trong `local_only()` ở `main.rs:220-243`), trái với quy ước `domain.rs:188` giữ nguyên chuỗi `path` cho daemon remote tự đọc.
   - Tương tự, `kage show --proto` (`crates/kage/src/verbs.rs:824-827`) luôn gọi `std::path::absolute(&p)` cục bộ kể cả khi có `--remote`.
5. **[LOW — `oast listen` BOUNDARY] `kage oast listen` không nằm trong `local_only()` và `read_only_ok()`**:
   - `crates/kage/src/main.rs:220-243, 301-308, 356-377`: gọi `kage --remote … oast listen` hoặc `kage --project b oast listen` không báo lỗi `usage`/`read_only` mà âm thầm bỏ qua các cờ toàn cục đó.
6. **[MEDIUM — COERCE EDGE CASES] `domain::coerce()` trên `array` còn 2 góc cạnh**:
   - `crates/kage/src/domain.rs:222, 243`: vì chỉ parse JSON khi chuỗi bắt đầu bằng `[`, nếu truyền 1 map JSON đơn `kage ws replay wss://t/ws --messages '{"data":"AA==","binary":true,"delay_ms":500}'`, nó bị bọc thành chuỗi text `["{...}"]` thay vì map (phải bọc ngoặc vuông `'[{"data":…}]'`).
   - `crates/kage/src/domain.rs:159-162` (`is_word_list`): cho phép cả `:` và `,` nên header không có khoảng trắng sau dấu `:` như `--set-header 'Accept-Encoding:gzip,br'` bị tách nhầm thành 2 phần tử `["Accept-Encoding:gzip", "br"]`.
7. **[LOW — WRAPPER FLAG DRIFT] `kage ls` thiếu `--q-opts` & `--count=false` so với `history.ls`**:
   - `crates/kage/src/verbs.rs:144-202` đã bổ sung `--body`/`--exclude-probes`/`--reveal`/`--hl`/`--note`/`--q`, nhưng chưa có cờ chỉnh `q_opts` (`case`/`regex`/`negative`/`deep` cho bare word trong `--q`) hay tắt `count` (muốn dùng phải gọi `kage history ls` hoặc `kage call history.ls`).
8. **[MEDIUM — REMOTE TRANSPORT SCOPE] `--control-tcp` vẫn chỉ bind loopback & `kage-desktop` chưa hỗ trợ remote**:
   - `crates/kage-daemon/src/control.rs:68-70` bắt buộc địa chỉ loopback (remote phải qua SSH tunnel); `app/src/connection.rs:114` chỉ kết nối UDS local.

---

## 5. Đối chiếu tiến độ thực tế so với Spec nội bộ (`docs/design/00..09`)

| Tài liệu Spec | Khối lớn ĐÃ làm trong `app/src/` (`HEAD c60f481`) | Khối lớn trong Spec VẪN CHƯA có (0% hoặc mới stub) |
|---|---|---|
| `01-shell-and-navigation.md` | Title bar (Project + Intercept pill + Scope pill), Launcher wizard (radio groups + `Step 1/2 of 2`), Top Tab Bar (14 tab, `⌘1..9` + `⌘⌥I`), Detachable Windows (12/14 tool), Status bar, Event Log & All Issues drawers (đóng mặc định lúc khởi động), Command Palette động (+`"Issue definitions"`), Inspector rail (HTTP + WS frame, read-only) & Context Menu | Pin/hide/reorder tabs, **Editable Inspector / Notes / Custom Actions rail**, **Global Search (`⌘⇧F`)**, đồng bộ `oast_unseen` khi Collaborator ở cửa sổ rời |
| `02-dashboard-and-scanner.md` | Dashboard Tasks sidebar, Live Audit/Capture cards, Job Pause/Resume/Cancel/Restart, Read-only Issue Advisory, **52 active checks + 19 passive scripts** ở backend | **New Scan & Crawl Wizard (`job.start kind=scan`)**, Live Task config modal, `Audit items` sub-tab, **Issue Triage (`issue.set`/`add`)**, **Report Export Wizard (`issue.report`)** |
| `03-target-sitemap-scope.md` | 2-pane Site Map, Scope include/exclude + `scope.enforce`, Target › Issues, **`Target › Issue definitions` (163 rules + Alert Filters CRUD, 6/10 `scan.*`)**, `Import API Definition…`, Discover chọn Persona | `Crawl paths view`, 3-pane Site Map + branch context menus, Live `Scope Check` & `Scope Audit` |
| `04-proxy-and-traffic.md` | Per-phase Intercept (`Req`/`Resp`/`WS` + **`--ws-dir`** + **`keep_length` & `reencode`** + **`icpt.annotate`** + WS Frame Mode), **History Triage + Shared `kage-query` + `history.query` + `All history` + Push `rows: true` + `Col::Edited` + `Rewrite trace (n)`**, WS History (`ws.ls --all` paging + `ws.close` + Frame Mode + 1000/page), **Structured Match & Replace (`Scope`/`Direction` + `rewrite.test` HTTP/WS)**, HAR Import/Export, Proxy › Hooks | Proxy Settings sub-tab (multi-listeners/QUIC/DNS/mTLS/CA trust), Saved Filter Presets, `⌘A` & xóa từng exchange lẻ |
| `05-intruder.md` | **3 modes (`Classic` 4 attacks + `Turbo Rhai` + `WebSocket` `ws_intruder` + `WsTranscript`)**, Byte-offset `§§` + JSON `Auto §` (HTTP & WS), **5 generators (+PortSwigger `URL bypass` & `XSS cheat sheet`)**, Persona, `Update Content-Length` | Generators (`file:`, `date:`, `chars:`), **Resource Pool (`pool.*`)**, **Grep-Match & Grep-Extract**, Baseline Diff, Result filter & table context menu, XML/multipart `Auto §` |
| `06-repeater-and-inspector.md` | HTTP, **Persistent WS Repeater (`ws.open`/`ws.close`, `Connect`/`Disconnect`/`Reconnect`/`Cancel`, `Persona`/`Hooks`/`Fingerprint`, Frame Mode Pretty/Raw/Hex/Inspector)**, gRPC & GraphQL (+Persona), Saved tabs (`repeater.json`), Rename/Color/Duplicate/Reorder/`Move to new window`, History dropdown, Send options, Server-side Cancel, **Inline Response Diff (`diff`)** & **Reflections mở rộng (cookie/header/path/multipart/XML)**, Find & Replace an toàn | **Tab Groups/Collections**, Drag-reorder, `Send Group` (sequence/single-packet), **Follow Redirects**, **Editable Inspector / Notes / Custom Actions** |
| `07-core-utilities.md` | Collaborator, Sequencer (+Persona), Decoder + Smart Decode + Rhai, Comparer cơ bản (chia sẻ `diff_lines`), **Logger (`kage-query` đầy đủ + `Col::Edited`)**, Organizer | **Sequencer Entropy & FIPS Charts**, Decoder `Unbake` & full 105 ops, **Side-by-Side synchronized Diff**, Logger `All history` & `Audit log` (`audit.ls`) |
| `08-kage-power-tabs.md` | `Browser` (+sync default profile), `Identity` (6 sub-tab + Send to Authz), `Proxy › Hooks`, `gRPC`/`GraphQL` trong Repeater | **`Scripts` top-level tab** (`Rhai Exec REPL`, `Script Jobs`, `Snippet Library`, `Custom Scan Checks`), `graphql.recover` + schema browser, **Passkeys (`passkey.*`)**, **Vault Seal/Unseal/Reveal**, Browser CDP/Cookies/WebAuthn/Shot, `Captcha` UI |
| `09-settings-modals-shortcuts.md` | 9 trang Settings (+nút mở `Issue definitions` từ Scanner), Detachable windows, Command Palette, `⌘1..9` + `⌘⌥I` | Multi-listeners/QUIC/DNS/WireGuard/mTLS/PKCS#11 UI (`net.*`), CA Keychain Trust UI, **MCP/Agent Approval Queue**, **Custom Hotkeys**, **`.kpack` Export (`pack.export`)** & Linked Projects |

---

## 6. Danh sách lỗi cụ thể, giới hạn cứng & điểm nghẽn (Đã kiểm chứng trên `HEAD c60f481`)

### 6.1. Các lỗ hổng & bug từ Lần 4 ĐÃ ĐƯỢC ĐÓNG trong `b5b6310..c60f481`

- ✅ **[HIGH — CLI SHADOWING — ĐÃ SỬA]** Gỡ `visible_alias = "history"` trên `Cmd::Ls` và thêm `SessionCmd::Emit` (`main.rs:107, 474-492`, `verbs.rs:74-79`) → hết sạch 8 RPC bị Clap che khuất.
- ✅ **[HIGH — CLI ARRAY COERCION — ĐÃ SỬA]** `domain.rs:159-162, 232-244` thay quy tắc cắt `,` bằng `is_word_list()`, bảo vệ JSON & regex `{m,n}`; thêm `@b64:FILE` (`:143-172`).
- ✅ **[HIGH — `http.ws` SECRETS & ENGINE PARITY — ĐÃ SỬA]** `crates/kage-daemon/src/fns/http.rs:922-1079` mở rộng placeholders trong URL/headers/text messages, nối `binary` & `delay_ms` xuống `ws_replay.rs`, thêm `persona` & `timeout`, chép đầy đủ non-transport headers từ `--from`, thêm alias `kage ws replay` (`domain.rs:22`) và bổ sung Persistent **`ws.open`** (`ws connect`).
- ✅ **[HIGH — CLI DISCOVERABILITY & FLAG DRIFT — ĐÃ SỬA]** `domain::after_help()` sinh động từ registry (`domain.rs:86-94`, `main.rs:180`); `kage mcp --help` thêm `codec` (`mcp/mod.rs:52`); `kage ls` thêm `--body`/`--exclude-probes`/`--reveal`/`--hl`/`--note`/`--q` + cột `HL`/`NOTE` (`verbs.rs:35-44, 184-202`); `kage search` thêm `--reveal` (`:284`); `icpt.on` thêm `--ws-dir`; `rewrite.add` thêm `--direction` & `--scope`; `rewrite.test` hỗ trợ `ws_message`; `kage` CLI thêm `--remote` & `--token-file` (`main.rs:59-69`, `client.rs:110-195`).
- ✅ **[DESKTOP — ĐÃ SỬA]** `WS Repeater`: thêm `.sort_key(5, m.ts)` (`ws_repeater.rs:546`), tách slot `load`/`select_load` (`:213-215`), bỏ cắt cứng 200 (lên `PAGE = 1000` tự phân trang, `:79, 506-508`), thêm `MessageView` `frame_mode` & `Cancel`; `Logger`: dùng `kage-query` tìm được `Tool`/`Tag`/`Note` & headers/bodies (`logger.rs:99`); `Intercept`: thêm `Update Content-Length` (`keep_length`) + `Re-encode` (`reencode`) xuống tận wire & `icpt.annotate`; `Live`: chuyển sang push feed `rows: true` (`live.rs:462`); `MessageView`: căn phải & wrap toolbar controls (`message.rs:1799-1806`).

### 6.2. Lỗi & độ lệch CLI / Daemon Contract CÒN TỒN ĐỌNG (`HEAD c60f481`)

1. **[HIGH — DOC/CONTRACT MISMATCH]** `skills/kage/SKILL.md:65` ghi `kage history rm ID` trong khi `history.rm` chỉ nhận `--hosts`/`--all` (`crates/kage-daemon/src/fns/history.rs:1322-1333`), và `SKILL.md:79` vẫn ghi `"48 checks over 86 rules"` (thực tế **52 checks / 91 active rules**).
2. **[HIGH — EFFECT BUG]** `rewrite.test` (`crates/kage-daemon/src/fns/rewrite.rs:895`) gán `Effect::Mutates` thay vì `Effect::Reads` + `.escalates("reveal", Effect::Mutates)` như `hook.test` (`:1086-1099`), làm hỏng `--project` read-only và kích hoạt approval oan trên MCP.
3. **[MEDIUM — TRAILING GLOBALS]** `domain::globals()` (`crates/kage/src/domain.rs:518-585`) thiếu `--remote`, `--token-file`, `--project`.
4. **[MEDIUM — REMOTE PATH DRIFT]** `plan.rs:168-191` & `verbs.rs:824-827` (`show --proto`) resolve đường dẫn local cả khi có `--remote`; `main.rs:220-243, 356-377` chưa đưa `oast listen` vào `local_only()`/`read_only_ok()`.
5. **[MEDIUM — COERCE EDGE CASES]** `domain.rs:222, 243` gói single JSON object `{...}` thành string thay vì map cho `http.ws --messages`; `domain.rs:159-162` (`is_word_list`) cắt nhầm header không khoảng trắng có dấu `,` (ví dụ `Accept-Encoding:gzip,br`).
6. **[LOW — WRAPPER DRIFT & TRANSPORT]** `kage ls` (`verbs.rs:144-202`) thiếu `--q-opts` & `--count=false` so với `history.ls`; `control.rs:68-70` chỉ bind loopback và `app/src/connection.rs:114` chỉ UDS.

### 6.3. Bug & điểm nghẽn Desktop App CÒN TỒN ĐỌNG (`HEAD c60f481`)

1. **2 bảng `Grid` vẫn thiếu typed sort thời gian**: `Identity › Secrets` `Updated` (`app/src/identity/secrets.rs:114, 274-283`) và `Vault audit` `Time` (`secrets.rs:121, 304-314`). *(WS Repeater đã sửa!)*
2. **5 lỗi cũ trong `app/src/httpx.rs`**: `target_url` nối thiếu `/` trên target tương đối (`:295-302`), `split()` hỏng trên mixed line endings `\r\n\n`/`\n\r\n` (`:16-27`), `Snippet::Raw` bỏ qua `update_length` (`:235-237`), `Snippet::Python` ghi đè header trùng & lỗi `UnicodeEncodeError` với body non-Latin1 (`:262-279`), `Snippet::Curl` xuất `-H 'Name: '` thay vì `-H 'Name;'` (`:249-253`).
3. **Shell, Event Log, Settings, Dashboard, Theme**:
   - Event Log vẫn lệch giờ UTC ở bảng (`app/src/shell.rs:590`) vs Local ở detail (`:784`) và filter `e.kind` vẫn case-sensitive (`app/src/events.rs:102`).
   - `Typeset` constants vẫn dùng px cố định không scale theo `ui_size` (`app/src/theme.rs:46-78`).
   - `Dashboard › Live capture › Recent requests` vẫn là 100 dòng tĩnh không click được (`app/src/dashboard.rs:871-941`).
   - `Layout & startup` vẫn không có cài đặt startup nào (`app/src/settings.rs:492-510`); `oast_unseen` bỏ qua Collaborator ở cửa sổ rời (`app/src/desktop.rs:1019-1021`).
4. **Identity, MessageView, Find, API Client & WS Repeater nhỏ còn sót**:
   - `identity/recorder.rs:474-507` vẫn để mở dropdown profile/account & ô URL khi đang ghi; `identity/mail.rs:91, 496-539` dùng chung `action_task` làm quay spinner nhầm nút; `identity/authz.rs:662` vẫn hiện `Status: 0` trên dòng lỗi.
   - `message.rs:369` báo sai tổng byte khi Pretty-print body bị cắt ở 1 MiB; `api_client.rs:673` in raw JSON quotes (`"Introspection: \"post-json\""`); `pretty.rs:353-365, 427-430` còn lỗi `</script>` trong chuỗi & JS minify sau license comment.
   - `ws_repeater.rs:108-116, 132-142`: close code chưa validate khoảng RFC 6455 phía UI; tab tạo từ `from` chưa cho sửa handshake headers trước khi Reconnect.
   - Rất nhỏ ở `find.rs`: gõ regex chưa set `stop.store(true, Relaxed)` ngay trước debounce 150ms, và `replace_all` regex chưa `defer_in`.

---

## 7. Lộ trình đề xuất ưu tiên (Prioritized Roadmap — Cập nhật sau `c60f481`)

### P0 — Vá 8 độ lệch CLI/Daemon Contract & dọn sạch cụm bug vặt Desktop (2–4 ngày)
> Mục tiêu: Đóng 100% lỗi hợp đồng CLI (Mục 4.7 / 6.2) và dọn nốt nhóm lỗi tồn đọng Desktop (Mục 6.3).

1. **Vá hợp đồng CLI & Daemon (Mục 4.7 & 6.2):**
   - `crates/kage-daemon/src/fns/rewrite.rs:895`: đổi `rewrite.test` sang `Effect::Reads` + `.escalates("reveal", Effect::Mutates)` đồng nhất với `hook.test`.
   - `crates/kage-daemon/src/fns/history.rs:1322`: cân nhắc bổ sung `--ids` cho `history.rm` (để cả CLI lẫn Desktop xóa được từng exchange lẻ), hoặc sửa `skills/kage/SKILL.md:65` về đúng `--hosts`/`--all`; cập nhật `SKILL.md:79` thành **52 active checks / 91 rules**.
   - `crates/kage/src/domain.rs`: thêm `--remote`, `--token-file`, `--project` vào `globals()`; hỗ trợ single JSON object `{...}` cho option `array` (như `http.ws --messages`) và chặn `:` khỏi `is_word_list()` (hoặc chỉ tách `,` khi không có `:`) để không cắt nhầm header `Name:a,b`.
   - `crates/kage/src/plan.rs`, `verbs.rs`, `main.rs`: tôn trọng `client::remote().is_some()` khi resolve `path` trong `plan.rs` & `show --proto`; đưa `oast listen` vào `local_only()`/`read_only_ok()`; thêm `--q-opts` (hoặc `--case`/`--deep`) cho `kage ls`.
2. **Dọn nốt bug vặt Desktop (Mục 6.3):**
   - Thêm `.sort_key` cho 2 bảng `Secrets` & `Vault audit`, sửa 5 lỗi `httpx.rs`, sửa Event Log UTC/Local & `e.kind`, sửa `Typeset` scale theo `ui_size`, sửa `oast_unseen` với Collaborator rời, khóa form `recorder.rs` khi đang ghi, tách `action_task` ở `mail.rs`, sửa `authz.rs` `Status: 0`, và sửa `api_client.rs:673`.

### P1 — Mở khóa cụm Backend giá trị cao nhất còn lại trên Desktop (2–4 tuần)
> Mục tiêu: Đưa độ phủ RPC Desktop từ **62,3% lên >85%**, xóa bỏ khoảng cách lớn nhất so với Burp Suite Pro & Caido.

1. **Active Scan Launcher, Issue Triage & Reporting (`7 RPC` + `job.start kind=scan`) — Ưu tiên #1**:
   - Wizard `New Scan` trên Dashboard (chọn scope/host/exchanges, strength `low|medium|high`, chọn active checks hoặc `--checks dir/`) + nút `Active Scan` ngay từ Site Map & HTTP History.
   - **Triage Issue** (`issue.set`: state/False Positive/severity/note), tạo Manual Issue (`issue.add`), và **Export Report** (`issue.report`: SARIF/HTML/MD/JSON).
   - Nâng cấp `Dashboard › Recent requests` bấm mở thẳng exchange & `Audit items` thay cho JSON thô.
2. **Global Search (`⌘⇧F` — kiểu Caido `Search` / Burp `Locator`)**:
   - Nối `history.search` + tái dùng `kage-query` tìm xuyên suốt History (headers & body), Logger (bổ sung nút `All history`), Organizer, Issues, Notes.
3. **Nâng cấp Sequencer, Comparer & Intruder**:
   - **Sequencer**: vẽ **Entropy & FIPS 140-2 Charts** (dùng dữ liệu `seq.analyze` sẵn có), mở `header`/`pointer`/history extraction, Pause/Analyze mid-capture, Export.
   - **Comparer**: đổi sang **Side-by-Side Diff đồng bộ cuộn**, tô màu diff trong Words mode, thêm `line` mode & ignore whitespace.
   - **Intruder**: nối **Resource Pool (`pool.*`)**, thêm generators `file:`/`date:`/`chars:` (cùng browser cho `scan.url_bypass`/`scan.xss_cheatsheet`), **Grep-Match & Grep-Extract**, mở rộng `Auto §` sang XML/multipart, thêm filter/context menu/Baseline Diff/Export cho Results, gỡ giới hạn cứng 5.000 dòng và thêm Rename/Close tab.
4. **Hoàn thiện Identity, Vault, Passkeys & Captcha (`23 RPC`)**:
   - `Secrets`: nút audited **Reveal/Copy secret** (`secret.get`/`vault.reveal`), **Seal/Unseal Vault** (`vault.seal`/`unseal`), **FUJIN CSV Import** (`vault.import`).
   - `Passkeys` sub-tab (`passkey.*` 9/9 RPC), `account.otp_set`, `otp.code`, `mail.wait`, `Captcha` panel (`captcha.*` 4/4 RPC), và chế độ **Live Passive Auto-Replay** (kiểu Autorize) + Pause/Resume + Diff cho `Authz`.
5. **Quick-Win RPC Polish**:
   - `scope.check` & `scope.audit`, `graphql.recover` + schema tree, `oast.ls`, `codec.unbake` + mở rộng đủ 105 ops trong Decoder, `pack.export`/`show`, `icpt.show`/`sources`, `audit.ls` trong Logger.

### P2 — Ergonomics & Scale ngang Burp Pro & Caido (1–2 tháng)
> Mục tiêu: Đạt chuẩn công cụ chuyên nghiệp cho pentest quy mô lớn & tùy biến sâu.

1. **Bidirectional Editable Inspector + HTML Render Preview + Hex Editor**:
   - Sửa trực tiếp Headers/Query/Body Params/Cookies/JWT trong Inspector rail (tự serialize lại request), thêm tab **Render** (HTML preview) và Hex editor sửa byte trực tiếp trong `MessageView`.
2. **Saved Filter Presets, History Bulk Polish & Column Customization**:
   - Saved Filter Presets cho `kage-query`, `⌘A` Select All, xóa từng exchange lẻ (`history.rm --ids`), `Remove from scope`, ẩn/hiện & kéo thả cột, thêm cột `Protocol`/`TLS`/`IP`.
3. **Top-level `Scripts` Workbench (vượt Burp Bambdas & Caido Workflows)**:
   - Gom `Tamper Hooks` + `Live Taps` + bổ sung **Rhai Exec REPL** (`kage exec` + `kage ref`), **Script Jobs** (`job.start kind=script`), **Snippet Library**, và **Custom Scan Checks**.
4. **Repeater Tab Groups / Collections + Single-Packet Attack + Follow Redirects**:
   - Nhóm tab theo thư mục/màu, kéo thả sắp xếp tab, `Send Group` (sequence, parallel, HTTP/2–3 single-packet race condition), Follow Redirects (backend + UI), và cho phép sửa handshake headers trước khi Reconnect trên tab WS `from`.
5. **Environments (`{{env}}`) & Hosted Wordlists**:
   - Biến môi trường nhẹ Dev/Staging/Prod + trình quản lý Wordlists nằm trong ranh giới confinement (DR-3).
6. **Networking, CA Trust, Browser CDP & 3-Pane Site Map**:
   - Multi-Listeners UI (HTTP, SOCKS5/UDP, Reverse, QUIC/H3, DNS, WireGuard), **One-click CA Keychain Trust/Export**, CRUD mTLS/PKCS#11 (`net.*` 13 RPC), **Browser CDP Inspector** (`browser.*` 10 RPC còn lại), và **3-Pane Site Map** có branch context menu & issue badges.

### P3 — Hệ sinh thái, Đa nền tảng & AI (Dài hạn)
> Mục tiêu: Cạnh tranh trực diện với Caido Remote/Plugins/Shift AI và Burp Enterprise/BApp/Burp AI.

1. **Remote Daemon Connection cho Desktop (`app/src/connection.rs`)**: Hỗ trợ `kage-desktop` kết nối tới `kaged --control-tcp` (gRPC + Bearer token / SSH tunnel) ngang hàng với `kage --remote` ở CLI, cùng tùy chọn TLS cho `--control-tcp` ngoài loopback.
2. **Cross-platform Linux & Windows cho Desktop**: Gỡ ràng buộc `#[cfg(target_os = "macos")]` và các API Unix-only.
3. **Tab Customization & Custom Hotkeys**: Ẩn/hiện/kéo thả/pin tab và trình cấu hình phím tắt tùy biến.
4. **In-App AI Copilot & MCP Agent Approval UI**: `Explain selection`, `Generate Rhai Filter / Hook / Payload`, `Edit Request with AI` trong Repeater, và giao diện duyệt yêu cầu từ coding agent (`kage mcp --approve`).
5. **Plugin / Extension SDK & Community Hub**: Đóng gói và chia sẻ Rhai recipes, Tamper hooks, Custom scan checks và Custom Actions.
